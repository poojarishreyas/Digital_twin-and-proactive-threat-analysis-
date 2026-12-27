"""Proactive threat analysis: watch a deployment and analyse its twin on every change.

On start, and whenever the original deployment changes (Compose file, mounted files or
images), the sentinel:
  1. rebuilds the twin and confirms it matches and is closed (it stops if it is not closed),
  2. runs the deterministic baseline checks,
  3. runs an AI review through the Elemental Harness backend (headless),
  4. writes reports/<time>-<twin>/report.json + report.md and reports/latest.json.

  python -m harness.sentinel --source targets/shop            # watch and analyse
  python -m harness.sentinel --source targets/shop --once     # analyse once and exit
"""
from __future__ import annotations

import argparse
import os
import re
import signal
import sys
import time
from pathlib import Path

from twin import builder, fidelity
from twin.adapters import compose
from twin.blueprint import diff
from twin.docker import DockerError
from twin.sanitize import Sanitizer

from . import baseline, report, state
from .backend import PROJECT, Backend, BackendError

REVIEW_PROMPT = (
    "Perform a defensive configuration and hardening review of this redacted deployment twin. "
    "Use get_map, get_service for every service, and find_known_vulns for each application service "
    "to review datastore isolation, least-privilege networking, secret handling, transport security, "
    "container hardening (read_only, cap_drop, non-root user, risky_settings), and dependency updates. "
    "Include concrete configuration fixes for each issue found, plus any baseline results already "
    "verified by the deterministic checker. Do not attempt or request active exploitation or credential guessing."
)

PROMPT = ("Review the twin of this deployment. Start by loading the threat-analysis-methodology "
          "skill (and the recommended domain skills plus finding-validation-gate before submitting). "
          "Read the full twin configuration, attack paths, and known vulnerabilities; ask the "
          "checker to verify each concrete weakness you suspect with submit_finding, then give a "
          "short report: what you suspected, what was confirmed or rejected, the fix for each "
          "confirmed one, and unverified hardening observations.")


def log(message: str) -> None:
    print(time.strftime("[%H:%M:%S] ") + message, flush=True)


def has_omniroute_key() -> bool:
    if os.environ.get("OMNIROUTE_API_KEY", "").strip():
        return True
    env_file = PROJECT / "Elemental_harness" / ".env"
    return env_file.exists() and bool(re.search(r"(?m)^\s*OMNIROUTE_API_KEY\s*=\s*\S",
                                                env_file.read_text(encoding="utf-8", errors="replace")))


def launch_backend(args) -> Backend:
    patches = [PROJECT / "harness-integration" / "twin-security.cordis.yml"]
    if has_omniroute_key():
        patches.append(PROJECT / "harness-integration" / "omniroute-gpt.cordis.yml")
    patches += [Path(p).resolve() for p in args.patch]
    bin_dir = str(Path(sys.executable).parent)  # so the harness finds this Python for MCP
    # Its own harness home: sessions and settings never mix with a GUI harness you also run.
    home = PROJECT / ".twin" / "elemental-home"
    home.mkdir(parents=True, exist_ok=True)
    env = {"TWIN_PROJECT_DIR": str(PROJECT), "TWIN_NAME": args.twin, "ELEMENTAL_HOME": str(home),
           "PATH": bin_dir + os.pathsep + os.environ.get("PATH", "")}
    log_path = PROJECT / ".twin" / "harness-backend.log"
    log_path.parent.mkdir(parents=True, exist_ok=True)
    log(f"Starting the Elemental Harness backend on port {args.port} (log: {log_path})")
    return Backend.launch(PROJECT / "Elemental_harness", patches, args.port, log_path, env)


def ensure_twin(args) -> list[str] | None:
    """Rebuild the twin if needed. Returns the changes, [] if built fresh, None if unchanged."""
    try:
        old = builder.load_manifest(args.twin)
    except ValueError:
        log(f"Building twin '{args.twin}' from {args.source}")
        builder.up(args.source, args.twin, args.focus, args.slack)
        return []
    new = Sanitizer(args.twin).blueprint(compose.load(old.blueprint.source))
    changes = diff(old.blueprint, new)
    if changes:
        log("Deployment changed: " + "; ".join(changes))
        builder.up(old.blueprint.source, args.twin, old.focus, old.slack, old.trust)
    return changes or None


def analyse(args, backend: Backend | None, reason: str, changes: list[str]) -> Path:
    started = time.time()
    rep: dict = {"twin": args.twin, "created_at": started,
                 "trigger": {"reason": reason, "changes": changes},
                 "baseline": [], "agent": None}
    check = fidelity.verify(args.twin)
    rep["twin_check"] = {"fidelity": round(check.score, 1), "closed": check.closed,
                         "coverage": round(check.coverage), "groups": check.groups}
    if not check.closed:
        rep["error"] = "the twin is not closed, so no analysis was run"
        log("Twin is NOT closed. Skipping analysis for safety.")
    else:
        manifest = builder.load_manifest(args.twin)
        prev_state = state.load_state(args.twin)
        recommended = state.recommend_skills(manifest.blueprint, changes)
        rep["recommended_skills"] = recommended
        if not args.no_baseline:
            log("Running baseline checks")
            rep["baseline"] = baseline.run(manifest)
        if backend:
            if args.preset == "security-review":
                prompt = REVIEW_PROMPT
                if rep["baseline"]:
                    summary_lines = [
                        f"- [{'confirmed' if b.get('confirmed') else 'not confirmed'}] {b['title']}: {b.get('evidence', '')}"
                        for b in rep["baseline"]
                    ]
                    prompt += "\n\nExisting deterministic baseline results:\n" + "\n".join(summary_lines)
            else:
                prompt = PROMPT + f" Recommended skills for this deployment: {', '.join(recommended)}."
            if changes:
                prompt += (" The deployment just changed (" + "; ".join(changes) + "). "
                           "Prioritize reviewing the changed components and still review the full deployment.")
            provider, model = args.model.split("/", 1)
            log(f"Running the {args.preset} agent on {args.model}")
            try:
                run = backend.run_agent(prompt, args.preset, provider, model,
                                        PROJECT / ".twin" / "agent-workspace",
                                        timeout=args.agent_timeout)
                rep["agent"] = run.to_dict()
            except (BackendError, OSError) as error:
                rep["agent"] = {"error": str(error)}
        current_confirmed = state.confirmed_findings(rep["baseline"], rep["agent"])
        rep["finding_diff"] = state.diff_findings(prev_state.get("last_findings") or [], current_confirmed)
        rep["coverage_ledger"] = state.build_coverage_ledger(manifest, rep["baseline"], rep["agent"])
        state.update_state(args.twin, prev_state, current_confirmed, recommended, rep["coverage_ledger"])
    rep["summary"] = report.summarize(rep["baseline"], rep["agent"])
    folder = report.write(rep)
    s = rep["summary"]
    fd = rep.get("finding_diff") or {}
    delta = f", new={len(fd.get('new', []))} persisting={len(fd.get('persisting', []))} resolved={len(fd.get('resolved', []))}" if fd else ""
    log(f"Report: {folder}  (baseline {s['baseline_confirmed']}/{s['baseline_checked']} confirmed, "
        f"agent {s['agent_confirmed']} confirmed / {s['agent_submitted']} submitted{delta})")
    return folder


def main() -> None:
    parser = argparse.ArgumentParser(description=__doc__.split("\n")[0])
    parser.add_argument("--source", default="targets/shop", help="Compose file or folder to watch")
    parser.add_argument("--twin", default="shop", help="twin name")
    parser.add_argument("--once", action="store_true", help="analyse once and exit")
    parser.add_argument("--every", type=int, default=10, help="seconds between change checks")
    parser.add_argument("--preset", default="security-review")
    parser.add_argument("--model", default="omniroute/antigravity/gemini-helium-high", help="provider/model")
    parser.add_argument("--port", type=int, default=3090, help="port for the headless harness")
    parser.add_argument("--url", help="use an already running harness at this URL instead")
    parser.add_argument("--token", help="access token for --url")
    parser.add_argument("--no-agent", action="store_true", help="baseline checks only")
    parser.add_argument("--no-baseline", action="store_true", help="agent review only")
    parser.add_argument("--agent-timeout", type=int, default=900)
    parser.add_argument("--patch", action="append", default=[], help="extra harness overlay")
    parser.add_argument("--focus"); parser.add_argument("--slack", type=int, default=0)
    args = parser.parse_args()
    os.chdir(PROJECT)
    # Stop cleanly on Ctrl+C and on a terminate signal, so the harness backend stops too.
    signal.signal(signal.SIGTERM, lambda *_: (_ for _ in ()).throw(KeyboardInterrupt()))

    backend = None
    try:
        changes = ensure_twin(args)
        if not args.no_agent:
            backend = (Backend.connect(args.url, args.token) if args.url
                       else launch_backend(args))
        analyse(args, backend, "initial", changes or [])
        while not args.once:
            time.sleep(args.every)
            try:
                changes = ensure_twin(args)
            except (DockerError, OSError, ValueError) as error:  # e.g. a half-saved file
                log(f"Could not check for changes, will retry: {error}")
                continue
            if changes:
                analyse(args, backend, "change", changes)
    except KeyboardInterrupt:
        log("Stopped.")
    except (BackendError, DockerError) as error:
        log(f"Error: {error}")
        sys.exit(1)
    finally:
        if backend:
            backend.close()


if __name__ == "__main__":
    main()
