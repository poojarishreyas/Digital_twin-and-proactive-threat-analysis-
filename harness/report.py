"""Writes one analysis as report.json (for the project UI) and report.md (for people)."""
from __future__ import annotations

import json
import shutil
import time
from pathlib import Path

REPORTS = Path("reports")


def _key(finding: dict) -> tuple:
    args = finding.get("args") or {}
    return (finding.get("kind"), json.dumps(args, sort_keys=True)) if args else (
        finding.get("kind"), finding.get("title"))


def summarize(baseline: list[dict], agent: dict | None) -> dict:
    agent_findings = (agent or {}).get("findings") or []
    confirmed_agent = [f for f in agent_findings if f.get("confirmed")]
    confirmed_base = [f for f in baseline if f.get("confirmed")]
    return {
        "baseline_checked": len(baseline),
        "baseline_confirmed": len(confirmed_base),
        "agent_submitted": len(agent_findings),
        "agent_confirmed": len(confirmed_agent),
        "agent_rejected": len(agent_findings) - len(confirmed_agent),
        "agent_used_tools": len((agent or {}).get("tool_calls") or []),
        "agent_ran": bool(agent) and "error" not in (agent or {}),
    }


def write(report: dict, root: Path = REPORTS) -> Path:
    stamp = time.strftime("%Y%m%d-%H%M%S", time.localtime(report["created_at"]))
    folder = root / f"{stamp}-{report['twin']}"
    folder.mkdir(parents=True, exist_ok=True)
    (folder / "report.json").write_text(json.dumps(report, indent=2, default=str), encoding="utf-8")
    (folder / "report.md").write_text(render(report), encoding="utf-8")
    shutil.copyfile(folder / "report.json", root / "latest.json")
    return folder


def render(r: dict) -> str:
    s, check, agent = r["summary"], r.get("twin_check") or {}, r.get("agent")
    when = time.strftime("%Y-%m-%d %H:%M:%S", time.localtime(r["created_at"]))
    lines = [f"# Threat analysis: twin `{r['twin']}`", "",
             f"- When: {when}",
             f"- Trigger: {r['trigger']['reason']}"
             + (f" ({'; '.join(r['trigger']['changes'])})" if r["trigger"].get("changes") else ""),
             f"- Twin: fidelity {check.get('fidelity', '?')}%, closed: "
             f"{'yes' if check.get('closed') else 'NO'}", ""]
    if r.get("error"):
        lines += [f"**Stopped:** {r['error']}", ""]
    lines += ["## Baseline checks (no AI)", ""]
    if r["baseline"]:
        lines += ["| Check | Result | Evidence |", "|---|---|---|"]
        lines += [f"| {f['title']} | {'confirmed' if f.get('confirmed') else 'not confirmed'} | "
                  f"{f.get('evidence', '')} |" for f in r["baseline"]]
    else:
        lines.append("Skipped or nothing to check.")
    lines += ["", "## Agent review", ""]
    if not agent:
        lines.append("Skipped.")
    elif "error" in agent:
        lines.append(f"Could not run: {agent['error']}")
    else:
        lines += [f"- Model: {agent['model']}, preset: {agent['preset']}, {agent['seconds']} s, "
                  f"{len(agent['tool_calls'])} tool calls, ended: {agent['end_reason']}", ""]
        if agent["findings"]:
            lines += ["| Finding | Kind | Severity | Checker | Evidence |", "|---|---|---|---|---|"]
            lines += [f"| {f.get('title', '')} | {f.get('kind', '')} | {f.get('severity', '')} | "
                      f"{'confirmed' if f.get('confirmed') else 'rejected'} | "
                      f"{f.get('evidence') or f.get('reason', '')} |" for f in agent["findings"]]
        else:
            lines.append("The agent submitted no findings.")
        if agent.get("final_text"):
            lines += ["", "### Agent's report", "", agent["final_text"]]
    lines += ["", "## Summary", "",
              f"- Baseline: {s['baseline_confirmed']} of {s['baseline_checked']} checks confirmed",
              f"- Agent: {s['agent_confirmed']} confirmed, {s['agent_rejected']} rejected "
              f"of {s['agent_submitted']} submitted", ""]
    fd = r.get("finding_diff")
    if fd is not None:
        lines += ["## Changes since previous run", "",
                  f"- New: {len(fd.get('new', []))} | Persisting: {len(fd.get('persisting', []))} "
                  f"| Resolved: {len(fd.get('resolved', []))}"]
        for label, key in (("New", "new"), ("Resolved", "resolved")):
            for item in fd.get(key, []):
                lines.append(f"  - **{label}:** {item.get('title', item.get('kind', '?'))} (`{item.get('kind', '?')}`)")
        lines.append("")
    ledger = r.get("coverage_ledger")
    if ledger:
        lines += ["## Coverage ledger", "",
                  f"- Services inspected by agent: {len(ledger.get('services_inspected', []))}"
                  f"/{ledger.get('services_total', 0)}"
                  + (f" (missed: {', '.join(ledger['services_missing'])})" if ledger.get("services_missing") else ""),
                  f"- Endpoint discovery ran: {'yes' if ledger.get('discovered_endpoints') else 'no'}",
                  f"- Skills loaded: {', '.join(ledger.get('skills_loaded') or []) or 'none'}",
                  f"- Checker kinds covered: {ledger.get('kinds_covered', 0)}/{ledger.get('kinds_total', 0)}",
                  ""]
    return "\n".join(lines)
