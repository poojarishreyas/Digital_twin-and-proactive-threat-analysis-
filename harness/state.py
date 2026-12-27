"""Stateful analysis engine for the sentinel (modeled on cbh's engine layer).

Provides deterministic:
  - skill recommendations from the blueprint and detected changes (`recommend_skills`),
  - finding fingerprinting and cross-run deduplication (`diff_findings`),
  - coverage ledger tracking checked vs unchecked services and classes (`build_coverage_ledger`),
  - persistent state storage in `.twin/<twin>/sentinel-state.json`.
"""
from __future__ import annotations

import hashlib
import json
import time
from pathlib import Path

from twin import builder
from twin.blueprint import Blueprint

from . import checker

ALL_CHECK_KINDS = list(checker.KINDS)


def recommend_skills(bp: Blueprint, changes: list[str] | None = None) -> list[str]:
    """Deterministically select adapted twin skills based on deployment traits and diffs."""
    skills = ["threat-analysis-methodology", "finding-validation-gate"]
    if changes:
        skills.append("change-regression-review")
    services = list(bp.services.values())
    has_public = any(p.public for s in services for p in s.published)
    has_http = any(not s.is_datastore for s in services)
    has_datastore = any(s.is_datastore for s in services)
    env_keys = {k.upper() for s in services for k in s.environment}
    has_auth = any(any(tok in k for tok in ("JWT", "TOKEN", "SESSION", "AUTH", "OAUTH")) for k in env_keys)
    has_url_params = any(k.endswith("_URL") or k.endswith("_ENDPOINT") for k in env_keys)
    has_risky = any(s.risky_settings or s.user == "" or not s.options.get("read_only") for s in services)
    has_secrets = bool(bp.weak_secrets) or any("SECRET" in k or "PASSWORD" in k or "API_KEY" in k for k in env_keys)

    if has_public or has_datastore or has_secrets:
        skills.append("secrets-and-exposure-review")
    if has_http:
        skills.extend(["surface-mapping", "api-and-access-control-review", "hunt-cors", "hunt-xss", "hunt-sqli"])
    if has_auth:
        skills.append("auth-session-and-jwt-review")
    if has_url_params:
        skills.append("hunt-ssrf")
    if has_risky:
        skills.append("hunt-k8s-and-containers")
    if has_public and has_datastore:
        skills.append("attack-chain-analysis")

    return list(dict.fromkeys(skills))


def fingerprint(finding: dict) -> str:
    """Stable identifier for deduplicating a finding across sentinel runs."""
    kind = str(finding.get("kind") or "unknown")
    args = finding.get("args") or {}
    canonical = json.dumps({"kind": kind, "args": args}, sort_keys=True, default=str) if args else (
        json.dumps({"kind": kind, "title": finding.get("title", "")}, sort_keys=True)
    )
    return hashlib.sha256(canonical.encode("utf-8")).hexdigest()[:16]


def confirmed_findings(baseline: list[dict], agent: dict | None) -> list[dict]:
    """Deduplicated list of confirmed findings across baseline and agent runs."""
    seen: dict[str, dict] = {}
    for source, items in (("baseline", baseline or []), ("agent", ((agent or {}).get("findings") or []))):
        for item in items:
            if not item.get("confirmed"):
                continue
            fp = fingerprint(item)
            if fp not in seen:
                seen[fp] = {
                    "fingerprint": fp,
                    "title": item.get("title", ""),
                    "kind": item.get("kind", ""),
                    "severity": item.get("severity", "info" if source == "baseline" else "medium"),
                    "args": item.get("args") or {},
                    "evidence": item.get("evidence", ""),
                    "sources": [source],
                }
            elif source not in seen[fp]["sources"]:
                seen[fp]["sources"].append(source)
    return list(seen.values())


def diff_findings(previous: list[dict], current: list[dict]) -> dict:
    """Classify confirmed findings as new, persisting, or resolved relative to the last run."""
    prev_map = {f["fingerprint"]: f for f in (previous or []) if "fingerprint" in f}
    curr_map = {f["fingerprint"]: f for f in (current or []) if "fingerprint" in f}
    return {
        "new": [curr_map[k] for k in sorted(curr_map.keys() - prev_map.keys())],
        "persisting": [curr_map[k] for k in sorted(curr_map.keys() & prev_map.keys())],
        "resolved": [prev_map[k] for k in sorted(prev_map.keys() - curr_map.keys())],
    }


def build_coverage_ledger(manifest: builder.Manifest, baseline: list[dict],
                          agent: dict | None) -> dict:
    """Summarize which services, finding classes, and skills were actually covered."""
    tool_calls = (agent or {}).get("tool_calls") or []
    loaded_skills: list[str] = []
    inspected_services: set[str] = set()
    vuln_scanned_services: set[str] = set()
    discovered_endpoints = False

    for call in tool_calls:
        name = str(call.get("name") or "")
        args = call.get("arguments") or {}
        if isinstance(args, str):
            try:
                args = json.loads(args)
            except ValueError:
                args = {}
        if name == "skill" or name.endswith("__skill"):
            sk = args.get("name") or args.get("skill")
            if sk and sk not in loaded_skills:
                loaded_skills.append(str(sk))
        elif name.endswith("get_service") and args.get("service"):
            inspected_services.add(str(args["service"]))
        elif name.endswith("find_known_vulns") and args.get("service"):
            vuln_scanned_services.add(str(args["service"]))
        elif name.endswith("discover_endpoints"):
            discovered_endpoints = True

    all_checks = list(baseline or []) + list((agent or {}).get("findings") or [])
    by_kind: dict[str, str] = {}
    for kind in ALL_CHECK_KINDS:
        matching = [c for c in all_checks if c.get("kind") == kind]
        if any(c.get("confirmed") for c in matching):
            by_kind[kind] = "confirmed"
        elif matching:
            by_kind[kind] = "checked-not-confirmed"
        else:
            by_kind[kind] = "not-checked"

    services = sorted(manifest.services)
    return {
        "services_total": len(services),
        "services_inspected": sorted(inspected_services & set(services)),
        "services_missing": sorted(set(services) - inspected_services),
        "vuln_scanned": sorted(vuln_scanned_services & set(services)),
        "discovered_endpoints": discovered_endpoints,
        "skills_loaded": loaded_skills,
        "checks_by_kind": by_kind,
        "kinds_covered": sum(1 for v in by_kind.values() if v != "not-checked"),
        "kinds_total": len(ALL_CHECK_KINDS),
    }


def state_path(twin_name: str) -> Path:
    # Stored outside `.twin/<twin>/` so rebuilding/tearing down the twin preserves run history.
    builder.project_name(twin_name)
    return builder.STATE / "sentinel-state" / f"{twin_name}.json"


def load_state(twin_name: str) -> dict:
    path = state_path(twin_name)
    if not path.exists():
        return {"run_count": 0, "last_findings": [], "last_run_at": 0.0, "last_skills": []}
    try:
        return json.loads(path.read_text(encoding="utf-8"))
    except (OSError, ValueError):
        return {"run_count": 0, "last_findings": [], "last_run_at": 0.0, "last_skills": []}


def save_state(twin_name: str, state: dict) -> None:
    path = state_path(twin_name)
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_text(json.dumps(state, indent=2, default=str), encoding="utf-8")


def update_state(twin_name: str, previous: dict, current_confirmed: list[dict],
                 skills: list[str], ledger: dict) -> dict:
    updated = {
        "run_count": int(previous.get("run_count", 0)) + 1,
        "last_run_at": time.time(),
        "last_findings": current_confirmed,
        "last_skills": skills,
        "last_coverage": ledger,
    }
    save_state(twin_name, updated)
    return updated
