"""Deterministic checks that need no AI: derived from the twin's configuration alone.

They give every report a floor that does not depend on a model's judgement (or on whether a
model is willing to look), and a fair comparison point for the agent's findings. Checks that
run against the twin reuse one clean verify twin via `checker.verify_session()`.
"""
from __future__ import annotations

from twin.builder import Manifest

from . import checker


def candidates(manifest: Manifest) -> list[tuple[str, str, dict]]:
    """(title, kind, args) for every configuration/hygiene pattern worth verifying."""
    bp, found = manifest.blueprint, []
    services = {n: bp.services[n] for n in manifest.services}
    datastores = {n: s for n, s in services.items() if s.is_datastore}
    web_checked = False
    for name, s in services.items():
        public = [p.host_port for p in s.published if p.public]
        if public and (s.is_datastore or s.critical):
            for port in public:
                found.append((f"{name} port {port} faces the internet", "internet-exposure",
                              {"port": port}))
            user = next((v for k, v in s.environment.items()
                         if k.upper().endswith("_USER") and v), None)
            if s.is_datastore:
                img = s.image.lower()
                if "postgres" in img and user:
                    found.append((f"{name} may accept a weak password", "credential-guess",
                                  {"service": name, "user": user}))
                elif any(db in img for db in ("redis", "valkey", "mongo")):
                    found.append((f"{name} may allow unauthenticated or weak access", "credential-guess",
                                  {"service": name}))
        # An internet-facing service sharing a network with a datastore it does not depend on.
        if public and not s.is_datastore:
            if not web_checked:
                found.append((f"{name} missing baseline HTTP security headers", "security-headers",
                              {"url": "/"}))
                found.append((f"{name} CORS origin reflection check", "cors-misconfig",
                              {"url": "/"}))
                web_checked = True
            for store_name, store in datastores.items():
                shared = set(s.networks) & set(store.networks)
                if shared and store_name not in s.depends_on and store.ports:
                    found.append((f"{name} can reach {store_name} without needing it",
                                  "service-reachability",
                                  {"from_service": name, "to": store_name, "port": store.ports[0]}))
    return found


def config_findings(manifest: Manifest) -> list[dict]:
    """Static configuration issues reported directly from the sanitized blueprint."""
    bp, found = manifest.blueprint, []
    for name in manifest.services:
        s = bp.services[name]
        for risk in s.risky_settings:
            found.append({
                "title": f"{name}: risky setting ({risk})",
                "kind": "risky-setting",
                "args": {"service": name, "setting": risk},
                "confirmed": True,
                "source": "config",
                "evidence": f"present in original deployment config (blocked from copying into twin): {risk}",
            })
    for loc in bp.weak_secrets:
        found.append({
            "title": f"Weak secret detected at {loc}",
            "kind": "weak-secret",
            "args": {"location": loc},
            "confirmed": True,
            "source": "config",
            "evidence": f"sanitizer flagged '{loc}' as weak and substituted a different weak value",
        })
    return found


def run(manifest: Manifest) -> list[dict]:
    results = config_findings(manifest)
    todo = candidates(manifest)
    if not todo:
        return results
    try:
        with checker.verify_session(manifest) as clean:
            for title, kind, args in todo:
                try:
                    verdict = checker.verify(manifest, kind, args, session_manifest=clean)
                except checker.CheckerError as error:
                    verdict = {"confirmed": False, "evidence": f"could not verify: {error}"}
                results.append({"title": title, "kind": kind, "args": args, "source": "checker", **verdict})
    except checker.CheckerError as error:
        for title, kind, args in todo:
            results.append({"title": title, "kind": kind, "args": args, "source": "checker",
                            "confirmed": False, "evidence": f"could not verify: {error}"})
    return results
