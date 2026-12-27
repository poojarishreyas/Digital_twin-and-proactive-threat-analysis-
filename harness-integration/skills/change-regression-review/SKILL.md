---
name: change-regression-review
description: Proactive diff-based threat review when the sentinel reports a deployment change (new published port, network change, image update, env/mount change). Focuses investigation on newly introduced blast radius and regressions while preserving full-twin coverage.
metadata:
  upstream: elementalsouls/Claude-BugHunter (regression-hunting)
  license: CC-BY-4.0
---

# Change & Regression Review (Proactive Twin Diff)

Use this skill whenever the prompt reports that the deployment just changed (for example, `db: published changed`, a new network edge, an updated image, or modified environment settings).

## Why Diff-Based Triage Comes First

The sentinel's diff is **deterministic** — it comes from `twin/blueprint.py` comparing the previous and new sanitized blueprints, not LLM guesswork. Changes are the highest-signal events in continuous monitoring because they represent:

- **Newly exposed surface** (a port published publicly, or an internal service joined to an edge network)
- **Removed segmentation** (a service added to the `data` network without needing it)
- **Drift in secrets or auth settings** (new `*_SECRET` / `*_URL` / `*_PASSWORD` / `*_USER` keys, or plain `http://` endpoints)
- **Dependency/image updates** (a new package version that could introduce or regress a CVE)
- **Hardening regression** (`read_only` flipped off, `cap_drop` removed, `user` reset to root, or new `risky_settings`)

## Workflow

1. **Map the full twin** (`get_map`, `get_attack_paths`, `get_service` for each service, `find_known_vulns` for app services).
2. **Triage the reported diff first, cheapest-to-confirm first**:
   - Published-port change on a datastore/critical service → immediately submit `internet-exposure` and, if a PostgreSQL user is present, `credential-guess`.
   - Network membership change → compare `networks` vs `depends_on` and submit `service-reachability` for any unnecessary edge to a datastore or critical service.
   - Image change → re-run `find_known_vulns` on the changed service and note new/unresolved CVEs.
   - Env/settings change → check for newly exposed URLs, plain HTTP, shared secrets, or weak connection-string credentials (and check `data-exposure` in full mode).
   - Hardening change → record any regression in `read_only`, `cap_drop`, `user`, or `risky_settings`.
3. **Check sibling services** (regression check): a misconfiguration or removed gate in one service frequently appears on a sibling service too (e.g., two services sharing the same network or database URL pattern).
4. **Still cover the rest of the twin**: do not stop after checking only the changed field — report pre-existing confirmed issues alongside the newly introduced risk, clearly stating when the current diff cannot prove whether an issue existed *before* the change.

## Hygiene Note

A deployment change is a **lead**, not automatically a vulnerability. Confirm every supported hypothesis through `submit_finding` before labeling it confirmed, and mark purely structural/hardening observations as unverified recommendations.
