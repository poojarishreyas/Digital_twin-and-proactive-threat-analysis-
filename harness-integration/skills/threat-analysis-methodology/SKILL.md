---
name: threat-analysis-methodology
description: Start-of-session master workflow for proactive threat analysis on the digital twin. Maps the 5-phase methodology (mode confirmation, surface mapping, attack-path ranking, hypothesis testing, verified reporting) onto the twin MCP tools and submit_finding checker.
metadata:
  upstream: elementalsouls/Claude-BugHunter (bb-methodology)
  license: CC-BY-4.0
---

# Digital Twin Threat Analysis Methodology

Use this skill at the start of every assessment session so coverage is systematic rather than ad hoc.

## 0. Mode Confirmation (First Step)

Confirm which preset you are running in and record it in your first `note`:

- **Review mode (`security-review`)**: Read-only tools (`get_map`, `get_attack_paths`, `get_service`, `find_known_vulns`), `note`, and `submit_finding`. Do **not** assume a weakness is real from prose alone — delegate every concrete hypothesis to `submit_finding` so the independent checker tests it on a clean twin.
- **Full mode (`security`)**: Same read/record tools plus twin-only verification tools (`http_request`, `check_port`, `run_script`). Keep requests minimal and strictly inside the twin.

Engagement type: **Defensive proactive validation on an isolated digital twin.** Only checker-confirmed findings count as confirmed; unverified configuration risks must be clearly labeled *unverified* (hygiene/recommendations), never presented as confirmed vulnerabilities.

## 1. Map the Surface (Always Run All Read Tools)

1. Call `get_map` to list services, images, networks, public ports, datastores, critical assets, and external stubbed hosts.
2. Call `get_attack_paths` to inspect the shortest routes from `internet` to critical assets.
3. Call `get_service` for **every** service in the twin — inspect networks, published ports, `depends_on`, setting names/non-secret values (including URLs and connection strings), `hardening` (`read_only`, `cap_drop`, `user`), and `risky_settings`.
4. Call `find_known_vulns` for **every** non-datastore application service (note: Python-only in this version; record if a service is not enumerated).

## 2. Think Across Perspectives

Before deciding what to submit or test, inspect the twin from four angles (adapted from `bb-methodology`):

- **Trust boundaries**: Which services face `internet` (`public_ports`)? Which share a network with a datastore without declaring `depends_on`? Which external hosts use plain HTTP instead of HTTPS?
- **Horizontal & vertical access**: Which services accept user accounts and object IDs (candidate IDOR/BOLA)? Which admin/debug paths might skip authentication?
- **Credential & secret hygiene**: Which settings are `<hidden>` (real/strong dummy secrets)? Which visible connection strings, environment values, or `*_USER` settings suggest a weak or shared default credential? Remember: the twin preserves weak passwords as different weak passwords specifically so `credential-guess` can catch them.
- **Developer psychology & sibling drift**: If service A declares `depends_on: db` and service B shares `data` without needing it, why is B on that network? If two services share the same secret name (e.g., signing key), compromise of one expands blast radius to the other.

## 3. Prioritize by Risk Goal

Rank hypotheses by CIA impact on critical assets:

1. Direct internet exposure of a datastore or critical service → `internet-exposure`
2. Weak/default credentials on an internet-exposed datastore → `credential-guess`
3. Unnecessary lateral reachability from a public/edge service to a datastore or internal service → `service-reachability`
4. Unauthenticated or over-permissive endpoints leaking secrets/config → `data-exposure`
5. Cross-user data access on stateful APIs → `idor`

## 4. Load Specialized Skills

Load the relevant skill before finalizing hypotheses in each area:

- `change-regression-review` — whenever the prompt reports deployment changes from the sentinel.
- `secrets-and-exposure-review` — for public ports, weak/shared credentials, HTTP-only external links, debug/config leaks, and container hardening.
- `api-and-access-control-review` — for lateral reachability, admin/debug APIs, mass assignment, and IDOR checks.
- `auth-session-and-jwt-review` — for token signing secrets, session handling, and auth-library CVEs.
- `finding-validation-gate` — **before** calling `submit_finding` and before writing the final report.

## 5. Close the Loop

Do **not** leave a concrete, testable suspicion only in your closing prose if a `submit_finding` kind matches it. Submit it, record the checker verdict with `note`, and clearly separate:

1. **Checker-confirmed findings** (with exact evidence and concrete fix)
2. **Checker-rejected checks** (what was tested and why it did not reproduce)
3. **Unverified observations & hardening recommendations** (items outside the checker's current 5 kinds, such as plain-HTTP external URLs, missing `read_only` / `cap_drop`, root users, or unverified CVEs)
