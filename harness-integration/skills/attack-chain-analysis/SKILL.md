---
name: attack-chain-analysis
description: Connects individually moderate findings along the twin's attack paths to explain realistic multi-step impact on critical assets. Adapted for get_attack_paths and checker-confirmed findings.
metadata:
  upstream: elementalsouls/Claude-BugHunter (commands/chain.md)
  license: CC-BY-4.0
---

# Attack-Chain Analysis

Use this skill after initial checks confirm individual weaknesses, to understand how they combine against the twin's critical assets.

## 1. Walk `get_attack_paths` Against Confirmed Findings

For each route returned by `get_attack_paths` (`internet -> ... -> critical asset`):

- **Direct datastore path:** `internet-exposure` + `credential-guess` (public DB port + weak credential) = full database access from outside.
- **Edge-to-datastore shortcut:** public web service + `service-reachability` (shares `data` network without `depends_on`) + any app-level flaw = lateral path straight to the database.
- **Config leak + shared secret:** `data-exposure` revealing `<hidden>` signing/API secret + shared `JWT_SECRET` across services = cross-service impersonation risk.
- **CORS + auth:** `cors-misconfig` (reflected `Origin` with credentials) + session/bearer auth = cross-origin data exposure risk.
- **Missing hardening + app flaw:** container running as root with writable filesystem (`hunt-k8s-and-containers`) amplifies impact of any upstream compromise.

## 2. Rules for Reporting Chains

- Only count a step in a chain as **confirmed** if the checker confirmed that step. Clearly mark hypothesized or unverified links.
- Highlight the **cheapest high-leverage fix** that breaks the chain (e.g., removing a public DB port, detaching `gateway` from the `data` network, rotating weak credentials, or splitting shared signing keys).
