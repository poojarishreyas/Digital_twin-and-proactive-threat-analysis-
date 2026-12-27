# Attribution & License Notice

The proactive threat-analysis skills in this directory are curated and adapted for this
project's isolated digital-twin harness (`mcp__twin__*` tools and independent `submit_finding`
checker) from **[Claude-BugHunter](https://github.com/elementalsouls/Claude-BugHunter)** by
**Sachin Sharma** (`elementalsouls`).

- **Upstream code license:** MIT License — Copyright (c) 2026 Sachin Sharma
- **Upstream content license:** Creative Commons Attribution 4.0 International (CC BY 4.0)
- **Changes made:** Selected only defensive analysis, triage, hygiene, and regression-review
  methodology skills; removed external-target exploit commands, Burp/hashcat/shell workflows,
  and bug-bounty payout boilerplate; rewrote workflows to target this project's sandboxed digital
  twin tools (`get_map`, `get_attack_paths`, `get_service`, `find_known_vulns`, `http_request`,
  `check_port`, `run_script`, `note`, `submit_finding`).

## Mapping from upstream skills

| Local twin skill | Derived from (`elementalsouls/Claude-BugHunter`) |
|---|---|
| `threat-analysis-methodology` | `bb-methodology` |
| `finding-validation-gate` | `triage-validation`, `evidence-hygiene` |
| `secrets-and-exposure-review` | `hunt-source-leak`, `hunt-cloud-misconfig` |
| `api-and-access-control-review` | `hunt-api-misconfig`, `hunt-idor`, `hunt-auth-bypass`, `hunt-business-logic` |
| `auth-session-and-jwt-review` | `hunt-jwt-crypto`, `hunt-session` |
| `change-regression-review` | `regression-hunting` |
| `surface-mapping` | `commands/surface.md` |
| `attack-chain-analysis` | `commands/chain.md` |
| `hunt-sqli` | `hunt-sqli` |
| `hunt-ssrf` | `hunt-ssrf` |
| `hunt-xss` | `hunt-xss` |
| `hunt-cors` | `hunt-cors` |
| `hunt-k8s-and-containers` | `hunt-k8s` |
