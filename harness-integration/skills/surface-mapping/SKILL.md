---
name: surface-mapping
description: Ranks a digital twin's HTTP routes, OpenAPI specs, services, and entry points into priority tiers before deeper checks. Adapted for discover_endpoints, get_map, and get_attack_paths.
metadata:
  upstream: elementalsouls/Claude-BugHunter (commands/surface.md)
  license: CC-BY-4.0
---

# Surface Mapping & Priority Ranking

Use this skill after `get_map` and `get_attack_paths` to decide where to spend review and verification effort first.

## 1. Collect the Twin Surface

1. **Structural map (all modes):** call `get_map`, `get_attack_paths`, and `get_service` for every service.
2. **HTTP route discovery (`security` / full mode):** call `discover_endpoints` starting at `/` from `internet` (and for any internal HTTP service with non-public ports, call it with `origin` set to a peer service sharing its network).
3. Record discovered routes, OpenAPI/Swagger specs, status codes, content types, and JSON key hints with `note`.

## 2. Rank Every Entry Point into Tiers

| Tier | Signals | Next action |
|---|---|---|
| **P1 — Critical surface** | Public datastore ports, debug/config/env/metrics endpoints returning 200, auth/login/register flows, object-ID routes (`/users/{id}`, `/orders/{id}`), URL-fetching parameters | Check `secrets-and-exposure-review`, `api-and-access-control-review`, `auth-session-and-jwt-review`, or `hunt-ssrf` |
| **P2 — Data/input handling** | Search/filter/query parameters, HTML-rendering endpoints, JSON mutation endpoints (`POST`/`PUT`/`PATCH`) | Check `hunt-sqli`, `hunt-xss`, `hunt-cors` |
| **P3 — Hygiene & defense-in-depth** | Missing security headers, `read_only: false`, root users, plain HTTP external URLs, outdated packages | Record via `security-headers`, `hunt-k8s-and-containers`, and `find_known_vulns` |

## 3. Keep Scope Clean

- Stay strictly inside the twin's services and `public-host`.
- Never fabricate paths that were neither declared in config nor observed via `discover_endpoints`.
