---
name: secrets-and-exposure-review
description: Proactive review checklist for public exposure, weak or hardcoded credentials, connection-string leaks, debug/config disclosure, plain-HTTP transport, and container hardening gaps in the digital twin.
metadata:
  upstream: elementalsouls/Claude-BugHunter (hunt-source-leak, hunt-cloud-misconfig)
  license: CC-BY-4.0
---

# Secrets, Exposure & Hardening Review

Use this skill when inspecting `get_map`, `get_attack_paths`, and `get_service` output for exposed surfaces, credential flaws, secret leaks, and infrastructure misconfigurations.

## 1. Public Exposure (Infrastructure / Compose Layer)

- Check every service in `get_map` with non-empty `public_ports`.
- Any service marked `is_datastore: true` or `critical: true` with a public port is a high-priority candidate:
  - Submit `internet-exposure` with `{"port": <host_port>}`.
- For non-datastore web/API entry points (gateways, proxies), a public port is normal — do **not** submit it as `internet-exposure` unless it is tagged critical/datastore.
- Cross-check `get_attack_paths` to confirm how `internet` reaches critical assets (direct port vs multi-hop route).

## 2. Weak & Shared Credentials

- Inspect **both** `<hidden>` secret settings **and** visible settings containing URLs or usernames:
  - Look for `*_USER` (e.g., `POSTGRES_USER`) on any publicly published datastore.
  - Look for connection URLs (e.g., `DATABASE_URL`) that embed a username/password directly in the URL instead of using a secret store — if the password looks weak or trivial, note it as a weak/plaintext credential risk.
  - Whenever a publicly exposed PostgreSQL datastore has a known user setting, **submit `credential-guess` with `{"service": "<name>", "user": "<user>"}`** instead of only mentioning it in prose!
- Flag **credential reuse** across services (e.g., two separate microservices connecting as the same database admin user or sharing the same password).
- Remediation: remove public datastore ports, rotate credentials, use per-service least-privilege roles, and inject credentials via a secret manager or runtime secret files rather than inline Compose env URLs.

## 3. Secret & Configuration Disclosure Endpoints

- In **full mode**, when investigating an HTTP service, check common low-risk diagnostic/metadata paths only inside the twin (e.g., health/status/debug/config/OpenAPI/docs endpoints) to see if internal environment settings or `<hidden>` secrets are serialized into responses.
- Never assume an endpoint leaks secrets just because it exists — if you suspect or observe secret disclosure, **submit `data-exposure`** with the exact `reproduction` object (`origin`, `url`, optional `method`). The checker confirms a leak only if a strong (`<hidden>`) twin secret actually appears in the response.
- In **review mode**, only submit `data-exposure` if configuration, routes, or findings provide concrete evidence pointing to a specific endpoint path (otherwise list secret-leak review as unverified in your summary and note that active endpoint discovery requires full mode).

## 4. Transport & External Service Hygiene

- Check `external_services` in `get_map` and URL settings (`*_URL`, `*_ENDPOINT`, webhook/payment/auth URLs) in `get_service`.
- Flag any external payment, bank, identity, or API URL using `http://` instead of `https://` as an **unverified transport-security observation** (recommend HTTPS with TLS certificate verification). Note that in the digital twin, external services are stubbed over HTTP by design — distinguish the original config's `http://` URL from twin stubbing.

## 5. Container Hardening Observations

Inspect `hardening` and `risky_settings` in every `get_service` result:

- `risky_settings` (non-empty): report immediately (e.g., privileged mode, Docker socket mount, added capabilities — remember the twin reports but refuses to copy them).
- `read_only: false`: recommend read-only root filesystem with explicit tmpfs mounts where writable dirs are required.
- `cap_drop: []`: recommend `cap_drop: [ALL]` and adding back only strictly needed capabilities.
- `user: "image default"`: recommend running as a dedicated non-root UID/GID.

Treat hardening gaps as **unverified / defense-in-depth recommendations** unless paired with a checker-confirmed exposure.
