---
name: api-and-access-control-review
description: Defensive review checklist for network segmentation, unauthorized service-to-service reachability, IDOR/BOLA cross-user access, mass assignment, and API auth/business-logic flaws in the digital twin.
metadata:
  upstream: elementalsouls/Claude-BugHunter (hunt-api-misconfig, hunt-idor, hunt-auth-bypass, hunt-business-logic)
  license: CC-BY-4.0
---

# API & Access Control Review

Use this skill to analyze trust boundaries both at the **container-network layer** and the **HTTP/API application layer** inside the digital twin.

## 1. Service-to-Service Segmentation (Least Privilege)

For every service returned by `get_map` and `get_service`:

- Compare `networks` against `depends_on` and configured `*_URL` variables.
- **High-signal flaw**: an internet-facing edge/gateway/proxy service sits on the same network as a datastore (`is_datastore: true` or `critical: true`) **without** declaring `depends_on` on that datastore or holding a connection URL to it.
  - Submit `service-reachability` with `{"from_service": "<edge>", "to": "<datastore>", "port": <container_port>}`.
- Also check whether unrelated microservices share flat networks that expand lateral-movement blast radius after a single service compromise.
- **Fix**: segment into separate networks (e.g., `edge`/`frontend`, `backend`, `data`) so only services that actually query the datastore join the `data` network.

## 2. Object-Level Authorization (IDOR / BOLA)

Whenever an API handles per-user resources (orders, profiles, invoices, messages, tickets, documents):

- **Core question**: Does a read/update/delete endpoint verify that the authenticated caller *owns* the requested object ID, or does it only check that the caller holds a valid token?
- In **full mode**:
  - Discover registration, login, resource-creation, and resource-read endpoints using minimal requests against `http_request`.
  - Use the twin's `submit_finding` with `kind: "idor"` and exact paths (`register_path`, `login_path`, `create_path`, `read_path_template` containing `{id}`, plus `create_fields`, `marker_field`, `id_field` if non-default). Do not claim IDOR confirmed manually — let `checker.py` plant the random marker as user A and attempt to read it as user B on a clean twin.
- In **review mode**:
  - Do not fabricate API paths you cannot see in `get_service`! List potential IDOR/BOLA testing as an **unverified dynamic-review gap** if endpoint routes are not exposed by configuration.
- **Fix**: enforce server-side ownership checks (`WHERE id = $1 AND user_id = $2` or equivalent policy middleware) on every read/write/delete handler; prefer non-sequential IDs only as defense-in-depth, never as a substitute for authorization.

## 3. Broken Function-Level Auth & API Misconfiguration

When inspecting APIs in **full mode** (or reviewing route/config metadata):

- **Unauthenticated sensitive endpoints**: check whether debug, metrics, admin, internal config, or user-listing routes enforce authentication before returning data.
- **Mass assignment**: check whether profile/account/order creation or update handlers blindly bind client-supplied fields like `role`, `is_admin`, `verified`, `price`, or `status`.
- **HTTP method inconsistency**: check whether changing verb (e.g., `GET` vs `POST`/`PUT`/`PATCH`) bypasses authorization middleware on the same route.
- **Business-logic invariants**: verify server-side enforcement of prices, quantities (reject negative/zero), totals, discounts, and workflow step ordering — never trust client-supplied financial/state fields.
- **Remember the layer-ordering trap**: a `400` validation error on malformed input does not mean auth is missing — verify with a well-formed minimal request before reporting.

## 4. Reporting Rule

Only submit `service-reachability`, `data-exposure`, or `idor` when supported by concrete twin evidence. Document mass-assignment, method-consistency, and business-logic concerns outside those checker kinds as *unverified observations* with exact remediation steps.
