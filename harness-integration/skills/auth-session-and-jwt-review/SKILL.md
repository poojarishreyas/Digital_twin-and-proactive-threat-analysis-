---
name: auth-session-and-jwt-review
description: Defensive review checklist for authentication tokens, shared JWT signing secrets, weak secret risks, session lifecycle hygiene, and known auth/crypto library CVEs in the digital twin.
metadata:
  upstream: elementalsouls/Claude-BugHunter (hunt-jwt-crypto, hunt-session)
  license: CC-BY-4.0
---

# Auth, Session & JWT Review

Use this skill whenever services carry token/session/JWT settings (such as `JWT_SECRET`, `SECRET_KEY`, `SESSION_SECRET`, `OAUTH_*`, or `AUTH_*`) or `find_known_vulns` reports crypto/JWT/auth library matches.

## 1. Shared Signing Secrets & Blast Radius

- Compare secret **names** across all `get_service` outputs (values are `<hidden>` by design).
- **High-signal architectural observation**: if multiple services share a symmetric signing secret (e.g., both `users` and `orders` hold `JWT_SECRET`), a secret leak or compromise in *any* one of those services allows forging tokens trusted by *all* of them.
- Note this explicitly in your trust-boundary analysis (and explain why it expands slice scope and blast radius).
- **Fix**: prefer asymmetric signing (RS256/EdDSA) where only the identity service holds the private key and downstream services verify with the public key; if symmetric HMAC is required, restrict secret distribution and rotate keys with `kid` support.

## 2. Token & Algorithm Hygiene Checklist

When investigating auth/JWT services (in **full mode**, inspecting headers/tokens returned by test logins — never forging attacks against external systems):

- Confirm tokens declare an explicit expiration (`exp`) and reasonable lifetime.
- Verify the server enforces an explicit algorithm allowlist (reject `alg: none` and prevent RS256/HS256 key confusion).
- Check whether `kid`, `jku`, or `x5u` headers are validated against an allowlist rather than dereferenced dynamically.
- Check whether sensitive claims (passwords, API keys, internal secrets) are ever placed in JWT payloads (JWTs are Base64URL-encoded, not encrypted).
- Check session/cookie flags when cookies are used: `HttpOnly`, `Secure`, `SameSite=Lax|Strict`, session ID regeneration on login, and invalidation on logout/password change.

## 3. Known Auth & Crypto Package CVEs

- Always run `find_known_vulns` on each application service.
- Remember the rule: **a CVE match is a lead, not a confirmed finding** until reachability and usage are demonstrated in this twin.
- Report matched CVEs in your *Unverified / Dependency* section with: service name, package + version, CVE ID, summary, and upgrade fix — unless you also demonstrate a checker-verified weakness (such as `data-exposure` or `idor`).

## 4. Redaction Reminder

Never echo real or dummy secret values, bearer tokens, or session cookies in notes or final reports. Reference them only by `service.SETTING_NAME`.
