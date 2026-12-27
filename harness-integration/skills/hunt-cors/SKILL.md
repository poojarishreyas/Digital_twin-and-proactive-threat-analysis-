---
name: hunt-cors
description: Defensive review guide for CORS origin-reflection rules and baseline HTTP security headers in the digital twin, mapped to cors-misconfig and security-headers checks.
metadata:
  upstream: elementalsouls/Claude-BugHunter (hunt-cors)
  license: CC-BY-4.0
---

# CORS & HTTP Security Headers Review

Use this skill for every public HTTP/API entry point in the twin.

## 1. Safe Twin Verification

Check both CORS policy and baseline response headers using `submit_finding`:

```json
{
  "title": "Overly permissive CORS origin reflection on /",
  "kind": "cors-misconfig",
  "severity": "medium",
  "args": {"origin": "internet", "url": "/"}
}
```

```json
{
  "title": "Missing baseline HTTP security headers on /",
  "kind": "security-headers",
  "severity": "low",
  "args": {"origin": "internet", "url": "/"}
}
```

Severity note: arbitrary `Origin` reflection **with** `Access-Control-Allow-Credentials: true` (or wildcard `*` with credentials) is **High**; reflection without credentials is **Medium**; missing defense-in-depth headers alone is **Low**.

## 2. Remediation

- Replace dynamic `Origin` echoing and wildcard `*` with an explicit allowlist of trusted frontend origins.
- Never pair `Access-Control-Allow-Credentials: true` with an untrusted or wildcard origin.
- Set `X-Content-Type-Options: nosniff`, `X-Frame-Options: DENY` (or CSP `frame-ancestors`), a strict `Content-Security-Policy`, and `Strict-Transport-Security` on HTTPS endpoints.
- Remove version-disclosing `Server` / `X-Powered-By` headers.
