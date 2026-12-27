---
name: hunt-xss
description: Defensive review guide for HTML output-encoding and reflected input hygiene in the digital twin, mapped to submit_finding kind xss-reflection using harmless canary markers.
metadata:
  upstream: elementalsouls/Claude-BugHunter (hunt-xss)
  license: CC-BY-4.0
---

# Cross-Site Scripting (Reflection & Output-Encoding) Review

Use this skill when an application serves `text/html` pages that echo query/path/form input back to users.

## 1. What to Look For

- HTML routes discovered via `discover_endpoints` (`content_type` containing `text/html`) that accept search, error, name, message, or redirect parameters.
- Missing `Content-Security-Policy` or `X-Content-Type-Options: nosniff` headers (paired with `security-headers` check).

## 2. Safe Twin Verification (`xss-reflection`)

Submit a harmless canary check via `submit_finding`:

```json
{
  "title": "Unescaped HTML reflection on /search parameter 'q'",
  "kind": "xss-reflection",
  "severity": "medium",
  "args": {"origin": "internet", "url": "/search", "param": "q"}
}
```

The checker sends an inert random marker containing angle brackets (no executable script content) and confirms only if it appears unescaped inside a `text/html` response.

## 3. Remediation

- Apply context-aware output encoding/escaping for all untrusted input rendered into HTML, attributes, JS, or CSS.
- Use auto-escaping templates by default and avoid raw HTML rendering sinks.
- Add a strict `Content-Security-Policy` and `X-Content-Type-Options: nosniff`.
