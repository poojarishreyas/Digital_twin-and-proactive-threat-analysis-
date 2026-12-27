---
name: hunt-sqli
description: Defensive review guide for SQL query-handling hygiene and raw database error disclosure in the digital twin, mapped to submit_finding kind sqli-check and parameterized-query fixes.
metadata:
  upstream: elementalsouls/Claude-BugHunter (hunt-sqli)
  license: CC-BY-4.0
---

# SQL Injection & Database Error Review

Use this skill when endpoints accept query/filter/search parameters backed by a relational datastore (`postgres`, `mysql`, `mariadb`, `sqlite`).

## 1. What to Look For

- Routes taking user-supplied query parameters (`q`, `search`, `id`, `filter`, `sort`, `order`) or JSON fields that map to SQL lookups.
- In **full mode**, locate candidate routes with `discover_endpoints`.
- In **review mode**, only submit `sqli-check` when a specific route and parameter are known from configuration or discovered metadata; otherwise note dynamic SQL input review as unverified.

## 2. Safe Twin Verification (`sqli-check`)

Submit a non-destructive check via `submit_finding`:

```json
{
  "title": "Possible unparameterized SQL handling on /api/search",
  "kind": "sqli-check",
  "severity": "high",
  "args": {"origin": "internet", "url": "/api/search", "param": "q", "method": "GET"}
}
```

The checker compares a normal baseline request against a malformed-quote probe strictly inside the twin and confirms only if a raw SQL engine error signature appears on the probe and not the baseline. It never dumps data or runs destructive statements.

## 3. Remediation

- Replace string concatenation/interpolation in SQL with parameterized queries / prepared statements (or safe ORM bindings).
- Allowlist dynamic sort/column names instead of passing user input directly.
- Suppress raw database stack traces and SQL error messages in HTTP responses.
- Use least-privilege database roles per service.
