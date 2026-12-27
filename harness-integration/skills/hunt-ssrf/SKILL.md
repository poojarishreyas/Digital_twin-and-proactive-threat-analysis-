---
name: hunt-ssrf
description: Defensive review guide for server-side URL-fetching endpoints and internal network boundary validation in the digital twin, mapped to submit_finding kind ssrf-check.
metadata:
  upstream: elementalsouls/Claude-BugHunter (hunt-ssrf)
  license: CC-BY-4.0
---

# SSRF & Server-Side Fetch Review

Use this skill when services accept URL, callback, webhook, proxy, avatar, or import parameters, or expose `*_URL` / `*_ENDPOINT` settings for outbound requests.

## 1. What to Look For

- Query or JSON parameters named `url`, `target`, `callback`, `webhook`, `next`, `redirect`, `image_url`, `fetch`, `proxy`, or `endpoint`.
- Internal-only services in `get_map` (non-public services with container ports) that should never be reachable via a public app's URL fetcher.

## 2. Safe Twin Verification (`ssrf-check`)

Submit a twin-only verification check via `submit_finding`:

```json
{
  "title": "Endpoint fetches internal twin URL via 'url' parameter",
  "kind": "ssrf-check",
  "severity": "high",
  "args": {"origin": "internet", "url": "/api/fetch", "param": "url", "method": "GET"}
}
```

The checker targets only an internal twin service (never any external host) and checks whether the endpoint returns internal response content instead of rejecting internal addresses.

## 3. Remediation

- Validate destination URLs against an explicit scheme (`https`) and hostname allowlist.
- Resolve DNS once and block loopback, link-local, metadata, and private/RFC1918 address ranges before connecting.
- Disable automatic HTTP redirects on outbound fetches (or re-validate every redirect target).
- Enforce egress firewall / network segmentation rules at the container layer.
