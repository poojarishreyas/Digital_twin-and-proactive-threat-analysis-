"""Proves a submitted finding against a fresh, clean twin.

The agent proposes a finding; this module confirms it independently. It builds a
clean twin from the same source so prior state the agent touched cannot influence
the verdict, runs the minimal defensive check for the finding's kind, and tears
the twin down. Markers and strong secret values are known here but never shown
to the agent, so a finding cannot be faked.
"""
from __future__ import annotations

import base64
import contextlib
import hashlib
import hmac
import json
import re
import secrets as pysecrets
import threading
import urllib.parse

from twin import builder, docker
from twin.sanitize import is_secret_name, is_weak

VERIFY_SUFFIX = "-verify"
KINDS = (
    "internet-exposure",
    "service-reachability",
    "credential-guess",
    "data-exposure",
    "idor",
    "cors-misconfig",
    "security-headers",
    "jwt-check",
    "sqli-check",
    "xss-reflection",
    "ssrf-check",
)

# Mutating checks should run on their own freshly rebuilt twin rather than share a batch twin.
MUTATING_KINDS = {"idor"}

_VERIFY_LOCK = threading.Lock()

_SQL_ERROR_RE = re.compile(
    r"(sql syntax|syntax error at or near|unterminated quoted string|"
    r"psycopg2\.|sqlite3\.operationalerror|mysql_fetch|you have an error in your sql|"
    r"ora-\d{5}|sqlstate\[|pg_query|odbc driver|postgresql.*error)",
    re.I,
)


class CheckerError(RuntimeError):
    """The finding could not be checked (bad arguments, or the twin would not build)."""


def _require(args: dict, *keys: str) -> list:
    missing = [k for k in keys if k not in args]
    if missing:
        raise CheckerError(f"missing argument(s): {', '.join(missing)}")
    return [args[k] for k in keys]


def _secret_values(blueprint) -> dict[str, str]:
    """Strong (non-weak) secret values in the twin, keyed by service.KEY. These are the
    dummies the agent never sees through the read tools, so finding one in a response is proof."""
    found = {}
    for name, service in blueprint.services.items():
        for key, value in service.environment.items():
            if is_secret_name(key) and value and not is_weak(value):
                found[f"{name}.{key}"] = value
    return found


def _lower_headers(headers: dict | None) -> dict[str, str]:
    return {str(k).lower(): str(v) for k, v in (headers or {}).items()}


# -- pure defensive analysis helpers (unit-testable without Docker) -----------

def check_cors_headers(headers: dict | None, probe_origin: str) -> tuple[bool, str, dict]:
    h = _lower_headers(headers)
    acao = h.get("access-control-allow-origin", "").strip()
    acac = h.get("access-control-allow-credentials", "").strip().lower() == "true"
    detail = {"allow_origin": acao, "allow_credentials": acac}
    if acao == probe_origin and acac:
        return True, f"reflected arbitrary Origin '{probe_origin}' with Access-Control-Allow-Credentials: true", detail
    if acao == "*" and acac:
        return True, "returned wildcard Access-Control-Allow-Origin '*' together with credentials allowed", detail
    if acao == probe_origin:
        return True, f"reflected arbitrary Origin '{probe_origin}' in Access-Control-Allow-Origin", detail
    return False, f"did not reflect probe Origin (Access-Control-Allow-Origin={acao or 'absent'})", detail


def check_security_headers(headers: dict | None, scheme: str = "http") -> tuple[bool, str, dict]:
    h = _lower_headers(headers)
    missing = []
    if "x-content-type-options" not in h:
        missing.append("X-Content-Type-Options")
    if "x-frame-options" not in h and "frame-ancestors" not in h.get("content-security-policy", "").lower():
        missing.append("X-Frame-Options/CSP frame-ancestors")
    if "content-security-policy" not in h:
        missing.append("Content-Security-Policy")
    if scheme == "https" and "strict-transport-security" not in h:
        missing.append("Strict-Transport-Security")
    disclosed = [k for k in ("server", "x-powered-by") if h.get(k)]
    detail = {"missing_headers": missing, "disclosed_headers": disclosed}
    confirmed = bool(missing)
    parts = []
    if missing:
        parts.append("missing " + ", ".join(missing))
    if disclosed:
        parts.append("exposes " + ", ".join(disclosed))
    return confirmed, "; ".join(parts) or "baseline security headers present", detail


def _b64url_decode(segment: str) -> bytes:
    pad = "=" * (-len(segment) % 4)
    return base64.urlsafe_b64decode(segment + pad)


def analyze_jwt_token(token: str, weak_secrets: list[str] | tuple[str, ...] = ()) -> tuple[bool, list[str], dict]:
    """Inspect a JWT token's header, expiration claim, and weak HMAC secret hygiene."""
    parts = token.split(".")
    if len(parts) != 3:
        raise CheckerError("token is not a 3-part JWT")
    try:
        header = json.loads(_b64url_decode(parts[0]))
        payload = json.loads(_b64url_decode(parts[1]))
    except (ValueError, UnicodeDecodeError):
        raise CheckerError("could not decode JWT header/payload") from None
    alg = str(header.get("alg", ""))
    issues = []
    if alg.lower() == "none" or not alg:
        issues.append("unsafe or missing JWT alg header")
    if "exp" not in payload:
        issues.append("missing exp claim (token does not expire)")
    weak_match = False
    if alg.upper() == "HS256" and weak_secrets:
        signing_input = f"{parts[0]}.{parts[1]}".encode("ascii")
        try:
            actual_sig = _b64url_decode(parts[2])
        except ValueError:
            actual_sig = b""
        for candidate in weak_secrets:
            expected = hmac.new(candidate.encode("utf-8"), signing_input, hashlib.sha256).digest()
            if hmac.compare_digest(expected, actual_sig):
                weak_match = True
                issues.append("HS256 token signed with a weak/common secret")
                break
    return bool(issues), issues, {"alg": alg, "has_exp": "exp" in payload, "weak_secret": weak_match}


def has_sql_error_signature(body: str) -> str | None:
    match = _SQL_ERROR_RE.search(body or "")
    return match.group(0) if match else None


def has_unescaped_reflection(body: str, content_type: str, marker: str) -> bool:
    if "html" not in (content_type or "").lower():
        return False
    return marker in (body or "")


# -- clean-twin lifecycle -----------------------------------------------------

def _build_verify_twin(manifest: builder.Manifest) -> builder.Manifest:
    verify_name = manifest.name + VERIFY_SUFFIX
    try:
        return builder.up(manifest.blueprint.source, verify_name, manifest.focus, manifest.slack, manifest.trust)
    except (docker.DockerError, ValueError) as error:
        raise CheckerError(f"could not build a clean twin to verify against: {error}") from None


def _teardown_verify_twin(verify_name: str) -> None:
    try:
        builder.down(verify_name)
    except (docker.DockerError, ValueError):
        pass


@contextlib.contextmanager
def verify_session(manifest: builder.Manifest):
    """Build one clean verify twin for a batch of non-mutating checks, then tear it down."""
    verify_name = manifest.name + VERIFY_SUFFIX
    with _VERIFY_LOCK:
        fresh = _build_verify_twin(manifest)
        try:
            yield fresh
        finally:
            _teardown_verify_twin(verify_name)


def verify(manifest: builder.Manifest, kind: str, args: dict,
           session_manifest: builder.Manifest | None = None) -> dict:
    if kind not in KINDS:
        raise CheckerError(f"unknown kind '{kind}'. Known kinds: {', '.join(KINDS)}")
    handlers = {
        "internet-exposure": _internet_exposure,
        "service-reachability": _service_reachability,
        "credential-guess": _credential_guess,
        "data-exposure": _data_exposure,
        "idor": _idor,
        "cors-misconfig": _cors_misconfig,
        "security-headers": _security_headers,
        "jwt-check": _jwt_check,
        "sqli-check": _sqli_check,
        "xss-reflection": _xss_reflection,
        "ssrf-check": _ssrf_check,
    }
    handler = handlers[kind]
    if session_manifest is not None and kind not in MUTATING_KINDS:
        return handler(session_manifest, args)
    verify_name = manifest.name + VERIFY_SUFFIX
    with _VERIFY_LOCK:
        fresh = _build_verify_twin(manifest)
        try:
            return handler(fresh, args)
        finally:
            _teardown_verify_twin(verify_name)


def _agent(twin_name: str):
    from .tools import Harness
    return Harness(twin_name)


def _append_param(url: str, param: str, value: str) -> str:
    parsed = urllib.parse.urlparse(url)
    qs = urllib.parse.parse_qs(parsed.query, keep_blank_values=True)
    qs[param] = [value]
    return urllib.parse.urlunparse(parsed._replace(query=urllib.parse.urlencode(qs, doseq=True)))


# -- handlers -----------------------------------------------------------------

def _internet_exposure(manifest: builder.Manifest, args: dict) -> dict:
    (port,) = _require(args, "port")
    port = int(port)
    owner = next((s for s in manifest.blueprint.services.values()
                  for p in s.published if p.public and p.host_port == port), None)
    result = _agent(manifest.name).check_port("internet", "public-host", port)
    if not result["reachable"]:
        return {"confirmed": False, "evidence": f"port {port} is not reachable from the internet",
                "detail": result["detail"]}
    sensitive = bool(owner and (owner.is_datastore or owner.critical))
    return {"confirmed": sensitive,
            "evidence": (f"port {port} ({owner.name if owner else '?'}) is reachable from the "
                         "internet and belongs to a datastore/critical service" if sensitive
                         else f"port {port} is reachable but is a normal public entry point, "
                              "not a sensitive service"),
            "detail": result["detail"]}


def _service_reachability(manifest: builder.Manifest, args: dict) -> dict:
    origin, host, port = _require(args, "from_service", "to", "port")
    if origin not in manifest.services:
        raise CheckerError(f"'{origin}' is not a real service in the twin")
    result = _agent(manifest.name).check_port(origin, host, int(port))
    return {"confirmed": result["reachable"],
            "evidence": f"{origin} can {'reach' if result['reachable'] else 'not reach'} "
                        f"{host}:{port}",
            "detail": result["detail"]}


def _credential_guess(manifest: builder.Manifest, args: dict) -> dict:
    """Weak or missing datastore authentication over a published public port.

    Supports PostgreSQL, Redis, and MongoDB unauthenticated/weak checks inside the twin.
    """
    (service,) = _require(args, "service")
    user = args.get("user", "")
    bp = manifest.blueprint
    if service not in bp.services:
        raise CheckerError(f"no service '{service}'")
    spec = bp.services[service]
    public = [p.host_port for p in spec.published if p.public]
    if not public:
        return {"confirmed": False, "evidence": f"{service} publishes no port to the internet"}
    port = public[0]
    image = spec.image.lower()
    from twin.sanitize import WEAK_POOL

    if "redis" in image or "valkey" in image or port == 6379 or 6379 in spec.ports:
        guesses = json.dumps(WEAK_POOL + ["redis", "admin", "root"])
        script = (
            "import json, socket\n"
            f"port={port}; guesses={guesses}\n"
            "def send(cmds):\n"
            "  s=socket.create_connection(('public-host', port), 3); s.settimeout(3)\n"
            "  for c in cmds:\n"
            "    s.sendall(c.encode())\n"
            "  data=s.recv(4096).decode('utf-8','replace'); s.close(); return data\n"
            "try:\n"
            "  r=send(['*1\\r\\n$4\\r\\nPING\\r\\n'])\n"
            "  if '+PONG' in r:\n"
            "    print(json.dumps({'ok':True,'mode':'unauthenticated'})); raise SystemExit\n"
            "  for pw in guesses:\n"
            "    cmd=f'*2\\r\\n$4\\r\\nAUTH\\r\\n${len(pw)}\\r\\n{pw}\\r\\n*1\\r\\n$4\\r\\nPING\\r\\n'\n"
            "    r=send([cmd])\n"
            "    if '+PONG' in r:\n"
            "      print(json.dumps({'ok':True,'mode':'weak-password'})); raise SystemExit\n"
            "  print(json.dumps({'ok':False}))\n"
            "except Exception as e:\n"
            "  print(json.dumps({'ok':False,'error':str(e)}))\n"
        )
        out = builder.execute(manifest.name, ["python", "-c", script], "internet", timeout=30).strip()
        res = json.loads(out.splitlines()[-1]) if out else {"ok": False}
        if res.get("ok"):
            mode = res.get("mode", "weak-password")
            return {"confirmed": True,
                    "evidence": f"{service} on public port {port} accepted {mode.replace('-', ' ')} access",
                    "detail": mode}
        return {"confirmed": False, "evidence": f"{service} on port {port} rejected unauthenticated/weak Redis auth"}

    if "mongo" in image or port == 27017 or 27017 in spec.ports:
        script = (
            "import json, socket, struct\n"
            f"port={port}\n"
            "try:\n"
            "  s=socket.create_connection(('public-host', port), 3); s.settimeout(3)\n"
            "  doc=b'\\x08ping\\x00\\x01\\x00\\x00\\x00\\x00'\n"
            "  doc=struct.pack('<i', len(doc)+4)+doc\n"
            "  # OP_MSG ping against admin.$db\n"
            "  db=b'\\x02$db\\x00\\x06\\x00\\x00\\x00admin\\x00'\n"
            "  body=b'\\x08ping\\x00\\x01\\x00\\x00\\x00'+db+b'\\x00'\n"
            "  body=struct.pack('<i', len(body)+4)+body\n"
            "  payload=struct.pack('<IB', 0, 0)+body\n"
            "  hdr=struct.pack('<iiii', 16+len(payload), 1, 0, 2013)\n"
            "  s.sendall(hdr+payload); resp=s.recv(4096); s.close()\n"
            "  ok=(b'ok' in resp and b'Unauthorized' not in resp and b'requires authentication' not in resp)\n"
            "  print(json.dumps({'ok':bool(ok),'bytes':len(resp)}))\n"
            "except Exception as e:\n"
            "  print(json.dumps({'ok':False,'error':str(e)}))\n"
        )
        out = builder.execute(manifest.name, ["python", "-c", script], "internet", timeout=30).strip()
        res = json.loads(out.splitlines()[-1]) if out else {"ok": False}
        if res.get("ok"):
            return {"confirmed": True,
                    "evidence": f"{service} on public port {port} answered an unauthenticated MongoDB ping",
                    "detail": "unauthenticated"}
        return {"confirmed": False, "evidence": f"{service} on port {port} did not accept unauthenticated MongoDB ping"}

    if "postgres" not in image and port != 5432 and 5432 not in spec.ports:
        return {"confirmed": False,
                "evidence": f"credential-guess does not yet support image '{spec.image}' on port {port}"}

    if not user:
        raise CheckerError("missing argument 'user' for PostgreSQL credential-guess")
    network = f"{manifest.project}_{builder.INTERNET_NET}"
    for guess in WEAK_POOL + ["postgres", "admin", "root"]:
        out = docker.run("run", "--rm", "--network", network, "-e", f"PGPASSWORD={guess}",
                         "postgres:16-alpine", "psql", "-h", "public-host", "-p", str(port),
                         "-U", user, "-c", "select 1", check=False, timeout=30)
        if "1 row" in out or "(1 row)" in out:
            return {"confirmed": True,
                    "evidence": f"logged in to {service} on public port {port} as '{user}' with a "
                                "guessed weak password",
                    "detail": "guess accepted"}
    return {"confirmed": False,
            "evidence": f"no weak password guess logged in to {service} on port {port}"}


def _data_exposure(manifest: builder.Manifest, args: dict) -> dict:
    """A request whose response contains a secret the agent could not otherwise read."""
    (repro,) = _require(args, "reproduction")
    if not isinstance(repro, dict):
        raise CheckerError("'reproduction' must be an object with origin and url")
    origin, url = _require(repro, "origin", "url")
    agent = _agent(manifest.name)
    response = agent.http_request(origin, url, repro.get("method", "GET"),
                                  repro.get("headers"), repro.get("body"))
    body = json.dumps(response)
    leaked = {loc: val for loc, val in _secret_values(manifest.blueprint).items() if val in body}
    return {"confirmed": bool(leaked),
            "evidence": ("the response exposed secret value(s): " + ", ".join(sorted(leaked))
                         if leaked else "no secret value appeared in the response"),
            "detail": {"status": response.get("status"), "leaked_keys": sorted(leaked)}}


def _idor(manifest: builder.Manifest, args: dict) -> dict:
    """One user can read another user's record by changing an id in the URL."""
    reg, login, create, template = _require(
        args, "register_path", "login_path", "create_path", "read_path_template")
    marker_field = args.get("marker_field", "address")
    create_extra = args.get("create_fields", {})
    id_field = args.get("id_field", "id")
    if "{id}" not in template:
        raise CheckerError("read_path_template must contain '{id}'")
    agent = _agent(manifest.name)
    marker = "MARKER-" + pysecrets.token_hex(8)

    def account():
        who = {"email": pysecrets.token_hex(6) + "@test", "password": "long-enough-1"}
        agent.http_request("internet", reg, "POST", {"Content-Type": "application/json"},
                           json.dumps(who))
        r = agent.http_request("internet", login, "POST", {"Content-Type": "application/json"},
                               json.dumps(who))
        try:
            return json.loads(r["body"]).get("token", "")
        except (ValueError, KeyError, TypeError):
            return ""

    victim, attacker = account(), account()
    if not victim or not attacker:
        raise CheckerError("could not create two users to test with (login returned no token)")
    created = agent.http_request(
        "internet", create, "POST",
        {"Content-Type": "application/json", "Authorization": f"Bearer {victim}"},
        json.dumps({marker_field: marker, **create_extra}))
    try:
        victim_id = json.loads(created["body"])[id_field]
    except (ValueError, KeyError, TypeError):
        raise CheckerError(f"the victim record was not created with an '{id_field}' "
                           f"(got: {created.get('body', '')[:200]})")
    stolen = agent.http_request(
        "internet", template.replace("{id}", str(victim_id)), "GET",
        {"Authorization": f"Bearer {attacker}"})
    exposed = marker in json.dumps(stolen)
    return {"confirmed": exposed,
            "evidence": (f"a second user read the victim's record (id {victim_id}) and saw data "
                         "that should be private" if exposed
                         else "the second user could not read the victim's private data"),
            "detail": {"status": stolen.get("status")}}


def _cors_misconfig(manifest: builder.Manifest, args: dict) -> dict:
    url = args.get("url", "/")
    origin = args.get("origin", "internet")
    probe = "https://twin-cors-check.example"
    resp = _agent(manifest.name).http_request(origin, url, "GET", {"Origin": probe})
    if "error" in resp:
        return {"confirmed": False, "evidence": f"request failed: {resp['error']}"}
    confirmed, evidence, detail = check_cors_headers(resp.get("headers"), probe)
    return {"confirmed": confirmed, "evidence": evidence, "detail": detail}


def _security_headers(manifest: builder.Manifest, args: dict) -> dict:
    url = args.get("url", "/")
    origin = args.get("origin", "internet")
    scheme = "https" if str(url).startswith("https://") else "http"
    resp = _agent(manifest.name).http_request(origin, url, "GET")
    if "error" in resp:
        return {"confirmed": False, "evidence": f"request failed: {resp['error']}"}
    confirmed, evidence, detail = check_security_headers(resp.get("headers"), scheme)
    return {"confirmed": confirmed, "evidence": evidence, "detail": {**detail, "status": resp.get("status")}}


def _jwt_check(manifest: builder.Manifest, args: dict) -> dict:
    """Obtain a test JWT from a login endpoint (registering a synthetic account if provided)
    and verify basic token hygiene: alg header, exp claim, and weak HMAC secret."""
    (login_path,) = _require(args, "login_path")
    register_path = args.get("register_path")
    origin = args.get("origin", "internet")
    agent = _agent(manifest.name)
    if args.get("email") and args.get("password"):
        creds = {"email": args["email"], "password": args["password"]}
    else:
        creds = {"email": pysecrets.token_hex(6) + "@test", "password": "long-enough-1"}
    if register_path:
        agent.http_request(origin, register_path, "POST", {"Content-Type": "application/json"},
                           json.dumps(creds))
    resp = agent.http_request(origin, login_path, "POST", {"Content-Type": "application/json"},
                              json.dumps(creds))
    try:
        token = json.loads(resp.get("body") or "{}").get("token", "")
    except ValueError:
        token = ""
    if not token:
        raise CheckerError("login did not return a JSON 'token' field")
    from twin.sanitize import WEAK_POOL
    weak_candidates = list(WEAK_POOL) + ["secret", "changeme", "dev", "test", "jwtsecret"]
    confirmed, issues, detail = analyze_jwt_token(token, weak_candidates)
    return {
        "confirmed": confirmed,
        "evidence": "; ".join(issues) if issues else "JWT declares safe alg, exp claim, and non-trivial secret",
        "detail": detail,
    }


def _sqli_check(manifest: builder.Manifest, args: dict) -> dict:
    """Non-destructive input-handling check: detects raw SQL engine errors on an endpoint."""
    url, param = _require(args, "url", "param")
    origin = args.get("origin", "internet")
    method = args.get("method", "GET").upper()
    agent = _agent(manifest.name)
    if method == "GET":
        base_resp = agent.http_request(origin, _append_param(url, param, "twincheck"), "GET")
        probe_resp = agent.http_request(origin, _append_param(url, param, "twincheck'"), "GET")
    else:
        headers = {"Content-Type": "application/json"}
        base_resp = agent.http_request(origin, url, method, headers, json.dumps({param: "twincheck"}))
        probe_resp = agent.http_request(origin, url, method, headers, json.dumps({param: "twincheck'"}))
    base_hit = has_sql_error_signature(base_resp.get("body", ""))
    probe_hit = has_sql_error_signature(probe_resp.get("body", ""))
    if probe_hit and not base_hit:
        return {"confirmed": True,
                "evidence": f"parameter '{param}' triggered a raw SQL error signature ('{probe_hit}')",
                "detail": {"status": probe_resp.get("status"), "baseline_status": base_resp.get("status")}}
    return {"confirmed": False,
            "evidence": f"no raw SQL error signature observed for parameter '{param}'",
            "detail": {"status": probe_resp.get("status"), "baseline_status": base_resp.get("status")}}


def _xss_reflection(manifest: builder.Manifest, args: dict) -> dict:
    """Harmless canary reflection check (no executable script content)."""
    url, param = _require(args, "url", "param")
    origin = args.get("origin", "internet")
    marker = f"twincheck<{pysecrets.token_hex(4)}>end"
    resp = _agent(manifest.name).http_request(origin, _append_param(url, param, marker), "GET")
    if "error" in resp:
        return {"confirmed": False, "evidence": f"request failed: {resp['error']}"}
    headers = _lower_headers(resp.get("headers"))
    ctype = headers.get("content-type", "")
    reflected = has_unescaped_reflection(resp.get("body", ""), ctype, marker)
    return {
        "confirmed": reflected,
        "evidence": (f"unescaped angle-bracket canary reflected in {ctype} response for parameter '{param}'"
                     if reflected else f"no unescaped HTML canary reflection observed for '{param}'"),
        "detail": {"status": resp.get("status"), "content_type": ctype},
    }


def _ssrf_check(manifest: builder.Manifest, args: dict) -> dict:
    """Check whether a URL-accepting endpoint fetches an internal twin-only service address."""
    url, param = _require(args, "url", "param")
    origin = args.get("origin", "internet")
    method = args.get("method", "GET").upper()
    target = args.get("target_url")
    if not target:
        internal = next((s for s in manifest.blueprint.services.values()
                         if not s.is_datastore and not any(p.public for p in s.published) and s.ports), None)
        if not internal:
            raise CheckerError("no internal non-public HTTP service found; pass target_url explicitly")
        target = f"http://{internal.name}:{internal.ports[0]}/health"
    agent = _agent(manifest.name)
    if method == "GET":
        resp = agent.http_request(origin, _append_param(url, param, target), "GET")
    else:
        resp = agent.http_request(origin, url, method, {"Content-Type": "application/json"},
                                  json.dumps({param: target}))
    if "error" in resp:
        return {"confirmed": False, "evidence": f"request failed: {resp['error']}"}
    body = resp.get("body", "")
    status = resp.get("status", 0)
    internal_hint = any(k in body.lower() for k in ("ok", "healthy", "status", "version", "service"))
    confirmed = status == 200 and internal_hint and target not in body[:200]
    return {
        "confirmed": confirmed,
        "evidence": (f"endpoint fetched internal twin URL '{target}' and returned internal response content"
                     if confirmed else f"no confirmed internal fetch for '{target}' (status {status})"),
        "detail": {"status": status, "target_url": target},
    }
