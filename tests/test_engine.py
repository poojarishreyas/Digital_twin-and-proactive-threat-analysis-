"""Unit tests for the expanded checker helpers and stateful sentinel engine (no Docker)."""
import base64
import hashlib
import hmac
import json

from harness import baseline, checker, state
from twin.adapters.compose import parse
from twin.builder import Manifest
from twin.sanitize import Sanitizer


def _make_jwt(header: dict, payload: dict, secret: str) -> str:
    def b64(obj):
        return base64.urlsafe_b64encode(json.dumps(obj).encode()).rstrip(b"=").decode()
    signing = f"{b64(header)}.{b64(payload)}".encode("ascii")
    sig = hmac.new(secret.encode(), signing, hashlib.sha256).digest()
    return f"{b64(header)}.{b64(payload)}.{base64.urlsafe_b64encode(sig).rstrip(b'=').decode()}"


def test_cors_header_check():
    ok, ev, _ = checker.check_cors_headers(
        {"Access-Control-Allow-Origin": "https://evil.example", "Access-Control-Allow-Credentials": "true"},
        "https://evil.example",
    )
    assert ok and "Credentials" in ev
    bad, _, _ = checker.check_cors_headers({"Access-Control-Allow-Origin": "https://app.example"}, "https://evil.example")
    assert not bad


def test_security_headers_check():
    missing, ev, detail = checker.check_security_headers({"Server": "Werkzeug/3.0"}, "http")
    assert missing and "X-Content-Type-Options" in ev and "server" in detail["disclosed_headers"]
    ok, _, _ = checker.check_security_headers({
        "X-Content-Type-Options": "nosniff",
        "X-Frame-Options": "DENY",
        "Content-Security-Policy": "default-src 'self'",
        "Strict-Transport-Security": "max-age=31536000",
    }, "https")
    assert not ok


def test_jwt_analysis_flags_missing_exp_and_weak_secret():
    token = _make_jwt({"alg": "HS256", "typ": "JWT"}, {"sub": "u1"}, "password1")
    flagged, issues, detail = checker.analyze_jwt_token(token, ["password1"])
    assert flagged and detail["weak_secret"] and not detail["has_exp"]
    assert any("exp" in i for i in issues)


def test_sql_and_reflection_helpers():
    assert checker.has_sql_error_signature("psycopg2.errors.SyntaxError: syntax error at or near")
    assert checker.has_sql_error_signature("normal response") is None
    assert checker.has_unescaped_reflection("<p>twin<abc>end</p>", "text/html; charset=utf-8", "twin<abc>end")
    assert not checker.has_unescaped_reflection("twin<abc>end", "application/json", "twin<abc>end")


def _sample_manifest():
    services = {
        "gateway": {"image": "gw", "networks": {"backend": None, "data": None}, "expose": ["8000"],
                    "ports": [{"target": 8000, "published": "18080", "protocol": "tcp"}],
                    "environment": {"USERS_URL": "http://users:8000"}},
        "users": {"image": "u", "networks": {"backend": None, "data": None}, "expose": ["8000"],
                  "environment": {"JWT_SECRET": "very-long-secret-value"},
                  "depends_on": {"db": {"condition": "service_healthy"}}},
        "db": {"image": "postgres:16-alpine", "networks": {"data": None}, "expose": ["5432"],
               "ports": [{"target": 5432, "published": "15432", "protocol": "tcp"}],
               "environment": {"POSTGRES_USER": "shop", "POSTGRES_PASSWORD": "shop123"},
               "labels": {"twin.critical": "true"}},
    }
    bp = Sanitizer("t").blueprint(parse({"name": "shop", "services": services}, "x"))
    return Manifest(name="t", blueprint=bp, services=sorted(bp.services))


def test_baseline_includes_headers_cors_and_config_findings():
    m = _sample_manifest()
    kinds = {k for _, k, _ in baseline.candidates(m)}
    assert {"internet-exposure", "credential-guess", "service-reachability", "security-headers", "cors-misconfig"} <= kinds
    cfgs = baseline.config_findings(m)
    assert any(c["kind"] == "weak-secret" for c in cfgs)


def test_state_skill_map_diff_and_coverage():
    m = _sample_manifest()
    skills = state.recommend_skills(m.blueprint, ["db: published changed"])
    assert "change-regression-review" in skills
    assert "auth-session-and-jwt-review" in skills
    assert "attack-chain-analysis" in skills

    f1 = {"title": "DB public", "kind": "internet-exposure", "args": {"port": 15432}, "confirmed": True}
    f2 = {"title": "Weak pass", "kind": "credential-guess", "args": {"service": "db", "user": "shop"}, "confirmed": True}
    prev = state.confirmed_findings([f1], None)
    curr = state.confirmed_findings([f1, f2], None)
    delta = state.diff_findings(prev, curr)
    assert len(delta["persisting"]) == 1 and len(delta["new"]) == 1 and len(delta["resolved"]) == 0

    ledger = state.build_coverage_ledger(m, [f1], {
        "tool_calls": [
            {"name": "skill", "arguments": {"name": "threat-analysis-methodology"}},
            {"name": "mcp__twin__get_service", "arguments": {"service": "db"}},
            {"name": "mcp__twin__discover_endpoints", "arguments": {}},
        ],
        "findings": [f2],
    })
    assert ledger["discovered_endpoints"] is True
    assert ledger["skills_loaded"] == ["threat-analysis-methodology"]
    assert ledger["services_inspected"] == ["db"]
    assert ledger["checks_by_kind"]["internet-exposure"] == "confirmed"
    assert ledger["checks_by_kind"]["credential-guess"] == "confirmed"
    # Sentinel state must live outside `.twin/<name>/` so `builder.down()` never wipes history.
    assert "sentinel-state" in str(state.state_path("demo"))
    assert state.state_path("demo").parent.name == "sentinel-state"
