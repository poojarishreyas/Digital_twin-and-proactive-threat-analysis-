"""Fast tests for the harness bridge that need no Docker."""
import json

import pytest

from harness import checker, server, vulndb
from twin.blueprint import Blueprint, Service


def test_vulndb_matches_affected_versions_only():
    assert [m["id"] for m in vulndb.match({"PyJWT": "2.3.0"})] == ["CVE-2022-29217"]
    assert vulndb.match({"PyJWT": "2.4.0"}) == []
    assert vulndb.match({"Unknown": "1.0"}) == []


def test_vulndb_parses_pip_freeze():
    freeze = "PyJWT==2.3.0\nrequests==2.32.3\n-e git+...\nbad line\n"
    assert vulndb.freeze_to_packages(freeze) == {"PyJWT": "2.3.0", "requests": "2.32.3"}


def test_secret_values_are_strong_only():
    bp = Blueprint(name="x", source="x", services={
        "a": Service(name="a", image="a", environment={
            "JWT_SECRET": "twin-dummy-abc", "DB_PASSWORD": "password1", "PORT": "8000"})})
    assert checker._secret_values(bp) == {"a.JWT_SECRET": "twin-dummy-abc"}


def test_checker_rejects_unknown_kind_and_missing_args():
    with pytest.raises(checker.CheckerError):
        checker._require({}, "port")
    bp = Blueprint(name="x", source="x")
    from twin.builder import Manifest
    m = Manifest(name="x", blueprint=bp, services=[])
    with pytest.raises(checker.CheckerError):
        checker.verify(m, "nonsense", {})


class FakeHarness:
    def __init__(self):
        self.calls = []

    def get_map(self):
        return {"services": []}

    def get_service(self, service):
        self.calls.append(service)
        return {"name": service}


def _server_with_fake():
    s = server.Server("shop")
    s.harness = FakeHarness()
    return s


def test_server_initialize_and_list():
    s = _server_with_fake()
    init = s.handle({"jsonrpc": "2.0", "id": 1, "method": "initialize", "params": {}})
    assert init["result"]["serverInfo"]["name"] == "twin-security"
    assert init["result"]["capabilities"] == {"tools": {}}
    tools = s.handle({"jsonrpc": "2.0", "id": 2, "method": "tools/list"})["result"]["tools"]
    assert len(tools) == 10 and all("inputSchema" in t for t in tools)
    assert any(t["name"] == "discover_endpoints" for t in tools)


def test_server_notification_has_no_reply():
    s = _server_with_fake()
    assert s.handle({"jsonrpc": "2.0", "method": "notifications/initialized"}) is None


def test_server_routes_call_and_reports_tool_error():
    s = _server_with_fake()
    ok = s.handle({"jsonrpc": "2.0", "id": 3, "method": "tools/call",
                   "params": {"name": "get_service", "arguments": {"service": "db"}}})
    assert ok["result"]["isError"] is False
    assert json.loads(ok["result"]["content"][0]["text"]) == {"name": "db"}
    missing = s.handle({"jsonrpc": "2.0", "id": 4, "method": "tools/call",
                        "params": {"name": "get_service", "arguments": {}}})
    assert missing["result"]["isError"] is True
    unknown = s.handle({"jsonrpc": "2.0", "id": 5, "method": "tools/call",
                        "params": {"name": "nope", "arguments": {}}})
    assert unknown["result"]["isError"] is True


def test_server_unknown_method_is_json_rpc_error():
    s = _server_with_fake()
    r = s.handle({"jsonrpc": "2.0", "id": 9, "method": "resources/list"})
    assert r["error"]["code"] == -32601


def test_review_mode_exposes_only_read_and_record_tools():
    s = server.Server("shop", mode="review")
    s.harness = FakeHarness()
    names = {t["name"] for t in s.handle({"jsonrpc": "2.0", "id": 1, "method": "tools/list"})
             ["result"]["tools"]}
    assert names == server.REVIEW_TOOLS
    blocked = s.handle({"jsonrpc": "2.0", "id": 2, "method": "tools/call",
                        "params": {"name": "http_request", "arguments": {}}})
    assert blocked["result"]["isError"] is True


def test_unknown_mode_is_refused():
    with pytest.raises(ValueError):
        server.Server("shop", mode="attack")
