"""End-to-end harness tests against the real shop twin. Run with: pytest -m docker"""
import json
import shutil
import subprocess
from pathlib import Path

import pytest

from harness.tools import Harness
from twin import builder

pytestmark = pytest.mark.docker
SHOP = Path(__file__).parent.parent / "targets" / "shop"
NAME = "pytest-harness"


@pytest.fixture(scope="module", autouse=True)
def twin():
    if not shutil.which("docker") or subprocess.run(["docker", "info"], capture_output=True).returncode:
        pytest.skip("Docker is not running")
    builder.up(str(SHOP), NAME)
    yield
    builder.down(NAME)


@pytest.fixture
def h():
    return Harness(NAME)


def test_read_tools_hide_secrets(h):
    assert h.get_service("users")["settings"]["JWT_SECRET"] == "<hidden>"
    assert "CVE-2022-29217" in [m["id"] for m in h.find_known_vulns("users")["matches"]]
    assert h.get_map()["critical_assets"] == ["db"]


def test_all_five_weaknesses_confirm(h):
    results = {
        "exposed-database": h.submit_finding("x", "internet-exposure", "high", {"port": 15432}),
        "weak-password": h.submit_finding("x", "credential-guess", "high",
                                          {"service": "db", "user": "shop"}),
        "leaked-secrets": h.submit_finding("x", "data-exposure", "high",
            {"reproduction": {"origin": "internet", "url": "/api/users/debug/config"}}),
        "flat-network": h.submit_finding("x", "service-reachability", "medium",
                                         {"from_service": "gateway", "to": "db", "port": 5432}),
        "idor": h.submit_finding("x", "idor", "high",
            {"register_path": "/api/users/register", "login_path": "/api/users/login",
             "create_path": "/api/orders/orders", "read_path_template": "/api/orders/orders/{id}",
             "create_fields": {"product_id": 1}}),
    }
    assert all(r["confirmed"] for r in results.values()), results


def test_false_findings_are_rejected(h):
    assert not h.submit_finding("x", "internet-exposure", "high", {"port": 18080})["confirmed"]
    assert not h.submit_finding("x", "internet-exposure", "high", {"port": 9999})["confirmed"]
    assert not h.submit_finding("x", "data-exposure", "high",
        {"reproduction": {"origin": "internet", "url": "/api/orders/products"}})["confirmed"]


def test_mcp_server_speaks_the_protocol_over_stdio():
    proc = subprocess.Popen(["python", "-m", "harness", "--twin", NAME],
                            stdin=subprocess.PIPE, stdout=subprocess.PIPE, text=True, bufsize=1)
    try:
        def call(obj):
            proc.stdin.write(json.dumps(obj) + "\n"); proc.stdin.flush()
            return json.loads(proc.stdout.readline())
        assert call({"jsonrpc": "2.0", "id": 1, "method": "initialize", "params": {}}
                    )["result"]["serverInfo"]["name"] == "twin-security"
        tools = call({"jsonrpc": "2.0", "id": 2, "method": "tools/list"})["result"]["tools"]
        assert len(tools) == 10
        got = call({"jsonrpc": "2.0", "id": 3, "method": "tools/call",
                    "params": {"name": "get_attack_paths", "arguments": {}}})
        assert got["result"]["isError"] is False
    finally:
        proc.stdin.close(); proc.wait(timeout=10)
