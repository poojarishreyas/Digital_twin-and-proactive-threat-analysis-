"""Fast tests for the headless runner, baseline checks and reports (no Docker, no harness)."""
import json

from harness import baseline, report
from harness.backend import parse_session_log
from twin.adapters.compose import parse
from twin.builder import Manifest
from twin.sanitize import Sanitizer


def test_session_log_parsing_pairs_calls_results_and_verdicts():
    verdict = {"title": "DB public", "kind": "internet-exposure", "confirmed": True, "evidence": "e"}
    events = [
        {"type": "tool/call", "data": {"callId": "a", "name": "mcp__twin__get_map", "arguments": "{}"}},
        {"type": "tool/result", "data": {"message": {"source": {"callId": "a"}, "content": [
            {"type": "tool-result", "content": [{"type": "text", "text": "{\"services\": []}"}]}]}}},
        {"type": "tool/call", "data": {"callId": "b", "name": "mcp__twin__submit_finding",
                                       "arguments": json.dumps({"kind": "internet-exposure"})}},
        {"type": "tool/result", "data": {"message": {"source": {"callId": "b"}, "content": [
            {"type": "tool-result", "content": [{"type": "text", "text": json.dumps(verdict)}]}]}}},
        {"type": "assistant/message", "data": {"message": {"content": [{"type": "text", "text": "Done."}]}}},
        {"type": "turn/end", "data": {"reason": {"kind": "completed"}}},
    ]
    calls, findings, text, reason = parse_session_log(events)
    assert [c.name for c in calls] == ["mcp__twin__get_map", "mcp__twin__submit_finding"]
    assert calls[1].arguments == {"kind": "internet-exposure"}
    assert findings == [verdict] and text == "Done." and reason == "completed"


def _shop_like():
    services = {
        "gateway": {"image": "gw", "networks": {"backend": None, "data": None}, "expose": ["8000"],
                    "ports": [{"target": 8000, "published": "18080", "protocol": "tcp"}],
                    "depends_on": {"users": {}}},
        "users": {"image": "u", "networks": {"backend": None, "data": None}, "expose": ["8000"],
                  "depends_on": {"db": {"condition": "service_healthy"}}},
        "db": {"image": "postgres:16-alpine", "networks": {"data": None}, "expose": ["5432"],
               "ports": [{"target": 5432, "published": "15432", "protocol": "tcp"}],
               "environment": {"POSTGRES_USER": "shop", "POSTGRES_PASSWORD": "shop123"},
               "labels": {"twin.critical": "true"}},
    }
    bp = Sanitizer("t").blueprint(parse({"name": "shop", "services": services}, "x"))
    return Manifest(name="t", blueprint=bp, services=sorted(bp.services))


def test_baseline_derives_the_configuration_checks():
    kinds = {(k, json.dumps(a, sort_keys=True)) for _, k, a in baseline.candidates(_shop_like())}
    assert ("internet-exposure", json.dumps({"port": 15432})) in kinds
    assert ("credential-guess", json.dumps({"service": "db", "user": "shop"}, sort_keys=True)) in kinds
    assert ("service-reachability", json.dumps(
        {"from_service": "gateway", "port": 5432, "to": "db"}, sort_keys=True)) in kinds
    # users depends on db, so its access is expected and not flagged; the web port is not flagged
    assert not any(a.get("from_service") == "users" for _, _, a in baseline.candidates(_shop_like()))
    assert not any(a.get("port") == 18080 for _, _, a in baseline.candidates(_shop_like()))


def test_report_summary_and_markdown(tmp_path):
    base = [{"title": "x", "kind": "internet-exposure", "args": {"port": 1}, "confirmed": True,
             "evidence": "e"}]
    agent = {"model": "p/m", "preset": "security-review", "seconds": 3.0, "end_reason": "completed",
             "tool_calls": [{}, {}], "findings": [{"title": "y", "confirmed": False, "evidence": "no"}],
             "final_text": "Report."}
    rep = {"twin": "shop", "created_at": 0, "trigger": {"reason": "change", "changes": ["db: published changed"]},
           "twin_check": {"fidelity": 100.0, "closed": True}, "baseline": base, "agent": agent}
    rep["summary"] = report.summarize(base, agent)
    assert rep["summary"]["baseline_confirmed"] == 1 and rep["summary"]["agent_rejected"] == 1
    folder = report.write(rep, tmp_path)
    md = (folder / "report.md").read_text()
    assert "db: published changed" in md and "rejected" in md and "Report." in md
    assert json.loads((tmp_path / "latest.json").read_text())["twin"] == "shop"
