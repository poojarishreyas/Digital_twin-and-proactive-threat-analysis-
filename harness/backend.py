"""Drive the Elemental Harness through its backend API only (no web page).

`Backend.launch()` starts a headless harness process (`--no-open`) with this project's
overlays and reads its one-time access token from the startup line. `Backend.connect()`
attaches to one that is already running. Either way, `run_agent()` starts one session on
a preset and model, sends the task, waits for the turn to end and returns a structured
`AgentRun`: every tool call with its result, the checker's verdicts and the final answer.

Wire protocol (the harness's own Remote RPC): one browser-style cookie from
`GET /?token=...`, then `POST /api/<method>` with
`{"type": "client-request", "rpcId", "method", "payload": {"args": ...}}`. The transcript
is read from the session-log export (`GET /api/session.export`), so no WebSocket is needed.
"""
from __future__ import annotations

import http.cookiejar
import io
import json
import os
import re
import subprocess
import sys
import threading
import time
import urllib.error
import urllib.request
import uuid
import zipfile
from dataclasses import asdict, dataclass, field
from pathlib import Path

TOKEN_LINE = re.compile(r"elemental web: (http://[^/\s]+)/\?token=([A-Za-z0-9_-]+)")
PROJECT = Path(__file__).resolve().parent.parent


class BackendError(RuntimeError):
    pass


@dataclass
class ToolCall:
    name: str
    arguments: dict | str
    result: str = ""
    is_error: bool = False


@dataclass
class AgentRun:
    session_id: str
    preset: str
    model: str
    prompt: str
    started_at: float
    finished_at: float = 0.0
    end_reason: str = ""
    tool_calls: list[ToolCall] = field(default_factory=list)
    findings: list[dict] = field(default_factory=list)  # checker verdicts from submit_finding
    final_text: str = ""

    @property
    def seconds(self) -> float:
        return round(self.finished_at - self.started_at, 1)

    def to_dict(self) -> dict:
        data = asdict(self)
        data["seconds"] = self.seconds
        return data


def parse_session_log(events: list[dict]) -> tuple[list[ToolCall], list[dict], str, str]:
    """Tool calls (with results), submit_finding verdicts, final assistant text, end reason."""
    calls: dict[str, ToolCall] = {}
    order: list[str] = []
    final_text, end_reason = "", ""
    for event in events:
        kind, data = event.get("type"), event.get("data") or {}
        if kind == "tool/call":
            try:
                args = json.loads(data.get("arguments") or "{}")
            except (TypeError, ValueError):
                args = data.get("arguments") or {}
            calls[data["callId"]] = ToolCall(name=data.get("name", ""), arguments=args)
            order.append(data["callId"])
        elif kind == "tool/result":
            message = data.get("message") or {}
            call_id = (message.get("source") or {}).get("callId")
            texts, is_error = [], False
            for block in message.get("content") or []:
                is_error = is_error or bool(block.get("isError"))
                for part in block.get("content") or []:
                    if part.get("type") == "text":
                        texts.append(part.get("text", ""))
            if call_id in calls:
                calls[call_id].result = "\n".join(texts)
                calls[call_id].is_error = is_error
        elif kind == "assistant/message":
            blocks = (data.get("message") or {}).get("content") or []
            text = "".join(b.get("text", "") for b in blocks if b.get("type") == "text")
            if text.strip():
                final_text = text
        elif kind == "turn/end":
            end_reason = ((data.get("reason") or {}).get("kind")) or "ended"
    tool_calls = [calls[c] for c in order]
    findings = []
    for call in tool_calls:
        if call.name.endswith("submit_finding") and not call.is_error:
            try:
                verdict = json.loads(call.result)
            except ValueError:
                continue
            if isinstance(verdict, dict) and "confirmed" in verdict:
                findings.append(verdict)
    return tool_calls, findings, final_text, end_reason


class Backend:
    def __init__(self, base_url: str, token: str, process: subprocess.Popen | None = None):
        self.base_url = base_url.rstrip("/")
        self.process = process
        self._jar = http.cookiejar.CookieJar()
        self._http = urllib.request.build_opener(urllib.request.HTTPCookieProcessor(self._jar))
        try:
            self._http.open(f"{self.base_url}/?token={token}", timeout=30).read()
        except urllib.error.URLError as error:
            raise BackendError(f"Could not reach the harness at {self.base_url}: {error}") from None
        if not list(self._jar):
            raise BackendError("The harness did not accept the access token.")

    # -- lifecycle -----------------------------------------------------------

    @classmethod
    def connect(cls, base_url: str, token: str) -> "Backend":
        return cls(base_url, token)

    @classmethod
    def launch(cls, harness_dir: Path, patches: list[Path], port: int = 3090,
               log_path: Path | None = None, env: dict | None = None,
               timeout: float = 240) -> "Backend":
        """Start a headless harness and wait for its token line."""
        harness_dir = Path(harness_dir)
        if not (harness_dir / "apps" / "server" / "src" / "index.ts").exists():
            raise BackendError(f"No Elemental Harness checkout at {harness_dir}")
        command = ["node", "--import", "tsx/esm", "apps/server/src/index.ts", "--no-open"]
        for patch in patches:
            command += ["--patch", str(patch)]
        command += ["--port", str(port)]
        process = subprocess.Popen(
            command, cwd=harness_dir, stdout=subprocess.PIPE, stderr=subprocess.STDOUT,
            text=True, encoding="utf-8", errors="replace", env={**os.environ, **(env or {})},
            creationflags=getattr(subprocess, "CREATE_NEW_PROCESS_GROUP", 0))
        log = open(log_path, "a", encoding="utf-8") if log_path else None
        found: dict = {}
        ready = threading.Event()

        def drain():
            for line in process.stdout:
                if log:
                    log.write(line); log.flush()
                match = TOKEN_LINE.search(line)
                if match and not ready.is_set():
                    found["url"], found["token"] = match[1], match[2]
                    ready.set()
            ready.set()

        threading.Thread(target=drain, daemon=True).start()
        if not ready.wait(timeout) or "token" not in found:
            process.kill()
            raise BackendError("The harness did not start in time. See "
                               f"{log_path or 'its output'} for the reason.")
        time.sleep(2)  # let MCP servers finish attaching
        return cls(found["url"], found["token"], process)

    def close(self) -> None:
        if self.process and self.process.poll() is None:
            self.process.terminate()
            try:
                self.process.wait(timeout=15)
            except subprocess.TimeoutExpired:
                self.process.kill()

    # -- RPC -----------------------------------------------------------------

    def rpc(self, method: str, args: dict, timeout: float = 60):
        body = json.dumps({"type": "client-request", "rpcId": str(uuid.uuid4()),
                           "method": method, "payload": {"args": args}}).encode()
        request = urllib.request.Request(f"{self.base_url}/api/{method}", body,
                                         {"Content-Type": "application/json",
                                          "Origin": self.base_url})
        try:
            reply = json.loads(self._http.open(request, timeout=timeout).read())
        except urllib.error.HTTPError as error:
            raise BackendError(f"{method} failed: HTTP {error.code}") from None
        result = reply.get("result") or {}
        if not result.get("ok"):
            raise BackendError(f"{method} failed: {json.dumps(result.get('error') or reply)[:400]}")
        return result.get("value")

    def session_log(self, session_id: str) -> list[dict]:
        url = f"{self.base_url}/api/session.export?sessionId={session_id}&includeDescendants=false"
        archive = zipfile.ZipFile(io.BytesIO(self._http.open(url, timeout=60).read()))
        events = []
        for name in archive.namelist():
            if name.endswith(".jsonl"):
                events += [json.loads(line) for line in archive.read(name).decode("utf-8").splitlines()
                           if line.strip()]
        return events

    def presets(self) -> list[str]:
        return [p["id"] for p in self.rpc("agentPresets/list", {})["presets"]]

    # -- one agent run -------------------------------------------------------

    def run_agent(self, prompt: str, preset: str, provider: str, model: str,
                  workspace: Path, timeout: float = 900, poll: float = 3) -> AgentRun:
        if preset not in self.presets():
            raise BackendError(f"The harness has no '{preset}' preset. Is the twin overlay loaded?")
        workspace = Path(workspace)
        workspace.mkdir(parents=True, exist_ok=True)
        ws = self.rpc("workspace/create", {"request": {"path": str(workspace.resolve())}})
        session = self.rpc("session/create", {"request": {
            "workspaceId": ws["workspace"]["workspaceId"], "agentPreset": preset}})
        session_id = session["sessionId"]
        self.rpc("session/selectModel", {"request": {"sessionId": session_id,
                                                     "provider": provider, "model": model}})
        run = AgentRun(session_id=session_id, preset=preset, model=f"{provider}/{model}",
                       prompt=prompt, started_at=time.time())
        self.rpc("session/prompt", {"request": {
            "requestId": str(uuid.uuid4()), "sessionId": session_id, "mode": "queue",
            "content": [{"type": "text", "text": prompt}]}})
        deadline = time.time() + timeout
        events: list[dict] = []
        while time.time() < deadline:
            time.sleep(poll)
            events = self.session_log(session_id)
            if any(e.get("type") == "turn/end" for e in events):
                break
        else:
            self.rpc("session/cancel", {"request": {"sessionId": session_id}})
            run.end_reason = "timeout"
        run.finished_at = time.time()
        run.tool_calls, run.findings, run.final_text, reason = parse_session_log(events)
        run.end_reason = run.end_reason or reason
        return run


def main() -> None:
    """Run one agent session against an already running harness, print the run as JSON."""
    import argparse
    parser = argparse.ArgumentParser(description="Run one Elemental Harness agent session headlessly.")
    parser.add_argument("--url", default="http://127.0.0.1:3080")
    parser.add_argument("--token", required=True, help="the harness's access token")
    parser.add_argument("--preset", default="security-review")
    parser.add_argument("--model", default="omniroute/gpt-6.2-sol", help="provider/model")
    parser.add_argument("--prompt", default="Review the twin.")
    args = parser.parse_args()
    provider, model = args.model.split("/", 1)
    backend = Backend.connect(args.url, args.token)
    run = backend.run_agent(args.prompt, args.preset, provider, model,
                            PROJECT / ".twin" / "agent-workspace")
    json.dump(run.to_dict(), sys.stdout, indent=2)


if __name__ == "__main__":
    main()
