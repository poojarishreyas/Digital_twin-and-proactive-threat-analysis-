"""A minimal MCP server (stdio) that exposes the twin security tools.

It speaks newline-delimited JSON-RPC 2.0 on stdin/stdout, which is the MCP stdio
transport, and implements the three methods a tools-only server needs:
`initialize`, `tools/list`, and `tools/call`. The harness's mcp-client attaches
it with one config row and the agent then calls these tools as native ones.

Only stdout carries protocol messages; everything else goes to stderr.
"""
from __future__ import annotations

import json
import sys
import traceback

from .tools import Harness, TwinError

PROTOCOL_VERSION = "2025-06-18"
SERVER_INFO = {"name": "twin-security", "version": "0.1.0"}

_S = {"type": "string"}
_ORIGIN = {"type": "string", "description": "'internet' or a service name in the twin"}

TOOLS = [
    {"name": "get_map", "description": "List the twin's services, networks, ports, public exposure "
     "and critical assets. Secret values are hidden.",
     "inputSchema": {"type": "object", "properties": {}}},
    {"name": "get_attack_paths", "description": "Show the shortest routes from the internet to each "
     "critical asset.",
     "inputSchema": {"type": "object", "properties": {}}},
    {"name": "get_service", "description": "Show one service in detail: image, networks, ports, "
     "settings (secret values hidden), hardening and risky settings.",
     "inputSchema": {"type": "object", "properties": {"service": _S}, "required": ["service"]}},
    {"name": "find_known_vulns", "description": "List a service's installed Python packages and match "
     "them against known CVEs. A match is not proof the flaw is reachable here.",
     "inputSchema": {"type": "object", "properties": {"service": _S}, "required": ["service"]}},
    {"name": "discover_endpoints", "description": "Discover HTTP routes, OpenAPI/Swagger specs, "
     "and diagnostic paths strictly inside the twin (same-origin, bounded crawl). Returns paths, "
     "statuses, content types, and key hints without dumping secret values.",
     "inputSchema": {"type": "object", "properties": {
         "origin": {**_ORIGIN, "default": "internet"},
         "base_url": {"type": "string", "default": "/",
                      "description": "Leading-'/' path or full URL inside the twin"},
         "max_pages": {"type": "integer", "default": 30}},
         "required": []}},
    {"name": "http_request", "description": "Send an HTTP request from inside the twin (from the "
     "internet or from a service) and return status, headers and body.",
     "inputSchema": {"type": "object", "properties": {
         "origin": _ORIGIN, "url": {"type": "string", "description": "e.g. http://public-host:18080/path"},
         "method": {"type": "string", "default": "GET"},
         "headers": {"type": "object"}, "body": {"type": "string"}},
         "required": ["origin", "url"]}},
    {"name": "check_port", "description": "Test whether a host:port is reachable from an origin "
     "inside the twin.",
     "inputSchema": {"type": "object", "properties": {
         "origin": _ORIGIN, "host": _S, "port": {"type": "integer"}},
         "required": ["origin", "host", "port"]}},
    {"name": "run_script", "description": "Run a short Python script in a throwaway container placed "
     "inside the twin, from the given origin. For multi-step attacks.",
     "inputSchema": {"type": "object", "properties": {
         "origin": _ORIGIN, "script": {"type": "string"}}, "required": ["origin", "script"]}},
    {"name": "note", "description": "Record an idea, result or dead end so you do not repeat it.",
     "inputSchema": {"type": "object", "properties": {"text": _S}, "required": ["text"]}},
    {"name": "submit_finding", "description": "Ask the independent checker to verify a suspected "
     "weakness. The checker, not you, rebuilds a clean twin and runs the test; you cannot mark it "
     "confirmed yourself. kind is one of: internet-exposure, service-reachability, credential-guess, "
     "data-exposure, idor, cors-misconfig, security-headers, jwt-check, sqli-check, xss-reflection, "
     "ssrf-check. args carries the reproduction/check parameters for that kind.",
     "inputSchema": {"type": "object", "properties": {
         "title": _S, "kind": _S, "severity": _S, "args": {"type": "object"}},
         "required": ["title", "kind", "severity", "args"]}},
]


# Review mode: the model may only read the twin and propose findings; the checker does all
# active testing. Useful with models that decline to probe systems themselves.
REVIEW_TOOLS = {"get_map", "get_attack_paths", "get_service", "find_known_vulns", "note",
                "submit_finding"}
MODES = ("full", "review")


class Server:
    def __init__(self, twin_name: str, mode: str = "full"):
        if mode not in MODES:
            raise ValueError(f"mode must be one of {MODES}")
        self.mode = mode
        self.tools = [t for t in TOOLS if mode == "full" or t["name"] in REVIEW_TOOLS]
        self.harness = Harness(twin_name)
        self.methods = {
            "get_map": lambda a: self.harness.get_map(),
            "get_attack_paths": lambda a: self.harness.get_attack_paths(),
            "get_service": lambda a: self.harness.get_service(a["service"]),
            "find_known_vulns": lambda a: self.harness.find_known_vulns(a["service"]),
            "discover_endpoints": lambda a: self.harness.discover_endpoints(
                a.get("origin", "internet"), a.get("base_url", "/"), a.get("max_pages", 30)),
            "http_request": lambda a: self.harness.http_request(
                a["origin"], a["url"], a.get("method", "GET"), a.get("headers"), a.get("body")),
            "check_port": lambda a: self.harness.check_port(a["origin"], a["host"], a["port"]),
            "run_script": lambda a: self.harness.run_script(a["origin"], a["script"]),
            "note": lambda a: self.harness.note(a["text"]),
            "submit_finding": lambda a: self.harness.submit_finding(
                a["title"], a["kind"], a["severity"], a["args"]),
        }
        if mode == "review":
            self.methods = {k: v for k, v in self.methods.items() if k in REVIEW_TOOLS}

    def handle(self, message: dict) -> dict | None:
        method, mid = message.get("method"), message.get("id")
        if method == "initialize":
            return _ok(mid, {"protocolVersion": PROTOCOL_VERSION,
                             "capabilities": {"tools": {}}, "serverInfo": SERVER_INFO})
        if method in ("notifications/initialized", "initialized"):
            return None  # notification: no reply
        if method == "ping":
            return _ok(mid, {})
        if method == "tools/list":
            return _ok(mid, {"tools": self.tools})
        if method == "tools/call":
            return self._call(mid, message.get("params") or {})
        if mid is not None:
            return _err(mid, -32601, f"method not found: {method}")
        return None

    def _call(self, mid, params: dict) -> dict:
        name = params.get("name")
        arguments = params.get("arguments") or {}
        if name not in self.methods:
            return _tool_error(mid, f"unknown tool: {name}")
        try:
            result = self.methods[name](arguments)
            return _ok(mid, {"content": [{"type": "text",
                                          "text": json.dumps(result, indent=2, default=str)}],
                             "isError": False})
        except (TwinError, KeyError, ValueError) as error:
            return _tool_error(mid, str(error) if not isinstance(error, KeyError)
                               else f"missing argument: {error}")
        except Exception as error:  # a tool bug must not crash the server
            traceback.print_exc(file=sys.stderr)
            return _tool_error(mid, f"internal error: {error}")


def _ok(mid, result):
    return {"jsonrpc": "2.0", "id": mid, "result": result}


def _err(mid, code, message):
    return {"jsonrpc": "2.0", "id": mid, "error": {"code": code, "message": message}}


def _tool_error(mid, text):
    return _ok(mid, {"content": [{"type": "text", "text": text}], "isError": True})


def serve(twin_name: str, stdin=None, stdout=None, mode: str = "full") -> None:
    server = Server(twin_name, mode)
    stdin = stdin or sys.stdin
    stdout = stdout or sys.stdout
    print(f"twin-security MCP server ready for twin '{twin_name}' ({mode} mode, "
          f"{len(server.tools)} tools)", file=sys.stderr, flush=True)
    for line in stdin:
        line = line.strip()
        if not line:
            continue
        try:
            message = json.loads(line)
        except json.JSONDecodeError:
            continue
        reply = server.handle(message)
        if reply is not None:
            stdout.write(json.dumps(reply) + "\n")
            stdout.flush()
