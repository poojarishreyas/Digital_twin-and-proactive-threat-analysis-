"""Minimal stdlib HTTP microservice with intentional flaws for digital-twin verification."""
from __future__ import annotations

import base64
import hashlib
import hmac
import json
import os
import re
import urllib.parse
import urllib.request
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer

API_KEY = os.environ.get("API_KEY", "dev-key")
JWT_SECRET = os.environ.get("JWT_SECRET", "dev-secret")
WORKER_URL = os.environ.get("WORKER_URL", "http://worker:8001")

USERS: dict[str, str] = {}
NOTES: dict[int, dict] = {}
NEXT_NOTE_ID = 1

OPENAPI = {
    "openapi": "3.0.0",
    "info": {"title": "notes-demo API", "version": "1.0.0"},
    "paths": {
        "/health": {"get": {}},
        "/register": {"post": {}},
        "/login": {"post": {}},
        "/notes": {"post": {}},
        "/notes/{id}": {"get": {}},
        "/search": {"get": {}},
        "/lookup": {"get": {}},
        "/fetch": {"get": {}},
        "/debug/env": {"get": {}},
    },
}


def _b64(raw: bytes) -> str:
    return base64.urlsafe_b64encode(raw).rstrip(b"=").decode("ascii")


def _sign_jwt(email: str) -> str:
    # Intentionally omits 'exp' and uses the configured JWT_SECRET for jwt-check testing.
    hdr = _b64(json.dumps({"alg": "HS256", "typ": "JWT"}).encode())
    pay = _b64(json.dumps({"sub": email}).encode())
    sig = _b64(hmac.new(JWT_SECRET.encode(), f"{hdr}.{pay}".encode(), hashlib.sha256).digest())
    return f"{hdr}.{pay}.{sig}"


def _verify_jwt(auth_header: str) -> str | None:
    if not auth_header.startswith("Bearer "):
        return None
    parts = auth_header[7:].split(".")
    if len(parts) != 3:
        return None
    expected = _b64(hmac.new(JWT_SECRET.encode(), f"{parts[0]}.{parts[1]}".encode(), hashlib.sha256).digest())
    if not hmac.compare_digest(expected, parts[2]):
        return None
    try:
        pad = "=" * (-len(parts[1]) % 4)
        return json.loads(base64.urlsafe_b64decode(parts[1] + pad)).get("sub")
    except Exception:
        return None


class Handler(BaseHTTPRequestHandler):
    def log_message(self, fmt, *args):
        pass

    def _send(self, code: int, body: bytes | str, content_type: str = "application/json") -> None:
        data = body.encode("utf-8") if isinstance(body, str) else body
        self.send_response(code)
        self.send_header("Content-Type", content_type)
        # Deliberately reflect Origin with credentials for cors-misconfig verification.
        origin = self.headers.get("Origin")
        if origin:
            self.send_header("Access-Control-Allow-Origin", origin)
            self.send_header("Access-Control-Allow-Credentials", "true")
        self.send_header("Content-Length", str(len(data)))
        self.end_headers()
        self.wfile.write(data)

    def _json_body(self) -> dict:
        length = int(self.headers.get("Content-Length") or "0")
        raw = self.rfile.read(length) if length else b"{}"
        try:
            return json.loads(raw.decode("utf-8"))
        except Exception:
            return {}

    def do_GET(self):
        parsed = urllib.parse.urlparse(self.path)
        path = parsed.path
        qs = urllib.parse.parse_qs(parsed.query)

        if path == "/":
            self._send(200, "<html><body><h1>notes-demo</h1>"
                            "<a href='/openapi.json'>OpenAPI</a> "
                            "<a href='/search?q=hello'>Search</a></body></html>", "text/html")
            return
        if path == "/health":
            self._send(200, json.dumps({"status": "ok", "service": "api"}))
            return
        if path == "/openapi.json":
            self._send(200, json.dumps(OPENAPI))
            return
        if path == "/debug/env":
            # Deliberately leaks API_KEY for data-exposure verification inside the twin.
            self._send(200, json.dumps({"service": "api", "API_KEY": API_KEY, "WORKER_URL": WORKER_URL}))
            return
        if path == "/search":
            q = qs.get("q", [""])[0]
            # Deliberately reflects query string unescaped in HTML for xss-reflection testing.
            self._send(200, f"<html><body><p>Results for: {q}</p></body></html>", "text/html")
            return
        if path == "/lookup":
            q = qs.get("q", [""])[0]
            # Deliberately mimics a raw SQL error message when given an unescaped quote.
            if "'" in q:
                self._send(500, json.dumps({"error": "sqlite3.OperationalError: unrecognized token near quote"}))
            else:
                self._send(200, json.dumps({"query": q, "rows": []}))
            return
        if path == "/fetch":
            target = qs.get("url", [""])[0]
            if not target.startswith(("http://", "https://")):
                self._send(400, json.dumps({"error": "provide http/https url"}))
                return
            try:
                with urllib.request.urlopen(target, timeout=5) as resp:
                    self._send(200, resp.read(4096), resp.headers.get("Content-Type", "text/plain"))
            except Exception as exc:
                self._send(502, json.dumps({"error": str(exc)}))
            return
        m = re.fullmatch(r"/notes/(\d+)", path)
        if m:
            if not _verify_jwt(self.headers.get("Authorization", "")):
                self._send(401, json.dumps({"error": "auth required"}))
                return
            note = NOTES.get(int(m.group(1)))
            if not note:
                self._send(404, json.dumps({"error": "not found"}))
                return
            # Deliberately missing owner check for idor verification.
            self._send(200, json.dumps(note))
            return
        self._send(404, json.dumps({"error": "not found"}))

    def do_POST(self):
        global NEXT_NOTE_ID
        parsed = urllib.parse.urlparse(self.path)
        body = self._json_body()
        if parsed.path == "/register":
            email = body.get("email", "")
            password = body.get("password", "")
            if not email or not password:
                self._send(400, json.dumps({"error": "email and password required"}))
                return
            USERS[email] = password
            self._send(201, json.dumps({"email": email}))
            return
        if parsed.path == "/login":
            email = body.get("email", "")
            password = body.get("password", "")
            if USERS.get(email) != password:
                self._send(401, json.dumps({"error": "invalid credentials"}))
                return
            self._send(200, json.dumps({"token": _sign_jwt(email)}))
            return
        if parsed.path == "/notes":
            user = _verify_jwt(self.headers.get("Authorization", ""))
            if not user:
                self._send(401, json.dumps({"error": "auth required"}))
                return
            nid = NEXT_NOTE_ID
            NEXT_NOTE_ID += 1
            note = {"id": nid, "owner": user, "address": body.get("address", ""), "text": body.get("text", "")}
            NOTES[nid] = note
            self._send(201, json.dumps(note))
            return
        self._send(404, json.dumps({"error": "not found"}))


if __name__ == "__main__":
    ThreadingHTTPServer(("0.0.0.0", 8000), Handler).serve_forever()
