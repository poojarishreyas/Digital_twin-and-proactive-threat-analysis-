"""Fake neighbour: answers every HTTP request with a harmless JSON reply.

STUB_NAME=payments  STUB_PORTS=8000,9000
"""
import json
import os
import threading
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer

NAME = os.environ["STUB_NAME"]


class Handler(BaseHTTPRequestHandler):
    def reply(self):
        self.rfile.read(int(self.headers.get("Content-Length") or 0))
        body = json.dumps({"status": "ok", "stub": True, "service": NAME}).encode()
        self.send_response(200)
        self.send_header("Content-Type", "application/json")
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        if self.command != "HEAD":
            self.wfile.write(body)

    do_GET = do_POST = do_PUT = do_PATCH = do_DELETE = do_HEAD = do_OPTIONS = reply


servers = [ThreadingHTTPServer(("0.0.0.0", int(p)), Handler)
           for p in os.environ["STUB_PORTS"].split(",")]
threads = [threading.Thread(target=s.serve_forever) for s in servers]
for thread in threads:
    thread.start()
for thread in threads:
    thread.join()
