"""Runs inside a container's network namespace and reports what it can see.

Reads {"connect": [["db", 5432]], "resolve": ["example.com"]} on stdin.
"""
import json
import socket
import struct
import sys
from concurrent.futures import ThreadPoolExecutor


def listening():
    ports = set()
    for path in ("/proc/net/tcp", "/proc/net/tcp6"):
        try:
            rows = open(path).read().splitlines()[1:]
        except OSError:
            continue
        for row in rows:
            _, local, _, state = row.split()[:4]
            address, port = local.split(":")
            # The last word of a v4, v6 or v4-mapped address decides whether it is loopback.
            last = struct.pack("<I", int(address[-8:], 16))
            v4 = len(address) == 8 or address.upper().startswith("0" * 16 + "FFFF0000")
            loopback = last[0] == 127 if v4 else last == b"\0\0\0\1"
            if state == "0A" and not loopback:
                ports.add(int(port, 16))
    return sorted(ports)


def can_connect(target):
    try:
        socket.create_connection(tuple(target), timeout=2).close()
        return True
    except OSError:
        return False


def gateway():
    for row in open("/proc/net/route").read().splitlines()[1:]:
        fields = row.split()
        if fields[1] == "00000000":
            return socket.inet_ntoa(struct.pack("<I", int(fields[2], 16)))
    return None


def resolves(name):
    try:
        socket.getaddrinfo(name, 80)
        return True
    except OSError:
        return False


job = json.load(sys.stdin)
socket.setdefaulttimeout(3)
with ThreadPoolExecutor(16) as pool:
    connected = list(pool.map(can_connect, job.get("connect", [])))
print(json.dumps({
    "listening": listening(),
    "connected": [t for t, ok in zip(job.get("connect", []), connected) if ok],
    "resolved": [n for n in job.get("resolve", []) if resolves(n)],
    "gateway": gateway(),
}))
