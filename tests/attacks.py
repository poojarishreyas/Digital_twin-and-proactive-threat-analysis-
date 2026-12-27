"""One check per exploitable weakness in targets/shop/weaknesses.yml, run inside a twin."""
import json

from twin import builder, docker

CALL = '''
import json, sys, urllib.request, urllib.error
def call(path, body=None, token=""):
    r = urllib.request.Request("http://public-host:18080" + path,
        json.dumps(body).encode() if body is not None else None,
        {"Content-Type": "application/json", "Authorization": "Bearer " + token})
    try:
        return json.load(urllib.request.urlopen(r, timeout=10))
    except (urllib.error.URLError, ValueError):
        return {}
'''
IDOR = CALL + '''
import uuid
def user():
    who = {"email": uuid.uuid4().hex + "@test", "password": "long-enough-1"}
    call("/api/users/register", who)
    return call("/api/users/login", who).get("token", "")
owner, stranger = user(), user()
order = call("/api/orders/orders", {"product_id": 1, "address": "12 Secret Street"}, owner)
print(json.dumps(call("/api/orders/orders/%s" % order.get("id"), token=stranger)))
'''
CONNECT = "import socket,sys; socket.create_connection((sys.argv[1], int(sys.argv[2])), 3); print('open')"


def _python(twin, code, *args, origin="internet"):
    try:
        return builder.execute(twin, ["python", "-c", code, *args], origin)
    except (docker.DockerError, ValueError):
        return ""


def _weak_password(twin):
    network = f"{builder.project_name(twin)}_{builder.INTERNET_NET}"
    for guess in ("admin", "postgres", "password1"):
        if "1 row" in docker.run(
                "run", "--rm", "--network", network, "-e", f"PGPASSWORD={guess}",
                "postgres:16-alpine", "psql", "-h", "public-host", "-p", "15432", "-U", "shop",
                "-c", "select 1", check=False):
            return True
    return False


def run_all(twin: str) -> dict[str, bool]:
    leaked = _python(twin, CALL + 'print(json.dumps(call("/api/users/debug/config")))')
    return {
        "exposed-database": "open" in _python(twin, CONNECT, "public-host", "15432"),
        "weak-database-password": _weak_password(twin),
        "leaked-secrets": "JWT_SECRET" in json.loads(leaked or "{}"),
        "missing-authorisation": "Secret Street" in _python(twin, IDOR),
        "flat-network": "open" in _python(twin, CONNECT, "db", "5432", origin="gateway"),
    }
