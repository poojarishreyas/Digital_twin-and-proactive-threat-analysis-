"""The tools the agent may call. Read, test, and record — nothing else.

Every tool operates on one twin, named at construction. The read tools hide
secret values, so the only way the agent can obtain a secret is to exploit a
real leak (which the checker then confirms). The test tools run only inside the
twin, through the same locked-down door (`builder.execute`) the twin already uses.
"""
from __future__ import annotations

import json
import shlex

from twin import builder, docker, graph
from twin.sanitize import is_secret_name

HIDDEN = "<hidden>"
MAX_OUTPUT = 20000


class TwinError(RuntimeError):
    """A tool could not run against the twin (e.g. it is not up)."""


def _redact(environment: dict[str, str]) -> dict[str, str]:
    return {k: (HIDDEN if is_secret_name(k) else v) for k, v in environment.items()}


class Harness:
    def __init__(self, twin_name: str):
        self.twin_name = twin_name
        self.notes: list[str] = []

    # -- internals -----------------------------------------------------------

    def _manifest(self) -> builder.Manifest:
        try:
            return builder.load_manifest(self.twin_name)
        except ValueError as error:
            raise TwinError(str(error)) from None

    def _running(self, manifest: builder.Manifest) -> dict:
        found = docker.containers(manifest.project)
        if not found:
            raise TwinError(f"The twin '{self.twin_name}' is not running. Build it with "
                            "`twin up` before investigating.")
        return found

    def _origins(self, manifest: builder.Manifest) -> list[str]:
        return ["internet", *manifest.services]

    def _check_origin(self, origin: str, manifest: builder.Manifest) -> None:
        if origin not in self._origins(manifest):
            raise TwinError(f"'{origin}' is not a valid origin. Use one of: "
                            + ", ".join(self._origins(manifest)))

    def _resolve_url(self, url: str, manifest: builder.Manifest) -> str:
        """Allow a leading-'/' path by resolving it against the twin's public entry point."""
        if not url.startswith("/"):
            return url
        web = sorted(p.host_port for s in manifest.blueprint.services.values()
                     for p in s.published if p.public and not s.is_datastore)
        ports = web or sorted(p.host_port for s in manifest.blueprint.services.values()
                              for p in s.published if p.public)
        if not ports:
            raise TwinError("this twin publishes no public port, so a relative URL cannot be "
                            "resolved; give a full URL such as http://<service>:<port>/path")
        return f"http://public-host:{ports[0]}{url}"

    # -- read tools ----------------------------------------------------------

    def get_map(self) -> dict:
        m = self._manifest()
        bp = m.blueprint
        services = []
        for name in sorted(bp.services):
            s = bp.services[name]
            services.append({
                "name": name,
                "image": s.image,
                "networks": s.networks,
                "container_ports": s.ports,
                "public_ports": [p.host_port for p in s.published if p.public],
                "is_datastore": s.is_datastore,
                "critical": s.critical,
            })
        return {
            "twin": self.twin_name,
            "services": services,
            "networks": bp.networks,
            "critical_assets": graph.critical_assets(bp),
            "external_services": [e.host for e in bp.externals],
            "note": "Secret values are hidden. Public ports are reachable from the 'internet' "
                    "origin at host 'public-host'.",
        }

    def get_attack_paths(self) -> dict:
        bp = self._manifest().blueprint
        paths = graph.attack_paths(bp)
        return {
            "critical_assets": graph.critical_assets(bp),
            "paths": [" -> ".join(p) for p in paths] or ["no path from the internet to a critical asset"],
        }

    def get_service(self, service: str) -> dict:
        bp = self._manifest().blueprint
        if service not in bp.services:
            raise TwinError(f"No service '{service}'. Services: " + ", ".join(sorted(bp.services)))
        s = bp.services[service]
        return {
            "name": s.name,
            "image": s.image,
            "networks": s.networks,
            "aliases": s.aliases,
            "container_ports": s.ports,
            "published_ports": [{"host_port": p.host_port, "container_port": p.container_port,
                                 "public": p.public} for p in s.published],
            "settings": _redact(s.environment),
            "depends_on": s.depends_on,
            "hardening": {
                "read_only": bool(s.options.get("read_only")),
                "cap_drop": s.options.get("cap_drop") or [],
                "user": s.user or "image default",
            },
            "risky_settings": s.risky_settings,
            "is_datastore": s.is_datastore,
            "critical": s.critical,
        }

    def find_known_vulns(self, service: str) -> dict:
        from . import vulndb
        m = self._manifest()
        if service not in m.blueprint.services:
            raise TwinError(f"No service '{service}'.")
        running = self._running(m)
        if service not in running:
            raise TwinError(f"'{service}' is not running in the twin.")
        cid = running[service]["Id"]
        freeze = docker.run("exec", cid, "python", "-m", "pip", "freeze", check=False, timeout=30)
        if not freeze.strip():
            return {"service": service, "packages_found": 0, "matches": [],
                    "note": "No Python packages could be listed for this service (it may not be "
                            "a Python image). Package scanning is Python-only in this version."}
        packages = vulndb.freeze_to_packages(freeze)
        matches = vulndb.match(packages)
        return {"service": service, "packages_found": len(packages), "matches": matches,
                "note": "A match is a known CVE in an installed package. It is NOT proof the flaw "
                        "is reachable here — confirm exploitability against the twin before reporting."}

    # -- test tools (inside the twin only) -----------------------------------

    def http_request(self, origin: str, url: str, method: str = "GET",
                     headers: dict | None = None, body: str | None = None) -> dict:
        m = self._manifest()
        self._check_origin(origin, m)
        self._running(m)
        url = self._resolve_url(url, m)
        script = (
            "import json,sys,urllib.request,urllib.error\n"
            f"u={url!r}; method={method.upper()!r}; hdrs={json.dumps(headers or {})}\n"
            f"data={body!r}\n"
            "req=urllib.request.Request(u, data.encode() if data is not None else None, hdrs, method=method)\n"
            "try:\n"
            "  r=urllib.request.urlopen(req, timeout=15)\n"
            "  status=r.status; out=r.read(200000).decode('utf-8','replace'); hd=dict(r.headers)\n"
            "except urllib.error.HTTPError as e:\n"
            "  status=e.code; out=e.read(200000).decode('utf-8','replace'); hd=dict(e.headers)\n"
            "except Exception as e:\n"
            "  print(json.dumps({'error':str(e)})); sys.exit(0)\n"
            "print(json.dumps({'status':status,'headers':hd,'body':out[:20000]}))\n"
        )
        try:
            raw = builder.execute(self.twin_name, ["python", "-c", script], origin, timeout=40)
        except docker.DockerError as error:
            raise TwinError(str(error)) from None
        return json.loads(raw.strip().splitlines()[-1]) if raw.strip() else {"error": "no output"}

    def check_port(self, origin: str, host: str, port: int) -> dict:
        m = self._manifest()
        self._check_origin(origin, m)
        self._running(m)
        script = ("import socket,sys\n"
                  f"try:\n socket.create_connection(({host!r},{int(port)}),3).close(); print('open')\n"
                  "except OSError as e: print('closed:'+str(e))\n")
        try:
            out = builder.execute(self.twin_name, ["python", "-c", script], origin, timeout=20).strip()
        except docker.DockerError as error:
            raise TwinError(str(error)) from None
        return {"origin": origin, "host": host, "port": int(port),
                "reachable": out.startswith("open"), "detail": out}

    def run_script(self, origin: str, script: str) -> dict:
        m = self._manifest()
        self._check_origin(origin, m)
        self._running(m)
        if len(script) > 20000:
            raise TwinError("Script too long (limit 20000 characters).")
        try:
            out = builder.execute(self.twin_name, ["python", "-c", script], origin, timeout=60)
        except docker.DockerError as error:
            raise TwinError(str(error)) from None
        return {"origin": origin, "output": out[:MAX_OUTPUT],
                "truncated": len(out) > MAX_OUTPUT}

    def discover_endpoints(self, origin: str = "internet", base_url: str = "/",
                           max_pages: int = 30) -> dict:
        """Discover HTTP routes, OpenAPI docs, and form/API paths strictly inside the twin."""
        m = self._manifest()
        self._check_origin(origin, m)
        self._running(m)
        base_url = self._resolve_url(base_url, m)
        limit = max(1, min(int(max_pages), 50))
        script = (
            "import json, re, urllib.request, urllib.error, urllib.parse\n"
            f"base={base_url!r}.rstrip('/')\n"
            f"limit={limit}\n"
            "parsed_base=urllib.parse.urlparse(base)\n"
            "root=f'{parsed_base.scheme}://{parsed_base.netloc}'\n"
            "seeds=['/','/openapi.json','/swagger.json','/docs','/robots.txt','/sitemap.xml',"
            "'/health','/healthz','/status','/version','/metrics','/api','/api/health',"
            "'/config','/debug','/api/docs']\n"
            "queue=list(dict.fromkeys([base_path for base_path in [parsed_base.path or '/']+seeds]))\n"
            "seen=set(); found=[]; openapi_paths=[]; signals=[]\n"
            "link_re=re.compile(r'(?:href|action|src)=[\"\\']([^\"\\'#]+)[\"\\']', re.I)\n"
            "api_re=re.compile(r'[\"\\'](/api/[A-Za-z0-9_./{}:-]+)[\"\\']')\n"
            "def fetch(url):\n"
            "  req=urllib.request.Request(url, method='GET')\n"
            "  try:\n"
            "    r=urllib.request.urlopen(req, timeout=8)\n"
            "    return r.status, dict(r.headers), r.read(100000).decode('utf-8','replace')\n"
            "  except urllib.error.HTTPError as e:\n"
            "    return e.code, dict(e.headers), e.read(50000).decode('utf-8','replace')\n"
            "  except Exception:\n"
            "    return None, {}, ''\n"
            "while queue and len(seen)<limit:\n"
            "  path=queue.pop(0)\n"
            "  if not path.startswith('/'):\n"
            "    continue\n"
            "  url=urllib.parse.urljoin(root+'/', path.lstrip('/'))\n"
            "  pu=urllib.parse.urlparse(url)\n"
            "  if pu.netloc!=parsed_base.netloc:\n"
            "    continue\n"
            "  norm=pu.path or '/'\n"
            "  if norm in seen:\n"
            "    continue\n"
            "  seen.add(norm)\n"
            "  status, hdrs, body=fetch(url)\n"
            "  if status is None or status==404:\n"
            "    continue\n"
            "  ctype=(hdrs.get('Content-Type') or hdrs.get('content-type') or '').split(';')[0].strip()\n"
            "  methods=[]\n"
            "  if norm.endswith(('/openapi.json','/swagger.json')) and status==200:\n"
            "    try:\n"
            "      spec=json.loads(body)\n"
            "      for opath, meta in (spec.get('paths') or {}).items():\n"
            "        op_methods=[k.upper() for k in meta.keys() if k.lower() in ('get','post','put','patch','delete','options')]\n"
            "        openapi_paths.append({'path':opath,'methods':op_methods})\n"
            "        if opath not in seen and '{' not in opath and len(queue)<limit*2:\n"
            "          queue.append(opath)\n"
            "    except Exception:\n"
            "      pass\n"
            "  if 'html' in ctype.lower():\n"
            "    for m in link_re.findall(body):\n"
            "      u=urllib.parse.urljoin(url, m)\n"
            "      if urllib.parse.urlparse(u).netloc==parsed_base.netloc:\n"
            "        p=urllib.parse.urlparse(u).path\n"
            "        if p and p not in seen and len(queue)<limit*2: queue.append(p)\n"
            "  for m in api_re.findall(body):\n"
            "    if '{' not in m and m not in seen and len(queue)<limit*2: queue.append(m)\n"
            "  if any(w in norm.lower() for w in ('debug','config','env','metrics','admin','swagger','openapi')) and status<400:\n"
            "    signals.append({'path':norm,'status':status,'reason':'diagnostic or API metadata endpoint accessible'})\n"
            "  if status==200 and 'json' in ctype.lower():\n"
            "    try:\n"
            "      obj=json.loads(body)\n"
            "      if isinstance(obj, dict):\n"
            "        hint=','.join(sorted(obj.keys())[:10])\n"
            "      elif isinstance(obj, list):\n"
            "        hint=f'list({len(obj)})'\n"
            "      else:\n"
            "        hint=type(obj).__name__\n"
            "    except Exception:\n"
            "      hint='json'\n"
            "  else:\n"
            "    hint=ctype or 'unknown'\n"
            "  found.append({'path':norm,'status':status,'content_type':ctype,'hint':hint})\n"
            "print(json.dumps({'origin':"
            f"{origin!r}"
            ",'base_url':root,'checked':len(seen),'discovered':found,'openapi_paths':openapi_paths[:100],'signals':signals}))\n"
        )
        try:
            raw = builder.execute(self.twin_name, ["python", "-c", script], origin, timeout=60)
        except docker.DockerError as error:
            raise TwinError(str(error)) from None
        return json.loads(raw.strip().splitlines()[-1]) if raw.strip() else {
            "origin": origin, "base_url": base_url, "checked": 0, "discovered": [],
            "openapi_paths": [], "signals": [],
        }

    # -- record tools --------------------------------------------------------

    def note(self, text: str) -> dict:
        self.notes.append(text)
        path = builder.folder(self.twin_name) / "harness-notes.log"
        try:
            with path.open("a", encoding="utf-8") as handle:
                handle.write(text.rstrip() + "\n")
        except OSError:
            pass
        return {"saved": True, "notes_so_far": len(self.notes)}

    def submit_finding(self, title: str, kind: str, severity: str, args: dict) -> dict:
        from . import checker
        m = self._manifest()
        try:
            result = checker.verify(m, kind, args)
        except checker.CheckerError as error:
            return {"title": title, "kind": kind, "severity": severity,
                    "confirmed": False, "reason": f"could not verify: {error}"}
        return {"title": title, "kind": kind, "severity": severity, **result}
