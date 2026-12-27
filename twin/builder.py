"""Turns a blueprint into a closed Docker Compose project and runs it."""
from __future__ import annotations

import re
import shutil
import time
from pathlib import Path

import yaml
from pydantic import BaseModel, Field

from . import docker
from .adapters import compose
from .blueprint import Blueprint, Mount, Service
from .graph import select
from .sanitize import Sanitizer, mounted_files

STATE = Path(".twin")
TOOLKIT = "twin-toolkit:1"
INTERNET_NET = "twin-internet"
EDGE = "twin-edge"
LABEL = "twin.managed"
LIMITS = {"mem_limit": "512m", "pids_limit": 256, "cpus": 1.0}


class Manifest(BaseModel):
    """Everything known about one twin. Safe to share: it holds no real secrets."""
    name: str
    blueprint: Blueprint
    focus: str | None = None
    slack: int = 0
    trust: bool = True
    services: list[str]
    stubs: list[str] = Field(default_factory=list)
    reasons: dict[str, str] = Field(default_factory=dict)  # why a slice kept each service
    not_copied: list[str] = Field(default_factory=list)
    problems: list[str] = Field(default_factory=list)  # services that did not come up
    ready: bool = False
    build_seconds: float = 0

    @property
    def project(self) -> str:
        return project_name(self.name)


def project_name(name: str) -> str:
    """The fixed prefix means this tool can never act on the original deployment."""
    if not re.fullmatch(r"[a-z0-9][a-z0-9-]{0,40}", name):
        raise ValueError("Twin names use lowercase letters, digits and hyphens")
    return f"twin-{name}"


def folder(name: str) -> Path:
    project_name(name)
    return STATE / name


def load_manifest(name: str) -> Manifest:
    path = folder(name) / "manifest.json"
    if not path.exists():
        raise ValueError(f"No twin called '{name}'. Run `twin list` to see them.")
    return Manifest.model_validate_json(path.read_text(encoding="utf-8"))


def ensure_toolkit(force: bool = False) -> None:
    if not force:
        try:
            docker.run("image", "inspect", TOOLKIT, timeout=15)
            return
        except docker.DockerError:
            pass
    docker.run("build", "-q", "-t", TOOLKIT, str(Path(__file__).parent / "toolkit"), timeout=600)


def helper(*command: str, environment: dict[str, str]) -> dict:
    """A locked-down container running one of our own scripts."""
    return {"image": TOOLKIT, "command": ["python", *command], "environment": environment,
            "read_only": True, "cap_drop": ["ALL"], "labels": {LABEL: "helper"},
            "mem_limit": "64m", "pids_limit": 128, "restart": "no"}


def render(original: Blueprint, name: str, focus: str | None = None, slack: int = 0,
           trust: bool = True, isolate_host: bool = True) -> tuple[dict, Manifest]:
    """Builds the twin's Compose definition. Writes only copied files, starts nothing."""
    sanitizer = Sanitizer(name)
    clean = sanitizer.blueprint(original)
    if focus:
        chosen = select(clean, focus, slack, trust)
        kept, stubs, reasons = chosen.services, chosen.stubs, chosen.reasons
    else:
        kept, stubs, reasons = sorted(clean.services), [], {}
    manifest = Manifest(name=name, blueprint=clean, focus=focus, slack=slack, trust=trust,
                        services=kept, stubs=stubs, reasons=reasons)

    services, volumes = {}, {}
    for service_name in kept:
        services[service_name] = _real_service(
            clean.services[service_name], manifest, sanitizer, volumes)

    for stub in stubs:
        s = clean.services[stub]
        if not s.ports:
            manifest.not_copied.append(f"{stub}: stubbed without ports, because none are declared")
            continue
        services[stub] = helper("stub.py", environment={
            "STUB_NAME": stub, "STUB_PORTS": ",".join(map(str, s.ports))})
        services[stub]["networks"] = {n: {"aliases": s.aliases} for n in s.networks}

    by_host: dict[str, list] = {}
    for dep in clean.externals:
        if set(dep.used_by) & set(kept):
            by_host.setdefault(dep.host, []).append(dep)
    for host, deps in by_host.items():
        users = {u for d in deps for u in d.used_by if u in kept}
        networks = sorted({n for u in users for n in clean.services[u].networks})
        stub = helper("stub.py", environment={
            "STUB_NAME": host, "STUB_PORTS": ",".join(sorted({str(d.port) for d in deps}))})
        stub["networks"] = {n: {"aliases": [host]} for n in networks}
        services[f"external-{re.sub(r'[^a-z0-9]+', '-', host.lower())}"] = stub
        note = " It speaks plain HTTP, so HTTPS calls to it will fail." if any(
            d.tls for d in deps) else ""
        manifest.not_copied.append(f"{host}: outside service, replaced by a stub.{note}")

    routes, edge_networks = [], set()
    for service_name in kept:
        s = clean.services[service_name]
        for port in s.published:
            if port.public and s.networks:
                routes.append(f"{port.host_port}={service_name}:{port.container_port}")
                edge_networks.add(s.networks[0])
    if routes:
        edge = helper("edge.py", environment={"EDGE_ROUTES": ",".join(routes)})
        edge["networks"] = {INTERNET_NET: {"aliases": ["public-host"]},
                            **{n: {} for n in sorted(edge_networks)}}
        services[EDGE] = edge

    # internal: no route out. isolated gateway: no route to the laptop itself either.
    network = {"internal": True, "labels": {LABEL: "true"}}
    if isolate_host:
        network["driver_opts"] = {"com.docker.network.bridge.gateway_mode_ipv4": "isolated"}
    else:
        manifest.not_copied.append("Docker is older than version 28, so twin containers may be "
                                   "able to reach services on this computer. Update Docker.")
    used = {n for s in services.values() for n in s["networks"]} | {INTERNET_NET}
    definition = {"name": manifest.project, "services": services,
                  "networks": {n: dict(network) for n in sorted(used)}}
    if volumes:
        definition["volumes"] = volumes
    manifest.not_copied += sorted(set(sanitizer.notes))
    return definition, manifest


def _real_service(s: Service, manifest: Manifest, sanitizer: Sanitizer, volumes: dict) -> dict:
    # Apps that rely on being restarted until their database is ready still get that, with a limit.
    out: dict = {**s.options, "image": s.image, "pull_policy": "missing",
                 "restart": "on-failure:10" if s.restarts and not s.one_shot else "no",
                 "networks": {n: {"aliases": s.aliases} for n in s.networks},
                 "labels": {LABEL: "true"}, **LIMITS}
    if not s.networks:
        out["networks"] = {f"alone-{s.name}": {}}
    for key in ("command", "entrypoint", "environment", "healthcheck", "user", "working_dir"):
        if getattr(s, key):
            out[key] = getattr(s, key)
    depends = {d: {"condition": c if d in manifest.services else "service_started"}
               for d, c in s.depends_on.items() if d in manifest.services + manifest.stubs}
    if depends:
        out["depends_on"] = depends
    manifest.not_copied += [f"{s.name}: {r} (dangerous to run, so treat as predicted only)"
                            for r in s.risky_settings]
    manifest.not_copied += [f"{s.name}: {u}" for u in s.unsupported]

    mounts = []
    for index, m in enumerate(s.mounts):
        if m.kind == "volume":
            volume = m.source or f"{s.name}-{index}"
            volumes[volume] = {}
            mounts.append({"type": "volume", "source": volume, "target": m.target,
                           "read_only": m.read_only})
        elif m.kind == "tmpfs":
            mounts.append({"type": "tmpfs", "target": m.target})
        else:
            copied = _copy_files(m, folder(manifest.name) / "files" / s.name / str(index), sanitizer)
            if copied:
                mounts.append({"type": "bind", "source": str(copied.resolve()),
                               "target": m.target, "read_only": m.read_only})
            elif not m.source.endswith("docker.sock"):
                manifest.not_copied.append(f"{s.name}: files at {m.target} (missing, special or too large)")
    if mounts:
        out["volumes"] = mounts
    return out


def _copy_files(mount: Mount, target: Path, sanitizer: Sanitizer) -> Path | None:
    """Copies mounted files so the twin never touches the originals, cleaning secrets."""
    files, source = mounted_files(mount), Path(mount.source)
    if files is None:
        return None
    target.mkdir(parents=True, exist_ok=True)
    for path in files:
        data = sanitizer.file(path, mount.kind == "secret")
        if data is None:
            continue
        out = target / (path.name if source.is_file() else path.relative_to(source))
        out.parent.mkdir(parents=True, exist_ok=True)
        out.write_bytes(data)
        shutil.copymode(path, out)
    copied = target / source.name if source.is_file() else target
    return copied if copied.exists() else None


def up(source: str, name: str, focus: str | None = None, slack: int = 0,
       trust: bool = True, up_timeout: int = 180) -> Manifest:
    path = folder(name)
    original = compose.load(source)
    if focus:
        select(original, focus, slack)  # reject a bad focus before removing a working twin
    ensure_toolkit()
    if (path / "manifest.json").exists():
        down(name)
    else:
        # Clean up any leftover containers/networks from an interrupted previous run.
        compose_file = path / "compose.yml"
        if compose_file.exists():
            docker.run("compose", "-p", project_name(name), "-f", str(compose_file),
                       "down", "-v", "--remove-orphans", "--timeout", "3", check=False, timeout=60)
    definition, manifest = render(original, name, focus, slack, trust,
                                  isolate_host=docker.engine_major() >= 28)
    path.mkdir(parents=True, exist_ok=True)
    (path / "compose.yml").write_text(yaml.safe_dump(definition, sort_keys=False), encoding="utf-8")
    _save(manifest)  # saved as not ready, so a failed start can be removed or retried
    started = time.monotonic()
    try:
        docker.run("compose", "-f", str(path / "compose.yml"), "up", "-d", timeout=up_timeout)
    except docker.DockerError as error:
        manifest.problems = _problems(manifest)
        _save(manifest)
        raise docker.DockerError("\n".join([str(error), *manifest.problems])) from None
    _settle(manifest)
    manifest.build_seconds = round(time.monotonic() - started, 1)
    manifest.problems = _problems(manifest)
    manifest.ready = not manifest.problems
    _save(manifest)
    return manifest


def state(container: dict | None) -> str:
    """running, starting, unhealthy, finished, failed or missing"""
    if not container:
        return "missing"
    s = container["State"]
    if s["Status"] == "running":
        health = (s.get("Health") or {}).get("Status")
        return health if health in ("starting", "unhealthy") else "running"
    if s["Status"] == "exited":
        return "finished" if s["ExitCode"] == 0 else "failed"
    return "starting" if s["Status"] in ("restarting", "created") else "failed"


def expected_state(service: Service) -> str:
    return "finished" if service.one_shot else "running"


def _settle(manifest: Manifest, timeout: int = 180, steady: int = 3) -> None:
    """Waits until every service is healthy, or stays up for `steady` checks if it has no
    health check. Gives up early once a service has failed for good."""
    deadline, streak = time.monotonic() + timeout, 0
    while time.monotonic() < deadline:
        found = docker.containers(manifest.project)
        states = {n: state(found.get(n)) for n in manifest.services}
        good = all(s == expected_state(manifest.blueprint.services[n]) for n, s in states.items())
        streak = streak + 1 if good else 0
        proven = all(found[n]["State"].get("Health") or manifest.blueprint.services[n].one_shot
                     for n in manifest.services if n in found)
        if good and (proven or streak >= steady):
            return
        if any(s == "failed" and _gave_up(found[n]) for n, s in states.items()):
            return
        time.sleep(1)


def _gave_up(container: dict) -> bool:
    policy = container["HostConfig"]["RestartPolicy"]
    return policy["Name"] == "no" or container["RestartCount"] >= policy["MaximumRetryCount"]


def _problems(manifest: Manifest) -> list[str]:
    """What went wrong, with the last lines of each failing service's log."""
    found, problems = docker.containers(manifest.project), []
    for name in manifest.services:
        actual = state(found.get(name))
        if actual != expected_state(manifest.blueprint.services[name]):
            log = docker.logs(found[name]["Id"], 5) if name in found else ""
            problems.append(f"{name} is {actual}" + (f". Last log lines:\n{log}" if log else ""))
    return problems


def _save(manifest: Manifest) -> None:
    (folder(manifest.name) / "manifest.json").write_text(
        manifest.model_dump_json(indent=2), encoding="utf-8")


def down(name: str) -> None:
    manifest = load_manifest(name)
    docker.run("compose", "-p", manifest.project, "-f", str(folder(name) / "compose.yml"),
               "down", "-v", "--remove-orphans", "--timeout", "3")
    shutil.rmtree(folder(name))


def execute(name: str, command: list[str], origin: str = "internet", stdin: str = "",
            timeout: int = 60) -> str:
    """Runs a command in a throwaway container placed inside the twin.

    `origin` is where the command runs from: "internet", or a service in the twin.
    This is the only door the AI harness will get.
    """
    manifest = load_manifest(name)
    if origin == "internet":
        network = f"{manifest.project}_{INTERNET_NET}"
    elif origin in manifest.services:
        network = "container:" + docker.containers(manifest.project)[origin]["Id"]
    else:
        raise ValueError(f"'{origin}' is not running in this twin")
    return run_toolkit(network, command, stdin, timeout)


def run_toolkit(network: str, command: list[str], stdin: str = "", timeout: int = 60) -> str:
    return docker.run("run", "--rm", "-i", "--network", network, "--read-only", "--cap-drop", "ALL",
                      "--memory", "128m", "--pids-limit", "64", TOOLKIT, *command,
                      input=stdin, timeout=timeout)


def memory_mb(name: str) -> float:
    """Memory in use by every container in the twin."""
    ids = [c["Id"] for c in docker.containers(load_manifest(name).project).values()
           if c["State"]["Running"]]
    if not ids:
        return 0
    out = docker.run("stats", "--no-stream", "--format", "{{.MemUsage}}", *ids)
    units = {"B": 1 / 1_048_576, "KiB": 1 / 1024, "MiB": 1, "GiB": 1024}
    found = re.findall(r"^([\d.]+)(B|KiB|MiB|GiB)", out, re.M)
    return round(sum(float(n) * units[u] for n, u in found), 1)
