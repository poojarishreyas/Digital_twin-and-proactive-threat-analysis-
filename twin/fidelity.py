"""Measures how closely a running twin matches the original, and that it is closed."""
from __future__ import annotations

import json
from concurrent.futures import ThreadPoolExecutor
from dataclasses import dataclass

from . import docker
from .blueprint import Service
from .builder import INTERNET_NET, Manifest, expected_state, load_manifest, run_toolkit, state
from .graph import build


@dataclass
class Check:
    group: str
    subject: str
    what: str
    expected: str
    actual: str

    @property
    def ok(self) -> bool:
        return self.expected == self.actual


@dataclass
class Report:
    checks: list[Check]
    containment: list[Check]
    coverage: float  # share of the original's services running for real

    @property
    def groups(self) -> dict[str, tuple[int, int]]:
        """Group -> (passed, total)."""
        return {g: (sum(c.ok for c in self.checks if c.group == g),
                    sum(c.group == g for c in self.checks))
                for g in dict.fromkeys(c.group for c in self.checks)}

    @property
    def score(self) -> float:
        """Average of the groups, so the many connection checks cannot drown out the rest."""
        shares = [passed / total for passed, total in self.groups.values()]
        return 100 * sum(shares) / len(shares) if shares else 0

    @property
    def closed(self) -> bool:
        return bool(self.containment) and all(c.ok for c in self.containment)


def probe(network: str, connect: list, resolve: list | None = None) -> dict:
    job = json.dumps({"connect": connect, "resolve": resolve or []})
    return json.loads(run_toolkit(network, ["python", "probe.py"], job))


def verify(name: str, live: bool = False) -> Report:
    """Compares the twin with its blueprint, or with the running original if `live`."""
    manifest = load_manifest(name)
    blueprint = manifest.blueprint
    twin = docker.containers(manifest.project)
    original = docker.containers(blueprint.name) if live else {}
    if live and not original:
        raise ValueError(f"The original '{blueprint.name}' is not running, so there is nothing "
                         "live to compare with.")
    pairs = [(n, p) for n in manifest.services if not blueprint.services[n].one_shot
             for p in blueprint.services[n].ports]
    with ThreadPoolExecutor(8) as pool:
        inside = pool.map(lambda n: _service(manifest, n, twin.get(n), original.get(n), live, pairs),
                          manifest.services)
        contained = pool.map(_containment, *zip(*sorted(
            (n, c) for n, c in twin.items() if c["State"]["Running"]))) if twin else []
        checks = [c for part in inside for c in part] + _from_internet(manifest, pairs)
        containment = [c for part in contained for c in part]
    coverage = 100 * len(manifest.services) / max(1, len(blueprint.services))
    return Report(checks, containment, coverage)


def _service(manifest: Manifest, name: str, container: dict | None, real: dict | None,
             live: bool, pairs: list) -> list[Check]:
    blueprint, checks = manifest.blueprint, []
    spec = blueprint.services[name]

    def check(group: str, what: str, expected: str, actual: str) -> None:
        checks.append(Check(group, name, what, expected, actual))

    if live and not real:
        return [Check("state", name, "exists in original", "yes", "no")]
    check("state", "state", state(real) if real else expected_state(spec), state(container))
    if not container:
        return checks
    image = real["Image"] if real else spec.image_id
    check("image", "image", image[:19], container["Image"][:19])
    check("settings", "networks",
          _networks(real, blueprint.name) if real else ", ".join(spec.networks),
          _networks(container, manifest.project))
    keys = _env_keys(real) if real else set(spec.environment)
    check("settings", "settings missing", "none",
          ", ".join(sorted(keys - _env_keys(container))) or "none")
    wanted = _hardening(real) if real else _declared_hardening(spec)
    for what, actual in _hardening(container).items():
        check("hardening", what, wanted[what], actual)
    if not container["State"]["Running"] or spec.one_shot:
        return checks

    targets = [[d, p] for d, p in pairs if d != name]
    seen = probe(f"container:{container['Id']}", targets)
    if real and real["State"]["Running"]:
        truth = probe(f"container:{real['Id']}", targets)
        ports, reach = truth["listening"], {tuple(t) for t in truth["connected"]}
    else:
        # Only declared ports are known here, so extra ones are not held against the twin.
        ports = spec.ports
        seen["listening"] = [p for p in seen["listening"] if p in ports]
        graph = build(blueprint)
        reach = {(d, p) for d, p in targets if graph.has_edge(name, d)}
    check("connections", "open ports", str(ports), str(seen["listening"]))
    got = {tuple(t) for t in seen["connected"]}
    for target in map(tuple, targets):
        check("connections", f"can reach {target[0]}:{target[1]}",
              "yes" if target in reach else "no", "yes" if target in got else "no")
    return checks


def _from_internet(manifest: Manifest, pairs: list) -> list[Check]:
    published = {p.host_port for n in manifest.services
                 for p in manifest.blueprint.services[n].published if p.public}
    if not published:
        return []
    tests = [["public-host", p] for p in sorted(published | {p for _, p in pairs})]
    got = {p for _, p in probe(f"{manifest.project}_{INTERNET_NET}", tests)["connected"]}
    return [Check("connections", "internet", f"can reach port {port}",
                  "yes" if port in published else "no", "yes" if port in got else "no")
            for _, port in tests]


def _containment(name: str, container: dict) -> list[Check]:
    """A container must fail to reach the outside world and this computer."""
    seen = probe(f"container:{container['Id']}", [["1.1.1.1", 443], ["8.8.8.8", 53]],
                 ["example.com"])
    ports = container["HostConfig"].get("PortBindings") or {}
    return [Check("closed", name, what, "none", found or "none") for what, found in (
        ("internet access", ", ".join(h for h, _ in seen["connected"])),
        ("outside DNS", ", ".join(seen["resolved"])),
        ("route out", seen["gateway"]),
        ("ports on this computer", ", ".join(ports)))]


def _hardening(container: dict) -> dict[str, str]:
    host = container["HostConfig"]
    return {
        "read-only files": "yes" if host.get("ReadonlyRootfs") else "no",
        "dropped capabilities": _capabilities(host.get("CapDrop")),
        "no new privileges": "yes" if any(
            o.startswith("no-new-privileges") for o in host.get("SecurityOpt") or []) else "no",
        "user": container["Config"].get("User") or "image default",
    }


def _declared_hardening(spec: Service) -> dict[str, str]:
    image_user = ((docker.image_info(spec.image) or {}).get("Config") or {}).get("User")
    return {
        "read-only files": "yes" if spec.options.get("read_only") else "no",
        "dropped capabilities": _capabilities(spec.options.get("cap_drop")),
        "no new privileges": "yes" if spec.options.get("security_opt") else "no",
        "user": spec.user or image_user or "image default",
    }


def _capabilities(names: list[str] | None) -> str:
    return ", ".join(sorted(n.upper().removeprefix("CAP_") for n in names or [])) or "none"


def _networks(container: dict, project: str) -> str:
    return ", ".join(sorted(n.removeprefix(f"{project}_")
                            for n in container["NetworkSettings"]["Networks"]))


def _env_keys(container: dict) -> set[str]:
    return {e.split("=", 1)[0] for e in container["Config"]["Env"] or []}
