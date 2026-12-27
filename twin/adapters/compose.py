"""Docker Compose adapter.

`docker compose config` does the parsing, so variables, env files, `extends` and
overrides are resolved exactly as Docker resolves them.
"""
from __future__ import annotations

import json
from pathlib import Path

from .. import docker
from ..blueprint import Blueprint, Mount, PublishedPort, Service, find_externals

LOOPBACK = ("127.", "::1", "localhost")
# Copied to the twin unchanged. Several are hardening: without them the twin would look weaker
# than the original and the harness would report threats that do not exist.
COPIED = ("read_only", "cap_drop", "tmpfs", "init", "hostname", "shm_size", "ulimits", "sysctls",
          "group_add", "stop_signal", "platform")
RISKY = ("privileged", "network_mode", "pid", "ipc", "userns_mode", "cgroup")
HANDLED = {*COPIED, *RISKY, "image", "build", "command", "entrypoint", "environment", "networks",
           "ports", "expose", "depends_on", "volumes", "secrets", "configs", "healthcheck", "user",
           "working_dir", "labels", "container_name", "restart", "cap_add", "devices",
           "security_opt", "deploy", "scale"}
NO_EFFECT = {"logging", "develop", "profiles", "pull_policy", "stop_grace_period", "annotations",
             "attach", "mem_limit", "mem_reservation", "memswap_limit", "cpus", "cpu_shares",
             "pids_limit", "stdin_open", "tty"}


def load(path: str | Path, fetch: bool = True) -> Blueprint:
    path = Path(path).resolve()
    if path.is_dir():
        path = next((path / n for n in ("compose.yaml", "compose.yml", "docker-compose.yaml",
                                        "docker-compose.yml") if (path / n).exists()), path)
    if not path.is_file():
        raise FileNotFoundError(f"No Compose file at {path}")
    raw = json.loads(docker.run("compose", "-f", str(path), "config", "--format", "json"))
    blueprint = parse(raw, str(path))
    if fetch:
        missing = [n for n, s in blueprint.services.items() if not docker.image_info(s.image)]
        for action, names in (
                ("build", [n for n in missing if raw["services"][n].get("build")]),
                ("pull", [n for n in missing if not raw["services"][n].get("build")])):
            if names:
                docker.run("compose", "-f", str(path), action, *names, timeout=1800)
    for service in blueprint.services.values():
        info = docker.image_info(service.image)
        if info:
            service.image_id = info["Id"]
            exposed = (info.get("Config") or {}).get("ExposedPorts") or {}
            tcp = {int(p.split("/")[0]) for p in exposed if p.endswith("/tcp")}
            service.ports = sorted(set(service.ports) | tcp)
    return blueprint


def parse(raw: dict, source: str) -> Blueprint:
    project = raw["name"]
    services = {n: _service(n, s, project, raw) for n, s in raw["services"].items()}
    for service in services.values():
        for name, condition in service.depends_on.items():
            if condition == "service_completed_successfully" and name in services:
                services[name].one_shot = True
    return Blueprint(
        name=project, source=source, services=services,
        networks=sorted({n for s in services.values() for n in s.networks}),
        externals=find_externals(services),
    )


def _service(name: str, raw: dict, project: str, root: dict) -> Service:
    labels = raw.get("labels") or {}
    forced_public = labels.get("twin.exposure") == "public"
    published, ports = [], {int(str(p).split("/")[0]) for p in raw.get("expose") or []}
    for port in raw.get("ports") or []:
        if port.get("protocol", "tcp") != "tcp":
            continue
        ports.add(int(port["target"]))
        if port.get("published"):
            loopback = str(port.get("host_ip", "")).startswith(LOOPBACK)
            published.append(PublishedPort(
                host_port=int(str(port["published"]).split("-")[0]),
                container_port=int(port["target"]), public=forced_public or not loopback))

    networks = raw.get("networks") or {}
    mounts = [Mount(kind=v["type"], source=v.get("source", ""), target=v["target"],
                    read_only=v.get("read_only", False)) for v in raw.get("volumes") or []]
    for secret in raw.get("secrets") or []:
        definition = (root.get("secrets") or {}).get(secret["source"], {})
        target = secret.get("target") or secret["source"]
        mounts.append(Mount(kind="secret", source=definition.get("file", ""), read_only=True,
                            target=target if target.startswith("/") else f"/run/secrets/{target}"))

    unsupported = []
    for config in raw.get("configs") or []:
        definition = (root.get("configs") or {}).get(config["source"], {})
        if definition.get("file"):
            mounts.append(Mount(kind="bind", source=definition["file"], read_only=True,
                                target=config.get("target") or f"/{config['source']}"))
        else:
            unsupported.append(f"config '{config['source']}'")

    risky = [f"{key}={raw[key]}" for key in RISKY if raw.get(key)]
    risky += [f"cap_add={c}" for c in raw.get("cap_add") or []]
    risky += [f"device={d.get('source', d) if isinstance(d, dict) else d}"
              for d in raw.get("devices") or []]
    risky += [f"mounts {m.source}" for m in mounts if m.source.endswith("docker.sock")]

    options = {k: raw[k] for k in COPIED if raw.get(k)}
    for option in raw.get("security_opt") or []:
        if option.replace("=", ":") in ("no-new-privileges", "no-new-privileges:true"):
            options["security_opt"] = ["no-new-privileges:true"]
        else:
            risky.append(f"security_opt={option}")

    unsupported += [k for k in raw if k not in HANDLED | NO_EFFECT
                    and not k.startswith("x-") and raw[k]]
    unsupported += [f"fixed address on network '{n}'" for n, v in networks.items()
                    if (v or {}).get("ipv4_address") or (v or {}).get("ipv6_address")]
    copies = raw.get("scale") or (raw.get("deploy") or {}).get("replicas") or 1
    if copies > 1:
        unsupported.append(f"{copies} copies (the twin runs one)")

    return Service(
        name=name, image=raw.get("image") or f"{project}-{name}",
        command=raw.get("command"), entrypoint=raw.get("entrypoint"),
        environment={k: "" if v is None else str(v)
                     for k, v in (raw.get("environment") or {}).items()},
        networks=sorted(networks),
        aliases=sorted({a for n in networks.values() for a in (n or {}).get("aliases") or []}
                       | ({raw["container_name"]} if raw.get("container_name") else set())),
        ports=sorted(ports), published=published,
        depends_on={k: v.get("condition", "service_started")
                    for k, v in (raw.get("depends_on") or {}).items()},
        mounts=mounts, healthcheck=raw.get("healthcheck"),
        user=str(raw.get("user") or ""), working_dir=raw.get("working_dir") or "",
        critical=str(labels.get("twin.critical", "")).lower() == "true", risky_settings=risky,
        restarts=str(raw.get("restart") or "no").split(":")[0] != "no",
        options=options, unsupported=unsupported,
    )
