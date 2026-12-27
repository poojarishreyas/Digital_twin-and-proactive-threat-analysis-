"""The common blueprint: every adapter produces one, everything else reads one."""
from __future__ import annotations

import re

from pydantic import BaseModel, Field

DATASTORE_IMAGES = ("postgres", "mysql", "mariadb", "mongo", "redis", "valkey", "elasticsearch",
                    "opensearch", "cassandra", "memcached", "rabbitmq", "kafka", "minio")
DATASTORE_PORTS = {5432, 3306, 27017, 6379, 9200, 9042, 11211, 5672, 9092}


class PublishedPort(BaseModel):
    host_port: int
    container_port: int
    public: bool = True  # False when bound to loopback only


class Mount(BaseModel):
    kind: str  # "volume", "bind", "tmpfs" or "secret"
    source: str = ""
    target: str
    read_only: bool = False
    digest: str = ""  # fingerprint of the cleaned files, so edits to them are noticed


class Service(BaseModel):
    name: str
    image: str
    image_id: str = ""
    command: list[str] | None = None
    entrypoint: list[str] | None = None
    environment: dict[str, str] = Field(default_factory=dict)
    networks: list[str] = Field(default_factory=list)
    aliases: list[str] = Field(default_factory=list)
    ports: list[int] = Field(default_factory=list)  # every known container port
    published: list[PublishedPort] = Field(default_factory=list)
    depends_on: dict[str, str] = Field(default_factory=dict)  # name -> condition
    mounts: list[Mount] = Field(default_factory=list)
    healthcheck: dict | None = None
    user: str = ""
    working_dir: str = ""
    critical: bool = False
    one_shot: bool = False  # a setup job that runs once and exits, such as a migration
    restarts: bool = False
    options: dict = Field(default_factory=dict)  # safe Compose settings, copied as they are
    risky_settings: list[str] = Field(default_factory=list)  # found, but not copied
    unsupported: list[str] = Field(default_factory=list)  # found, but not understood

    @property
    def is_datastore(self) -> bool:
        base = self.image.split("@")[0].rsplit("/", 1)[-1].split(":")[0]
        return base.startswith(DATASTORE_IMAGES) or bool(DATASTORE_PORTS & set(self.ports))


class ExternalDependency(BaseModel):
    host: str
    port: int
    tls: bool = False
    used_by: list[str] = Field(default_factory=list)


class Blueprint(BaseModel):
    name: str
    source: str
    services: dict[str, Service] = Field(default_factory=dict)
    networks: list[str] = Field(default_factory=list)
    externals: list[ExternalDependency] = Field(default_factory=list)
    weak_secrets: list[str] = Field(default_factory=list)  # "service.KEY", never the value


_URL = re.compile(r"\b([a-z][a-z0-9+.-]*)://(?:[^\s/@]*@)?([A-Za-z0-9.-]+)(?::(\d+))?")
_DEFAULT_PORT = {"http": 80, "https": 443, "postgres": 5432, "postgresql": 5432,
                 "mysql": 3306, "redis": 6379, "amqp": 5672, "mongodb": 27017}


def find_externals(services: dict[str, Service]) -> list[ExternalDependency]:
    """Hosts named in environment URLs that are not part of this deployment."""
    internal = {n for s in services.values() for n in (s.name, *s.aliases)}
    found: dict[tuple[str, int], ExternalDependency] = {}
    for service in services.values():
        for value in service.environment.values():
            for scheme, host, port in _URL.findall(value):
                is_ip = re.fullmatch(r"[\d.]+", host)
                if host in internal or host == "localhost" or is_ip or "." not in host:
                    continue
                number = int(port) if port else _DEFAULT_PORT.get(scheme)
                if not number:
                    continue
                dep = found.setdefault((host, number), ExternalDependency(
                    host=host, port=number, tls=scheme == "https"))
                if service.name not in dep.used_by:
                    dep.used_by.append(service.name)
    return list(found.values())


def diff(old: Blueprint, new: Blueprint) -> list[str]:
    """Readable list of what changed between two blueprints."""
    changes = [f"service added: {n}" for n in sorted(new.services.keys() - old.services.keys())]
    changes += [f"service removed: {n}" for n in sorted(old.services.keys() - new.services.keys())]
    for name in sorted(old.services.keys() & new.services.keys()):
        before, after = old.services[name].model_dump(), new.services[name].model_dump()
        changes += [f"{name}: {field} changed" for field in before if before[field] != after[field]]
    if sorted(old.networks) != sorted(new.networks):
        changes.append("networks changed")
    return changes
