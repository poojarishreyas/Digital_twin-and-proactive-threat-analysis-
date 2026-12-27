"""Network graph, attack paths and slice selection."""
from __future__ import annotations

from dataclasses import dataclass

import networkx as nx

from .blueprint import Blueprint, Service
from .sanitize import FLAGS, is_secret_name

INTERNET = "internet"


def build(blueprint: Blueprint) -> nx.DiGraph:
    """Edge A -> B means A can open a connection to B.

    Containers on a shared Docker network can reach each other on every port.
    The internet can reach only ports that are published publicly.
    """
    graph = nx.DiGraph()
    graph.add_node(INTERNET)
    for s in blueprint.services.values():
        graph.add_node(s.name, datastore=s.is_datastore, critical=s.critical)
        public = sorted(p.host_port for p in s.published if p.public)
        if public:
            graph.add_edge(INTERNET, s.name, ports=public)
    for a in blueprint.services.values():
        for b in blueprint.services.values():
            if a.name != b.name and set(a.networks) & set(b.networks):
                graph.add_edge(a.name, b.name, ports=b.ports)
    return graph


def critical_assets(blueprint: Blueprint) -> list[str]:
    """Services labelled twin.critical=true, or the datastores if none are labelled."""
    marked = [s.name for s in blueprint.services.values() if s.critical]
    return marked or [s.name for s in blueprint.services.values() if s.is_datastore]


def attack_paths(blueprint: Blueprint) -> list[list[str]]:
    """Shortest routes to each critical asset from every public service, shortest first."""
    graph, paths = build(blueprint), []
    for asset in critical_assets(blueprint):
        for entry in graph.successors(INTERNET):
            if nx.has_path(graph, entry, asset):
                paths += [[INTERNET, *p] for p in nx.all_shortest_paths(graph, entry, asset)]
    return sorted(paths, key=lambda p: (len(p), p))


def trusted_by(blueprint: Blueprint, focus: str) -> list[str]:
    """Services that share a secret with `focus`, such as the one that issues its login tokens.

    A database password is not counted: sharing it means using the same database, which
    is true of most services and says little about trust between them.
    """
    def held(service: Service) -> set[str]:
        return {v for k, v in service.environment.items()
                if is_secret_name(k) and v.lower() not in FLAGS}

    stores = [s for s in blueprint.services.values() if s.is_datastore]
    shared = held(blueprint.services[focus]) - {v for s in stores for v in held(s)}
    return sorted(s.name for s in blueprint.services.values()
                  if s.name != focus and not s.is_datastore and held(s) & shared)


@dataclass
class Slice:
    services: list[str]      # run for real
    stubs: list[str]         # neighbours replaced by a fake
    reasons: dict[str, str]  # why each real service was kept


def select(blueprint: Blueprint, focus: str, slack: int = 0, trust: bool = True) -> Slice:
    """Smallest part of the system worth cloning to test `focus`.

    Keeps, in order:
      1. services on a shortest route internet -> focus or focus -> critical asset,
      2. services that share a secret with focus, and the route to them (`trust`),
      3. datastores and setup jobs those need, because they cannot be faked usefully.
    `slack` also admits routes up to that many hops longer: a bigger, costlier twin
    that misses less.
    """
    if focus not in blueprint.services:
        raise ValueError(f"No service called '{focus}'. Choose from: "
                         + ", ".join(sorted(blueprint.services)))
    graph = build(blueprint)
    backwards = graph.reverse(copy=False)
    reasons = {focus: "the service being tested"}

    def keep_route(start: str, end: str) -> None:
        ahead = nx.single_source_shortest_path_length(graph, start)
        behind = nx.single_source_shortest_path_length(backwards, end)
        for node in ahead:
            if end in ahead and node in behind and ahead[node] + behind[node] <= ahead[end] + slack:
                reasons.setdefault(node, f"on a route {start} -> {end}")

    keep_route(INTERNET, focus)
    for asset in critical_assets(blueprint):
        if asset != focus:
            keep_route(focus, asset)
    for name in trusted_by(blueprint, focus) if trust else []:
        reasons.setdefault(name, f"shares a secret with {focus}")
        keep_route(INTERNET, name)
    reasons.pop(INTERNET, None)

    pending = list(reasons)
    while pending:
        name = pending.pop()
        for dep in blueprint.services[name].depends_on:
            found = blueprint.services.get(dep)
            if found and dep not in reasons and (found.is_datastore or found.one_shot):
                reasons[dep] = f"needed by {name}"
                pending.append(dep)
    neighbours = {n for k in reasons for n in graph.successors(k)
                  if not blueprint.services[n].one_shot} - reasons.keys()
    return Slice(sorted(reasons), sorted(neighbours), reasons)
