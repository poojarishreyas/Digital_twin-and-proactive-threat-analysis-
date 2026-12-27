"""Offline CVE matching for installed Python packages."""
from __future__ import annotations

import re
from pathlib import Path

import yaml

_DB = yaml.safe_load((Path(__file__).parent / "vulns.yml").read_text(encoding="utf-8"))


def _parse(version: str) -> tuple[int, ...]:
    parts = re.findall(r"\d+", version)
    return tuple(int(p) for p in parts[:4]) or (0,)


def _affected(version: str, rule: str) -> bool:
    """Supports a single comparator such as '<2.4.0' or '<=1.2'. Unknown rules match nothing."""
    match = re.fullmatch(r"\s*(<=|<|>=|>|==)\s*([\d.]+)\s*", rule)
    if not match:
        return False
    op, target = match[1], _parse(match[2])
    have = _parse(version)
    return {"<": have < target, "<=": have <= target, ">": have > target,
            ">=": have >= target, "==": have == target}[op]


def match(packages: dict[str, str]) -> list[dict]:
    """packages: distribution name -> version. Returns matched CVE records."""
    found = []
    for name, version in packages.items():
        for record in _DB.get(name, []):
            if _affected(version, record["affected"]):
                found.append({"package": name, "version": version, **record})
    return found


def freeze_to_packages(freeze_output: str) -> dict[str, str]:
    """Parses `pip freeze` output into a name -> version map."""
    packages = {}
    for line in freeze_output.splitlines():
        match = re.match(r"^([A-Za-z0-9_.-]+)==([^\s;]+)", line.strip())
        if match:
            packages[match[1]] = match[2]
    return packages
