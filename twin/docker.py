"""Thin wrapper over the docker command line. All Docker access goes through here."""
from __future__ import annotations

import json
import subprocess


class DockerError(RuntimeError):
    pass


def run(*args: str, timeout: int = 300, check: bool = True, input: str | None = None) -> str:
    try:
        result = subprocess.run(["docker", *args], capture_output=True, text=True, input=input,
                                encoding="utf-8", errors="replace", timeout=timeout)
    except FileNotFoundError:
        raise DockerError("Docker was not found. Install Docker Desktop and start it.") from None
    except subprocess.TimeoutExpired:
        raise DockerError(f"Timed out after {timeout}s: docker {' '.join(args[:4])}") from None
    if check and result.returncode:
        raise DockerError(result.stderr.strip() or f"docker {' '.join(args[:4])} failed")
    return result.stdout


def image_info(image: str) -> dict | None:
    out = run("image", "inspect", image, check=False).strip()
    data = json.loads(out) if out else []
    return data[0] if data else None


def engine_major() -> int:
    return int(run("version", "--format", "{{.Server.Version}}").strip().split(".")[0])


def containers(project: str) -> dict[str, dict]:
    """Compose service name -> container details, for one project."""
    ids = run("ps", "-aq", "--filter", f"label=com.docker.compose.project={project}").split()
    if not ids:
        return {}
    return {c["Config"]["Labels"]["com.docker.compose.service"]: c
            for c in json.loads(run("inspect", *ids))}


def logs(container_id: str, lines: int) -> str:
    result = subprocess.run(["docker", "logs", "--tail", str(lines), container_id],
                            capture_output=True, text=True, encoding="utf-8", errors="replace")
    return (result.stdout + result.stderr).strip()
