---
name: hunt-k8s-and-containers
description: Defensive container, Docker Compose, and Kubernetes hardening review covering risky_settings, privileged mode, Docker socket mounts, root users, capabilities, read-only rootfs, and network segmentation.
metadata:
  upstream: elementalsouls/Claude-BugHunter (hunt-k8s)
  license: CC-BY-4.0
---

# Container & Orchestration Hardening Review

Use this skill when inspecting `hardening`, `risky_settings`, `networks`, and `published_ports` across all services in `get_service`.

## 1. High-Signal Configuration Checks

- **`risky_settings` (highest priority):** `privileged: true`, `/var/run/docker.sock` mount, `network_mode: host`, `pid: host`, or dangerous `cap_add` entries (`SYS_ADMIN`, `NET_ADMIN`, `SYS_PTRACE`). Note: the digital twin reports these and refuses to copy them into the running twin.
- **Root runtime user:** `user: "image default"` (or `0`/`root`). Recommend a dedicated non-root UID/GID.
- **Writable root filesystem:** `read_only: false`. Recommend `read_only: true` with explicit `tmpfs` mounts only where writable scratch space is required.
- **Unrestricted Linux capabilities:** `cap_drop: []`. Recommend `cap_drop: [ALL]` and adding back only strictly needed capabilities.
- **Flat networking:** edge/gateway services attached directly to the `data` network without `depends_on` (confirm via `service-reachability`).
- **Missing resource limits:** recommend memory, CPU, and PID limits to reduce denial-of-service blast radius.

## 2. Reporting Rule

Treat `service-reachability` and `internet-exposure` as checker-confirmed findings once verified by `submit_finding`. Report `risky_settings` and hardening gaps as configuration/defense-in-depth findings with exact per-service Compose/Kubernetes fixes (e.g., `securityContext.runAsNonRoot`, `readOnlyRootFilesystem`, `drop: ["ALL"]`, `NetworkPolicy`).
