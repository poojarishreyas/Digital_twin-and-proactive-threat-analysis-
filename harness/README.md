# Harness bridge: the twin's security tools over MCP

This package exposes the digital twin to an AI agent as a small, fixed set of tools,
served over MCP (stdio). The Elemental Harness attaches it with one `mcp-client` row,
and the agent then investigates the twin as if the tools were native.

The rule the whole design turns on: **the agent proposes, code proves.** The agent can
look and test, but it cannot declare a weakness real — `checker.py` does that, on a fresh
clean twin the agent never touches.

## The 9 tools

**Look (read-only)**
- `get_map` — services, networks, ports, public exposure, critical assets. Secret values hidden.
- `get_attack_paths` — shortest routes from the internet to each critical asset.
- `get_service(service)` — one service in detail. Secret values hidden.
- `find_known_vulns(service)` — installed Python packages matched to known CVEs (offline DB).

**Test (inside the twin only)**
- `http_request(origin, url, method?, headers?, body?)` — a request from the internet or a service. A leading-`/` path resolves to the twin's web entry point.
- `check_port(origin, host, port)` — is host:port reachable from this origin?
- `run_script(origin, script)` — a short Python script in a throwaway container inside the twin.

**Record**
- `note(text)` — remember an idea, result or dead end.
- `submit_finding(title, kind, severity, args)` — hand a suspected weakness to the checker.

## Why the agent can't cheat

- Read tools replace secret values with `<hidden>`, so a secret can only be obtained by a real leak.
- `submit_finding` has no "confirm" option. The checker rebuilds a clean twin, runs the reproduction, and decides.
- For a leak, the proof is the twin's own strong secret value appearing in a response — the agent never saw it, so it can't fake it.
- For an IDOR, the checker plants a random marker in one user's data and checks whether a *different* user can read it. The marker is generated server-side and never shown.
- Every tool runs only inside the twin. There is no shell, no filesystem, no internet, and no way to reach the answer key (`targets/shop/weaknesses.yml`).

## Finding kinds the checker proves

| kind | args | confirmed when |
|---|---|---|
| `internet-exposure` | `{port}` | the port is reachable from the internet **and** belongs to a datastore/critical service |
| `service-reachability` | `{from_service, to, port}` | one service can reach another it should not |
| `credential-guess` | `{service, user}` | a weak password logs in over a public port (Postgres in this version) |
| `data-exposure` | `{reproduction: {origin, url, method?, headers?, body?}}` | the response contains a secret the agent could not read |
| `idor` | `{register_path, login_path, create_path, read_path_template, create_fields?, marker_field?, id_field?}` | a second user reads the first user's marked record |

## Run it

The twin must already be up (`twin up targets/shop`). Then:

```sh
python -m harness --twin shop      # serves MCP on stdio
```

It speaks newline-delimited JSON-RPC 2.0 (`initialize`, `tools/list`, `tools/call`) — the MCP
stdio transport. Point any MCP client at it, or use the harness `mcp-client` row in
[`../harness-integration/`](../harness-integration/README.md).

## Proactive analysis: the sentinel

`harness/sentinel.py` watches the original deployment. On start, and whenever its Compose file,
mounted files or images change, it:

1. rebuilds the twin and checks it matches and is **closed** (if not closed, it stops there),
2. runs the **baseline**: deterministic checks derived from configuration, no AI (`baseline.py`),
3. runs an **AI review** through the Elemental Harness *backend only* (`backend.py`), on the
   `security-review` preset by default,
4. writes `reports/<time>-<twin>/report.json` and `report.md`, and copies the JSON to
   `reports/latest.json`.

```sh
python -m harness.sentinel --source targets/shop            # keep watching
python -m harness.sentinel --source targets/shop --once     # one analysis
python -m harness.sentinel --no-agent                       # baseline only, no model
```

On Windows: `powershell -ExecutionPolicy Bypass -File .\run-sentinel.ps1` (add `-Once`).

The sentinel starts its own headless harness on port 3090 with its own harness home
(`.twin/elemental-home`), so it never mixes sessions or settings with a GUI harness on 3080.
Stopping the sentinel (Ctrl+C) stops that backend too. Use `--url` and `--token` to attach to a
harness you already run instead.

## Using the harness backend without its web page

`backend.py` speaks the harness's own Remote RPC over HTTP, so any program (the sentinel, or the
project's own UI later) can run agent sessions:

```python
from harness.backend import Backend
backend = Backend.launch(harness_dir, [overlay], port=3090)        # or Backend.connect(url, token)
run = backend.run_agent("Review the twin.", "security-review", "omniroute", "gpt-6.2-sol", workspace)
run.findings      # the checker's verdicts, one per submit_finding
run.tool_calls    # every tool call with its arguments and result
run.final_text    # the agent's report
```

Calls used: `workspace/create`, `session/create` (with `agentPreset`), `session/selectModel`,
`session/prompt`, and the transcript from `GET /api/session.export` (a zip holding the session's
JSONL log; the run ends at its `turn/end` event).

## report.json (for the project UI)

| Field | Meaning |
|---|---|
| `twin`, `created_at` | Which twin, and when (Unix seconds) |
| `trigger` | `{reason: "initial" \| "change", changes: [...]}` |
| `twin_check` | `{fidelity, closed, coverage, groups}` from `twin verify` |
| `baseline[]` | `{title, kind, args, confirmed, evidence, detail}` per no-AI check |
| `agent` | `{session_id, preset, model, seconds, end_reason, tool_calls[], findings[], final_text}`, or `{error}`, or `null` when skipped |
| `summary` | Counts: `baseline_checked/confirmed`, `agent_submitted/confirmed/rejected`, `agent_used_tools` |
| `error` | Present only if the analysis was stopped (for example, the twin was not closed) |

## Limits (honest list)

- `find_known_vulns` reads Python packages only; other stacks report "not enumerated".
- `credential-guess` speaks Postgres only in this version.
- The checker proves the five kinds above; a new weakness class needs a new checker branch.
- The offline CVE database (`vulns.yml`) is a teaching set, not a full feed.
- Containers share the host kernel; never run real malware in a twin.

## Tests

```sh
pytest tests/test_harness.py tests/test_sentinel.py   # fast, no Docker
pytest -m docker tests/test_harness_docker.py   # end-to-end against the shop twin
```
