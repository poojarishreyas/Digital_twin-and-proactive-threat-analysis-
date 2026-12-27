# Wiring the twin into the Elemental Harness

Two overlay files and one preset. Nothing here edits the harness: the overlays are passed
with `--patch` and the preset lives in this project, exactly as the harness docs intend.

| File | What it does |
|---|---|
| `twin-security.cordis.yml` | Adds `presets/` as a preset root. Each preset starts its own twin MCP server, so `mcp__twin__*` tools exist only in those sessions |
| `presets/security/agent.cordis.yml` | The `security` preset: all 9 twin tools (it may send requests inside the twin), the curated `skills/` pack (`skill` tool), a security persona, todo and compaction. No shell, files, web or subagents |
| `presets/security-review/agent.cordis.yml` | The `security-review` preset: read tools, `note`, `submit_finding`, and the curated `skills/` pack (`skill` tool) only. The model reviews and proposes; the checker does all active testing. Works with models that decline to probe systems (GPT-6.2 Sol does) |
| `skills/` | Curated, twin-adapted proactive threat-analysis skills derived from [`elementalsouls/Claude-BugHunter`](https://github.com/elementalsouls/Claude-BugHunter) (see `skills/ATTRIBUTION.md`). Loaded via `@elemental/skill-filesystem` with `includeDefaultRoots: false` so no home/user skills leak in and no general filesystem access is granted |
| `omniroute-gpt.cordis.yml` | Optional: runs the agent on GPT-6.2 Sol through OmniRoute (Responses protocol) |

## Verified (Dec 2026, harness commit 1065ce5e, Linux)

Booted the real harness with these overlays and drove a `security` session end to end with a
stand-in model on both protocols:

- The session offered the model exactly: the 9 `mcp__twin__*` tools, `todo_write` and
  `ask_user_question`. No shell, file, web or subagent tools.
- The agent called `mcp__twin__get_map` / `mcp__twin__get_attack_paths`; the harness ran them
  through the MCP server against the running twin and returned the real results.
- The OmniRoute route sent `POST /v1/responses`, model `gpt-6.2-sol`, key as a Bearer token.

Also checked against your real OmniRoute (localhost:20128): it lists `gpt-6.2-sol`, and a
tool-calling request to `/v1/responses` came back with a `function_call`.

Not yet verified: the full chain on Windows (harness + your OmniRoute + twin together).

## Run it on Windows (PowerShell)

```powershell
# 1. In the project folder: install the twin + harness bridge, start Docker Desktop, build the twin
cd "$env:USERPROFILE\Downloads\Shreyas-final year project\Shreyas-final year project"
py -m venv .venv
.venv\Scripts\activate
pip install -e ".[dev]"
twin up targets/shop

# 2. Same terminal (the venv's python must be on PATH: the harness launches `python -m harness`)
$env:TWIN_PROJECT_DIR = (Get-Location).Path
$env:OMNIROUTE_API_KEY = "<a key from OmniRoute's API Keys page>"   # base URL defaults to http://localhost:20128/v1

# 3. Start the harness with the overlays, then pick the `security` preset for a new session
cd Elemental_harness
pnpm start --patch "$env:TWIN_PROJECT_DIR\harness-integration\twin-security.cordis.yml" --patch "$env:TWIN_PROJECT_DIR\harness-integration\omniroute-gpt.cordis.yml"
```

If you already added OmniRoute under Settings → Models, leave out the second `--patch` and
choose GPT-6.2 Sol in the model selector. Optional variables: `TWIN_NAME` (default `shop`),
`OMNIROUTE_BASE_URL` (default `http://localhost:20128/v1`), `OMNIROUTE_MODEL` (default `gpt-6.2-sol`; `cx/gpt-6.2-sol-high` etc. also exist), `OMNIROUTE_API` (default `openai-responses`).

## Things to know

- The twin must be up before the harness starts: `failOnStartupError: true` makes a missing
  twin server stop the boot with a clear error instead of silently running without tools.
- `submit_finding` rebuilds a clean twin per finding, so one call can take 10–30 s; the row
  allows up to 3 minutes.
- The MCP bridge strips credential-like and `ELEMENTAL_*` variables from the server's
  environment, so nothing secret reaches it.
- At commit 1065ce5e, `pnpm run build` stops on two type errors in harness test files
  (`packages/fs/tool-fs/tests/read-render.spec.ts`, `packages/llm/llm-pi-ai/tests/adapter.spec.ts`).
  Your existing build is unaffected; this only matters for a fresh build.

## Results so far (Windows, GPT-6.2 Sol via OmniRoute, Dec 2026)

- `security` preset: the model declined to probe the twin or submit reproductions, even with
  accurate scope and authorization in its instructions. No findings.
- `security-review` preset: the model reviewed the configuration and submitted 2 findings in about
  a minute (public database port; gateway reaching the database). The checker confirmed both and
  rejected none. It missed the weak password, the leaked-secrets endpoint and the IDOR (3 of 5).

For unattended, repeated analysis use the sentinel (`run-sentinel.ps1`), which drives the harness
backend directly and needs no browser. See `harness/README.md`.
