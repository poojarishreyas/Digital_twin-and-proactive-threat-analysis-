# Cybersecurity digital twin (part 1: the twin)

Reads a containerised application, builds a **closed copy** of it, and measures how closely the copy
matches. The copy is where the AI harness (part 2) will look for threats without touching the original.

```
Compose file -> adapter -> blueprint -> sanitizer -> graph and slice -> builder -> closed twin -> verify
```

## Set up (Windows)

You need Python 3.11 or newer and Docker Desktop, running. In this folder:

```powershell
py -m venv .venv
.venv\Scripts\activate
pip install -e ".[dev]"
```

## Try it

```powershell
docker compose -f targets/shop/docker-compose.yml up -d --build --wait   # start the original
twin scan targets/shop --focus orders     # structure, attack routes, slice preview
twin up targets/shop                      # build the twin
twin verify shop --live                   # compare the twin with the running original
twin run shop -- python -c "import urllib.request as u; print(u.urlopen('http://public-host:18080/api/users/debug/config').read())"
twin watch shop                           # edit the Compose file and watch the twin follow
twin down shop                            # remove the twin
docker compose -f targets/shop/docker-compose.yml down -v                # remove the original
```

The `twin run` line attacks the twin from the "internet". It shows the leaked settings, with dummy secrets.

| Command | What it does |
|---|---|
| `twin scan <app>` | Shows services, public ports, weak secrets and attack routes. Starts nothing |
| `twin up <app> [--focus S] [--slack N]` | Builds a full twin, or only the slice that matters for service `S` |
| `twin verify <name> [--live] [--details]` | Fidelity score, coverage, and proof that the twin is closed |
| `twin sync <name>` / `twin watch <name>` | Rebuilds the twin when the original's Compose file, mounted files or images change |
| `twin run <name> [--from S] -- <command>` | Runs a command inside the twin, from the internet or from service `S` |
| `twin list` / `twin down <name>` | Lists twins / destroys one |

## Proactive analysis

`run-sentinel.ps1` (or `python -m harness.sentinel`) watches the deployment and, on start and on
every change, rebuilds the twin, runs no-AI baseline checks and an AI review through the Elemental
Harness backend, and writes `reports/<time>-<twin>/report.json` + `report.md`. Details:
[harness/README.md](harness/README.md).

## Files

| Path | Purpose |
|---|---|
| `twin/blueprint.py` | The common format. A new platform needs only a new adapter that produces it |
| `twin/adapters/compose.py` | Docker Compose adapter |
| `twin/sanitize.py` | Swaps real secrets for dummies in settings, commands and config files; weak passwords stay weak |
| `twin/graph.py` | Who can reach whom, attack routes, slice selection |
| `twin/builder.py` | Builds, runs and destroys the twin |
| `twin/fidelity.py` | Fidelity and containment checks |
| `twin/toolkit/` | Small helper container: public address, stubs and probe |
| `harness/` | MCP tools, proof checker, baseline checks, headless harness runner, sentinel |
| `harness-integration/` | Elemental Harness overlays and the `security` / `security-review` presets |
| `targets/shop/` | Test app with planted weaknesses. The answers are in `weaknesses.yml` |
| `targets/wordpress/` | An app we did not write, to show the builder is general |

## Design decisions

- **Same images, not rebuilt ones.** Code and package versions are identical by construction.
- **Closed by default.** Networks have no route to the internet or to this computer, and no ports are
  published. `twin verify` tests this from inside every container.
- **Hardening is copied and checked.** Losing a read-only file system or dropped capabilities would make
  the twin look weaker than the original and create false threats.
- **Fidelity is an average of five groups** (state, image, settings, hardening, connections), so many
  connection checks cannot hide a failure elsewhere.
- **The internet is modelled.** `public-host` forwards only the ports the original publishes.
- **No real data.** Volumes start empty. Secrets found in settings, commands and mounted config files are
  replaced, private keys are removed and key stores are left out.
- **Dangerous settings are reported, not copied** (privileged mode, the Docker socket, extra capabilities).
- **Nothing is dropped silently.** Settings the twin cannot reproduce are listed as "Not copied exactly".
- **Slicing.** Keeps services on the shortest routes internet -> focus -> critical asset, services that share
  a secret with the focus (such as the one issuing its login tokens), and the databases they need. It fakes
  their neighbours. `--slack N` widens the routes; `--no-trust` turns the shared-secret rule off, so the two
  can be compared.

## Slice results so far

Shop app, focus on `orders`, median of 3 runs. Memory is for the whole twin.

| Twin | Services run for real | Memory | Planted weaknesses found |
|---|---|---|---|
| Full clone | 5 of 5 | 199.5 MB | 5 of 5 |
| Routes only (`--no-trust`) | 3 of 5 | 144.6 MB | 3 of 5 |
| Routes and shared secrets | 4 of 5 | 167.7 MB | 5 of 5 |

The shared-secret rule was designed after seeing what the shop slice missed, so this is not independent
evidence. It must be tested on apps it was not designed around.

## Known limits

- Linux containers described by a Compose file only. AWS ECS and Kubernetes need their own adapters.
- Sync follows the Compose file and images. It does not notice manual changes to running containers;
  `twin verify --live` does.
- Secrets baked into an image, stored under an unusual setting name, or written in mounted source code
  (unless they also appear in a setting) are not detected.
- Dummy secrets are plain text, so an app that needs a special key format may not start.
- Stubs give a fixed reply over plain HTTP. They cannot stand in for HTTPS services.
- Fidelity does not cover data, load, or whether the app's replies are the same.
- Containers share the computer's kernel, so do not run real malware in a twin.

## Tests

```powershell
pytest -m "not docker"   # seconds
pytest                   # about 2 minutes, uses real containers
```

The shop is deliberately insecure. Do not deploy it to a public server.
