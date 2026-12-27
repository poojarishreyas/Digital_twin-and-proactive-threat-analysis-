# One-command demo on Windows: installs the project, builds and checks the shop twin, then
# starts the Elemental Harness with the twin security tools and the `security` preset.
#
#   powershell -ExecutionPolicy Bypass -File .\run-demo.ps1            # full demo
#   powershell -ExecutionPolicy Bypass -File .\run-demo.ps1 -TwinOnly  # stop after the twin
#   powershell -ExecutionPolicy Bypass -File .\run-demo.ps1 -Reinstall # reinstall Python packages
#
# To run the agent on GPT-6.2 Sol through OmniRoute (localhost:20128), put your OmniRoute key
# in Elemental_harness\.env as one line (the file is git-ignored):
#   OMNIROUTE_API_KEY=<a key from OmniRoute's API Keys page>
# or set $env:OMNIROUTE_API_KEY for this run. Without a key, the harness uses the model
# you picked in its Settings.
param([switch]$TwinOnly, [switch]$Reinstall)
$ErrorActionPreference = "Stop"
$root = $PSScriptRoot
Set-Location $root

function Step($text) { Write-Host "`n== $text" -ForegroundColor Cyan }
function Check($what) { if ($LASTEXITCODE -ne 0) { throw "$what failed (exit $LASTEXITCODE). See the output above." } }

Step "Checking Docker"
if (-not (Get-Command docker -ErrorAction SilentlyContinue)) { throw "Docker is not installed. Install Docker Desktop, start it, then run this again." }
docker info *> $null
if ($LASTEXITCODE -ne 0) { throw "Docker Desktop is not running. Start it, wait until it says it is running, then run this again." }

Step "Installing the twin and the harness bridge"
if (-not (Test-Path "$root\.venv")) { py -m venv "$root\.venv"; Check "Creating the virtual environment" }
. "$root\.venv\Scripts\Activate.ps1"
# The project is installed in editable mode, so code changes need no reinstall. Install only on
# the first run, or when asked (after dependencies change).
if ($Reinstall -or -not (Test-Path "$root\.venv\Scripts\twin.exe")) {
    python -m pip install -q -e ".[dev]"; Check "Installing the project"
} else {
    Write-Host "Already installed (use -Reinstall after changing dependencies)."
}

Step "Building the shop twin"
twin up targets/shop; Check "twin up"

Step "Checking the twin matches and is closed"
twin verify shop; Check "twin verify"

if ($TwinOnly) { Write-Host "`nTwin is running. Remove it later with: twin down shop" -ForegroundColor Green; return }

Step "Starting the Elemental Harness with the security overlays"
$env:TWIN_PROJECT_DIR = $root
$patches = @("--patch", "$root\harness-integration\twin-security.cordis.yml")
$envFile = "$root\Elemental_harness\.env"
$keyInFile = (Test-Path $envFile) -and (Select-String -Path $envFile -Pattern '^\s*OMNIROUTE_API_KEY\s*=\s*\S' -Quiet)
if ($env:OMNIROUTE_API_KEY -or $keyInFile) {
    $patches += @("--patch", "$root\harness-integration\omniroute-gpt.cordis.yml")
    $url = if ($env:OMNIROUTE_BASE_URL) { $env:OMNIROUTE_BASE_URL } else { "http://localhost:20128/v1" }
    Write-Host "Model: GPT-6.2 Sol via OmniRoute at $url"
} else {
    Write-Host "OMNIROUTE_API_KEY is not set, so the harness uses the model chosen in its Settings."
}
Write-Host "In the browser: choose a workspace, pick the 'security' preset, and ask it to investigate the twin."
Set-Location "$root\Elemental_harness"
pnpm start @patches
