# Proactive threat analysis on Windows. Watches the deployment and, on start and on every
# change, rebuilds the twin, runs the no-AI baseline checks and an AI review through the
# Elemental Harness backend (headless, port 3090), and writes a report into .\reports.
#
#   powershell -ExecutionPolicy Bypass -File .\run-sentinel.ps1          # keep watching (Ctrl+C stops)
#   powershell -ExecutionPolicy Bypass -File .\run-sentinel.ps1 -Once    # one analysis, then exit
#
# Run run-demo.ps1 once first (it installs the project). The OmniRoute key is read from
# Elemental_harness\.env, as for run-demo.ps1.
param(
    [switch]$Once,
    [switch]$NoAgent,
    [string]$Source = "targets/shop",
    [string]$Twin = "shop",
    [string]$Preset = "security-review",
    [string]$Model = "omniroute/antigravity/gemini-helium-high"
)
$ErrorActionPreference = "Stop"
$root = $PSScriptRoot
Set-Location $root

if (-not (Get-Command docker -ErrorAction SilentlyContinue)) { throw "Docker is not installed. Install Docker Desktop and start it." }
docker info *> $null
if ($LASTEXITCODE -ne 0) { throw "Docker Desktop is not running. Start it, then run this again." }
$python = "$root\.venv\Scripts\python.exe"
if (-not (Test-Path $python)) { throw "The project is not installed yet. Run run-demo.ps1 once first." }

$pyArgs = @("-m", "harness.sentinel", "--source", $Source, "--twin", $Twin, "--preset", $Preset, "--model", $Model)
if ($Once) { $pyArgs += "--once" }
if ($NoAgent) { $pyArgs += "--no-agent" }
& $python @pyArgs
