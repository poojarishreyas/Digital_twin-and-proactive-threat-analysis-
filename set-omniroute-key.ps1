# Saves the OmniRoute API key from your clipboard into Elemental_harness\.env (git-ignored),
# then checks that OmniRoute accepts it. The key is never printed.
#
#   1. In OmniRoute, click Copy on the new API key.
#   2. powershell -ExecutionPolicy Bypass -File .\set-omniroute-key.ps1
$ErrorActionPreference = "Stop"
$envFile = Join-Path $PSScriptRoot "Elemental_harness\.env"
$baseUrl = if ($env:OMNIROUTE_BASE_URL) { $env:OMNIROUTE_BASE_URL.TrimEnd("/") } else { "http://localhost:20128/v1" }

$key = Get-Clipboard -Raw
if ([string]::IsNullOrWhiteSpace($key)) { throw "Your clipboard is empty. Click Copy on the key in OmniRoute, then run this again." }
$key = $key.Trim()
if ($key -match '\s') { throw "The clipboard holds more than one word. Copy only the API key, then run this again." }

# Check the key before saving it, so a wrong clipboard never overwrites a working key.
try {
    $reply = Invoke-WebRequest -UseBasicParsing -Uri "$baseUrl/models" -Headers @{ Authorization = "Bearer $key" } -TimeoutSec 15
    $status = [int]$reply.StatusCode
} catch {
    $status = if ($_.Exception.Response) { [int]$_.Exception.Response.StatusCode } else { 0 }
}
if ($status -eq 401) { throw "OmniRoute rejected this key (401). Copy the key again, or create a new one, and rerun." }
if ($status -eq 0) { throw "Could not reach OmniRoute at $baseUrl. Start OmniRoute and rerun." }
if ($status -ne 200) { throw "OmniRoute answered with status $status. Nothing was saved." }

# Keep every other line of .env, replace any old OmniRoute key line, and write without a BOM.
$lines = @()
if (Test-Path $envFile) { $lines = @(Get-Content $envFile | Where-Object { $_ -notmatch '^\s*OMNIROUTE_API_KEY\s*=' }) }
$lines += "OMNIROUTE_API_KEY=$key"
[System.IO.File]::WriteAllLines($envFile, [string[]]$lines, (New-Object System.Text.UTF8Encoding $false))

Set-Clipboard -Value " "   # clear the key from the clipboard
Write-Host "OmniRoute accepted the key. Saved it to $envFile and cleared your clipboard." -ForegroundColor Green
Write-Host "Next: powershell -ExecutionPolicy Bypass -File .\run-demo.ps1"
