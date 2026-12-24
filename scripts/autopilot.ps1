# Drives the autopilot one step at a time: each step is a fresh `claude -p` session (docs/autopilot.md, 1a).
# Run from anywhere:  powershell -ExecutionPolicy Bypass -File C:\Users\ASUS\origin-trace\scripts\autopilot.ps1
param([int]$MaxSteps = 60, [int]$PauseSeconds = 20)

$repo = Split-Path -Parent $PSScriptRoot
$reports = Join-Path (Split-Path -Parent $repo) 'autopilot-reports'
New-Item -ItemType Directory -Force -Path $reports | Out-Null
$stop = Join-Path $reports 'STOP'
if (Test-Path $stop) { Remove-Item $stop }
Set-Location $repo

$prompt = 'Run ONE autopilot step: follow docs/autopilot.md (read section 0, 1a and the parts the step needs). ' +
          'Do one unit, post the status comment, update state.json, then end. ' +
          'If a stop condition holds, write the stop report and the STOP file.'

for ($i = 1; $i -le $MaxSteps; $i++) {
    $log = Join-Path $reports ("step-{0}-{1:D3}.log" -f (Get-Date -Format 'yyyyMMdd-HHmmss'), $i)
    Write-Host ("[{0}] step {1} -> {2}" -f (Get-Date -Format 'HH:mm:ss'), $i, $log)
    # Tools are allowed on the command line: project allow rules were not applied to `claude -p` runs.
    # Deny rules in .claude/settings.json and the guard hook still apply.
    claude -p $prompt --allowedTools Bash PowerShell Edit Write Read Glob Grep WebFetch WebSearch Agent *> $log
    if ($LASTEXITCODE -ne 0) { Write-Host "claude exited with $LASTEXITCODE; see $log"; break }
    if (Test-Path $stop) { Write-Host 'Autopilot stopped (see the stop report).'; break }
    Start-Sleep -Seconds $PauseSeconds
}
