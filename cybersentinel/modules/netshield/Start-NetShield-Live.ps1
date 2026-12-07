# Copyright 2026 The CyberSentinel contributors
# SPDX-License-Identifier: Apache-2.0
param([switch]$EnableLogging)
$ErrorActionPreference = 'Stop'
$identity = [Security.Principal.WindowsIdentity]::GetCurrent()
$principal = New-Object Security.Principal.WindowsPrincipal($identity)
if (-not $principal.IsInRole([Security.Principal.WindowsBuiltInRole]::Administrator)) {
    throw "Run this launcher in Administrator PowerShell."
}
$Root = (Resolve-Path "$PSScriptRoot\..\..\..").Path
$Server = Join-Path $PSScriptRoot "server.py"
$Python = Join-Path $Root ".venv-detection\Scripts\python.exe"
if (!(Test-Path -LiteralPath $Python) -or !(Test-Path -LiteralPath $Server)) {
    throw "NetShield Python or server is missing."
}
# Refuse to stop anything other than this project's exact server listener.
$Owners = @(Get-NetTCPConnection -State Listen | Where-Object LocalPort -eq 8772 | Select-Object -ExpandProperty OwningProcess -Unique)
foreach ($Owner in $Owners) {
    $Process = Get-CimInstance Win32_Process -Filter "ProcessId=$Owner"
    if (!$Process -or !$Process.CommandLine -or $Process.CommandLine.IndexOf($Server,[StringComparison]::OrdinalIgnoreCase) -lt 0 -or $Process.Name -notmatch '^python(w)?\.exe$') {
        throw "Port 8772 is occupied by an unrecognized process. No changes made."
    }
}
if ($EnableLogging) {
    $Backup = Join-Path $Root ("backups\netshield-log-settings-" + (Get-Date -Format 'yyyyMMdd-HHmmss-fff') + ".xml")
    $Old = @(Get-NetFirewallProfile -PolicyStore PersistentStore)
    if ($Old.Count -ne 3) { throw "Cannot verify all existing profile settings." }
    New-Item -ItemType Directory -Path (Split-Path -Parent $Backup) -Force | Out-Null
    $Old | Select-Object Name,LogAllowed,LogBlocked | Export-Clixml -LiteralPath $Backup
    if (!(Test-Path -LiteralPath $Backup)) { throw "Logging settings backup failed." }
    try {
        Set-NetFirewallProfile -Name Domain,Private,Public -PolicyStore PersistentStore -LogAllowed True -LogBlocked True
    } catch {
        foreach ($Profile in $Old) {
            Set-NetFirewallProfile -Name $Profile.Name -PolicyStore PersistentStore -LogAllowed ([string]$Profile.LogAllowed) -LogBlocked ([string]$Profile.LogBlocked)
        }
        throw
    }
    Write-Host "Original log settings backup: $Backup" -ForegroundColor Cyan
    Write-Host "Allowed and dropped logging requested; firewall rules unchanged." -ForegroundColor Green
    Get-NetFirewallProfile -PolicyStore ActiveStore | Select-Object Name,LogAllowed,LogBlocked,LogFileName | Format-Table -AutoSize
    if (@(Get-NetFirewallProfile -PolicyStore ActiveStore | Where-Object { $_.LogAllowed -ne 'True' -or $_.LogBlocked -ne 'True' }).Count) {
        Write-Warning "One or more effective logging settings are not enabled; an organizational policy may override local settings."
    }
}
foreach ($Owner in $Owners) {
    # Verify identity again immediately before stopping the listener.
    $Process = Get-CimInstance Win32_Process -Filter "ProcessId=$Owner" -ErrorAction SilentlyContinue
    if ($Process -and $Process.CommandLine -and $Process.CommandLine.IndexOf($Server,[StringComparison]::OrdinalIgnoreCase) -ge 0 -and $Process.Name -match '^python(w)?\.exe$') {
        Stop-Process -Id $Owner -ErrorAction Stop
    }
}
Start-Process -FilePath $Python -ArgumentList ('"{0}" --port 8772' -f $Server) -WorkingDirectory $Root
$Ready = $false
for ($Attempt=0; $Attempt -lt 20; $Attempt++) {
    Start-Sleep -Milliseconds 500
    try {
        $Page = (Invoke-WebRequest "http://127.0.0.1:8772/" -UseBasicParsing -TimeoutSec 2).Content
        if ($Page -match "reference-locked-live-v1") { $Ready=$true; break }
    } catch {}
}
if (!$Ready) { throw "New NetShield server did not become ready; inspect its console." }
Write-Host "NETSHIELD LIVE DASHBOARD READY" -ForegroundColor Green
Start-Process "http://127.0.0.1:8772/?live=1"
