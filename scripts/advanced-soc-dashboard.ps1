# Copyright 2026 The CyberSentinel contributors
# SPDX-License-Identifier: Apache-2.0
param(
    [ValidateSet('Start','Stop','Status','Restart')]
    [string]$Action = 'Status'
)

$ErrorActionPreference = 'Stop'
$root = (Resolve-Path (Join-Path $PSScriptRoot '..')).Path
$backendPython = Join-Path $root '.venv\Scripts\python.exe'
$backendScript = Join-Path $root 'cybersentinel\modules\soc_dashboard\server.py'
$frontendRoot = Join-Path $root 'cybersentinel\modules\soc_dashboard\frontend'
$nodeDir = Join-Path $env:ProgramFiles 'nodejs'
$npm = Join-Path $nodeDir 'npm.cmd'

function Get-PortOwner {
    param([int]$Port)

    return Get-NetTCPConnection -State Listen -LocalPort $Port -ErrorAction SilentlyContinue |
        Select-Object -ExpandProperty OwningProcess -Unique
}

function Stop-Port {
    param([int]$Port)

    foreach ($processId in Get-PortOwner -Port $Port) {
        if ($processId -gt 0) {
            Stop-Process -Id $processId -Force
        }
    }
}

function Test-Service {
    param([int]$Port)

    try {
        $response = Invoke-WebRequest `
            -UseBasicParsing `
            -Uri "http://127.0.0.1:$Port/" `
            -TimeoutSec 3 `
            -ErrorAction Stop
        return $response.StatusCode
    } catch {
        return $null
    }
}

switch ($Action) {
    'Start' {
        if (-not (Test-Path $backendPython)) {
            throw "Dashboard Python environment is missing: $backendPython"
        }

        if (-not (Test-Service -Port 8768)) {
            Start-Process -FilePath $backendPython `
                -ArgumentList $backendScript `
                -WorkingDirectory $root `
                -WindowStyle Minimized
        }

        if (-not (Test-Service -Port 8770)) {
            $env:Path = "$nodeDir;$env:Path"
            Start-Process -FilePath $npm `
                -ArgumentList 'run dev -- --host 127.0.0.1 --port 8770' `
                -WorkingDirectory $frontendRoot `
                -WindowStyle Minimized
        }

        Start-Sleep -Seconds 3
    }
    'Stop' {
        Stop-Port -Port 8770
        Stop-Port -Port 8768
    }
    'Restart' {
        Stop-Port -Port 8770
        Stop-Port -Port 8768
        Start-Sleep -Seconds 2
        & $PSCommandPath -Action Start
    }
    'Status' {}
}

foreach ($port in 8768,8770) {
    $status = Test-Service -Port $port
    [PSCustomObject]@{
        Port = $port
        URL = "http://127.0.0.1:$port/"
        Status = if ($status) { "HTTP $status" } else { "Unavailable" }
    }
}
