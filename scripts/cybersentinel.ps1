# Copyright 2026 The CyberSentinel contributors
# SPDX-License-Identifier: Apache-2.0
param([ValidateSet('Check','Start','Status','Password','Logs','Stop')][string]$Action='Check')
$ErrorActionPreference='Stop'
Push-Location (Join-Path $PSScriptRoot '..')
try {
  $compose = @('compose','-p','cybersentinel','-f','deploy/docker/docker-compose.yml','-f','deploy/docker/docker-compose.build.yml')
  function Run-Docker { & docker @args; if ($LASTEXITCODE -ne 0) { throw "Docker command failed: $LASTEXITCODE" } }
  switch ($Action) {
    'Check' { Run-Docker version; Run-Docker compose version; Run-Docker @compose config --quiet; Get-CimInstance Win32_ComputerSystem | Select-Object TotalPhysicalMemory }
    'Start' { Run-Docker @compose config --quiet; Run-Docker @compose up -d --build }
    'Status' { Run-Docker @compose ps -a }
    'Password' { Run-Docker @compose exec signalith signalith initial-password }
    'Logs' { Run-Docker @compose logs --tail 100 }
    'Stop' { Run-Docker @compose stop }
  }
} finally { Pop-Location }
