# Copyright 2026 The CyberSentinel contributors
# SPDX-License-Identifier: Apache-2.0
param(
    [switch]$Continuous,

    [ValidateRange(15,3600)]
    [int]$Interval = 30,

    [ValidateRange(100,5000)]
    [int]$BatchLimit = 1000
)

$ErrorActionPreference = "Stop"

$identity = [Security.Principal.WindowsIdentity]::GetCurrent()

$principal = New-Object Security.Principal.WindowsPrincipal($identity)

if (-not $principal.IsInRole(
    [Security.Principal.WindowsBuiltInRole]::Administrator
)) {
    throw "Live collection requires Administrator PowerShell."
}


$root = (Resolve-Path "$PSScriptRoot\..\..\..").Path

Set-Location -LiteralPath $root

$controller = Join-Path $PSScriptRoot "controller.py"

$sources = @(
    @{
        Channel = "Microsoft-Windows-Sysmon/Operational"
        Filter = "(EventID=1 or EventID=3 or EventID=9)"
    },
    @{
        Channel = "Security"
        Filter = "(EventID=4624 or EventID=4625 or EventID=4732 or EventID=1102 or EventID=4719 or EventID=4720 or EventID=4722 or EventID=4724 or EventID=4726 or EventID=4733)"
    }
)

do {

    $cursorJson = python "$controller" cursors

    if ($LASTEXITCODE -ne 0) {
        throw "Cannot read monitoring cursors."
    }

    $previous = $cursorJson | ConvertFrom-Json

    $positions = @{}
    $collection = @{}
    $events = New-Object System.Collections.Generic.List[object]

    foreach ($source in $sources) {

        $channel = $source.Channel

        try {

            $latest = Get-WinEvent `
                -LogName $channel `
                -MaxEvents 1 `
                -ErrorAction Stop

            $latestId = [long]$latest.RecordId

            $property = $previous.PSObject.Properties[$channel]

            if ($null -eq $property) {

                $positions[$channel] = $latestId

                $collection[$channel] = @{
                    status = "initialized_at_current_position"
                    count = 0
                }

                continue
            }

            $cursor = [long]$property.Value

            if ($latestId -lt $cursor) {

                $collection[$channel] = @{
                    status = "possible_log_reset_requires_review"
                    count = 0
                }

                continue
            }

            $oldest = Get-WinEvent `
                -LogName $channel `
                -Oldest `
                -MaxEvents 1 `
                -ErrorAction Stop

            if ([long]$oldest.RecordId -gt ($cursor + 1)) {

                $collection[$channel] = @{
                    status = "possible_retention_gap_requires_review"
                    count = 0
                }

                continue
            }

            $xpath = "*[System[(EventRecordID > $cursor) and (EventRecordID <= $latestId) and $($source.Filter)]]"

            try {

                $records = @(Get-WinEvent `
                    -LogName $channel `
                    -FilterXPath $xpath `
                    -Oldest `
                    -MaxEvents $BatchLimit `
                    -ErrorAction Stop)

            } catch {

                if ($_.FullyQualifiedErrorId -match "NoMatchingEventsFound") {
                    $records = @()
                } else {
                    throw
                }
            }

            $position = $cursor

            foreach ($record in $records) {

                [xml]$xml = $record.ToXml()

                $fields = @{}

                foreach ($field in $xml.Event.EventData.Data) {
                    $fields[[string]$field.Name] = [string]$field.'#text'
                }

                $image = ""

                if ($fields["Image"]) {
                    $image = [IO.Path]::GetFileName($fields["Image"])
                }

                $username = $fields["TargetUserName"]

                if (-not $username) {
                    $username = $fields["User"]
                }

                $events.Add(@{
                    channel = $channel
                    record_id = [long]$record.RecordId
                    event_id = [int]$record.Id
                    timestamp = $record.TimeCreated.ToUniversalTime().ToString("o")
                    host = $record.MachineName
                    user = $username
                    process = $image
                    image_path = $fields["Image"]
                    process_id = $fields["ProcessId"]
                    device = $fields["Device"]
                    command_line = $fields["CommandLine"]
                    destination_ip = $fields["DestinationIp"]
                    destination_port = $fields["DestinationPort"]
                    target_sid = $fields["TargetSid"]
                })

                $position = [long]$record.RecordId
            }

            if ($records.Count -lt $BatchLimit) {
                $position = $latestId
            }

            $positions[$channel] = $position

            $collection[$channel] = @{
                status = "collected"
                count = $records.Count
                backlog_possible = ($records.Count -eq $BatchLimit)
            }

        } catch {

            $collection[$channel] = @{
                status = "collection_error"
                error_type = $_.Exception.GetType().Name
                count = 0
            }
        }
    }

    $batch = @{
        events = @($events.ToArray())
        cursors = $positions
        collection = $collection
    }

    $temporary = Join-Path $env:TEMP (
        "cybersentinel-" + [guid]::NewGuid().ToString() + ".json"
    )

    try {

        $batch | ConvertTo-Json -Depth 10 |
            Set-Content -LiteralPath $temporary -Encoding UTF8

        python "$controller" process --input "$temporary"

        if ($LASTEXITCODE -ne 0) {
            throw "Live event processing failed."
        }

    } finally {

        Remove-Item -LiteralPath $temporary `
            -Force -ErrorAction SilentlyContinue
    }

    if ($Continuous) {
        Start-Sleep -Seconds $Interval
    }

} while ($Continuous)
