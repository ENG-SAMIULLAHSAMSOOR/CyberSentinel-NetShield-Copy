# Copyright 2026 The CyberSentinel contributors
# SPDX-License-Identifier: Apache-2.0
# Read-only Windows firewall and network snapshot. Never changes policy or logging.
$ErrorActionPreference = 'Stop'
$ProgressPreference = 'SilentlyContinue'
[Console]::OutputEncoding = New-Object System.Text.UTF8Encoding($false)
function Get-Section {
    param([scriptblock]$Query)
    try { @{status='available'; data=@(& $Query)} }
    catch { @{status='unavailable'; data=@(); error=$_.Exception.GetType().Name} }
}
$Profiles = Get-Section {
    Get-NetFirewallProfile -PolicyStore ActiveStore | ForEach-Object {
        [PSCustomObject]@{
            name=[string]$_.Name; enabled=[string]$_.Enabled
            inbound=[string]$_.DefaultInboundAction; outbound=[string]$_.DefaultOutboundAction
            log_allowed=[string]$_.LogAllowed; log_blocked=[string]$_.LogBlocked
            log_path=[Environment]::ExpandEnvironmentVariables([string]$_.LogFileName)
        }
    }
}
$Rules = Get-Section {
    $all = @(Get-NetFirewallRule -PolicyStore ActiveStore)
    [PSCustomObject]@{
        total=$all.Count
        enabled=@($all | Where-Object { [string]$_.Enabled -eq 'True' }).Count
        blocked=@($all | Where-Object { [string]$_.Enabled -eq 'True' -and [string]$_.Action -eq 'Block' }).Count
        items=@($all | Sort-Object DisplayName | Select-Object -First 500 | ForEach-Object {
            [PSCustomObject]@{
                name=[string]$_.DisplayName; id=[string]$_.Name
                direction=[string]$_.Direction; action=[string]$_.Action
                enabled=[string]$_.Enabled; profile=[string]$_.Profile
                source=[string]$_.PolicyStoreSourceType
            }
        })
    }
}
$Interfaces = Get-Section {
    Get-NetAdapter | Sort-Object Name | ForEach-Object {
        $adapter = $_
        $addresses = @(Get-NetIPAddress -InterfaceIndex $adapter.ifIndex -ErrorAction SilentlyContinue | Select-Object -ExpandProperty IPAddress)
        [PSCustomObject]@{name=[string]$adapter.Name; status=[string]$adapter.Status; speed=[string]$adapter.LinkSpeed; addresses=$addresses}
    }
}
$Sessions = Get-Section {
    $connections = @(Get-NetTCPConnection)
    [PSCustomObject]@{
        established=@($connections | Where-Object { [string]$_.State -eq 'Established' }).Count
        total=$connections.Count
        states=@($connections | Group-Object State | ForEach-Object { [PSCustomObject]@{state=$_.Name;count=$_.Count} })
        items=@($connections | Where-Object { [string]$_.State -eq 'Established' } | Select-Object -First 200 | ForEach-Object {
            [PSCustomObject]@{
                local_address=[string]$_.LocalAddress; local_port=[int]$_.LocalPort
                remote_address=[string]$_.RemoteAddress; remote_port=[int]$_.RemotePort
                owning_process=[int]$_.OwningProcess; state=[string]$_.State
            }
        })
    }
}
$NetworkAdapters = Get-Section {
    foreach($adapter in Get-NetAdapter){
        $stats=Get-NetAdapterStatistics -Name $adapter.Name -ErrorAction SilentlyContinue
        [PSCustomObject]@{name=[string]$adapter.Name; id=[string]$adapter.InterfaceGuid; status=[string]$adapter.Status; speed=[string]$adapter.LinkSpeed; rx=$stats.ReceivedBytes; tx=$stats.SentBytes; rx_errors=$stats.ReceivedPacketErrors; tx_errors=$stats.OutboundPacketErrors; rx_drops=$stats.ReceivedDiscardedPackets; tx_drops=$stats.OutboundDiscardedPackets}
    }
}
$NetworkSockets = Get-Section {
    $tcp=@(Get-NetTCPConnection -ErrorAction Stop)
    $udp=@(Get-NetUDPEndpoint -ErrorAction Stop)
    $names=@{}; Get-Process | ForEach-Object {$names[[int]$_.Id]=[string]$_.ProcessName}
    $items=@(foreach($c in ($tcp | Select-Object -First 2000)){
        [PSCustomObject]@{protocol='TCP'; local_address=$c.LocalAddress; local_port=$c.LocalPort; remote_address=$c.RemoteAddress; remote_port=$c.RemotePort; state=[string]$c.State; pid=$c.OwningProcess; process=$names[[int]$c.OwningProcess]}
    }; foreach($c in ($udp | Select-Object -First 2000)){
        [PSCustomObject]@{protocol='UDP'; local_address=$c.LocalAddress; local_port=$c.LocalPort; remote_address=$null; remote_port=$null; state='Bound endpoint'; pid=$c.OwningProcess; process=$names[[int]$c.OwningProcess]}
    })
    [PSCustomObject]@{tcp=$tcp.Count; udp=$udp.Count; items=$items}
}
$Logs = Get-Section {
    if ($Profiles.status -ne 'available') { throw 'Firewall profiles unavailable' }
    $paths = @($Profiles.data | Where-Object { $_.log_allowed -eq 'True' -or $_.log_blocked -eq 'True' } | Select-Object -ExpandProperty log_path -Unique)
    if ($paths.Count -eq 0) { throw 'Firewall logging is not enabled' }
    $readable = 0; $records = New-Object System.Collections.Generic.List[object]
    foreach ($path in $paths) {
        if (-not $path -or -not (Test-Path -LiteralPath $path)) { continue }
        try {
            $header = Get-Content -LiteralPath $path -TotalCount 30 | Where-Object { $_ -like '#Fields:*' } | Select-Object -Last 1
            if (-not $header) { continue }
            $fields = ($header -replace '^#Fields:\s*','') -split '\s+'
            if ($fields -notcontains 'action') { continue }
            $tail = @(Get-Content -LiteralPath $path -Tail 400)
            $readable++
            foreach ($entry in $tail) {
                if ($entry.StartsWith('#') -or -not $entry.Trim()) { continue }
                $values = $entry.Trim() -split '\s+'
                if ($values.Count -ne $fields.Count) { continue }
                $row = @{}
                for ($i=0; $i -lt $fields.Count; $i++) { $row[$fields[$i]] = $values[$i] }
                if ($row.action -notin @('ALLOW','DROP')) { continue }
                $records.Add([PSCustomObject]@{
                    time="$($row.date) $($row.time)"; action=$row.action; protocol=$row.protocol
                    source=$row['src-ip']; destination=$row['dst-ip']; source_port=$row['src-port']; destination_port=$row['dst-port']
                })
            }
        } catch { continue }
    }
    if ($readable -eq 0) { throw 'No readable firewall logs' }
    [PSCustomObject]@{
        sampled_files=$readable; configured_files=$paths.Count
        allowed=@($records | Where-Object {$_.action -eq 'ALLOW'}).Count
        denied=@($records | Where-Object {$_.action -eq 'DROP'}).Count
        items=@($records | Sort-Object time -Descending | Select-Object -First 200)
    }
}
[PSCustomObject]@{
    captured_at=[DateTime]::UtcNow.ToString('o')
    profiles=$Profiles; rules=$Rules; interfaces=$Interfaces; sessions=$Sessions; logs=$Logs; network_adapters=$NetworkAdapters; network_sockets=$NetworkSockets
} | ConvertTo-Json -Depth 8 -Compress
