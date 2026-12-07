# Copyright 2026 The CyberSentinel contributors
# SPDX-License-Identifier: Apache-2.0
param([Parameter(Mandatory=$true)][ValidateSet('sessions','vpn')][string]$Section)
$ErrorActionPreference='Stop'
$ProgressPreference='SilentlyContinue'
[Console]::OutputEncoding=New-Object System.Text.UTF8Encoding($false)
function Read-Source([scriptblock]$Query) {
  try { @{status='available';data=@(& $Query)} }
  catch { @{status='unavailable';data=@();reason=$_.Exception.GetType().Name} }
}
if($Section -eq 'sessions'){
  $names=@{}
  Get-Process -ErrorAction SilentlyContinue | ForEach-Object {$names[[int]$_.Id]=[string]$_.ProcessName}
  $tcp=Read-Source {
    $all=@(Get-NetTCPConnection -ErrorAction Stop)
    $rows=@($all | Sort-Object @{Expression={if([string]$_.State -eq 'Established'){0}else{1}}} | Select-Object -First 2000 | ForEach-Object {
      $created=$null
      if($_.CreationTime -is [datetime] -and $_.CreationTime.Year -gt 1900){$created=$_.CreationTime.ToUniversalTime().ToString('o')}
      [PSCustomObject]@{protocol='TCP';local_address=[string]$_.LocalAddress;local_port=[int]$_.LocalPort;remote_address=[string]$_.RemoteAddress;remote_port=[int]$_.RemotePort;state=[string]$_.State;pid=[int]$_.OwningProcess;process=$names[[int]$_.OwningProcess];created_at=$created}
    })
    [PSCustomObject]@{total=$all.Count;established=@($all | Where-Object {[string]$_.State -eq 'Established'}).Count;items=$rows}
  }
  $udp=Read-Source {
    $all=@(Get-NetUDPEndpoint -ErrorAction Stop)
    $rows=@($all | Select-Object -First 2000 | ForEach-Object {
      [PSCustomObject]@{protocol='UDP';local_address=[string]$_.LocalAddress;local_port=[int]$_.LocalPort;remote_address=$null;remote_port=$null;state='Bound endpoint';pid=[int]$_.OwningProcess;process=$names[[int]$_.OwningProcess];created_at=$null}
    })
    [PSCustomObject]@{total=$all.Count;items=$rows}
  }
  $result=@{tcp=$tcp;udp=$udp}
}else{
  function Convert-Profiles($Profiles,$Scope){
    foreach($v in ($Profiles | Select-Object -First 100)){
      [PSCustomObject]@{kind='profile';name=[string]$v.Name;scope=$Scope;server=[string]$v.ServerAddress;tunnel=[string]$v.TunnelType;status=[string]$v.ConnectionStatus;encryption=[string]$v.EncryptionLevel;authentication=(@($v.AuthenticationMethod) -join ', ');split_tunnel=[string]$v.SplitTunneling}
    }
  }
  $user=Read-Source {Convert-Profiles @(Get-VpnConnection -ErrorAction Stop) 'Current user'}
  $allProfiles=Read-Source {Convert-Profiles @(Get-VpnConnection -AllUserConnection -ErrorAction Stop) 'All users'}
  $adapters=Read-Source {
    foreach($a in @(Get-NetAdapter -ErrorAction Stop | Where-Object {$_.Name -match 'vpn|wireguard|wintun|openvpn|tailscale|tap-windows' -or $_.InterfaceDescription -match 'vpn|wireguard|wintun|openvpn|tailscale|tap-windows'} | Select-Object -First 100)){
      $stats=$null;try{$stats=Get-NetAdapterStatistics -Name $a.Name -ErrorAction Stop}catch{}
      $addresses=@(Get-NetIPAddress -InterfaceIndex $a.ifIndex -ErrorAction SilentlyContinue | ForEach-Object {"$($_.IPAddress)/$($_.PrefixLength)"})
      [PSCustomObject]@{kind='adapter';name=[string]$a.Name;id=[string]$a.InterfaceGuid;description=[string]$a.InterfaceDescription;status=[string]$a.Status;speed=[string]$a.LinkSpeed;addresses=$addresses;rx=$stats.ReceivedBytes;tx=$stats.SentBytes}
    }
  }
  $result=@{user_profiles=$user;all_profiles=$allProfiles;adapters=$adapters}
}
$result.captured_at=[datetime]::UtcNow.ToString('o')
$result | ConvertTo-Json -Depth 9 -Compress
