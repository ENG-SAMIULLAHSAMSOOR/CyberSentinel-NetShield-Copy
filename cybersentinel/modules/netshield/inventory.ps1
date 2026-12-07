# Copyright 2026 The CyberSentinel contributors
# SPDX-License-Identifier: Apache-2.0
param(
 [Parameter(Mandatory=$true)][ValidateSet('rule','nat','objects','zones','apps','dns','vpn','audit')][string]$Section,
 [string]$RuleId
)
$ErrorActionPreference='Stop';$ProgressPreference='SilentlyContinue'
[Console]::OutputEncoding=New-Object System.Text.UTF8Encoding($false)
function Join-Values { param($Value) return (@($Value) -join ', ') }
# Independent, read-only bounded NAT telemetry; no new NAT instances or mappings.
function Read-NetShieldNatEvidence {
 param([string]$Kind)
 try {
  if ($Kind -eq 'sessions') {
   $items=@(Get-NetNatSession -ErrorAction Stop | Select-Object -First 200 | ForEach-Object {
    [PSCustomObject]@{
     nat=[string]$_.NatName; protocol=[string]$_.Protocol
     internal_source=[string]$_.InternalSourceAddress; internal_source_port=[string]$_.InternalSourcePort
     external_source=[string]$_.ExternalSourceAddress; external_source_port=[string]$_.ExternalSourcePort
     internal_destination=[string]$_.InternalDestinationAddress; internal_destination_port=[string]$_.InternalDestinationPort
     external_destination=[string]$_.ExternalDestinationAddress; external_destination_port=[string]$_.ExternalDestinationPort
     created=[string]$_.CreationTime
    }
   })
  } else {
   $items=@(Get-NetNatStaticMapping -ErrorAction Stop | Select-Object -First 100 | ForEach-Object {
    [PSCustomObject]@{
     nat=[string]$_.NatName; protocol=[string]$_.Protocol; id=[string]$_.StaticMappingID
     external_address=[string]$_.ExternalIPAddress; external_port=[string]$_.ExternalPort
     internal_address=[string]$_.InternalIPAddress; internal_port=[string]$_.InternalPort
     remote_prefix=[string]$_.RemoteExternalIPAddressPrefix
    }
   })
  }
  return [PSCustomObject]@{status='available';data=$items;captured_at=[DateTime]::UtcNow.ToString('o')}
 } catch {
  return [PSCustomObject]@{status='unavailable';data=@();captured_at=[DateTime]::UtcNow.ToString('o');reason=$_.Exception.Message.Substring(0,[Math]::Min(200,$_.Exception.Message.Length))}
 }
}
try {
 $Rows=@(switch ($Section) {
  'rule' {
    if (!$RuleId) { throw 'Rule ID required' }
    $rule=Get-NetFirewallRule -Name $RuleId -PolicyStore ActiveStore | Where-Object {$_.Name -ceq $RuleId} | Select-Object -First 1
    if (!$rule) { throw 'Rule no longer available' }
    $p=$rule | Get-NetFirewallPortFilter
    $a=$rule | Get-NetFirewallAddressFilter
    $app=$rule | Get-NetFirewallApplicationFilter
    $svc=$rule | Get-NetFirewallServiceFilter
    [PSCustomObject]@{id=[string]$rule.Name;name=[string]$rule.DisplayName;protocol=(Join-Values $p.Protocol);local_port=(Join-Values $p.LocalPort);remote_port=(Join-Values $p.RemotePort);local_address=(Join-Values $a.LocalAddress);remote_address=(Join-Values $a.RemoteAddress);program=(Join-Values $app.Program);package=(Join-Values $app.Package);service=(Join-Values $svc.Service);direction=[string]$rule.Direction;action=[string]$rule.Action;enabled=[string]$rule.Enabled;profile=[string]$rule.Profile;source=[string]$rule.PolicyStoreSourceType}
  }
  'nat' {
    Get-NetNat | Select-Object -First 100 | ForEach-Object {
      [PSCustomObject]@{name=[string]$_.Name;internal=[string]$_.InternalIPInterfaceAddressPrefix;external=[string]$_.ExternalIPInterfaceAddressPrefix;active=[string]$_.Active}
    }
  }
  'objects' {
    Get-NetFirewallAddressFilter -PolicyStore ActiveStore | Select-Object -First 500 | ForEach-Object {
      [PSCustomObject]@{id=[string]$_.InstanceID;local=(Join-Values $_.LocalAddress);remote=(Join-Values $_.RemoteAddress)}
    }
  }
  'zones' {
    Get-NetConnectionProfile | ForEach-Object {
      [PSCustomObject]@{name=[string]$_.Name;interface=[string]$_.InterfaceAlias;index=[int]$_.InterfaceIndex;category=[string]$_.NetworkCategory;ipv4=[string]$_.IPv4Connectivity;ipv6=[string]$_.IPv6Connectivity}
    }
  }
  'apps' {
    Get-NetFirewallApplicationFilter -PolicyStore ActiveStore | Select-Object -First 500 | ForEach-Object {
      [PSCustomObject]@{id=[string]$_.InstanceID;program=[string]$_.Program;package=[string]$_.Package}
    }
  }
  'dns' {
    Get-DnsClientCache | Select-Object -First 250 | ForEach-Object {
      [PSCustomObject]@{entry=[string]$_.Entry;name=[string]$_.Name;type=[string]$_.Type;status=[string]$_.Status;ttl=[int]$_.TimeToLive;data=[string]$_.Data}
    }
  }
  'vpn' {
    foreach($scope in @('Current user','All users')){
      if($scope -eq 'All users'){$items=@(Get-VpnConnection -AllUserConnection)}else{$items=@(Get-VpnConnection)}
      foreach($v in $items){[PSCustomObject]@{name=[string]$v.Name;server=[string]$v.ServerAddress;tunnel=[string]$v.TunnelType;status=[string]$v.ConnectionStatus;scope=$scope;split_tunnel=[string]$v.SplitTunneling; encryption=[string]$v.EncryptionLevel; authentication=(@($v.AuthenticationMethod) -join ", "); remember_credential=[string]$v.RememberCredential}}
    }
  }
  'audit' {
    try {
      Get-WinEvent -FilterHashtable @{LogName='Security';Id=@(4946,4947,4948,4949,4950,4954,4956,4957,4958);StartTime=(Get-Date).AddDays(-7)} -MaxEvents 80 |
        ForEach-Object { $message=[string]$_.Message; if($message.Length -gt 900){$message=$message.Substring(0,900)};[PSCustomObject]@{id=[int]$_.Id;record=[long]$_.RecordId;time=$_.TimeCreated.ToString('o');message=$message} }
    } catch { if($_.FullyQualifiedErrorId -notlike 'NoMatchingEventsFound*'){throw} }
  }
 })
 $result=[ordered]@{status='available';data=$Rows;captured_at=[DateTime]::UtcNow.ToString('o')}
 if($Section -eq 'apps'){
  try {
   $connections=@(Get-NetTCPConnection -State Established -ErrorAction Stop | Select-Object -First 200)
   $proc=@{}
   foreach($c in $connections){
    $pidKey=[int]$c.OwningProcess
    if(!$proc.ContainsKey($pidKey)){
     $p=Get-Process -Id $pidKey -ErrorAction SilentlyContinue
     $processName='';$processPath=''
     if($p){$processName=[string]$p.ProcessName;try{$processPath=[string]$p.Path}catch{}}
     $proc[$pidKey]=@{name=$processName;path=$processPath}
    }
   }
   $items=@(foreach($c in $connections){
    $p=$proc[[int]$c.OwningProcess]
    [PSCustomObject]@{pid=[int]$c.OwningProcess;name=$p.name;path=$p.path;local_address=[string]$c.LocalAddress;local_port=[int]$c.LocalPort;remote_address=[string]$c.RemoteAddress;remote_port=[int]$c.RemotePort;state=[string]$c.State}
   })
   $result['connections']=[PSCustomObject]@{status='available';data=$items;captured_at=[DateTime]::UtcNow.ToString('o')}
  }catch{$result['connections']=[PSCustomObject]@{status='unavailable';data=@();reason='Native process connection inventory unavailable'}}
 }
 if($Section -eq 'dns'){
  try{
   $resolvers=@(Get-DnsClientServerAddress -ErrorAction Stop | Select-Object -First 100 | ForEach-Object {
    [PSCustomObject]@{interface=[string]$_.InterfaceAlias;index=[int]$_.InterfaceIndex;family=[string]$_.AddressFamily;servers=@($_.ServerAddresses)}
   })
   $result['resolvers']=[PSCustomObject]@{status='available';data=$resolvers;captured_at=[DateTime]::UtcNow.ToString('o')}
  }catch{$result['resolvers']=[PSCustomObject]@{status='unavailable';data=@();reason='Configured resolver inventory unavailable'}}
 }
 if($Section -eq 'nat'){
  $result['sessions']=Read-NetShieldNatEvidence -Kind 'sessions'
  $result['mappings']=Read-NetShieldNatEvidence -Kind 'mappings'
  try {
   $labPath=Join-Path $env:LOCALAPPDATA 'CyberSentinel\netshield-nat-lab.json'
   if(Test-Path -LiteralPath $labPath -PathType Leaf){
    if((Get-Item -LiteralPath $labPath).Length -le 65536){
     $lab=Get-Content -LiteralPath $labPath -Raw -Encoding UTF8 | ConvertFrom-Json
     if($lab.schema -eq 1 -and $lab.scope -eq 'isolated Ubuntu WSL NAT lab'){$result['wsl_lab']=$lab}
    }
   }
  } catch { }
 }
 if($Section -eq 'zones'){
  try {
   $ips=@(Get-NetIPAddress -ErrorAction Stop | Select-Object -First 300 | ForEach-Object {
    [PSCustomObject]@{index=[int]$_.InterfaceIndex;address=[string]$_.IPAddress;prefix=[int]$_.PrefixLength;family=[string]$_.AddressFamily;state=[string]$_.AddressState}
   })
   $result['addresses']=[PSCustomObject]@{status='available';data=$ips;captured_at=[DateTime]::UtcNow.ToString('o')}
  } catch { $result['addresses']=[PSCustomObject]@{status='unavailable';data=@();reason='Native IP inventory unavailable'} }
  try {
   $fps=@(Get-NetFirewallProfile -PolicyStore ActiveStore -ErrorAction Stop | ForEach-Object {
    [PSCustomObject]@{name=[string]$_.Name;enabled=[string]$_.Enabled;inbound=[string]$_.DefaultInboundAction;outbound=[string]$_.DefaultOutboundAction}
   })
   $result['firewall_profiles']=[PSCustomObject]@{status='available';data=$fps;captured_at=[DateTime]::UtcNow.ToString('o')}
  } catch { $result['firewall_profiles']=[PSCustomObject]@{status='unavailable';data=@();reason='Native firewall profiles unavailable'} }
 }
 if($Section -eq 'zones' -or $Section -eq 'objects'){
  try {
   $labPath=Join-Path $env:LOCALAPPDATA 'CyberSentinel\netshield-zone-lab.json'
   if(Test-Path -LiteralPath $labPath -PathType Leaf){
    if((Get-Item -LiteralPath $labPath).Length -le 65536){
     $lab=Get-Content -LiteralPath $labPath -Raw -Encoding UTF8 | ConvertFrom-Json
     if($lab.schema -eq 1 -and $lab.scope -eq 'isolated Ubuntu WSL address and zone lab'){$result['wsl_zone_lab']=$lab}
    }
   }
  } catch { }
 }
 [PSCustomObject]$result | ConvertTo-Json -Depth 8 -Compress
} catch {
 [PSCustomObject]@{status='unavailable';data=@();captured_at=[DateTime]::UtcNow.ToString('o');reason=$_.Exception.Message.Substring(0,[Math]::Min(200,$_.Exception.Message.Length))} | ConvertTo-Json -Depth 5 -Compress
}
