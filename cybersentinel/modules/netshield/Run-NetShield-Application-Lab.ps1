# Copyright 2026 The CyberSentinel contributors
# SPDX-License-Identifier: Apache-2.0
# Isolated, reversible lab: Windows application-scoped outbound policy, dedicated WSL listener.
[CmdletBinding()]
param([string]$Distro='Ubuntu')
$ErrorActionPreference='Stop';$ProgressPreference='SilentlyContinue'
if(-not ([Security.Principal.WindowsPrincipal][Security.Principal.WindowsIdentity]::GetCurrent()).IsInRole([Security.Principal.WindowsBuiltInRole]::Administrator)){throw 'Run in Administrator PowerShell.'}
$Root=(Resolve-Path "$PSScriptRoot\..\..\..").Path
$Python=Join-Path $Root '.venv-detection\Scripts\python.exe'
if(!(Test-Path -LiteralPath $Python)){throw 'Project Python is unavailable.'}
$TargetProgram=(Get-Process -Id $PID).Path
# Resolve the actual running interpreter (venv launchers may redirect).
$ControlProgram=(& $Python -c "import ctypes; b=ctypes.create_unicode_buffer(32768); ctypes.windll.kernel32.GetModuleFileNameW(None,b,len(b)); print(b.value)" | Out-String).Trim()
if($LASTEXITCODE -ne 0 -or !(Test-Path -LiteralPath $ControlProgram) -or $ControlProgram -eq $TargetProgram){throw 'Could not verify distinct client executables.'}
$Dir=Join-Path $env:LOCALAPPDATA 'CyberSentinel'
New-Item -ItemType Directory -Path $Dir -Force | Out-Null
$Report=Join-Path $Dir 'netshield-app-lab.json'
$LockPath=Join-Path $Dir 'netshield-app-lab.lock'
$Lock=[IO.File]::Open($LockPath,[IO.FileMode]::OpenOrCreate,[IO.FileAccess]::ReadWrite,[IO.FileShare]::None)
$Run=[guid]::NewGuid().ToString('N');$Rule="CyberSentinel-AppLab-$Run"
$Proof=[ordered]@{schema=1;scope='isolated Windows application policy lab';state='testing';run_id=$Run;captured_at='';target='';port=0;target_program=$TargetProgram;control_program=$ControlProgram;rule_name=$Rule;active_rule_verified=$false;cleanup='not_required';tests=@();note=''}
$job=$null;$created=$false;$Address='';$Port=0
function Save-Proof {
 $Proof.captured_at=[DateTime]::UtcNow.ToString('o')
 $tmp="$Report.$Run.tmp"
 try {
  [IO.File]::WriteAllText($tmp,($Proof|ConvertTo-Json -Depth 8),[Text.UTF8Encoding]::new($false))
  for($i=0;$i -lt 30;$i++){
   try{if(Test-Path -LiteralPath $Report){[IO.File]::Replace($tmp,$Report,[NullString]::Value)}else{[IO.File]::Move($tmp,$Report)};return}catch{if($i -eq 29){throw};Start-Sleep -Milliseconds 100}
  }
 }finally{if(Test-Path -LiteralPath $tmp){Remove-Item -LiteralPath $tmp -Force -ErrorAction SilentlyContinue}}
}
function Probe {
 param([string]$Name,[bool]$Control,[string]$Expected)
 $sw=[Diagnostics.Stopwatch]::StartNew();$outcome='not_connected';$reason=''
 if($Control){
  $code=@'
import socket,sys
try:
    s=socket.create_connection((sys.argv[1],int(sys.argv[2])),2.5)
except OSError:
    print("not_connected")
else:
    with s:
        s.settimeout(2)
        try:
            data=s.makefile("rb").readline(256).strip()
            print("connected" if data==sys.argv[3].encode("ascii") else "unexpected_response")
        except OSError: print("unexpected_response")
'@
  $outcome=($code | & $Python - $Address $Port $Run | Out-String).Trim()
  if($LASTEXITCODE -ne 0 -or $outcome -notin @('connected','not_connected','unexpected_response')){$outcome='unexpected_response'}
 }else{
  $client=[Net.Sockets.TcpClient]::new()
  try{
   $task=$client.ConnectAsync($Address,$Port)
   if($task.Wait(2500) -and $client.Connected){
    $outcome='unexpected_response';$client.ReceiveTimeout=1500
    $reader=[IO.StreamReader]::new($client.GetStream())
    if($reader.ReadLine() -ceq $Run){$outcome='connected'}
   }
  }catch{$reason=$_.Exception.GetBaseException().Message}finally{$client.Dispose()}
 }
 $sw.Stop()
 $program=if($Control){$ControlProgram}else{$TargetProgram}
 $passed=($outcome -eq $Expected)
 $Proof.tests+=@([ordered]@{name=$Name;program=$program;observed=$outcome;expected=$Expected;verified=$passed;elapsed_ms=[int]$sw.ElapsedMilliseconds;reason=$reason})
 Save-Proof
 Write-Host "$Name : $outcome | verified=$passed"
 return $passed
}
try{
 Save-Proof
 $raw=(& wsl.exe -d $Distro -u root --exec /usr/sbin/ip -4 -o addr show dev eth0 scope global 2>$null | Out-String)
 if($LASTEXITCODE -ne 0 -or $raw -notmatch 'inet\s+(\d+\.\d+\.\d+\.\d+)/'){throw 'No WSL eth0 IPv4 address.'}
 $Address=$Matches[1];$octets=$Address.Split('.')|ForEach-Object{[int]$_}
 if(-not($octets[0] -eq 10 -or ($octets[0] -eq 172 -and $octets[1] -ge 16 -and $octets[1] -le 31) -or ($octets[0] -eq 192 -and $octets[1] -eq 168))){throw 'WSL must use a private NAT address.'}
 if(Get-NetIPAddress -AddressFamily IPv4 | Where-Object {$_.IPAddress -eq $Address}){throw 'WSL shares the host address; this lab requires isolated WSL NAT.'}
 $Port=Get-Random -Minimum 49152 -Maximum 65535;$Proof.target=$Address;$Proof.port=$Port
 $listener=@'
import socket,sys,time
with socket.socket() as s:
    s.bind((sys.argv[1],int(sys.argv[2])));s.listen(8);s.settimeout(1)
    end=time.monotonic()+100
    while time.monotonic()<end:
        try: c,_=s.accept()
        except socket.timeout: continue
        with c:
            try: c.sendall(sys.argv[3].encode("ascii")+b"\n")
            except OSError: pass
'@
 $job=Start-Job -ArgumentList $Distro,$Address,$Port,$listener,$Run -ScriptBlock {param($d,$a,$p,$code,$m);$code | & wsl.exe -d $d -u root --exec /usr/bin/python3 -u - $a $p $m}
 Start-Sleep -Seconds 3
 if(!(Probe 'Target baseline' $false 'connected')){throw 'Target baseline failed; no rule created.'}
 if(!(Probe 'Control baseline' $true 'connected')){throw 'Control baseline failed; no rule created.'}
 if(Get-NetFirewallRule -PolicyStore PersistentStore -Name $Rule -ErrorAction SilentlyContinue){throw 'Duplicate rule name.'}
 $created=$true;$Proof.cleanup='pending';Save-Proof
 New-NetFirewallRule -Name $Rule -DisplayName 'CyberSentinel temporary application lab' -Direction Outbound -Action Block -Enabled True -Protocol TCP -RemoteAddress $Address -RemotePort $Port -Program $TargetProgram -Profile Any -PolicyStore PersistentStore | Out-Null
 Start-Sleep -Seconds 2
 $effective=Get-NetFirewallRule -Name $Rule -PolicyStore ActiveStore -ErrorAction Stop
 $app=$effective | Get-NetFirewallApplicationFilter
 $ports=$effective | Get-NetFirewallPortFilter
 $addr=$effective | Get-NetFirewallAddressFilter
 if([string]$effective.Enabled -ne 'True' -or [string]$effective.Action -ne 'Block' -or [string]$effective.Direction -ne 'Outbound' -or [string]$app.Program -ne $TargetProgram -or [string]$ports.RemotePort -ne [string]$Port -or ([string]$addr.RemoteAddress -notin @($Address,"$Address/32"))){throw 'Active rule scope verification failed.'}
 $Proof.active_rule_verified=$true;Save-Proof
 $blocked=Probe 'Target blocked' $false 'not_connected'
 $control=Probe 'Control unaffected' $true 'connected'
}catch{$Proof.state='inconclusive';$Proof.note=$_.Exception.Message}
finally{
 if($created){
  try{
   if(Get-NetFirewallRule -Name $Rule -PolicyStore PersistentStore -ErrorAction SilentlyContinue){Remove-NetFirewallRule -Name $Rule -PolicyStore PersistentStore -ErrorAction Stop}
   Start-Sleep -Seconds 2
   if((Get-NetFirewallRule -Name $Rule -PolicyStore PersistentStore -ErrorAction SilentlyContinue) -or (Get-NetFirewallRule -Name $Rule -PolicyStore ActiveStore -ErrorAction SilentlyContinue)){throw 'Temporary rule still present.'}
   $Proof.cleanup='complete'
   if($Proof.active_rule_verified -and $Proof.tests.Count -eq 4){
    $recovered=Probe 'Target restored' $false 'connected'
    if($blocked -and $control -and $recovered){$Proof.state='passed';$Proof.note='Target blocked, separate control application connected, target recovered after exact rule removal.'}else{$Proof.state='inconclusive';$Proof.note='Expected application-specific outcomes not fully observed.'}
   }else{$Proof.state='inconclusive'}
  }catch{$Proof.state='cleanup_required';$Proof.cleanup='verify_manually';$Proof.note=$_.Exception.Message;Write-Warning "Check exact temporary rule: $Rule"}
 }else{$Proof.cleanup='complete'}
 try{if($job){Stop-Job -Job $job -ErrorAction SilentlyContinue;Remove-Job -Job $job -Force -ErrorAction SilentlyContinue};Save-Proof}finally{$Lock.Dispose()}
}
Write-Host "APPLICATION LAB: $($Proof.state.ToUpperInvariant()) | Cleanup: $($Proof.cleanup)"
Write-Host "Evidence: $Report"
if($Proof.state -ne 'passed'){exit 1}
