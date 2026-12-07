# Copyright 2026 The CyberSentinel contributors
# SPDX-License-Identifier: Apache-2.0
# Explicit, narrowly scoped, reversible test against a service on your own WSL VM.
[CmdletBinding()]
param([string]$Distro='Ubuntu')
$ErrorActionPreference='Stop'
$ProgressPreference='SilentlyContinue'
if (-not ([Security.Principal.WindowsPrincipal][Security.Principal.WindowsIdentity]::GetCurrent()).IsInRole([Security.Principal.WindowsBuiltInRole]::Administrator)) { throw 'Run in Administrator PowerShell.' }
$Dir=Join-Path $env:LOCALAPPDATA 'CyberSentinel'
New-Item -ItemType Directory -Force -Path $Dir | Out-Null
$Report=Join-Path $Dir 'netshield-policy-lab.json'
$Run=[guid]::NewGuid().ToString('N')
$Rule="CyberSentinel-NetShield-Lab-$Run"
$Port=Get-Random -Minimum 49152 -Maximum 65535
$Program=(Get-Process -Id $PID).Path
$Proof=[ordered]@{schema=1;run_id=$Run;status='running';updated_at='';active_rule_verified=$false;started_at=[DateTime]::UtcNow.ToString('o');target='';port=$Port;program=$Program;rule_name=$Rule;phases=@();cleanup='not_required';note='Authorized local WSL lab only. No simulated verdicts.'}
function Save-Proof {
  $Proof.updated_at=[DateTime]::UtcNow.ToString('o')
  $tmp="$Report.$Run.tmp"
  [IO.File]::WriteAllText($tmp,($Proof|ConvertTo-Json -Depth 6),[Text.UTF8Encoding]::new($false))
  if(Test-Path -LiteralPath $Report){[IO.File]::Replace($tmp,$Report,[NullString]::Value)}else{[IO.File]::Move($tmp,$Report)}
}
function Probe {
 param([string]$Phase)
 $client=[Net.Sockets.TcpClient]::new()
 $sw=[Diagnostics.Stopwatch]::StartNew()
 $result='not_connected';$reason=''
 try {
   $task=$client.ConnectAsync($Address,$Port)
   if($task.Wait(2500) -and $client.Connected){
     $result='unexpected_response'
     $client.ReceiveTimeout=1500
     $reader=[IO.StreamReader]::new($client.GetStream())
     $reply=$reader.ReadLine()
     if($reply -ceq $Run){$result='connected'}else{$reason='Dedicated TCP listener identity could not be verified'}
   }else{$reason='Connection timed out'}
 }catch{$reason=$_.Exception.GetBaseException().Message}
 finally{$sw.Stop();$client.Dispose()}
 $obj=[ordered]@{phase=$Phase;result=$result;elapsed_ms=[int]$sw.ElapsedMilliseconds;time=[DateTime]::UtcNow.ToString('o');reason=$reason}
 $Proof.phases+=@($obj);Save-Proof
 Write-Host "$Phase : $result ($($obj.elapsed_ms) ms)"
 return $result
}
$job=$null;$created=$false
Save-Proof
try {
  # Use only the VM's own eth0 IPv4 address, never an arbitrary network target.
  $raw=(& wsl.exe -d $Distro -- ip -4 -o addr show dev eth0 scope global 2>&1 | Out-String)
  if($LASTEXITCODE -ne 0 -or $raw -notmatch 'inet\s+(\d+\.\d+\.\d+\.\d+)/'){throw 'No WSL eth0 IPv4 address found.'}
  $Address=$Matches[1];$octets=$Address.Split('.')|ForEach-Object{[int]$_}
  if(-not ($octets[0] -eq 10 -or ($octets[0] -eq 172 -and $octets[1] -ge 16 -and $octets[1] -le 31) -or ($octets[0] -eq 192 -and $octets[1] -eq 168))){throw 'WSL target must be a private IPv4 address.'}
  if(Get-NetIPAddress -AddressFamily IPv4 -ErrorAction Stop | Where-Object {$_.IPAddress -eq $Address}){throw 'WSL shares the Windows host address; this test requires an isolated WSL NAT address.'}
  $Proof.target=$Address;Save-Proof
  # Minimal TCP listener, no files served. It terminates itself within 90 seconds.
  $listener=@'
import socket,sys,time
address,port,marker=sys.argv[1],int(sys.argv[2]),sys.argv[3]
with socket.socket() as s:
    s.bind((address,port));s.listen(4);s.settimeout(1)
    end=time.monotonic()+90
    while time.monotonic()<end:
        try:
            conn,_=s.accept()
            with conn:
                try: conn.sendall(marker.encode('ascii')+b'\n')
                except OSError: pass
        except socket.timeout:
            pass
'@
  $job=Start-Job -ArgumentList $Distro,$Address,$Port,$listener,$Run -ScriptBlock {
    param($d,$a,$p,$code,$marker)
    $code | & wsl.exe -d $d -- python3 -u - $a $p $marker
  }
  Start-Sleep -Seconds 3
  $baseline=Probe 'baseline'
  if($baseline -ne 'connected'){throw 'Baseline connection failed; no firewall rule was created.'}
  if(Get-NetFirewallRule -PolicyStore PersistentStore -Name $Rule -ErrorAction SilentlyContinue){throw 'Unexpected duplicate rule ID.'}
  # Block only this PowerShell executable, the VM private IP, and the dedicated TCP test port.
  $created=$true
  New-NetFirewallRule -Name $Rule -DisplayName 'CyberSentinel temporary policy lab' -Direction Outbound -Action Block -Enabled True -Protocol TCP -RemoteAddress $Address -RemotePort $Port -Program $Program -Profile Any -PolicyStore PersistentStore | Out-Null
  $Proof.cleanup='pending';Save-Proof
  Start-Sleep -Seconds 2
  $effective=Get-NetFirewallRule -Name $Rule -PolicyStore ActiveStore -ErrorAction SilentlyContinue
  if(-not $effective -or [string]$effective.Enabled -ne 'True' -or [string]$effective.Action -ne 'Block'){throw 'Temporary rule not visible in ActiveStore; cannot verify enforcement.'}
  $Proof.active_rule_verified=$true;Save-Proof
  $blocked=Probe 'rule_enabled'
  $Proof.status='testing';Save-Proof
} catch {
  $Proof.status='inconclusive';$Proof.note=$_.Exception.Message;Save-Proof
} finally {
  if($created){
    try {
      $r=Get-NetFirewallRule -Name $Rule -PolicyStore PersistentStore -ErrorAction SilentlyContinue
      if($r){Remove-NetFirewallRule -Name $Rule -PolicyStore PersistentStore -ErrorAction Stop}
      if(Get-NetFirewallRule -Name $Rule -PolicyStore PersistentStore -ErrorAction SilentlyContinue){throw 'Rule still exists in PersistentStore.'}
      Start-Sleep -Seconds 2
      if(Get-NetFirewallRule -Name $Rule -PolicyStore ActiveStore -ErrorAction SilentlyContinue){throw 'Rule still exists in ActiveStore.'}
      $Proof.cleanup='removed';Save-Proof
      Start-Sleep -Seconds 2
      $restored=Probe 'rule_removed'
      if($Proof.active_rule_verified -and $baseline -eq 'connected' -and $blocked -eq 'not_connected' -and $restored -eq 'connected'){
        $Proof.status='validated';$Proof.note='Baseline connected, scoped rule active and connection failed, then connection restored after cleanup. Controlled connectivity evidence; not proof of a specific firewall log line.'
      }else{$Proof.status='inconclusive';$Proof.note='The expected three-stage result was not fully observed. No enforcement claim is made.'}
    }catch{$Proof.status='cleanup_required';$Proof.cleanup='verify_manually';$Proof.note=$_.Exception.Message;Write-Warning "Verify and remove this exact test rule: $Rule"}
  }
  if($job){Stop-Job -Job $job -ErrorAction SilentlyContinue;Remove-Job -Job $job -Force -ErrorAction SilentlyContinue}
  Save-Proof
}
Write-Host "Policy lab: $($Proof.status). Cleanup: $($Proof.cleanup)."
Write-Host "Evidence: $Report"
