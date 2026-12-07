# Copyright 2026 The CyberSentinel contributors
# SPDX-License-Identifier: Apache-2.0
# Read-only Windows Security audit event collection; no audit setting changes.
$ErrorActionPreference='Stop'
$ProgressPreference='SilentlyContinue'
[Console]::OutputEncoding=New-Object System.Text.UTF8Encoding($false)
$ids=@(4946,4947,4948,4949,4950,4951,4952,4953,4954,4956,4957,4958,4719,1102)
$start=(Get-Date).AddDays(-7)
function Limit-Text($value,[int]$limit){
    $s=[string]$value
    if($s.Length -gt $limit){return $s.Substring(0,$limit)}
    return $s
}
try{
    $events=@()
    try{$events=@(Get-WinEvent -FilterHashtable @{LogName='Security';Id=$ids;StartTime=$start} -MaxEvents 201 -ErrorAction Stop)}
    catch{if($_.FullyQualifiedErrorId -notlike 'NoMatchingEventsFound*'){throw}}
    $rows=@(foreach($e in ($events | Select-Object -First 200)){
        $fields=[ordered]@{}
        try{
            [xml]$xml=$e.ToXml()
            $i=0
            foreach($field in $xml.Event.EventData.Data){
                if($i -ge 30){break}
                $key=Limit-Text $field.Name 100
                if(-not $key){$key="Field$i"}
                if($fields.Contains($key)){$key="$key-$i"}
                $fields[$key]=Limit-Text $field.'#text' 400
                $i++
            }
        }catch{}
        $msg='';try{$msg=Limit-Text $e.Message 2400}catch{}
        [PSCustomObject]@{id=[int]$e.Id;record=[long]$e.RecordId;time=$e.TimeCreated.ToUniversalTime().ToString('o');provider=[string]$e.ProviderName;computer=[string]$e.MachineName;level=[string]$e.LevelDisplayName;message=$msg;fields=$fields}
    })
    $result=@{status='available';data=$rows;truncated=($events.Count -gt 200);window_start=$start.ToUniversalTime().ToString('o');captured_at=[datetime]::UtcNow.ToString('o');max_records=200}
}catch{
    $result=@{status='unavailable';data=@();reason=$_.Exception.GetType().Name;captured_at=[datetime]::UtcNow.ToString('o');window_start=$start.ToUniversalTime().ToString('o');max_records=200}
}
$result | ConvertTo-Json -Depth 7 -Compress
