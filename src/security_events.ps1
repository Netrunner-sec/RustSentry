$ErrorActionPreference='Stop'
[Console]::OutputEncoding=New-Object System.Text.UTF8Encoding($false)
$items=New-Object 'System.Collections.Generic.List[object]'
$channels=New-Object 'System.Collections.Generic.List[object]'
foreach($channel in @('Security','System','Application','Microsoft-Windows-PowerShell/Operational','Microsoft-Windows-Sysmon/Operational')) {
 $status='ok'
 try {
  $log=Get-WinEvent -ListLog $channel -ErrorAction Stop
  if (!$log.IsEnabled) {$status='disabled'} else {
   try {$events=@(Get-WinEvent -LogName $channel -MaxEvents 100 -ErrorAction Stop)} catch {if ($_.FullyQualifiedErrorId -like 'NoMatchingEventsFound*') {$events=@()} else {throw}}
   foreach($e in $events) {
    if ($null -eq $e.RecordId -or $null -eq $e.TimeCreated) {throw 'Missing event identity'}
    $items.Add(@{channel=$channel;record_id=[long]$e.RecordId;event_id=[int]$e.Id;provider=[string]$e.ProviderName;timestamp=$e.TimeCreated.ToUniversalTime().ToString('o');level=[int]$e.Level})
   }
  }
 } catch {$status='unavailable'}
 $channels.Add(@{channel=$channel;status=$status})
}
$out=ConvertTo-Json -InputObject @{schema_version=1;items=@($items.ToArray());channels=@($channels.ToArray())} -Depth 5 -Compress
if ([Text.Encoding]::UTF8.GetByteCount($out) -gt 1048576) {throw 'Snapshot limit'}
[Console]::WriteLine($out)
