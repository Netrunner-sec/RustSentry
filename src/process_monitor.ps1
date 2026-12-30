$ErrorActionPreference='Stop'
$ProgressPreference='SilentlyContinue'
[Console]::OutputEncoding=New-Object System.Text.UTF8Encoding($false)
$items=@(Get-CimInstance Win32_Process -OperationTimeoutSec 20 | ForEach-Object {
 $created=$null
 if ($_.CreationDate) { $created=$_.CreationDate.ToUniversalTime().ToString('o') }
 [ordered]@{pid=[uint32]$_.ProcessId;ppid=[uint32]$_.ParentProcessId;name=[string]$_.Name;path=$_.ExecutablePath;created=$created;memory=[uint64]$_.WorkingSetSize;cpu_100ns=([uint64]$_.KernelModeTime+[uint64]$_.UserModeTime)}
})
[ordered]@{schema_version=1;items=$items} | ConvertTo-Json -Depth 5 -Compress
