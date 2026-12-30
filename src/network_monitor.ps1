$ErrorActionPreference='Stop'
$ProgressPreference='SilentlyContinue'
[Console]::OutputEncoding=New-Object System.Text.UTF8Encoding($false)
$items=@(Get-NetTCPConnection | ForEach-Object { [ordered]@{protocol='tcp';local_address=[string]$_.LocalAddress;local_port=[uint16]$_.LocalPort;remote_address=[string]$_.RemoteAddress;remote_port=[uint16]$_.RemotePort;state=[string]$_.State;pid=[uint32]$_.OwningProcess} })
$items+=@(Get-NetUDPEndpoint | ForEach-Object { [ordered]@{protocol='udp';local_address=[string]$_.LocalAddress;local_port=[uint16]$_.LocalPort;remote_address=$null;remote_port=$null;state=$null;pid=[uint32]$_.OwningProcess} })
[ordered]@{schema_version=1;items=$items} | ConvertTo-Json -Depth 5 -Compress
