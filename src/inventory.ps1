$ErrorActionPreference='Stop'
$ProgressPreference='SilentlyContinue'
[Console]::OutputEncoding=New-Object System.Text.UTF8Encoding($false)
function Section([scriptblock]$Query) {
 try { $items=@(& $Query); @{status='ok';items=$items} }
 catch { @{status='unavailable';items=@()} }
}
$result=[ordered]@{
 schema_version=1
 captured_at=[DateTime]::UtcNow.ToString('o')
 host=(Section { Get-CimInstance Win32_ComputerSystem | Select-Object Name,Manufacturer,Model })
 os=(Section { Get-CimInstance Win32_OperatingSystem | Select-Object Caption,Version,BuildNumber,OSArchitecture })
 cpu=(Section { Get-CimInstance Win32_Processor | Select-Object Name,NumberOfCores,NumberOfLogicalProcessors,MaxClockSpeed })
 memory=(Section { Get-CimInstance Win32_PhysicalMemory | Select-Object Capacity,Speed })
 disks=(Section { Get-CimInstance Win32_DiskDrive | Select-Object Model,Size,InterfaceType })
 volumes=(Section { Get-CimInstance Win32_LogicalDisk -Filter 'DriveType=3' | Select-Object DeviceID,FileSystem,Size,FreeSpace })
 network=(Section { Get-CimInstance Win32_NetworkAdapter -Filter 'PhysicalAdapter=True' | Select-Object Name,NetConnectionID,NetEnabled,Speed })
 software=(Section { Get-ItemProperty -Path 'HKLM:\SOFTWARE\Microsoft\Windows\CurrentVersion\Uninstall\*','HKLM:\SOFTWARE\WOW6432Node\Microsoft\Windows\CurrentVersion\Uninstall\*','HKCU:\SOFTWARE\Microsoft\Windows\CurrentVersion\Uninstall\*' -ErrorAction SilentlyContinue | Where-Object DisplayName | Select-Object DisplayName,DisplayVersion,Publisher -Unique })
 firmware=(Section { Get-CimInstance Win32_BIOS | Select-Object Manufacturer,SMBIOSBIOSVersion })
}
$result | ConvertTo-Json -Depth 6 -Compress
