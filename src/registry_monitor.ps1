$ErrorActionPreference='Stop'
[Console]::OutputEncoding=New-Object System.Text.UTF8Encoding($false)
$items=New-Object 'System.Collections.Generic.List[object]'
$sha=[Security.Cryptography.SHA256]::Create()
function Add-Record($kind,$id,$value) {
 if ($items.Count -ge 4096) {throw 'Record limit'}
 $json=ConvertTo-Json -InputObject $value -Compress -Depth 8
 $bytes=[Text.Encoding]::UTF8.GetBytes($json)
 if ($bytes.Length -gt 65536) {throw 'Value limit'}
 $hash=[BitConverter]::ToString($sha.ComputeHash($bytes)).Replace('-','').ToLowerInvariant()
 $items.Add(@{kind=$kind;id=[string]$id;sha256=$hash})
}
try {
 foreach ($h in @('HKLM:','HKCU:')) {
  foreach ($sub in @('Software\Microsoft\Windows\CurrentVersion\Run','Software\Microsoft\Windows\CurrentVersion\RunOnce')) {
   $path="$h\$sub"
   if (Test-Path -LiteralPath $path) {
    $key=Get-Item -LiteralPath $path
    foreach ($name in $key.GetValueNames()) {
     Add-Record 'registry' "$path\$name" ([ordered]@{type=[string]$key.GetValueKind($name);value=$key.GetValue($name,$null,[Microsoft.Win32.RegistryValueOptions]::DoNotExpandEnvironmentNames)})
    }
   }
  }
 }
 foreach ($s in Get-CimInstance Win32_Service) {Add-Record 'service' $s.Name ([ordered]@{path=$s.PathName;mode=$s.StartMode;account=$s.StartName})}
 foreach ($t in Get-ScheduledTask) {Add-Record 'task' ($t.TaskPath+$t.TaskName) ([ordered]@{actions=@($t.Actions | Select-Object Execute,Arguments,WorkingDirectory,ClassId,Data);triggers=@($t.Triggers | Select-Object Enabled,StartBoundary,EndBoundary);enabled=$t.Settings.Enabled;principal=$t.Principal.UserId})}
 foreach ($scope in @('Startup','CommonStartup')) {
  $dir=[Environment]::GetFolderPath($scope)
  if ($dir -and (Test-Path -LiteralPath $dir)) {foreach ($f in Get-ChildItem -LiteralPath $dir -File -Force) {if ($f.Attributes -band [IO.FileAttributes]::ReparsePoint) {throw 'Reparse point'};if ($f.Length -gt 67108864) {throw 'Startup file limit'};Add-Record 'startup' $f.FullName @{hash=(Get-FileHash -LiteralPath $f.FullName -Algorithm SHA256).Hash}}}
 }
 $out=ConvertTo-Json -InputObject @{schema_version=1;items=@($items.ToArray())} -Compress -Depth 5
 if ([Text.Encoding]::UTF8.GetByteCount($out) -gt 1048576) {throw 'Snapshot limit'}
 [Console]::WriteLine($out)
} finally {$sha.Dispose()}
