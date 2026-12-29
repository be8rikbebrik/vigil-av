#Requires -Version 7.3
#Requires -RunAsAdministrator
[CmdletBinding(SupportsShouldProcess)]
param(
    [Parameter(Mandatory)][string]$Folder,
    [switch]$UpdateDatabase
)
# Installed from the unzipped Windows release. Only the engine and its signed database are copied.
$ErrorActionPreference='Stop'
$PSNativeCommandArgumentPassing='Standard'
if(-not [Environment]::Is64BitProcess){throw 'Use 64-bit PowerShell 7.'}
$folderInfo=Get-Item -LiteralPath $Folder -Force
if(-not $folderInfo.PSIsContainer -or $folderInfo.FullName -notmatch '^[A-Za-z]:\\.' -or $folderInfo.FullName -match '[\x00-\x1f]'){
    throw 'Select an existing, dedicated local folder visible to LocalService.'
}
for($parent=$folderInfo;$null -ne $parent;$parent=$parent.Parent) {
    if($parent.Attributes -band [IO.FileAttributes]::ReparsePoint){throw 'Reparse points are not supported.'}
}
$dest=Join-Path ([Environment]::GetFolderPath('ProgramFiles')) 'Vigil Guard'
$source=Split-Path -Parent $PSScriptRoot
$required=@('VigilGuard.exe','yara_x_capi.dll','rules\vigil.vdb')
if((Test-Path -LiteralPath $dest) -or (Get-Service -Name VigilGuard -ErrorAction SilentlyContinue) -or [Diagnostics.EventLog]::SourceExists('VigilGuard')){
    throw 'Installation directory, service or event source already exists. Review the existing installation first.'
}
foreach($name in $required){
    $item=Get-Item -LiteralPath (Join-Path $source $name)
    if($item.PSIsContainer -or ($item.Attributes -band [IO.FileAttributes]::ReparsePoint)){throw "Invalid file $name"}
}
if(-not $PSCmdlet.ShouldProcess($folderInfo.FullName,'Install the read-only VigilGuard Windows service with automatic startup')){return}
[void](New-Item -ItemType Directory -Path $dest)
[void](New-Item -ItemType Directory -Path (Join-Path $dest 'rules'))
foreach($name in $required) {
    $from=Join-Path $source $name
    $to=Join-Path $dest $name
    Copy-Item -LiteralPath $from -Destination $to
    if((Get-FileHash -LiteralPath $from).Hash -ne (Get-FileHash -LiteralPath $to).Hash){throw "Copy failed for $name"}
}
[IO.File]::WriteAllText((Join-Path $dest 'folder.txt'),$folderInfo.FullName)
if($UpdateDatabase){[IO.File]::WriteAllText((Join-Path $dest 'enable-updates.txt'),'daily')}
$binary='"'+(Join-Path $dest 'VigilGuard.exe')+'" --service'
$sc=Join-Path ([Environment]::SystemDirectory) 'sc.exe'
& $sc create VigilGuard binPath= $binary start= auto obj= 'NT AUTHORITY\LocalService' DisplayName= 'Vigil Guard'
if($LASTEXITCODE -ne 0){throw 'Service registration failed. Review the files in Program Files\Vigil Guard.'}
[Diagnostics.EventLog]::CreateEventSource('VigilGuard','Application')
Start-Service -Name VigilGuard
Get-Service -Name VigilGuard | Select-Object Name,Status,StartType
