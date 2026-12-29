#Requires -Version 7.3
#Requires -RunAsAdministrator
[CmdletBinding(SupportsShouldProcess,ConfirmImpact='High')]
param()
$ErrorActionPreference='Stop'
if(-not [Environment]::Is64BitProcess){throw 'Use 64-bit PowerShell 7.'}
$dest=Join-Path ([Environment]::GetFolderPath('ProgramFiles')) 'Vigil Guard'
$service=Get-Service -Name VigilGuard -ErrorAction SilentlyContinue
if($service) {
    $expected='"'+(Join-Path $dest 'VigilGuard.exe')+'" --service'
    $registered=Get-ItemPropertyValue -LiteralPath 'HKLM:\SYSTEM\CurrentControlSet\Services\VigilGuard' -Name ImagePath
    if($expected -ne $registered){throw 'Unexpected service image path. No changes were made.'}
}
if(-not $PSCmdlet.ShouldProcess($dest,'Remove the VigilGuard service and the named installation files')){return}
if($service){
    Stop-Service -Name VigilGuard
    Remove-Service -Name VigilGuard
    if([Diagnostics.EventLog]::SourceExists('VigilGuard')){[Diagnostics.EventLog]::DeleteEventSource('VigilGuard')}
}
$rules=Join-Path $dest 'rules'
foreach($dir in @($dest,$rules)) {
    if((Test-Path -LiteralPath $dir) -and ((Get-Item -LiteralPath $dir -Force).Attributes -band [IO.FileAttributes]::ReparsePoint)){
        throw 'Unexpected reparse point in installation directory.'
    }
}
foreach($name in @('VigilGuard.exe','yara_x_capi.dll','rules\vigil.vdb','folder.txt','enable-updates.txt')){
    $file=Join-Path $dest $name
    if(Test-Path -LiteralPath $file -PathType Leaf){Remove-Item -LiteralPath $file}
}
foreach($dir in @($rules,$dest)){
    if((Test-Path -LiteralPath $dir) -and -not (Get-ChildItem -LiteralPath $dir -Force)){
        [IO.Directory]::Delete($dir,$false)
    }
}
