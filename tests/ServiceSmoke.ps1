#Requires -Version 7.3
#Requires -RunAsAdministrator
# Never install a service as a side effect of a local build.
$ErrorActionPreference='Stop'
if($env:GITHUB_ACTIONS -ne 'true' -or $env:RUNNER_ENVIRONMENT -ne 'github-hosted'){
    throw 'Only run this smoke test on a disposable GitHub-hosted Windows runner.'
}
$dir=Join-Path $env:PUBLIC ('Vigil-CI-'+[guid]::NewGuid().ToString('N'))
$bin=Join-Path (Split-Path -Parent $PSScriptRoot) 'dist/0.3.0'
if(Get-Service -Name VigilGuard -ErrorAction SilentlyContinue){throw 'Unexpected existing service.'}
[void](New-Item -ItemType Directory -Path $dir)
$file=Join-Path $dir 'example.pdf.js'
try {
    & "$bin/tools/Install-Service.ps1" -Folder $dir
    $registered=Get-ItemPropertyValue -LiteralPath 'HKLM:\SYSTEM\CurrentControlSet\Services\VigilGuard' -Name ObjectName
    if($registered -ne 'NT AUTHORITY\LocalService'){throw 'Not using the restricted service account.'}
    '// harmless test of the double extension check' | Set-Content -LiteralPath $file
    $limit=[DateTime]::UtcNow.AddSeconds(50)
    do {
        $state=(Get-Service -Name VigilGuard).Status
        if($state -ne 'Running'){
            Get-WinEvent -FilterHashtable @{LogName='Application'; StartTime=(Get-Date).AddMinutes(-2)} -MaxEvents 12 -ErrorAction SilentlyContinue |
                Where-Object { $_.ProviderName -eq 'VigilGuard' -or $_.Message -match 'VigilGuard' } |
                Format-List ProviderName,Id,Message
            throw "Service entered state $state"
        }
        $events=Get-WinEvent -FilterHashtable @{LogName='Application';ProviderName='VigilGuard';Id=310} -ErrorAction SilentlyContinue
        if($events | Where-Object {($_.Properties.Value -join ' ').Contains('example.pdf.js')}){ break }
        Start-Sleep -Milliseconds 650
    }while([DateTime]::UtcNow -lt $limit)
    if(-not ($events | Where-Object {($_.Properties.Value -join ' ').Contains('example.pdf.js')})){throw 'No VigilGuard event for the inert file.'}
    if(-not (Test-Path -LiteralPath $file)){throw 'Service modified the original.'}
    'Verified LocalService, filesystem event, warning and unmodified source.'
} finally {
    & "$bin/tools/Remove-Service.ps1" -Confirm:$false
    if(Test-Path -LiteralPath $file){ Remove-Item -LiteralPath $file }
    [IO.Directory]::Delete($dir,$false)
}
if(Get-Service -Name VigilGuard -ErrorAction SilentlyContinue){throw 'Service still registered.'}
