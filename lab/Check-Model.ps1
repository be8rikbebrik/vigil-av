#Requires -Version 7.3
[CmdletBinding()]
param([switch]$NugetControls,[switch]$SystemControls)
$ErrorActionPreference='Stop'
Set-Location -LiteralPath (Split-Path -Parent $PSScriptRoot)
$compiler=Join-Path $env:WINDIR 'Microsoft.NET\Framework64\v4.0.30319\csc.exe'
$flags=@('/nologo','/utf8output','/codepage:65001','/optimize+','/platform:x64','/r:System.IO.Compression.dll')
$model='.build\lab\wide\risk.bin'
& $compiler @flags /out:.build\eval-model.exe src\PeRisk.cs lab\Evaluate.cs
if($LASTEXITCODE -ne 0){throw 'Evaluator compilation failed.'}
& .\.build\eval-model.exe $model .build\lab\wide\followup.bin
if($LASTEXITCODE -ne 0){throw 'C# and training scores diverged.'}
if($NugetControls){
    & $compiler @flags /out:.build\nuget-controls.exe src\PeRisk.cs lab\NugetControls.cs
    if($LASTEXITCODE -ne 0){throw 'NuGet controls compilation failed.'}
    & .\.build\nuget-controls.exe $model lab\nuget.sha256 .build\lab\controls
    if($LASTEXITCODE -ne 0){throw 'NuGet controls failed.'}
}
if($SystemControls){
    & $compiler @flags /r:System.Web.Extensions.dll /r:System.Security.dll /resource:db\signer.xml,signer /resource:db\revision.txt,revision /out:.build\system-controls.exe src\PeRisk.cs src\Catalog.cs src\Engine.cs src\Detection.cs src\Trust.cs src\Vault.cs lab\ScannerControls.cs
    if($LASTEXITCODE -ne 0){throw 'System controls compilation failed.'}
    & .\.build\system-controls.exe dist\0.3.0\rules
    if($LASTEXITCODE -ne 0){throw 'System controls failed.'}
}
