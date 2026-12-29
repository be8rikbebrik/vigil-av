# Windows x64, PowerShell 7 or later. No admin access or global installation.
[CmdletBinding()]
param([switch]$Test, [switch]$Preview, [switch]$CoreOnly)
$ErrorActionPreference='Stop'
Set-Location -LiteralPath $PSScriptRoot
$compiler = Join-Path $env:WINDIR 'Microsoft.NET\Framework64\v4.0.30319\csc.exe'
$build = Join-Path $PSScriptRoot '.build'
$out = Join-Path $PSScriptRoot 'dist/0.3.0'
foreach($dir in @($build,$out,'artifacts')) { New-Item -ItemType Directory -Force -Path $dir | Out-Null }
function Get-PinnedPackage([string]$name,[string]$url,[string]$sha) {
    $file = Join-Path $build "$name.zip"
    if(!(Test-Path -LiteralPath $file)) { Invoke-WebRequest -Uri $url -OutFile $file }
    if ((Get-FileHash -LiteralPath $file).Hash -ne $sha) { throw "SHA-256 mismatch in $file" }
    $dir = Join-Path $build $name
    Expand-Archive -LiteralPath $file -DestinationPath $dir -Force
    return $dir
}
$yx=Get-PinnedPackage 'yx' 'https://github.com/VirusTotal/yara-x/releases/download/v1.25.0/yara-x-capi-v1.25.0-x86_64-pc-windows-msvc.zip' '62a4072ffea85875f3df15a7c7dca1a115b4bc4db0fd54896e11bd8efa6881c1'
Copy-Item "$yx\yara_x_capi.dll" $out -Force
New-Item -ItemType Directory -Force -Path "$out\rules" | Out-Null
Copy-Item -LiteralPath 'db\vigil.vdb','rules\LOLDrivers-LICENSE.txt','docs\ESET-LICENSE.txt' -Destination "$out\rules" -Force
Copy-Item -LiteralPath 'docs\EMBER-LICENSE.txt' -Destination "$out\rules\EMBER-LICENSE.txt" -Force
Copy-Item docs\YARA-X-LICENSE.txt $out -Force
New-Item -ItemType Directory -Force -Path "$out\tools" | Out-Null
Copy-Item -LiteralPath 'tools\Install-Service.ps1','tools\Remove-Service.ps1' -Destination "$out\tools" -Force
$common=@('/nologo','/optimize+','/platform:x64','/codepage:65001','/r:System.Web.Extensions.dll','/r:System.Security.dll','/r:System.IO.Compression.dll','src\Engine.cs','src\Detection.cs')
$common+=@('/resource:db\signer.xml,signer','/resource:db\revision.txt,revision','src\Catalog.cs','src\PeRisk.cs','src\Trust.cs','src\Vault.cs')
$common+=@('src\ProcessWatch.cs','src\Guard.cs','src\GuardClient.cs','src\Isolation.cs','/r:System.ServiceProcess.dll')
function Invoke-VigilCompiler {
    & $compiler /utf8output @args @common
    if($LASTEXITCODE -ne 0) { throw "Compiler failed ($LASTEXITCODE)" }
}
Invoke-VigilCompiler /target:exe "/out:$out\vigil-cli.exe" src\Cli.cs
Invoke-VigilCompiler /target:exe "/out:$out\VigilProbe.exe" src\Probe.cs
Invoke-VigilCompiler /target:winexe "/out:$out\VigilGuard.exe" /r:System.Windows.Forms.dll /r:System.Drawing.dll /win32manifest:src\app.manifest /win32icon:ui\vigil.ico src\Agent.cs
if($Test) {
    Invoke-VigilCompiler /target:exe "/out:$build\tests.exe" tests\Tests.cs tests\VaultTests.cs tests\GuardTests.cs tests\Integration.cs
    Invoke-VigilCompiler /target:exe "/out:$build\agent-test.exe" /main:AgentHostTest /r:System.Windows.Forms.dll /r:System.Drawing.dll src\Agent.cs tests\AgentHostTest.cs
    Copy-Item "$out\VigilProbe.exe" $build -Force
    Copy-Item "$out\yara_x_capi.dll" $build -Force
    & "$build\tests.exe" "$out\rules"
    if($LASTEXITCODE -ne 0){ throw "Tests failed" }
}
if($CoreOnly){ return }
$wv=Get-PinnedPackage 'WebView2.1.0.4402.50' 'https://api.nuget.org/v3-flatcontainer/microsoft.web.webview2/1.0.4402.50/microsoft.web.webview2.1.0.4402.50.nupkg' 'CE932A5FC2E49A050839434EEC3D31F8FF0B7CB8E2FFCC79CB541B256F4B1F2B'
$lib=Join-Path $wv 'lib\net462'
Copy-Item "$lib\Microsoft.Web.WebView2.Core.dll","$lib\Microsoft.Web.WebView2.WinForms.dll","$wv\runtimes\win-x64\native\WebView2Loader.dll" $out -Force
Copy-Item "$wv\LICENSE.txt" "$out\WebView2-LICENSE.txt" -Force
Copy-Item "$wv\NOTICE.txt" "$out\WebView2-NOTICE.txt" -Force
Copy-Item ui\fonts\Manrope-LICENSE.txt $out -Force
$view=Get-Content -Raw -Encoding utf8 -LiteralPath 'ui\index.html'
foreach ($name in @('style.css','workspace.css','app.js','field.js','panes.js')) { $view=$view.Replace("{{$name}}",(Get-Content -Raw -Encoding utf8 -LiteralPath "ui\$name")) }
foreach ($name in @('latin','cyrillic')) { $view=$view.Replace("{{$name}}",[Convert]::ToBase64String([IO.File]::ReadAllBytes("$PSScriptRoot\ui\fonts\manrope-$name-wght-normal.woff2"))) }
[IO.File]::WriteAllText("$build\index.html",$view)
$gui=@('/target:winexe',"/r:$lib\Microsoft.Web.WebView2.Core.dll","/r:$lib\Microsoft.Web.WebView2.WinForms.dll","/resource:$build\index.html,view",'/r:System.Windows.Forms.dll','/r:System.Drawing.dll','/win32manifest:src\app.manifest','/win32icon:ui\vigil.ico','src\Window.cs','src\Actions.cs')
Invoke-VigilCompiler "/out:$out\Vigil.exe" @gui
if ($Preview) {
    Copy-Item "$out\*.dll" $build -Force
    Invoke-VigilCompiler "/out:$build\Preview.exe" '/define:PREVIEW' @gui tests\Preview.cs
    $p=Start-Process -FilePath "$build\Preview.exe" -PassThru -Wait -WindowStyle Hidden
    if ($p.ExitCode -ne 0) { throw "Preview failed" }
}
Write-Output "Built $out\Vigil.exe"
