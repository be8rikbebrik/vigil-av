# Package only the reviewed distribution. Never include a user's local hash list.
$ErrorActionPreference='Stop'
Set-Location -LiteralPath $PSScriptRoot
$required=@(
    'Vigil.exe','vigil-cli.exe','VigilProbe.exe','VigilGuard.exe','yara_x_capi.dll','WebView2Loader.dll',
    'Microsoft.Web.WebView2.WinForms.dll','Microsoft.Web.WebView2.Core.dll',
    'Manrope-LICENSE.txt','YARA-X-LICENSE.txt','WebView2-LICENSE.txt','WebView2-NOTICE.txt',
    'rules/vigil.vdb','rules/LOLDrivers-LICENSE.txt','rules/ESET-LICENSE.txt','rules/EMBER-LICENSE.txt',
    'tools/Install-Service.ps1','tools/Remove-Service.ps1'
)
$archiveName='Vigil-0.3.0-win-x64.zip'
$archivePath=Join-Path $PSScriptRoot "artifacts/$archiveName"
$out=[IO.File]::Open($archivePath,[IO.FileMode]::Create)
try {
    $z=[IO.Compression.ZipArchive]::new($out,[IO.Compression.ZipArchiveMode]::Create)
    try {
        foreach($file in $required){
            [IO.Compression.ZipFileExtensions]::CreateEntryFromFile($z,"$PSScriptRoot/dist/0.3.0/$file","Vigil/$file") | Out-Null
        }
        foreach($file in @('README.md','SECURITY.md','THIRD_PARTY.md','LICENSE','docs/EVALUATION.md','docs/evaluation.json','docs/overview.png','docs/guard.png','docs/vault-live.png')) {
            if(Test-Path -LiteralPath $file) {
                [IO.Compression.ZipFileExtensions]::CreateEntryFromFile($z,"$PSScriptRoot/$file","Vigil/$file") | Out-Null
            }
        }
    } finally { $z.Dispose() }
} finally { $out.Dispose() }
$hash=(Get-FileHash -LiteralPath $archivePath -Algorithm SHA256).Hash.ToLowerInvariant()
"$hash  $archiveName" | Set-Content -Encoding ascii -LiteralPath 'artifacts/SHA256SUMS.txt'
Write-Output "$hash  $archiveName"
