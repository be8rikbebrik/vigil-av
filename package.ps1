# Package only the reviewed distribution. Never include a user's local hash list.
$ErrorActionPreference='Stop'
Set-Location -LiteralPath $PSScriptRoot
$required=@(
    'Vigil.exe','vigil-cli.exe','yara_x_capi.dll','WebView2Loader.dll',
    'Microsoft.Web.WebView2.WinForms.dll','Microsoft.Web.WebView2.Core.dll',
    'Manrope-LICENSE.txt','YARA-X-LICENSE.txt','WebView2-LICENSE.txt','WebView2-NOTICE.txt',
    'rules/vigil.yar','rules/samples_malicious.sha256','rules/samples_vulnerable.sha256','rules/LOLDrivers-LICENSE.txt'
)
$archiveName='Vigil-0.2.0-win-x64.zip'
$archivePath=Join-Path $PSScriptRoot "artifacts/$archiveName"
$out=[IO.File]::Open($archivePath,[IO.FileMode]::Create)
try {
    $z=[IO.Compression.ZipArchive]::new($out,[IO.Compression.ZipArchiveMode]::Create)
    try {
        foreach($file in $required){
            [IO.Compression.ZipFileExtensions]::CreateEntryFromFile($z,"$PSScriptRoot/dist/0.2.0/$file","Vigil/$file") | Out-Null
        }
        foreach($file in @('README.md','SECURITY.md','THIRD_PARTY.md','LICENSE')) {
            if(Test-Path -LiteralPath $file) {
                [IO.Compression.ZipFileExtensions]::CreateEntryFromFile($z,"$PSScriptRoot/$file","Vigil/$file") | Out-Null
            }
        }
    } finally { $z.Dispose() }
} finally { $out.Dispose() }
$hash=(Get-FileHash -LiteralPath $archivePath -Algorithm SHA256).Hash.ToLowerInvariant()
"$hash  $archiveName" | Set-Content -Encoding ascii -LiteralPath 'artifacts/SHA256SUMS.txt'
Write-Output "$hash  $archiveName"
