# Maintainer only. Ordinary builds verify an existing package and cannot sign releases.
# Requires PowerShell 7 on Windows. The private key never goes into the repository.
[CmdletBinding()]
param(
    [Parameter(Mandatory)][ValidateRange(1,999999999999)][long]$Revision,
    [switch]$InitializeKey
)
$ErrorActionPreference='Stop'
$root=Split-Path -Parent $PSScriptRoot
$secretDir=Join-Path $env:LOCALAPPDATA 'VigilAV\maintainer'
$keyFile=Join-Path $secretDir 'signing-key.dpapi'
$publicFile=Join-Path $root 'db\signer.xml'
$dbFile=Join-Path $root 'db\vigil.vdb'
$versionFile=Join-Path $root 'db\revision.txt'
$rulesFile=Join-Path $root 'rules\vigil.yar'
$indicators=Join-Path $root '.build\lab\wide\indicators.tsv'
$model=Join-Path $root '.build\lab\wide\risk.bin'
foreach($p in @($rulesFile,$indicators,$model)) { if(!(Test-Path -LiteralPath $p -PathType Leaf)){throw "Missing $p"} }
if((Test-Path -LiteralPath $versionFile) -and $Revision -le [long](Get-Content -Raw -LiteralPath $versionFile)){throw 'Choose a strictly increasing revision'}
$rsa=[Security.Cryptography.RSA]::Create(3072)
$ms=[IO.MemoryStream]::new()
$writer=[IO.BinaryWriter]::new($ms)
try {
    if($InitializeKey) {
        if((Test-Path -LiteralPath $publicFile) -or (Test-Path -LiteralPath $keyFile)){throw 'Refusing to overwrite an existing signing identity'}
        [IO.Directory]::CreateDirectory($secretDir) | Out-Null
        $secret=$rsa.ExportPkcs8PrivateKey()
        try {
            $encrypted=[Security.Cryptography.ProtectedData]::Protect($secret,$null,[Security.Cryptography.DataProtectionScope]::CurrentUser)
            [IO.File]::WriteAllBytes($keyFile,$encrypted)
        } finally { [Array]::Clear($secret,0,$secret.Length) }
        [IO.File]::WriteAllText($publicFile,$rsa.ToXmlString($false)+[Environment]::NewLine)
    } else {
        $secret=[Security.Cryptography.ProtectedData]::Unprotect([IO.File]::ReadAllBytes($keyFile),$null,[Security.Cryptography.DataProtectionScope]::CurrentUser)
        try {
            [int]$used=0
            $rsa.ImportPkcs8PrivateKey($secret,[ref]$used)
            if($used -ne $secret.Length){throw 'Key could not be decoded'}
        } finally { [Array]::Clear($secret,0,$secret.Length) }
    }
    if ($rsa.KeySize -ne 3072 -or $rsa.ToXmlString($false) -cne [IO.File]::ReadAllText($publicFile).Trim()){throw 'Signing identity mismatch'}
    $writer.Write([Text.Encoding]::ASCII.GetBytes('VDB3'))
    $writer.Write([long]$Revision)
    foreach($part in @($indicators,$rulesFile,$model)){
        $block=[IO.File]::ReadAllBytes($part)
        $writer.Write([int]$block.Length)
        $writer.Write($block)
    }
    $writer.Flush()
    $signature=$rsa.SignData($ms.ToArray(),[Security.Cryptography.HashAlgorithmName]::SHA256,[Security.Cryptography.RSASignaturePadding]::Pkcs1)
    if($signature.Length -ne 384){ throw 'Bad signature length' }
    $writer.Write($signature)
    $writer.Flush()
    [IO.File]::WriteAllBytes($dbFile,$ms.ToArray())
    [IO.File]::WriteAllText($versionFile,[string]$Revision+[Environment]::NewLine)
    Get-FileHash -LiteralPath $dbFile
} finally {
    $writer.Dispose()
    $ms.Dispose()
    $rsa.Dispose()
}
