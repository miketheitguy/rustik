# Production builds use a separate publisher from unsigned development packages.
[CmdletBinding()]
param(
    [ValidatePattern('^[A-Fa-f0-9]{40}$')]
    [string]$Thumbprint = $env:RUSTIK_SIGNING_THUMBPRINT,
    [Parameter(Mandatory)]
    [uri]$TimestampUrl
)

Set-StrictMode -Version Latest
$ErrorActionPreference = 'Stop'
if (!$Thumbprint -or $Thumbprint -notmatch '^[A-Fa-f0-9]{40}$') {
    throw 'Supply a CurrentUser\My code-signing certificate thumbprint.'
}
if (!$TimestampUrl.IsAbsoluteUri -or $TimestampUrl.Scheme -ne 'https' -or $TimestampUrl.UserInfo) {
    throw 'Use an HTTPS RFC 3161 timestamp service without embedded credentials.'
}
$cert = Get-Item -LiteralPath "Cert:\CurrentUser\My\$Thumbprint"
if (!$cert.HasPrivateKey -or $cert.NotAfter -le (Get-Date) -or $cert.NotBefore -gt (Get-Date)) {
    throw 'The code-signing certificate requires a private key and current validity.'
}
$chain = [Security.Cryptography.X509Certificates.X509Chain]::new()
try {
    $null = $chain.ChainPolicy.ApplicationPolicy.Add([Security.Cryptography.Oid]::new('1.3.6.1.5.5.7.3.3'))
    if (!$chain.Build($cert)) { throw 'Code-signing chain validation failed.' }
} finally {
    $chain.Dispose()
}
$sign = (Get-Command signtool.exe -CommandType Application -ErrorAction Stop).Source
$root = (Resolve-Path "$PSScriptRoot\..\..").Path
$work = Join-Path "$root\target\msix-signed" ([guid]::NewGuid().ToString('N'))
& "$PSScriptRoot\build.ps1" -Publisher $cert.Subject -OutputDirectory $work
$file = Join-Path $work 'rustik.msixbundle'
& $sign sign /fd SHA256 /sha1 $cert.Thumbprint /tr $TimestampUrl.AbsoluteUri /td SHA256 $file
if ($LASTEXITCODE) { throw 'MSIX signing or timestamping failed.' }
& $sign verify /pa /all /tw $file
if ($LASTEXITCODE) { throw 'MSIX signature or timestamp verification failed.' }
Write-Output "Verified signed bundle $file"
