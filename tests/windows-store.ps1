# Opt-in native check. Create and remove only this run's Software KSP identity.
$ErrorActionPreference = 'Stop'
$release = Join-Path $PSScriptRoot '..\target\release'
$helper = Join-Path $release 'rustik-cert.exe'
$client = Join-Path $release 'rustik.exe'
$previous = $env:RUSTIK_TEST_PUBLIC_CERT
$output = @('1', 'CREATE') | & $helper
if ($LASTEXITCODE -ne 0) { throw 'Software KSP provisioning failed' }
if (($output -join "\n") -notmatch 'ClientCertThumbprint\s+([0-9A-F]{40})\b') {
    throw 'No certificate thumbprint returned'
}
$thumb = $Matches[1]
$path = "Cert:\CurrentUser\My\$thumb"
$cert = Get-Item -LiteralPath $path
if ($cert.FriendlyName -notmatch '^rustik SASL EXTERNAL [0-9a-f]{32}$' -or $cert.Thumbprint -ne $thumb) {
    throw 'Unexpected certificate identity'
}
try {
    $expected = $cert.GetCertHashString([Security.Cryptography.HashAlgorithmName]::SHA512)
    if ($output -cnotcontains "Certificate SHA-512  $expected") {
        throw 'Helper SHA-512 fingerprint differs from the .NET certificate hash'
    }
    $ecdsa = [Security.Cryptography.X509Certificates.ECDsaCertificateExtensions]::GetECDsaPrivateKey($cert)
    try {
        if ($ecdsa.Key.Provider.Provider -ne 'Microsoft Software Key Storage Provider' -or
            $ecdsa.Key.ExportPolicy -ne [Security.Cryptography.CngExportPolicies]::None) {
            throw 'Unexpected KSP or key export policy'
        }
    } finally {
        $ecdsa.Dispose()
    }
    $env:RUSTIK_TEST_PUBLIC_CERT = [Convert]::ToBase64String($cert.RawData)
    python (Join-Path $PSScriptRoot 'terminal.py') $client
    if ($LASTEXITCODE -ne 0) { throw 'TLS loopback check failed' }
} finally {
    $env:RUSTIK_TEST_PUBLIC_CERT = $previous
    $cert.Dispose()
    Remove-Item -LiteralPath $path -DeleteKey -Force
    if (Test-Path -LiteralPath $path) { throw 'Could not clean up the test certificate' }
    Write-Output 'Removed temporary Software KSP certificate and key.'
}
