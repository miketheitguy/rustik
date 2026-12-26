$ErrorActionPreference = 'Stop'
Import-Module "$PSHOME\Modules\Microsoft.PowerShell.Security\Microsoft.PowerShell.Security.psd1"
Import-Module "$PSHOME\Modules\PKI\PKI.psd1"
$params = @{
    Type = 'Custom'
    Provider = $env:RUSTIK_KSP
    Subject = 'CN=rustik IRC client'
    FriendlyName = 'rustik SASL EXTERNAL ' + [Guid]::NewGuid().ToString('N')
    CertStoreLocation = 'Cert:\CurrentUser\My'
    KeyExportPolicy = 'NonExportable'
    KeyUsage = 'DigitalSignature'
    HashAlgorithm = 'SHA256'
    NotAfter = (Get-Date).AddYears(1)
    TextExtension = @('2.5.29.37={text}1.3.6.1.5.5.7.3.2', '2.5.29.19={critical}{text}ca=0')
}
switch ($params.Provider) {
    'Microsoft Software Key Storage Provider' { $params.KeyAlgorithm = 'ECDSA_nistP256' }
    'Microsoft Passport Key Storage Provider' { $params.KeyAlgorithm = 'RSA'; $params.KeyLength = 2048 }
    'Microsoft Platform Crypto Provider' { $params.KeyAlgorithm = 'RSA'; $params.KeyLength = 2048 }
    default { throw 'Unknown KSP' }
}
$cert = New-SelfSignedCertificate @params
if (-not $cert.HasPrivateKey) { throw "Missing private key for $($cert.Thumbprint)" }
if ($params.KeyAlgorithm -eq 'RSA') {
    $private = [Security.Cryptography.X509Certificates.RSACertificateExtensions]::GetRSAPrivateKey($cert)
} else {
    $private = [Security.Cryptography.X509Certificates.ECDsaCertificateExtensions]::GetECDsaPrivateKey($cert)
}
try {
    if ($private.Key.Provider.Provider -ne $params.Provider -or [int]$private.Key.ExportPolicy -ne 0) {
        throw "Could not verify provider and non-exportability for $($cert.Thumbprint)"
    }
} finally {
    if ($null -ne $private) { $private.Dispose() }
}
$hash = [Security.Cryptography.SHA256]::Create()
try {
    $sha256 = [BitConverter]::ToString($hash.ComputeHash($cert.RawData)).Replace('-', '')
} finally {
    $hash.Dispose()
}
Write-Output "ClientCertThumbprint  $($cert.Thumbprint)"
Write-Output "Certificate SHA-256  $sha256"
$hash = [Security.Cryptography.SHA512]::Create()
try {
    $sha512 = [BitConverter]::ToString($hash.ComputeHash($cert.RawData)).Replace('-', '')
} finally {
    $hash.Dispose()
}
Write-Output "Certificate SHA-512  $sha512"
Write-Output 'Set Sasl to EXTERNAL and ClientCertThumbprint to any one of the three fingerprints.'
