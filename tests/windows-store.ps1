# Opt-in. Only clean up a unique test certificate created by this invocation.
[CmdletBinding()]
param([switch]$MlDsa, [switch]$Exportable)
$ErrorActionPreference = 'Stop'
$client = Join-Path $PSScriptRoot '..\target\release\rustik.exe'
$previous = $env:RUSTIK_TEST_PUBLIC_CERT
$oldName = $env:RUSTIK_TEST_CERT_NAME
$oldProvider = $env:RUSTIK_TEST_CERT_PROVIDER
$name = 'rustik-test-' + [guid]::NewGuid().ToString('N')
$subject = "CN=$name"
function Get-RustikTestCertificate {
    Get-ChildItem Cert:\CurrentUser\My | Where-Object { $_.Subject -ceq $subject }
}
if (Get-RustikTestCertificate) { throw 'Test subject already exists' }
try {
    $env:RUSTIK_TEST_CERT_NAME = $name
    $env:RUSTIK_TEST_CERT_PROVIDER = if ($MlDsa) { 'vbs ML-DSA-87' } elseif ($Exportable) { 'software exportable' } else { 'software' }
    python -B (Join-Path $PSScriptRoot 'certificates.py') $client
    if ($LASTEXITCODE) { throw 'Client enrollment test failed' }
    $certs = @(Get-RustikTestCertificate)
    if ($certs.Count -ne 1 -or !$certs[0].HasPrivateKey) { throw 'Expected one temporary identity' }
    $env:RUSTIK_TEST_PUBLIC_CERT = [Convert]::ToBase64String($certs[0].RawData)
    python -B (Join-Path $PSScriptRoot 'terminal.py') $client
    if ($LASTEXITCODE) { throw 'TLS loopback check failed' }
} finally {
    $env:RUSTIK_TEST_PUBLIC_CERT = $previous
    $env:RUSTIK_TEST_CERT_NAME = $oldName
    $env:RUSTIK_TEST_CERT_PROVIDER = $oldProvider
    $certs = @(Get-RustikTestCertificate)
    if ($certs.Count -eq 1) {
        $path = "Cert:\CurrentUser\My\$($certs[0].Thumbprint)"
        $certs[0].Dispose()
        Remove-Item -LiteralPath $path -DeleteKey -Force
        if (Test-Path -LiteralPath $path) { throw 'Could not clean up the test certificate' }
        Write-Output 'Removed temporary Software KSP certificate and key.'
    }
}
