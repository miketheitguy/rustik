# Build both desktop tools or the isolated client with the same Rust protections.
[CmdletBinding()]
param([switch]$Msix)

Set-StrictMode -Version Latest
$ErrorActionPreference = 'Stop'
$root = (Resolve-Path "$PSScriptRoot\..\..").Path
Push-Location $root
try {
    # Keep the desktop launch paths unchanged when Cargo uses an explicit target.
    $options = @('--bins', '--target-dir', 'target', '-Z', 'unstable-options', '--artifact-dir', 'target/release')
    if ($Msix) {
        $options = @('--features', 'msix', '--bin', 'rustik', '--target-dir', 'target/msix-build')
    }
    cargo +nightly-2026-10-01 --config .cargo/windows-nightly.toml build --release --locked --features hardened @options
    if ($LASTEXITCODE) { throw 'Hardened Windows build failed' }
}
finally {
    Pop-Location
}
