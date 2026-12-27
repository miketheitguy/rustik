# Build the desktop or isolated client with the same Rust protections.
[CmdletBinding()]
param(
    [switch]$Msix,
    [ValidateSet('x64', 'arm64')]
    [string]$Architecture = 'x64'
)

Set-StrictMode -Version Latest
$ErrorActionPreference = 'Stop'
$root = (Resolve-Path "$PSScriptRoot\..\..").Path
$target = if ($Architecture -eq 'arm64') { 'aarch64-pc-windows-msvc' } else { 'x86_64-pc-windows-msvc' }
$previousFlags = $env:CFLAGS_aarch64_pc_windows_msvc
$previousX64 = $env:CFLAGS_x86_64_pc_windows_msvc
Push-Location $root
try {
    $output = 'target/release'
    if ($Architecture -eq 'arm64') {
        $output = 'target/release/arm64'
        # AWS-LC's Windows ARM64 assembly requires clang-cl.
        $env:CFLAGS_aarch64_pc_windows_msvc = "$previousFlags /guard:cf /clang:-fstack-protector-all /clang:-mbranch-protection=bti+pac-ret+leaf+b-key".Trim()
    } else {
        $env:CFLAGS_x86_64_pc_windows_msvc = "$previousX64 /guard:cf /GS".Trim()
    }
    $options = @('--bin', 'rustik', '--target-dir', 'target', '-Z', 'unstable-options', '--artifact-dir', $output)
    if ($Msix) {
        $options = @('--features', 'msix', '--bin', 'rustik', '--target-dir', 'target/msix-build')
    }
    cargo +nightly-2026-10-01 --config .cargo/windows-nightly.toml build --target $target --release --locked --features hardened @options
    if ($LASTEXITCODE) { throw 'Hardened Windows build failed' }
}
finally {
    $env:CFLAGS_aarch64_pc_windows_msvc = $previousFlags
    $env:CFLAGS_x86_64_pc_windows_msvc = $previousX64
    Pop-Location
}
