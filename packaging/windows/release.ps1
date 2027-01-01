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
$previousEscaping = $env:CC_SHELL_ESCAPED_FLAGS
Push-Location $root
try {
    # AWS-LC uses both the full and 8.3 spellings of Cargo's registry path.
    $cargoHome = if ($env:CARGO_HOME) { $env:CARGO_HOME } else { Join-Path $HOME '.cargo' }
    $folder = (New-Object -ComObject Scripting.FileSystemObject).GetFolder($cargoHome)
    $paths = @($folder.Path, $folder.ShortPath) | Sort-Object -Unique
    $prefix = if ($Architecture -eq 'arm64') { '/clang:-ffile-prefix-map=' } else { '/pathmap:' }
    # cc-rs applies shell parsing to the entire flags string. Quote both
    # spellings together so short-path backslashes also reach the compiler.
    if ($paths -match '\s') { $env:CC_SHELL_ESCAPED_FLAGS = '1' }
    $maps = foreach ($path in $paths) {
        if ($env:CC_SHELL_ESCAPED_FLAGS -and $env:CC_SHELL_ESCAPED_FLAGS -notin '0', 'false') {
            '"{0}{1}=/cargo"' -f $prefix, $path
        } else {
            "${prefix}$path=/cargo"
        }
    }
    $output = 'target/release'
    if ($Architecture -eq 'arm64') {
        $output = 'target/release/arm64'
        # AWS-LC's Windows ARM64 assembly requires clang-cl.
        $env:CFLAGS_aarch64_pc_windows_msvc = "$previousFlags /guard:cf /clang:-fstack-protector-all /clang:-mbranch-protection=bti+pac-ret+leaf+b-key /clang:-mharden-sls=retbr /clang:-ftrivial-auto-var-init=zero $maps".Trim()
    } else {
        $env:CFLAGS_x86_64_pc_windows_msvc = "$previousX64 /guard:cf /GS /sdl /Qspectre /experimental:deterministic $maps".Trim()
    }
    $options = @('--bin', 'rustik', '--target-dir', 'target', '-Z', 'unstable-options', '--artifact-dir', $output)
    if ($Msix) {
        $options = @('--features', 'msix', '--bin', 'rustik', '--target-dir', 'target/msix-build')
    }
    cargo +nightly-2026-10-01 --config .cargo/windows-nightly.toml build --target $target --release --locked --features hardened @options
    if ($LASTEXITCODE) { throw 'Hardened Windows build failed' }
}
finally {
    $env:CC_SHELL_ESCAPED_FLAGS = $previousEscaping
    $env:CFLAGS_aarch64_pc_windows_msvc = $previousFlags
    $env:CFLAGS_x86_64_pc_windows_msvc = $previousX64
    Pop-Location
}
