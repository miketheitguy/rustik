# Build a single unsigned x64 + ARM64 MSIX bundle. Signing and installation are separate.
[CmdletBinding()]
param(
    [ValidateNotNullOrEmpty()]
    [string]$Publisher = 'CN=Rustik Development, OID.2.25.311729368913984317654407730594956997722=1',
    [string]$OutputDirectory = "$PSScriptRoot\..\..\target\msix",
    [switch]$CheckOnly
)

Set-StrictMode -Version Latest
$ErrorActionPreference = 'Stop'
$root = (Resolve-Path "$PSScriptRoot\..\..").Path
$output = $ExecutionContext.SessionState.Path.GetUnresolvedProviderPathFromPSPath($OutputDirectory)
$missing = @()
$finder = "${env:ProgramFiles(x86)}\Microsoft Visual Studio\Installer\vswhere.exe"
$vs = $null
if (Test-Path -LiteralPath $finder) {
    # During an installer update vswhere may hide otherwise usable toolsets.
    $vs = & $finder -all -products '*' -latest -requires Microsoft.VisualStudio.Component.VC.Tools.x86.x64 Microsoft.VisualStudio.Component.VC.Tools.ARM64 -property installationPath
}
if (!$vs) {
    $missing += 'Visual Studio with MSVC x64 and ARM64 tools'
}
$clang = $env:CC_aarch64_pc_windows_msvc
if (!$clang) {
    $clang = Get-Command clang-cl.exe -CommandType Application -ErrorAction SilentlyContinue |
        Select-Object -First 1 -ExpandProperty Source
    if (!$clang -and (Test-Path -LiteralPath $finder)) {
        $clang = & $finder -all -products '*' -find 'VC\Tools\Llvm\**\clang-cl.exe' | Select-Object -First 1
    }
}
if (!$clang -or !(Get-Command $clang -CommandType Application -ErrorAction SilentlyContinue)) {
    $missing += 'ARM64-capable clang-cl (Visual Studio C++ Clang tools or CC_aarch64_pc_windows_msvc)'
} else {
    $backends = & $clang /clang:--print-targets
    if ($LASTEXITCODE -or !($backends -match '^\s*(aarch64|arm64)\s+-')) {
        $missing += 'clang-cl with an ARM64 backend'
    }
}
if (!(Get-Command cmake.exe -CommandType Application -ErrorAction SilentlyContinue)) {
    $missing += 'CMake on PATH'
}
$rustup = Get-Command rustup.exe -CommandType Application -ErrorAction SilentlyContinue |
    Select-Object -First 1 -ExpandProperty Source
if (!$rustup) {
    $cargoHome = if ($env:CARGO_HOME) { $env:CARGO_HOME } else { "$HOME\.cargo" }
    $rustup = Join-Path $cargoHome 'bin\rustup.exe'
}
$rustBin = Split-Path $rustup
if (!(Test-Path -LiteralPath $rustup) -or !(Test-Path -LiteralPath "$rustBin\cargo.exe")) {
    $missing += 'Rustup with Cargo (install rustup for the MSVC host)'
} else {
    $toolchains = & $rustup toolchain list
    if ($LASTEXITCODE -or !($toolchains -match '^nightly-2026-10-01-') -or
        !((& $rustup component list --installed --toolchain nightly-2026-10-01) -match '^rust-src')) {
        $missing += 'rustup toolchain install nightly-2026-10-01 --profile minimal --component rust-src'
    }
}
$python = Get-Command py.exe, python.exe -CommandType Application -All -ErrorAction SilentlyContinue |
    Where-Object { $_.Source -notlike '*\Microsoft\WindowsApps\python.exe' } |
    Select-Object -First 1 -ExpandProperty Source
if (!$python) { $missing += 'Python 3 on PATH (python.exe or py.exe)' }
$tools = Get-ChildItem "${env:ProgramFiles(x86)}\Windows Kits\10\bin" -Directory -ErrorAction SilentlyContinue |
    Where-Object { $_.Name -match '^10\.0\.\d+\.\d+$' -and [version]$_.Name -ge [version]'10.0.26100.0' } |
    Sort-Object { [version]$_.Name } -Descending |
    ForEach-Object { Join-Path $_.FullName 'x64\makeappx.exe' } |
    Where-Object { Test-Path -LiteralPath $_ } | Select-Object -First 1
if (!$tools) { $missing += 'Windows SDK 10.0.26100 or later with MakeAppx' }
if ($missing) {
    throw ("Missing MSIX prerequisites. See packaging/windows/README.md. Install or configure:`n - " + ($missing -join "`n - "))
}
& $python -I -c 'import sys; sys.exit(sys.version_info < (3, 9))'
if ($LASTEXITCODE) { throw 'Python 3.9 or later is required for bundle verification.' }
if ($CheckOnly) {
    Write-Output "MSIX prerequisites found. ARM64 compiler $clang"
    return
}

function New-RustikLogo([string]$Path, [int]$Size) {
    $bitmap = [Drawing.Bitmap]::new($Size, $Size)
    $canvas = [Drawing.Graphics]::FromImage($bitmap)
    $pen = [Drawing.Pen]::new([Drawing.Color]::FromArgb(89, 228, 191), 9)
    try {
        $canvas.Clear([Drawing.Color]::FromArgb(15, 25, 38))
        $canvas.SmoothingMode = 'AntiAlias'
        $canvas.ScaleTransform($Size / 100, $Size / 100)
        $canvas.DrawLine($pen, 20, 29, 44, 51)
        $canvas.DrawLine($pen, 44, 45, 20, 67)
        $canvas.DrawLine($pen, 49, 69, 81, 69)
        $bitmap.Save($Path, [Drawing.Imaging.ImageFormat]::Png)
    } finally {
        $pen.Dispose()
        $canvas.Dispose()
        $bitmap.Dispose()
    }
}

$previousCompiler = $env:CC_aarch64_pc_windows_msvc
$previousPath = $env:PATH
Push-Location $root
try {
    $env:PATH = "$rustBin;$previousPath"
    $env:CC_aarch64_pc_windows_msvc = $clang
    # Only the two packages produced by this invocation enter the bundle.
    $work = Join-Path "$root\target\msix-build" ([guid]::NewGuid().ToString('N'))
    $packages = Join-Path $work 'packages'
    $stage = Join-Path $work 'stage'
    $null = New-Item -ItemType Directory -Path "$stage\Assets", $packages
    Add-Type -AssemblyName System.Drawing
    New-RustikLogo "$stage\Assets\StoreLogo.png" 50
    New-RustikLogo "$stage\Assets\Square44.png" 44
    New-RustikLogo "$stage\Assets\Square150.png" 150
    [xml]$manifest = Get-Content -LiteralPath "$PSScriptRoot\AppxManifest.xml" -Raw
    $manifest.Package.Identity.Publisher = $Publisher
    $version = $manifest.Package.Identity.Version
    $targets = [ordered]@{ x64 = 'x86_64-pc-windows-msvc'; arm64 = 'aarch64-pc-windows-msvc' }
    foreach ($arch in $targets.Keys) {
        & "$PSScriptRoot\release.ps1" -Msix -Architecture $arch
        $binary = Join-Path "$root\target\msix-build" "$($targets[$arch])\release\rustik.exe"
        Copy-Item -LiteralPath $binary -Destination "$stage\rustik.exe" -Force
        $manifest.Package.Identity.ProcessorArchitecture = $arch
        $manifest.Save("$stage\AppxManifest.xml")
        & $tools pack /d $stage /p "$packages\rustik-$arch.msix"
        if ($LASTEXITCODE) { throw "MakeAppx failed to package $arch" }
    }

    $candidate = Join-Path $work 'rustik.msixbundle'
    & $tools bundle /bv $version /d $packages /p $candidate
    if ($LASTEXITCODE) { throw 'MakeAppx failed to bundle x64 and ARM64' }
    & $python -I "$root\tests\msix.py" --bundle $candidate --publisher $Publisher
    if ($LASTEXITCODE) { throw 'MSIX verification failed. The previous output was preserved.' }
    $null = New-Item -ItemType Directory -Path $output -Force
    $bundle = Join-Path $output 'rustik.msixbundle'
    Copy-Item -LiteralPath $candidate -Destination $bundle -Force
    $digest = (Get-FileHash -LiteralPath $bundle -Algorithm SHA256).Hash
    if ($digest -ne (Get-FileHash -LiteralPath $candidate -Algorithm SHA256).Hash) {
        throw 'MSIX copy verification failed.'
    }
    Write-Output "Verified unsigned bundle $bundle (version $version, x64 + ARM64)"
    Write-Output "SHA256 $digest"
} finally {
    $env:PATH = $previousPath
    $env:CC_aarch64_pc_windows_msvc = $previousCompiler
    Pop-Location
}
