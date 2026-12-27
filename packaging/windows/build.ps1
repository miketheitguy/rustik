# Build a single unsigned x64 + ARM64 MSIX bundle. Signing and installation are separate.
[CmdletBinding()]
param(
    [string]$Publisher = 'CN=Rustik Development',
    [string]$OutputDirectory = "$PSScriptRoot\..\..\target\msix"
)

Set-StrictMode -Version Latest
$ErrorActionPreference = 'Stop'
$root = (Resolve-Path "$PSScriptRoot\..\..").Path
$tools = Get-ChildItem "${env:ProgramFiles(x86)}\Windows Kits\10\bin" -Directory |
    Where-Object { $_.Name -match '^10\.0\.\d+\.\d+$' -and [version]$_.Name -ge [version]'10.0.26100.0' } |
    Sort-Object { [version]$_.Name } -Descending |
    ForEach-Object { Join-Path $_.FullName 'x64\makeappx.exe' } |
    Where-Object { Test-Path -LiteralPath $_ } | Select-Object -First 1
if (!$tools) { throw 'Install the Windows SDK 10.0.26100 or later with MakeAppx.' }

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

Push-Location $root
try {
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

    $output = [IO.Path]::GetFullPath($OutputDirectory)
    $null = New-Item -ItemType Directory -Path $output -Force
    $bundle = Join-Path $output 'rustik.msixbundle'
    & $tools bundle /o /bv $version /d $packages /p $bundle
    if ($LASTEXITCODE) { throw 'MakeAppx failed to bundle x64 and ARM64' }
    Write-Output "Unsigned bundle $bundle"
} finally {
    Pop-Location
}
