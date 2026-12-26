# Build an unsigned x64 MSIX. Signing, trust and installation are separate.
[CmdletBinding()]
param(
    [string]$Publisher = 'CN=Rustik Development',
    [switch]$SharedUserCertificates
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
    cargo build --release --locked --features msix --bin rustik --target-dir target/msix-build --target x86_64-pc-windows-msvc
    if ($LASTEXITCODE) { throw 'Cargo build failed' }
    $binary = "$root\target\msix-build\x86_64-pc-windows-msvc\release\rustik.exe"
    $stage = Join-Path "$root\target\msix" ([guid]::NewGuid().ToString('N'))
    $null = New-Item -ItemType Directory -Path "$stage\Assets"
    Copy-Item -LiteralPath $binary -Destination "$stage\rustik.exe"
    Add-Type -AssemblyName System.Drawing
    New-RustikLogo "$stage\Assets\StoreLogo.png" 50
    New-RustikLogo "$stage\Assets\Square44.png" 44
    New-RustikLogo "$stage\Assets\Square150.png" 150
    [xml]$manifest = Get-Content -LiteralPath "$PSScriptRoot\AppxManifest.xml" -Raw
    $manifest.Package.Identity.Publisher = $Publisher
    $flavor = 'isolated'
    if ($SharedUserCertificates) {
        $cap = $manifest.CreateElement('uap','Capability',$manifest.DocumentElement.GetNamespaceOfPrefix('uap'))
        $cap.SetAttribute('Name','sharedUserCertificates')
        $null = $manifest.Package.Capabilities.AppendChild($cap)
        $flavor = 'isolated-usercerts'
    }
    $manifest.Save("$stage\AppxManifest.xml")
    $msix = "$root\target\msix\rustik-$flavor-x64.msix"
    & $tools pack /o /d $stage /p $msix
    if ($LASTEXITCODE) { throw 'MakeAppx validation or packaging failed' }
    Write-Output "Unsigned package $msix"
} finally {
    Pop-Location
}
