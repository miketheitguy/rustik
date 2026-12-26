# Build an unsigned Windows MSIX. Signing, trust and installation are separate.
[CmdletBinding()]
param(
    [string]$Publisher = 'CN=Rustik Development',
    [switch]$SharedUserCertificates,
    [switch]$Ident,
    [ValidateSet('x64', 'arm64')]
    [string]$Architecture = 'x64'
)

Set-StrictMode -Version Latest
$ErrorActionPreference = 'Stop'
$root = (Resolve-Path "$PSScriptRoot\..\..").Path
$Architecture = $Architecture.ToLowerInvariant()
$target = if ($Architecture -eq 'arm64') { 'aarch64-pc-windows-msvc' } else { 'x86_64-pc-windows-msvc' }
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
    & "$PSScriptRoot\release.ps1" -Msix -Architecture $Architecture
    $binary = "$root\target\msix-build\$target\release\rustik.exe"
    $stage = Join-Path "$root\target\msix" ([guid]::NewGuid().ToString('N'))
    $null = New-Item -ItemType Directory -Path "$stage\Assets"
    Copy-Item -LiteralPath $binary -Destination "$stage\rustik.exe"
    Add-Type -AssemblyName System.Drawing
    New-RustikLogo "$stage\Assets\StoreLogo.png" 50
    New-RustikLogo "$stage\Assets\Square44.png" 44
    New-RustikLogo "$stage\Assets\Square150.png" 150
    [xml]$manifest = Get-Content -LiteralPath "$PSScriptRoot\AppxManifest.xml" -Raw
    $manifest.Package.Identity.Publisher = $Publisher
    $manifest.Package.Identity.ProcessorArchitecture = $Architecture
    $flavor = 'isolated'
    if ($SharedUserCertificates) {
        $cap = $manifest.CreateElement('uap','Capability',$manifest.DocumentElement.GetNamespaceOfPrefix('uap'))
        $cap.SetAttribute('Name','sharedUserCertificates')
        $null = $manifest.Package.Capabilities.AppendChild($cap)
        $flavor = 'isolated-usercerts'
    }
    if ($Ident) {
        $manifest.Package.Capabilities.FirstChild.SetAttribute('Name','internetClientServer')
        $network = $manifest.CreateElement('Capability', $manifest.DocumentElement.NamespaceURI)
        $network.SetAttribute('Name','privateNetworkClientServer')
        $null = $manifest.Package.Capabilities.InsertAfter($network, $manifest.Package.Capabilities.FirstChild)
        $flavor += '-ident'
    }
    $manifest.Save("$stage\AppxManifest.xml")
    $msix = "$root\target\msix\rustik-$flavor-$Architecture.msix"
    & $tools pack /o /d $stage /p $msix
    if ($LASTEXITCODE) { throw 'MakeAppx validation or packaging failed' }
    Write-Output "Unsigned package $msix"
} finally {
    Pop-Location
}
