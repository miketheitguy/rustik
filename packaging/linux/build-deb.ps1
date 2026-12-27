# Forward options to the standalone Linux build using a WSL2 distribution.
[CmdletBinding()]
param(
    [string]$Distribution,
    [switch]$All,
    [switch]$CheckOnly
)

Set-StrictMode -Version Latest
$ErrorActionPreference = 'Stop'
$root = (Resolve-Path "$PSScriptRoot\..\..").Path
$wslArgs = @()
if ($Distribution) { $wslArgs += @('--distribution', $Distribution) }
# Pass the Windows path and script arguments separately, including paths with spaces.
$wslArgs += @('--cd', $root, '--exec', 'bash', 'packaging/linux/build-deb.sh')
if ($All) { $wslArgs += '--all' }
if ($CheckOnly) { $wslArgs += '--check' }
& wsl.exe @wslArgs
if ($LASTEXITCODE) {
    throw "WSL Debian build failed (exit $LASTEXITCODE). See packaging/linux/README.md."
}
