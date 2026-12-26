# Run after installing the signed package, before creating LocalState\config.json.
[CmdletBinding()]
param()

Set-StrictMode -Version Latest
$ErrorActionPreference = 'Stop'
$packages = @(Get-AppxPackage -Name Rustik.Client)
if ($packages.Count -ne 1) { throw 'Expected one registered Rustik.Client package.' }
$family = $packages[0].PackageFamilyName
$config = Join-Path $env:LOCALAPPDATA "Packages\$family\LocalState\config.json"
if (Test-Path -LiteralPath $config) {
    throw 'Use a test account without LocalState\config.json to verify registry selection.'
}
$registry = Test-Path -LiteralPath 'HKCU:\Software\rustik'
$alias = (Get-Command rustik.exe -CommandType Application -ErrorAction Stop).Source
$expected = Join-Path $env:LOCALAPPDATA 'Microsoft\WindowsApps\rustik.exe'
if ($alias -ne $expected) { throw "The MSIX execution alias is shadowed by $alias" }

# The terminal check runs after profile validation and before any networking.
# Redirect input so a valid registry profile can never start an IRC login here.
$info = [Diagnostics.ProcessStartInfo]::new($alias)
$info.UseShellExecute = $false
$info.RedirectStandardInput = $true
$info.RedirectStandardError = $true
$info.StandardErrorEncoding = [Text.Encoding]::UTF8
$info.WorkingDirectory = $packages[0].InstallLocation
$process = [Diagnostics.Process]::Start($info)
try {
    $output = $process.StandardError.ReadToEndAsync()
    if (!$process.WaitForExit(15000)) {
        $process.Kill()
        throw 'Timed out waiting for the alias to check configuration.'
    }
    $message = $output.GetAwaiter().GetResult()
    $diagnostic = if ($registry) { 'Run rustik in an interactive UTF-8 terminal' } else { "Cannot read $config" }
    if ($process.ExitCode -eq 0 -or $message -notmatch [regex]::Escape($diagnostic)) {
        throw "Activation or isolation check failed. $message"
    }
    $source = if ($registry) { 'HKCU registry profile' } else { 'LocalState fallback' }
    Write-Output "PASS $family console alias, AppContainer, app silo and $source"
} finally {
    $process.Dispose()
}
