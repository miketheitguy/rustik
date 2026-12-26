# Run in a new test profile AFTER installing the signed package. No IRC login.
[CmdletBinding()]
param()

Set-StrictMode -Version Latest
$ErrorActionPreference = 'Stop'
$packages = @(Get-AppxPackage -Name Rustik.Client)
if ($packages.Count -ne 1) { throw 'Expected one registered Rustik.Client package.' }
$family = $packages[0].PackageFamilyName
$config = Join-Path $env:LOCALAPPDATA "Packages\$family\LocalState\config.json"
if (Test-Path -LiteralPath $config) {
    throw 'Use a fresh test account. This smoke test intentionally requires a missing profile.'
}
$alias = (Get-Command rustik.exe -CommandType Application -ErrorAction Stop).Source
$expected = Join-Path $env:LOCALAPPDATA 'Microsoft\WindowsApps\rustik.exe'
if ($alias -ne $expected) { throw "The MSIX execution alias is shadowed by $alias" }

# The Rust binary reports this path only after both token checks and
# ApplicationData.Current succeeded. No profile means no network activity.
$info = [Diagnostics.ProcessStartInfo]::new($alias)
$info.UseShellExecute = $false
$info.RedirectStandardError = $true
$info.StandardErrorEncoding = [Text.Encoding]::UTF8
$info.WorkingDirectory = $packages[0].InstallLocation
$process = [Diagnostics.Process]::Start($info)
try {
    $output = $process.StandardError.ReadToEndAsync()
    if (!$process.WaitForExit(15000)) {
        $process.Kill()
        throw 'Timed out waiting for the alias to report missing configuration.'
    }
    $message = $output.GetAwaiter().GetResult()
    if ($process.ExitCode -eq 0 -or $message -notmatch [regex]::Escape("Cannot read $config")) {
        throw "Activation or isolation check failed. $message"
    }
    Write-Output "PASS $family console alias, AppContainer, app silo and LocalState"
} finally {
    $process.Dispose()
}
