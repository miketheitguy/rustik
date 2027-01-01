# Verify the installed alias with redirected input, without creating a profile.
[CmdletBinding()]
param([ValidateRange(1, 2147483647)][int]$RunningProcessId)

Set-StrictMode -Version Latest
$ErrorActionPreference = 'Stop'
$packages = @(Get-AppxPackage -Name Rustik.Client)
if ($packages.Count -ne 1) { throw 'Expected one registered Rustik.Client package.' }
if ($PSBoundParameters.ContainsKey('RunningProcessId')) {
    & python -B "$PSScriptRoot\..\..\tests\windows_isolation.py" --pid $RunningProcessId --package $packages[0].PackageFullName
    if ($LASTEXITCODE) { throw 'Installed Rustik isolation check failed.' }
    return
}
$family = $packages[0].PackageFamilyName
$config = Join-Path $env:LOCALAPPDATA "Packages\$family\LocalState\config.json"
$hadJson = Test-Path -LiteralPath $config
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
    $setup = $message.Contains('First launch requires an interactive UTF-8 terminal to set up AppContainer registry (RustikProfile)')
    $loaded = $message.Contains('Run rustik in an interactive UTF-8 terminal')
    if ($process.ExitCode -eq 0 -or !($setup -or $loaded) -or ($setup -and $hadJson)) {
        throw "Alias activation or profile check failed. $message"
    }
    $source = if ($setup) { 'first-launch setup ready' } else { 'existing profile validated' }
    Write-Output "PASS $family console alias and $source"
} finally {
    $process.Dispose()
}
