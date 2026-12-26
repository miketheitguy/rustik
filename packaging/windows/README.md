# Isolated Windows terminal client

The experimental x64 and ARM64 packages use [Win32 app isolation](https://learn.microsoft.com/en-us/windows/win32/secauthz/app-isolation-overview). Microsoft lists the feature as a preview. The manifest targets Windows 11 24H2 build 26100.2161 or newer, using the [release notes](https://learn.microsoft.com/en-us/windows/win32/secauthz/app-isolation-release-notes) for the isolation manifest support floor. Use an up-to-date Windows SDK 10.0.26100 or later and Visual Studio 2022 17.10.2 or newer with C++ build tools.

## Build

From the repository root in PowerShell on Windows, with rustup for x64 MSVC and Python 3 installed, run

```powershell
rustup toolchain install nightly-2026-10-01 --profile minimal --component rust-src
./packaging/windows/build.ps1
./packaging/windows/build.ps1 -SharedUserCertificates
python tests/msix.py
```

For ARM64, also install the [ARM64 compiler and Clang prerequisites](../../README.md#start-chatting). The same pinned nightly can cross-compile on x64. After installing the toolchain, run

```powershell
./packaging/windows/build.ps1 -Architecture arm64
./packaging/windows/build.ps1 -Architecture arm64 -SharedUserCertificates
python tests/msix.py arm64
```

The ARM64 files end in `-arm64.msix`. Choose the package and VCLibs framework matching the destination architecture. The package identity, alias and requested capabilities stay the same. Cross-host checks skip direct ARM64 execution. Run the activation checks on a native ARM64 system.

The build calls [release.ps1](release.ps1) with the `msix` feature and a separate Cargo output directory. All variants use the desktop release's stack protection and linker checks. The SDK's MakeAppx validator checks the package. It stages only the client, manifest and logos. No certificate generator, profile, password, private key or full-trust helper is bundled. All outputs are **unsigned** and have the same package identity. Choose one per installation.

| File under target/msix | Requested capabilities |
| --- | --- |
| rustik-isolated-x64.msix | internetClient |
| rustik-isolated-usercerts-x64.msix | internetClient and sharedUserCertificates |
| rustik-isolated-arm64.msix | internetClient |
| rustik-isolated-usercerts-arm64.msix | internetClient and sharedUserCertificates |

The default requests outbound Internet access. Neither standard variant requests private network access, broad filesystem access, runFullTrust, an inbound listener or a loopback exemption. AppContainer network isolation can prevent access to LAN, loopback and VPN endpoints. Use the ordinary binary for the repository's loopback IRC fixtures.

### Optional ident packages

For [temporary ident replies](../../docs/identd.md), build the inbound-capable variants as well. Add `-Architecture arm64` to both builds and substitute `arm64` in the test for ARM64.

```powershell
./packaging/windows/build.ps1 -Ident
./packaging/windows/build.ps1 -Ident -SharedUserCertificates
python tests/msix.py x64 --ident
```

The `-ident-x64.msix` and `-usercerts-ident-x64.msix` variants request `internetClientServer` and `privateNetworkClientServer` for callbacks and gateway access. Only the latter adds `sharedUserCertificates`. The worker runs inside the isolated process. The profile must also enable ident. Verify the installed package with an authorized remote IRC server on your network. Offline manifest checks cannot establish firewall reachability.

## How isolation works

The [manifest](AppxManifest.xml) sets the [UAP18 isolation attributes](https://learn.microsoft.com/en-us/windows/win32/secauthz/app-isolation-packaging-with-vs) to Isolated.App, appContainer and appSilo. Microsoft illustrates a legacy full-trust entry point for compatibility. MakeAppx required runFullTrust with that declaration. Rustik instead uses the [UAP10 AppContainer declaration](https://learn.microsoft.com/en-us/windows/msix/msix-container) for the base application. The [console alias](https://learn.microsoft.com/en-us/uwp/schemas/appxpackage/uapmanifestschema/element-uap5-appexecutionalias) inherits activation settings from the application. Each console launch gets its own process.

[The Rust startup guard](../../src/isolation.rs) queries the process token for both [TokenIsAppContainer and TokenIsAppSilo](https://learn.microsoft.com/en-us/windows-hardware/drivers/ddi/ntifs/ne-ntifs-_token_information_class). A false value, an unsupported query or an unexpected result size stops startup before profile resolution. The single Win32 unsafe block is limited to that fixed-size query. Package data comes from Windows.Storage.ApplicationData.Current.LocalFolder. The isolated binary cannot serve as an unpackaged fallback.

Avoid launching from folders containing secrets. Microsoft describes [working-directory access for UWP console aliases](https://learn.microsoft.com/en-us/windows/uwp/launch-resume/console-uwp#uwp-console-app-behavior). Verify effective permissions with the [Application Capability Profiler](https://learn.microsoft.com/en-us/windows/win32/secauthz/app-isolation-capability-profiler) on the target OS. The client ignores the working directory, HKCU profile, home directory server list and RUSTIK_CONFIG for package data.

## Sign and verify on a test system

Use an existing trusted **code-signing** identity whose subject matches the manifest publisher. The default publisher CN=Rustik Development is a placeholder. An IRC client certificate is a separate identity. The following example uses a thumbprint in the current user's personal store, supplied in `RUSTIK_SIGNING_THUMBPRINT`, from a Visual Studio developer shell. See [Microsoft SignTool guidance](https://learn.microsoft.com/en-us/windows/msix/package/sign-app-package-using-signtool).

```powershell
$cert = Get-Item -LiteralPath "Cert:\CurrentUser\My\$env:RUSTIK_SIGNING_THUMBPRINT"
./packaging/windows/build.ps1 -Publisher $cert.Subject
$file = (Resolve-Path target/msix/rustik-isolated-x64.msix).Path
signtool sign /fd SHA256 /sha1 $cert.Thumbprint $file
if ($LASTEXITCODE) { throw 'Signing failed' }
signtool verify /pa /v $file
if ($LASTEXITCODE) { throw 'Signature validation failed' }
Add-AppxPackage -Path $file
./packaging/windows/test-installed.ps1
```

The package depends on the matching x64 or ARM64 Microsoft.VCLibs.140.00.UWPDesktop framework. Run the [installed smoke test](test-installed.ps1) in a clean account **before** creating config.json. It resolves the WindowsApps alias and expects a missing profile under the installed family's LocalState. Only the guarded path can produce that diagnostic. An alias disabled in Settings or shadowed by another rustik.exe must be resolved before testing.

## Configure and use

After installation, copy the UTF-8 profile template once, edit the nickname and server, and launch from a terminal with `rustik`. No application options are needed.

```powershell
$family = (Get-AppxPackage -Name Rustik.Client).PackageFamilyName
$state = Join-Path $env:LOCALAPPDATA "Packages\$family\LocalState"
$null = New-Item -ItemType Directory -Force -Path $state
$profilePath = Join-Path $state 'config.json'
[IO.File]::Copy((Resolve-Path config.example.json).Path, $profilePath, $false)
```

The settings follow the [ordinary JSON schema](../../README.md). For Libera.Chat use `{"Server":"irc.libera.chat","Nick":"YourNick"}` with your own nickname. The first `/servers` lookup seeds servers.json in LocalState. Put PEM material under LocalState and use relative paths. Protect that directory and keep a backup before uninstalling. The server list and profile are separate from the unpackaged app.

The isolated build stores [editable themes](../../README.md#color-themes) in `LocalState\themes`. Run `/theme path` to locate the folder. At startup rustik creates any missing starter files from the JSON included in the executable. Use `/theme export Harbor Midnight` to make a copy, edit the JSON, then run `/theme reload` and `/theme Midnight`. The same folder holds all user-added themes. No extra package capabilities are needed. Back up any edits before uninstalling.

The optional [sharedUserCertificates capability](https://learn.microsoft.com/en-us/windows/apps/develop/security/certificates) grants broader read access than one configured thumbprint. The client still selects a unique certificate by fingerprint. Provision keys separately using the ordinary rustik-cert tool. Test CNG private-key access and any consent UI under isolation before relying on store-backed EXTERNAL. Verify inherited password variables on the intended terminal. The client stops if required credentials are missing.

## Evidence and remaining work

MakeAppx validated both unsigned variants for x64 and ARM64. Offline tests check the exact payload, PE and manifest architecture, alias and capabilities. The x64 executable refused to start as an ordinary desktop process. The ARM64 build still needs native runtime testing. A trusted deployment still needs the installed smoke test, interactive Ratatui input and output, TLS connectivity, profile persistence and SASL with the intended provider.
