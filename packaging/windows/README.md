# Isolated Windows terminal client

The experimental installer includes native x64 and ARM64 packages. Both use [Win32 app isolation](https://learn.microsoft.com/en-us/windows/win32/secauthz/app-isolation-overview). Microsoft lists the feature as a preview. The manifest targets Windows 11 24H2 build 26100.2161 or newer, using the [release notes](https://learn.microsoft.com/en-us/windows/win32/secauthz/app-isolation-release-notes) for the isolation manifest support floor. Use an up-to-date Windows SDK 10.0.26100 or later and Visual Studio 2022 17.10.2 or newer with C++ build tools.

## Build

Build on Windows x64 with Rustup, Python 3, the Windows SDK and the [MSVC x64, ARM64 and Clang tools](../../README.md#start-chatting). From the repository root in PowerShell, run

```powershell
rustup toolchain install nightly-2026-10-01 --profile minimal --component rust-src
./packaging/windows/build.ps1
python tests/msix.py
```

The single release file is **`target/msix/rustik.msixbundle`**. Windows selects the applicable architecture at deployment. The build calls [release.ps1](release.ps1) with the `msix` feature for both targets, preserving the release hardening flags. MakeAppx validates each package and bundles just the two new packages, using the version from [AppxManifest.xml](AppxManifest.xml). Both share the same publisher, application identity, console alias and capabilities. Ignore any standalone MSIX files left from older builds.

Sign the **bundle** before installation. The component packages can remain unsigned. Microsoft’s [bundling guidance](https://learn.microsoft.com/en-us/windows/msix/packaging-tool/bundle-msix-packages) advises continuing to distribute updates as bundles once you publish one. Increment the manifest version for each release.

### Required capabilities

Every installation includes all three [Windows capabilities](https://learn.microsoft.com/en-us/windows/apps/package-and-deploy/app-capability-declarations).

| Capability | Purpose |
| --- | --- |
| `internetClientServer` | Outbound IRC connections and inbound [ident](../../docs/identd.md) callbacks |
| `privateNetworkClientServer` | Access to local gateways for PCP, NAT-PMP and UPnP IGD, plus LAN connections |
| `sharedUserCertificates` | Access to the user's certificate store for SASL EXTERNAL |

The profile controls ident and authentication at runtime. The ident worker runs in the isolated process and opens a listener only during an enabled registration. The bundle contains the client, logos and package metadata. Provision certificates separately. The app requests no full-trust helper, broad filesystem access or loopback exemption. Use the desktop build for loopback IRC fixtures.

## How isolation works

The [manifest](AppxManifest.xml) sets the [UAP18 isolation attributes](https://learn.microsoft.com/en-us/windows/win32/secauthz/app-isolation-packaging-with-vs) to Isolated.App, appContainer and appSilo. Microsoft illustrates a legacy full-trust entry point for compatibility. MakeAppx required runFullTrust with that declaration. Rustik instead uses the [UAP10 AppContainer declaration](https://learn.microsoft.com/en-us/windows/msix/msix-container) for the base application. The [console alias](https://learn.microsoft.com/en-us/uwp/schemas/appxpackage/uapmanifestschema/element-uap5-appexecutionalias) inherits activation settings from the application. Each console launch gets its own process.

[The Rust startup guard](../../src/isolation.rs) queries the process token for both [TokenIsAppContainer and TokenIsAppSilo](https://learn.microsoft.com/en-us/windows-hardware/drivers/ddi/ntifs/ne-ntifs-_token_information_class). A false value, an unsupported query or an unexpected result size stops startup before profile resolution. The single Win32 unsafe block is limited to that fixed-size query. Package data comes from Windows.Storage.ApplicationData.Current.LocalFolder. The isolated binary cannot serve as an unpackaged fallback.

Avoid launching from folders containing secrets. Microsoft describes [working-directory access for UWP console aliases](https://learn.microsoft.com/en-us/windows/uwp/launch-resume/console-uwp#uwp-console-app-behavior). Verify effective permissions with the [Application Capability Profiler](https://learn.microsoft.com/en-us/windows/win32/secauthz/app-isolation-capability-profiler) on the target OS. The client ignores the working directory, home directory server list and `RUSTIK_CONFIG` for package data.

## Sign and verify on a test system

Use an existing trusted **code-signing** identity whose subject matches the manifest publisher. The default publisher CN=Rustik Development is a placeholder. An IRC client certificate is a separate identity. The following example uses a thumbprint in the current user's personal store, supplied in `RUSTIK_SIGNING_THUMBPRINT`, from a Visual Studio developer shell. See [Microsoft SignTool guidance](https://learn.microsoft.com/en-us/windows/msix/package/sign-app-package-using-signtool).

```powershell
$cert = Get-Item -LiteralPath "Cert:\CurrentUser\My\$env:RUSTIK_SIGNING_THUMBPRINT"
./packaging/windows/build.ps1 -Publisher $cert.Subject
$file = (Resolve-Path target/msix/rustik.msixbundle).Path
signtool sign /fd SHA256 /sha1 $cert.Thumbprint $file
if ($LASTEXITCODE) { throw 'Signing failed' }
signtool verify /pa /v $file
if ($LASTEXITCODE) { throw 'Signature validation failed' }
Add-AppxPackage -Path $file
./packaging/windows/test-installed.ps1
```

The package depends on the matching x64 or ARM64 Microsoft.VCLibs.140.00.UWPDesktop framework. The [installed smoke test](test-installed.ps1) checks that the app reaches first-launch setup or validates an existing profile. Redirected input prevents profile creation and IRC connections.

## Configure and use

Run `rustik` in a terminal under the account that will use it. After verifying AppContainer and app-silo activation, Rustik checks `HKEY_CURRENT_USER\Software\rustik` first. An absent or empty key lets the client check for `LocalState\config.json`. If neither contains a profile, Rustik asks for a server, TLS port and nickname. Press Enter at all three prompts to use Libera.Chat, port 6697 and a random guest nickname. Type `/quit` to cancel before saving.

Rustik creates the key in the running user's registry view, writes `Server` and `Nick` as strings and `Port` as a DWORD, and reopens it to verify the saved values before connecting. Run `/config` to see the active source. If Windows denies creation and no registry values are present, you can explicitly choose a new UTF-8 JSON profile instead.

Use [`/config`, `/set` and `/unset`](../../README.md#editing-settings-in-rustik) to inspect and edit the startup profile. Rustik requests query access at startup and adds value-setting access only when saving a registry change. Multi-value changes such as switching SASL mechanisms use a registry transaction. Windows enforces [AppContainer access checks](https://learn.microsoft.com/en-us/windows/win32/secauthz/appcontainer-isolation). An invalid or inaccessible existing profile stops startup. A denied edit reports an error and never switches to JSON.

Both builds use the same logical key. [Windows can redirect packaged HKCU writes](https://learn.microsoft.com/en-us/windows/msix/desktop/desktop-to-uwp-behind-the-scenes#registry) to a private per-user location. Verify the packaged view with `/config Nick` after restarting the alias. Changes might not appear in desktop Registry Editor.

To prepare a JSON profile before first launch, leave the registry key absent or empty, copy the template once and edit the server and nickname. JSON edits stay in the file.

```powershell
$family = (Get-AppxPackage -Name Rustik.Client).PackageFamilyName
$state = Join-Path $env:LOCALAPPDATA "Packages\$family\LocalState"
$null = New-Item -ItemType Directory -Force -Path $state
$profilePath = Join-Path $state 'config.json'
[IO.File]::Copy((Resolve-Path config.example.json).Path, $profilePath, $false)
```

The settings follow the [ordinary JSON schema](../../README.md). For Libera.Chat use `{"Server":"irc.libera.chat","Nick":"YourNick"}` with your own nickname. The first `/servers` lookup seeds servers.json in LocalState. For a custom public CA bundle, use a `CaFile` path relative to LocalState. Both profile sources require `ClientCertThumbprint` for EXTERNAL. Client PEM paths are rejected. Protect that directory and keep a backup before uninstalling. The server list and JSON fallback are separate from the unpackaged app.

The isolated build stores [editable themes](../../README.md#color-themes) in `LocalState\themes`. Run `/theme path` to locate the folder. At startup rustik creates any missing starter files from the JSON included in the executable. Use `/theme export Harbor Midnight` to make a copy, edit the JSON, then run `/theme reload` and `/theme Midnight`. The same folder holds all user-added themes. No extra package capabilities are needed. Back up any edits before uninstalling.

The [sharedUserCertificates capability](https://learn.microsoft.com/en-us/windows/apps/develop/security/certificates) permits broader certificate access than the single configured thumbprint. The client still selects a unique certificate by fingerprint. Use `/cert create` in the client. The selected KSP and the package’s store access must permit enrollment and signing. Test CNG private-key access and any consent UI under isolation before relying on store-backed EXTERNAL. Verify inherited password variables on the intended terminal. The client stops if required credentials are missing.

## Evidence and remaining work

MakeAppx validated both packages and created the unsigned bundle. Offline tests inspect the bundle manifest, package identities, payloads, PE architecture, alias, isolation and capabilities. The x64 executable refused direct activation outside the package. Verify native ARM64 execution, the installed alias, interactive terminal, ident callbacks, gateway discovery and store-backed SASL on trusted test systems after signing.
