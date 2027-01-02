# Windows MSIX packages

[Documentation](../../docs/README.md) · [Windows security decisions](../../docs/security/windows.md)

**Table of contents**

- [Build the bundle](#build-the-bundle)
  - [Prepare a Windows build host](#prepare-a-windows-build-host)
  - [Process safeguards](#process-safeguards)
  - [Required capabilities](#required-capabilities)
- [Isolation policy](#isolation-policy)
- [DCC file safeguards](#dcc-file-safeguards)
- [Install an unsigned bundle](#install-an-unsigned-bundle)
- [Sign and verify the bundle](#sign-and-verify-the-bundle)
- [Configure the client](#configure-the-client)
  - [Profile storage](#profile-storage)
  - [Diagnose registry access errors](#diagnose-registry-access-errors)
  - [Create a JSON profile](#create-a-json-profile)
  - [Manage themes and certificates](#manage-themes-and-certificates)
- [Verification gaps](#verification-gaps)

The Windows installer includes native x64 and ARM64 packages. Both use [Win32 app isolation](https://learn.microsoft.com/en-us/windows/win32/secauthz/app-isolation-overview). Microsoft lists the feature as a preview. The manifest targets Windows 11 24H2 build 26100.2161 or newer, using the [release notes](https://learn.microsoft.com/en-us/windows/win32/secauthz/app-isolation-release-notes) for the isolation manifest support floor. Use an up-to-date Windows SDK 10.0.26100 or later and Visual Studio 2022 17.10.2 or newer with C++ build tools.

## Build the bundle

Run the build directly from PowerShell in the repository root. No AI tool, administrator session, signing certificate or installed Rustik profile is needed to build.

```powershell
./packaging/windows/build.ps1
```

The script builds and verifies both native architectures and prints the SHA-256 and path of **`target/msix/rustik.msixbundle`**. It uses the existing unsigned development publisher by default. It leaves installation, signing and version changes to you.

### Prepare a Windows build host

1. Install Visual Studio C++ Build Tools with MSVC x64 and ARM64 tools, C++ Clang tools for Windows, and SDK 10.0.26100 or later with MakeAppx. Install CMake on PATH. For a separate LLVM installation, put `clang-cl.exe` on PATH or set `$env:CC_aarch64_pc_windows_msvc` to its absolute path. The compiler must support the ARM64 target.
2. Install Rustup for your MSVC host and Python 3.9 or newer with `py.exe` or `python.exe` available. Open a new PowerShell window. The verifier needs only the standard library.
3. Install the pinned toolchain once, then check discovery without compiling.

```powershell
rustup toolchain install nightly-2026-10-01 --profile minimal --component rust-src
./packaging/windows/build.ps1 -CheckOnly
```

The first build needs access to the locked dependencies. [release.ps1](release.ps1) applies the hardened `msix` build to both targets. MakeAppx bundles only these two new packages with the version from [AppxManifest.xml](AppxManifest.xml). Windows selects the architecture at deployment. The script runs [the verifier](../../tests/msix.py) on the fresh candidate before replacing the output, even with `-OutputDirectory` or a custom `-Publisher`. A failed build or candidate check can leave an older bundle in place. Look for the final success message and hash. To recheck the default output run `python tests/msix.py`. Add `--desktop` only after both desktop builds.

The verifier inspects both executables and manifests without launching them. For a startup test, run [test-installed.ps1](test-installed.ps1) on each native architecture after installation. See [Windows native checks](../../tests/README.md#run-windows-checks).

For distribution, sign the **bundle** before installation. The component packages can remain unsigned. Microsoft’s [bundling guidance](https://learn.microsoft.com/en-us/windows/msix/packaging-tool/bundle-msix-packages) advises continuing to distribute updates as bundles once you publish one. Increment the manifest version for each release.

### Process safeguards

The desktop and MSIX builds request the same protections before reading the profile. When active, the [Windows process policies](https://learn.microsoft.com/en-us/windows/win32/api/processthreadsapi/nf-processthreadsapi-setprocessmitigationpolicy) prohibit dynamic code without thread opt-out or remote downgrade, block remote and low-integrity images, prefer System32, disable legacy DLL extension points and enable permanent strict handle checking. If one request fails, Rustik tries the remaining protections and continues startup. Rustik reads the current flags before changing each policy to preserve unrelated bits. If that read fails, Rustik skips that policy.

`SetDefaultDllDirectories(LOAD_LIBRARY_SEARCH_DEFAULT_DIRS)` drops the working directory and PATH from default DLL searches. Static imports have already loaded at this point. Hardened desktop builds use `/DEPENDENTLOADFLAG:0x1000` to apply the same directory limits at initial load. MSIX keeps the package dependency graph available for VCLibs. Test Windows Hello, certificate signing, terminal input and attachment review before tightening provider or DLL restrictions. Strict CFG and child-process restrictions remain compatibility evaluations.

The [release profile](../../.cargo/windows-nightly.toml) trims embedded source paths, enables additional Rust safety checks and makes linker warnings fatal. AWS-LC uses both short and long paths. The x64 build maps both with MSVC's `/experimental:deterministic` and `/pathmap` and requests `/sdl` and `/Qspectre`. Use a toolset that supports these options. ARM64 uses Clang path mapping, `-mharden-sls=retbr` and zero initialization of eligible local variables.

ARM64 releases request BTI and B-key PAC-RET including leaf functions in Rust, the rebuilt standard library and Clang C code. Handwritten assembly has separate coverage. PE tests inspect CFG metadata, the security cookie and ARM64 instructions. These checks cannot prove hardware enforcement. Test the installed alias on real ARM64 hardware.

### Required capabilities

Check both packages against [AppxManifest.xml](AppxManifest.xml). Each must declare exactly `internetClientServer`, `privateNetworkClientServer`, and `sharedUserCertificates`. See the [MSIX diagram and permission guide](../../docs/security/windows.md) for what each allows and why.

Provision certificates separately. Rustik requests no full-trust helper, broad file access, or loopback exemption. Use the desktop build for loopback IRC tests.

## Isolation policy

The [manifest](AppxManifest.xml) sets the [UAP18 isolation attributes](https://learn.microsoft.com/en-us/windows/win32/secauthz/app-isolation-packaging-with-vs) to Isolated.App, appContainer and appSilo. Microsoft illustrates a legacy full-trust entry point for compatibility. MakeAppx required runFullTrust with that declaration. Rustik instead uses the [UAP10 AppContainer declaration](https://learn.microsoft.com/en-us/windows/msix/msix-container) for the base application. The [console alias](https://learn.microsoft.com/en-us/uwp/schemas/appxpackage/uapmanifestschema/element-uap5-appexecutionalias) inherits activation settings from the application. Each console launch gets its own process.

Windows applies the package isolation settings at activation. Rustik does not check the AppContainer or app silo flags on the process token. The [MSIX build](../../src/config.rs) still requires an absolute path from `Windows.Storage.ApplicationData.Current.LocalFolder` before reading a profile. If Windows cannot supply that folder, startup fails. The [registry wrapper](../../src/config/package_registry.rs) opens the private AppContainer registry when needed.

Avoid launching from folders containing secrets. Microsoft describes [working-directory access for UWP console aliases](https://learn.microsoft.com/en-us/windows/uwp/launch-resume/console-uwp#uwp-console-app-behavior). Verify effective permissions with the [Application Capability Profiler](https://learn.microsoft.com/en-us/windows/win32/secauthz/app-isolation-capability-profiler) on the target OS. The client ignores the working directory, home directory server list and `RUSTIK_CONFIG` for package data.

## DCC file safeguards

The Windows-only [attachment module](../../src/attachment.rs) provides a save API. DCC transfers remain disabled. After explicit acceptance, a future receiver can create a `PendingDownload` with a single validated filename, stream into its writer on a blocking worker, verify completion and await `finish()`. Dropping an unfinished download attempts to remove its staged file.

Rustik stages files under `LocalState\downloads` in MSIX or `%USERPROFILE%\.rustik\downloads` on desktop. After the writer closes, [Windows.Storage.DownloadsFolder](https://learn.microsoft.com/en-us/uwp/api/windows.storage.downloadsfolder) reserves a new file in the user's configured Downloads folder. A duplicate name fails. This requires no additional manifest capability or Downloads folder permission changes.

With direct path access Rustik streams the content to the destination and submits it to [IAttachmentExecute::Save](https://learn.microsoft.com/en-us/windows/win32/api/shobjidl_core/nf-shobjidl_core-iattachmentexecute-save). When Windows grants only brokered access, Rustik submits the staged file with its original filename to Attachment Manager first. After successful review it uses the Windows storage broker to copy the file into the new reservation. Review failures never trigger a second attempt. Rustik requests deletion of the reservation on failure and reports cleanup errors.

DCC offers supply no verifiable URL. Rustik omits the source and referrer to use the Windows Restricted Sites default. Windows controls scanning and Mark of the Web. The broker can set the final mark to Internet instead. Rustik does not require a specific zone, change SmartScreen settings or launch the attachment.

## Install an unsigned bundle

For local testing on a trusted machine the script defaults to the [Microsoft unsigned package identity](https://learn.microsoft.com/en-us/windows/msix/package/unsigned-package) used by existing Rustik development installations. Preserve this publisher and increase the package patch in `Cargo.toml` and `Cargo.lock` with the corresponding four-part manifest version for upgrades.

The one-command build above is equivalent to specifying the publisher explicitly.

```powershell
$publisher = 'CN=Rustik Development, OID.2.25.311729368913984317654407730594956997722=1'
./packaging/windows/build.ps1 -Publisher $publisher
```

Install an unsigned executable bundle only if you built it or independently verified it. Close Rustik and open elevated PowerShell in the folder containing `rustik.msixbundle`. For a local build, that folder is `target\msix`.

```powershell
Add-AppxPackage -Path .\rustik.msixbundle -AllowUnsigned
Get-AppxPackage -Name Rustik.Client | Select-Object Version, Architecture, Publisher
```

Check the version and publisher, then open a normal terminal as the intended user and run `rustik`. Use `/config` to confirm storage. A signed package has a different identity from this development build. Back up the profile and any [encrypted identities](../../docs/accounts/yubikey.md) before changing package families.

## Sign and verify the bundle

Use an existing trusted **code-signing** identity. The signing script overrides the unsigned development publisher with the certificate subject. Keep IRC client certificates separate. The following example uses a thumbprint in the current user's personal store, supplied in `RUSTIK_SIGNING_THUMBPRINT`, from a Visual Studio developer shell. See [Microsoft SignTool guidance](https://learn.microsoft.com/en-us/windows/msix/package/sign-app-package-using-signtool).

```powershell
./packaging/windows/build-signed.ps1 -TimestampUrl $env:RUSTIK_TIMESTAMP_URL
```

Supply the HTTPS RFC 3161 timestamp endpoint from your signing provider. The script checks certificate validity and chain trust, uses its subject for the publisher, signs with SHA-256 and verifies the signature and timestamp. Use only the verified file path printed on success under `target/msix-signed/`. This keeps the unsigned development bundle separate. A different publisher changes package identity. Plan profile migration when transitioning to a signed release.

To install a verified bundle, set `$file` to the reported path on the test machine and run

```powershell
Add-AppxPackage -Path $file
./packaging/windows/test-installed.ps1
```

The package depends on the matching x64 or ARM64 Microsoft.VCLibs.140.00.UWPDesktop framework. The [installed smoke test](test-installed.ps1) checks that the app reaches first-launch setup or validates an existing profile. Redirected input prevents profile creation and IRC connections. Use `-RunningProcessId` with the PID of an already running installed client to verify its package identity, token and effective mitigations separately.

## Configure the client

Run `rustik` in a terminal under the account that will use it. Rustik looks for `RustikProfile` in the private AppContainer registry. If that value is absent, Rustik checks for a legacy profile under `HKCU\Software\rustik`, then `LocalState\config.json`. Existing profiles stay in their original store. A malformed or unreadable primary profile stops startup so Rustik cannot silently switch identities.

If no profile exists, [first-run setup](../../docs/getting-started.md#create-a-profile) asks for your IRC identity and a local email address, then lists TLS networks. Press Enter at each prompt to use Libera.Chat, port 6697 and a random guest nickname. Type `/quit` to cancel before saving.

### Profile storage

New profiles use [GetAppContainerRegistryLocation](https://learn.microsoft.com/en-us/windows/win32/api/userenv/nf-userenv-getappcontainerregistrylocation). Rustik stores the complete profile as JSON in one `REG_SZ` value named `RustikProfile`, then reopens the key to verify it before connecting. If creation fails and the value is still absent, you can opt into a UTF-8 JSON file. Run `/config` to see the active source.

Use [`/config`, `/set` and `/unset`](../../docs/settings/configuration.md#edit-your-profile) to inspect and edit the startup profile. Rustik requests query access at startup and adds value-setting access only when saving a registry change. For older HKCU profiles, the isolated build uses ordinary registry calls. If a later write in a group fails, Rustik checks for competing edits before attempting to undo the completed writes. A process or system crash can still interrupt a multi-value edit. The AppContainer profile replaces its single registry value in one operation. Windows enforces [AppContainer access checks](https://learn.microsoft.com/en-us/windows/win32/secauthz/appcontainer-isolation). A denied edit reports an error and never switches to JSON.

The unpackaged Windows client uses `HKCU\Software\rustik` by default. [Windows merges virtualized and regular HKCU for reads](https://learn.microsoft.com/en-us/windows/msix/desktop/flexible-virtualization), so one lookup covers both views of this legacy key. The separate `RustikProfile` value is read through the AppContainer handle. Rustik never combines fields from multiple profiles.

### Diagnose registry access errors

Starting in 0.1.29, Rustik silently skips `HKCU\Software\rustik` if Windows denies the initial open with error 5. MSIX checks `LocalState\config.json` and desktop checks `%APPDATA%\rustik\config.json`. If the file is absent, setup opens. Desktop setup tries to create the key and verifies the saved settings. MSIX setup uses the private registry. Leave the key's permissions unchanged. Errors accessing `RustikProfile` or reading values after the key opens still stop startup.

If setup reports a denial, record the operation and Windows error code shown before the JSON prompt. Version 0.1.3.0 could combine two errors in a single message. Error 6801 on `RegCreateKeyTransactedW` means the transaction resource manager is inactive. The ordinary `RegCreateKeyExW` retry can fail independently. Starting in 0.1.4.0, the isolated build skips the transacted call entirely.

| Operation | What to check |
| --- | --- |
| Create the private profile | Rustik sets a value on the existing AppContainer key. It does not require subkey creation under `HKCU\Software`. |
| Open or update the profile | Rustik needs `KEY_QUERY_VALUE` to read and verify values and `KEY_SET_VALUE` to write or remove them. |
| GetAppContainerRegistryLocation | Check the private registry error and whether the process was launched through the installed alias. |

Use [Process Monitor](https://learn.microsoft.com/en-us/sysinternals/downloads/procmon) on the affected device. Filter by process name `rustik.exe` and registry path containing `RustikProfile` or `\Software\rustik`. Compare the last failed operation and requested access with any subsequent successful retry. Avoid sharing traces containing profile data. [AppContainer access checks](https://learn.microsoft.com/en-us/windows/win32/secauthz/implementing-an-appcontainer) apply to the package as well as the signed-in user. Do not grant packages write access to all of `HKCU\Software`.

### Create a JSON profile

To prepare a JSON profile before first launch, leave both registry profiles unconfigured, copy the template once and edit the server and nickname. JSON edits stay in the file.

```powershell
$family = (Get-AppxPackage -Name Rustik.Client).PackageFamilyName
$state = Join-Path $env:LOCALAPPDATA "Packages\$family\LocalState"
$null = New-Item -ItemType Directory -Force -Path $state
$profilePath = Join-Path $state 'config.json'
[IO.File]::Copy((Resolve-Path config.example.json).Path, $profilePath, $false)
```

The settings follow the [profile reference](../../docs/settings/fields.md#field-types). For Libera.Chat use `{"Server":"irc.libera.chat","Nick":"YourNick"}` with your own nickname. Rustik seeds `servers.json` in LocalState on startup. Press **F4** to choose networks for autoconnect. All start disabled. MSIX verifies remote TLS certificates using the Windows trust store. Remove any `CaFile` setting from the profile before launch. Both profile sources require `ClientCertThumbprint` for EXTERNAL. Client PEM paths are rejected. Protect that directory and keep a backup before uninstalling. The server list and JSON fallback are separate from the unpackaged app.

### Manage themes and certificates

The isolated build stores [editable themes](../../docs/settings/themes.md) in `LocalState\themes`. Run `/theme path` to locate the folder. At startup rustik creates any missing starter files from the JSON included in the executable. Use `/theme export Harbor Midnight` to make a copy, edit the JSON, then run `/theme reload` and `/theme Midnight`. The same folder holds all user-added themes. No extra package capabilities are needed. Back up any edits before uninstalling.

The [sharedUserCertificates capability](https://learn.microsoft.com/en-us/windows/apps/develop/security/certificates) permits broader certificate access than the single configured thumbprint. The client still selects a unique certificate by fingerprint. Use `/cert create` in the client. The selected KSP and the package’s store access must permit enrollment and signing. Test CNG private-key access and any consent UI under isolation before relying on store-backed EXTERNAL. Verify inherited password variables on the intended terminal. The client stops if required credentials are missing.

## Verification gaps

MakeAppx validated both packages and created the unsigned bundle. Offline tests inspect the bundle manifest, package identities, payloads, PE architecture, alias, declared isolation settings and capabilities. Verify native x64 and ARM64 execution, the installed alias, interactive terminal, ident callbacks, gateway discovery and store-backed SASL on trusted test systems after signing.
