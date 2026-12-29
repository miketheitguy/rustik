# Windows isolation for the Rustik MSIX package

Suppose a hostile IRC message gives someone control of `rustik.exe`. The attacker can read live chats, change the server list, and send data over the network. **Windows still limits what that process can do to your PC.** The attacker needs separate access to open a private file, change a protected registry key, or modify another program.

[Install the MSIX bundle](../../packaging/windows/README.md) · [What Windows keeps separate](#what-windows-keeps-separate) · [Package permissions](#why-the-package-asks-for-three-permissions) · [Process protections](#process-protections)

![Windows uses the MSIX manifest to start Rustik at low integrity in an app silo. Even after a takeover, Windows can allow writes to app storage and deny access to private files. A key provider can require consent for signing.](windows-msix.drawio.png)

## How Windows starts Rustik

On Windows 11 24H2 (build 26100.2161 or later), run `rustik` in Windows Terminal through the installed alias. The [Rustik.Client manifest](../../packaging/windows/AppxManifest.xml) tells Windows how to start the process and which capabilities to grant. The isolation comes from the [settings Rustik declares](https://learn.microsoft.com/en-us/windows/win32/secauthz/app-isolation-packaging-with-vs) in that manifest.

- **AppContainer** (`TrustLevel="appContainer"`) gives Rustik a restricted process token. This is the Windows record of the process's identity and permissions. It includes the package identity and the three capabilities below. Windows runs Rustik at low integrity, which limits its ability to change other processes and system objects.
- **App silo** (`RuntimeBehavior="appSilo"`, `EntryPoint="Isolated.App"`) selects [Win32 app isolation](https://learn.microsoft.com/en-us/windows/apps/get-started/intro-pack-dep-proc#win32-app-isolation). It builds on AppContainer. Windows can give the app a private view of some files and registry keys. A Windows broker can also perform a specific operation for the app, such as creating a new download without granting access to the whole folder.

The IRC client and optional ident listener share one process, memory, and permissions. If an attacker controls either component, they can bypass checks inside Rustik. Windows enforces its own rules when that process asks to use a resource.

Run `/security` to see **Windows · MSIX build** and the process policies. The label identifies the executable. Rustik relies on Windows to apply the manifest and does not verify the AppContainer or app silo flags at runtime.

## What Windows keeps separate

When Rustik opens a protected file directly, Windows [checks access for both your account and the app](https://learn.microsoft.com/en-us/windows/win32/secauthz/implementing-an-appcontainer). If you can edit the file but the app can only read it, Rustik cannot save changes. If the app has no access, your permission alone is insufficient. A file owner can grant the app access to a specific file.

![Four requests from the same process. Windows allows a theme write in LocalState, denies a private file read without an app grant, denies a write to a protected machine key, and blocks code injection into a higher-integrity editor.](windows-msix-resources.drawio.png)

| Resource | What Rustik can do | What Windows blocks by default |
| --- | --- | --- |
| Personal files | Read and update app data and use files Windows makes accessible. | Browsing your Documents library, reading an unrelated private SSH key, or editing another app's private files. The package requests no broad file access. |
| Registry | Open the private app registry and read permitted shared keys, including accessible legacy settings. | Changing protected machine policy under `HKEY_LOCAL_MACHINE` or rewriting other apps' private settings. |
| Other programs | Read input and write output in its own terminal. | Injecting code into a [higher-integrity process](https://blogs.windows.com/windowsdeveloper/2023/06/14/public-preview-improve-win32-app-security-via-app-isolation/), such as an editor running at normal user integrity. |
| Windows itself | Load permitted system libraries and call available Windows services. | Replacing protected system files, installing a driver, or [creating a Windows service](https://learn.microsoft.com/en-us/windows/desktop/Services/service-security-and-access-rights). The package requests no elevation and includes no full-trust helper. |
| Input devices | Receive text you type or paste into its terminal. | Capturing audio or video from the microphone or camera. The package requests neither [device capability](https://learn.microsoft.com/en-us/windows/apps/package-and-deploy/app-capability-declarations). |

**Choose the launch folder carefully.** Microsoft documents [access to the launch folder and its subfolders for UWP console aliases](https://learn.microsoft.com/en-us/windows/uwp/launch-resume/console-uwp#uwp-console-app-behavior). As a precaution, start Rustik in a folder without private files. Rustik uses package storage for its own data regardless of where you start it.

**Downloads are a separate case.** DCC transfers are disabled. The [save code for a future receiver](../../packaging/windows/README.md#attachment-handling-for-future-dcc-receives) can ask Windows to reserve a new file in Downloads. A name collision fails. This [brokered access](https://learn.microsoft.com/en-us/windows/uwp/files/file-access-permissions) gives no general right to read existing downloads. The code requests Windows attachment review and never launches the file. Windows policy determines scanning and zone marking.

## Why the package asks for three permissions

The x64 and ARM64 packages declare the same three [Windows capabilities](https://learn.microsoft.com/en-us/windows/apps/package-and-deploy/app-capability-declarations). These permissions apply to the whole process, including the optional ident listener. Changing your profile changes how Rustik uses them. The installed permissions stay in place.

| Permission | What Windows allows | How Rustik uses it |
| --- | --- | --- |
| Public networks (`internetClientServer`) | Connect to internet servers and accept incoming connections on public networks. | Join IRC servers. If you enable [ident](../identd.md), accept a separate connection from the server during registration. |
| Private networks (`privateNetworkClientServer`) | Connect to devices and accept connections on home and work networks. | Join a local IRC server, answer local ident requests, and ask the router for temporary access in Auto mode. |
| Personal certificates (`sharedUserCertificates`) | Access [shared user certificates](https://learn.microsoft.com/en-us/windows/apps/develop/security/certificates), including eligible smart card certificates, and request use of their keys. | Find a certificate in `CurrentUser\My` and ask its key provider to sign during TLS for [SASL EXTERNAL](../authentication.md). |

### Does this open a port on my PC?

A network permission alone opens no listener. **Ident is off by default.** With ident enabled, Rustik listens temporarily during registration, normally on TCP 113. [Rustik checks the peer and both IRC ports](ident.md#minimize-listener-exposure) before replying. It closes the listener when the last registration ends. Use `/set IdentEnabled off` and restart to disable it.

Windows does not limit these network permissions to your chosen IRC servers, IRC traffic, or port 113. Firewall rules still apply. Auto mode can request a [temporary router mapping or pinhole](ident.md#router-trust). Rustik never edits Windows Firewall rules. Windows also [restricts loopback by default](https://learn.microsoft.com/en-us/windows/apps/develop/communication/interprocess-communication). A server on another PC on your LAN may work while one at `localhost` fails. Rustik requests no loopback exemption.

### Can Rustik use my other certificates?

Yes, subject to Windows and key provider permissions. The certificate permission extends beyond the fingerprint you select. [Rustik chooses the identity](credentials.md#endpoint-selection) for a specific TLS host and port. Windows does not enforce that IRC assignment. A compromised client could see other accessible certificates and request signatures with their keys.

The [key provider](credentials.md#windows-providers) controls whether signing requires consent and whether a private key can leave the provider. A non-exportable key may still sign. Use `/cert show 1` with the certificate's number to inspect its protection and export policy. A certificate created inside the package may be absent from the desktop certificate manager.

## Profile access

Run `/config` to see which profile Rustik uses. The MSIX build requires a package-local data folder (`LocalState`) before loading settings. It ignores `RUSTIK_CONFIG` and keeps themes, the server list, and profile-relative files in `LocalState`.

1. Rustik checks the [private AppContainer registry](../../src/config/package_registry.rs) for `RustikProfile`. One string holds the whole JSON profile, so related login settings change together.
2. If the value is absent, Rustik tries the legacy `HKCU\Software\rustik` settings, then `LocalState\config.json`.
3. If all sources are absent, Rustik starts first-run setup. An unreadable or damaged profile stops startup. See [registry troubleshooting](../../packaging/windows/README.md#diagnosing-a-registry-denial).

Edits stay in the original store. The legacy registry stores individual values, so an interrupted save can leave partial changes. Private storage does not encrypt the profile. Keep [passwords](../authentication.md#password-sources) separate.

## Process protections

Before loading your profile, the MSIX build [requests four process protections](../../src/windows_security.rs). **Startup continues if Windows refuses a request.** Rustik tries the remaining protections and keeps any that took effect. The package still uses AppContainer and the app silo.

![Rustik attempts DLL search restrictions, library source restrictions, strict handles and Arbitrary Code Guard independently. It continues to profile loading even if a request fails. Use /security to inspect the results.](windows-msix-process.drawio.png)

| Requested protection | Effect when active |
| --- | --- |
| Restricted DLL search | Rustik removes the current folder and `PATH` from default library searches. This reduces the risk of loading a malicious DLL from the launch folder. Windows has already loaded the initial dependencies at this point. |
| Library sources | Windows blocks code loaded from remote locations and low-integrity files. It prefers system libraries in `System32`. |
| Strict handle checks | A handle refers to an open resource, such as a file. Windows raises an exception when Rustik misuses an invalid handle. The setting stays on for the life of the process. |
| Arbitrary Code Guard | Windows prevents the process from turning ordinary data into executable code. Rustik disables thread opt-outs and remote downgrades of this policy. |

Run `/security` to check what took effect. Restricted DLL search shows `set at startup` or `setup failed` based on the startup call. For the other policies, Rustik asks Windows for the current settings. `off` means the reported setting does not meet the requested policy. `unknown` means Windows could not report it.

The report also shows Control Flow Guard, Strict CFG, and either the user shadow stack on x64 or user pointer authentication on ARM64. These readings depend on the build, Windows, and hardware.

## What this protects

The app silo helps contain damage to the rest of the PC. It cannot keep a compromised Rustik process from misusing data it can already read. Keep unrelated secrets out of package storage. The sandbox also cannot hide messages from the terminal, the IRC server, or privileged software on your PC.

For release checks, see the [installed alias test](../../packaging/windows/test-installed.ps1), [Windows native tests](../../tests/README.md#windows-native-checks), and [binary protections](builds.md#windows).
