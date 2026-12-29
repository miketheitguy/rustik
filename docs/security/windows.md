# Windows isolation

The **installed MSIX package** lets Rustik join IRC networks, save its own settings, and use personal certificates. Even if a malicious message gives someone control of Rustik, Windows still limits what that process can do. For example, it can change your Rustik server list, but it normally cannot open a private document or install a Windows service.

[Security guide](README.md) · [Install the MSIX bundle](../../packaging/windows/README.md) · [Troubleshoot startup](../troubleshooting.md#startup-and-storage)

![The IRC client and ident share one AppContainer. Rustik can use app storage, public and private networks, and personal certificates. Windows restricts access to personal files, localhost, other processes, and system settings. The key provider controls private key export.](windows-msix.drawio.png)

## How Windows starts Rustik

On Windows 11 24H2 (build 26100.2161 or later), run `rustik` in Windows Terminal through the installed alias. Windows uses two settings in the [package manifest](../../packaging/windows/AppxManifest.xml).

- **AppContainer** (`TrustLevel="appContainer"`) restricts the process. When Rustik opens a protected file directly, Windows [checks both your account and the app](https://learn.microsoft.com/en-us/windows/win32/secauthz/implementing-an-appcontainer). If you can edit a file and the app has only read access, Rustik can read it but cannot save changes. If the app has no access, your permission alone is insufficient.
- **App silo** (`RuntimeBehavior="appSilo"`, `EntryPoint="Isolated.App"`) selects [Win32 app isolation](https://learn.microsoft.com/en-us/windows/apps/get-started/intro-pack-dep-proc#win32-app-isolation). Windows can give the app a private view of some files and registry keys. It can also perform a specific operation on the app's behalf through a broker, such as creating a new download without opening the whole folder to Rustik.

Run `/security` to identify your build. **Windows · MSIX build** identifies the packaged executable. Rustik relies on Windows to apply isolation and does not verify either flag on the running process. **Windows · desktop** runs with your ordinary desktop access. Both builds use the [process protections](#process-protections) below.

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

## What Windows keeps separate

The desktop build can usually open the same documents you can. The installed MSIX build needs access for the app as well. A file owner can grant that access to specific files. Other restrictions, such as the administrator rights needed to install a service, apply to both builds when you run them as a standard user.

| Resource | What the installed app can do | What it cannot do by default |
| --- | --- | --- |
| Personal files | Read and update its own app data and use files Windows makes accessible. | Browse all your Documents, read an unrelated private SSH key, or edit another app's private files just because you can. The package requests neither general file access nor Documents library access. |
| Registry | Open the private app registry and use accessible legacy settings. Some shared Windows keys are readable. | Freely rewrite your other applications' settings or change protected machine policy under `HKEY_LOCAL_MACHINE`. |
| Other programs | Read input and write output in its own terminal. | Inject code into a [higher-integrity process](https://blogs.windows.com/windowsdeveloper/2023/06/14/public-preview-improve-win32-app-security-via-app-isolation/), such as an ordinary desktop editor. Windows runs the isolated client at low integrity. |
| Windows itself | Load permitted system libraries and call available Windows services. | Replace protected system files, install a driver, or [create a Windows service](https://learn.microsoft.com/en-us/windows/desktop/Services/service-security-and-access-rights). The package requests no elevation and includes no full-trust helper. |
| Input devices | Receive text you type or paste into its terminal. | Record video or audio through the camera or microphone. The package requests neither [device capability](https://learn.microsoft.com/en-us/windows/apps/package-and-deploy/app-capability-declarations). |

**Choose the launch folder carefully.** Microsoft documents [access to the launch folder and its subfolders for UWP console aliases](https://learn.microsoft.com/en-us/windows/uwp/launch-resume/console-uwp#uwp-console-app-behavior). As a precaution, start Rustik in a folder without private files. Rustik uses package storage for its own data regardless of where you start it.

**Downloads are a separate case.** DCC transfers are disabled. The [save code for a future receiver](../../packaging/windows/README.md#attachment-handling-for-future-dcc-receives) can ask Windows to reserve a new file in Downloads. A name collision fails. This [brokered access](https://learn.microsoft.com/en-us/windows/uwp/files/file-access-permissions) gives no general right to read existing downloads. The code requests Windows attachment review and never launches the file. Windows policy determines scanning and zone marking.

## Profile access

Run `/config` to see which profile Rustik uses. The MSIX build requires a package-local data folder (`LocalState`) before loading settings. It ignores `RUSTIK_CONFIG` and keeps themes, the server list, and profile-relative files in `LocalState`.

1. Rustik checks the [private AppContainer registry](../../src/config/package_registry.rs) for `RustikProfile`. One string holds the whole JSON profile, so related login settings change together.
2. If the value is absent, Rustik tries the legacy `HKCU\Software\rustik` settings, then `LocalState\config.json`.
3. If all sources are absent, Rustik starts first-run setup. An unreadable or damaged profile stops startup. See [registry troubleshooting](../../packaging/windows/README.md#diagnosing-a-registry-denial).

Edits stay in the original store. The legacy registry stores individual values, so an interrupted save can leave partial changes. Private storage does not encrypt the profile. Keep [passwords](../authentication.md#password-sources) separate.

## Process protections

Both builds [set these policies at startup](../../src/windows_security.rs) before loading your profile. Rustik stops if a required setting fails. Use `/security` to inspect the results. `unknown` means Windows didn't return a result.

**Library search.** Rustik removes the current folder and `PATH` from default searches for libraries (DLLs). This makes it harder for a file beside a download to stand in for a trusted library. Windows has already loaded the program's initial dependencies by then.

**Library sources.** Windows blocks code loaded from remote locations and files marked as low integrity. It prefers system libraries in `System32`. These checks reduce the chance that Rustik loads code from an untrusted location.

**Arbitrary Code Guard.** Rustik doesn't need to generate programs in memory. Windows blocks making ordinary data executable, with no thread opt-out or remote override. This makes it harder to run instructions hidden in received data.

**Strict handle checks.** A handle is a reference to an open resource, such as a file. Windows raises an error when Rustik misuses an invalid handle so the mistake surfaces immediately. The check stays on for the life of the process.

## What this protects

Suppose a hostile IRC message gives someone control of the client. The attacker could read live conversations, change writable settings, and send data to another server. The client and ident share memory and permissions, so compromising either one exposes both. Checks inside Rustik, such as matching an ident callback to an IRC connection, cannot contain an attacker who controls the process.

Windows still checks an attempt to open a private file or modify another process. A key provider can still refuse an export. The sandbox does not hide your messages from the terminal, the IRC server, or privileged software on your PC.

For release checks, see the [installed alias test](../../packaging/windows/test-installed.ps1), [Windows native tests](../../tests/README.md#windows-native-checks), and [binary protections](builds.md#windows).
