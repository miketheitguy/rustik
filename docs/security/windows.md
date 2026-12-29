# Windows isolation for the Rustik MSIX package

[Install the bundle](../../packaging/windows/README.md) · [Access chart](#what-windows-keeps-separate) · [Profile access](#profile-access) · [Permissions](#why-the-package-asks-for-three-permissions) · [Process protections](#process-protections)

## What Windows keeps separate

Rustik can update its own themes and connect to IRC. Even if a hostile message gives someone control of the client, the sandbox normally blocks access to Sam's private files and other apps. The attacker could still read chats, change writable settings, and send data over the network.

The chart compares **Sam's account permissions**, a **standard Win32** program running as Sam without elevation or extra protections, and **Rustik MSIX** running as Sam through the installed alias. **Mechanism** names the control behind each MSIX result. The examples assume no extra grants or exemptions. **R/W** means read and write. A check mark for TCP means Windows allows the attempt. Firewall rules still apply.

![Windows access by account, standard Win32 process, and Rustik MSIX. AppContainer limits access to files, devices, and networks. The app silo can redirect registry writes. Additional process policies restrict code loading and execution.](windows-access-controls.drawio.png)

## How Windows checks access

On Windows 11 24H2 (build 26100.2161 or later), run `rustik` through the installed alias in Windows Terminal. The [MSIX manifest](../../packaging/windows/AppxManifest.xml) selects [Win32 app isolation](https://learn.microsoft.com/en-us/windows/win32/secauthz/app-isolation-packaging-with-vs).

- **AppContainer** (`TrustLevel="appContainer"`). For direct file access, Windows checks [both Sam's permissions and the app's permissions](https://learn.microsoft.com/en-us/windows/win32/secauthz/implementing-an-appcontainer). Sam can open `Documents\budget.xlsx` and `.ssh\id_ed25519`. Rustik lacks permission to read either file. The package requests neither the [camera nor the microphone capability](https://learn.microsoft.com/en-us/windows/apps/package-and-deploy/app-capability-declarations).
- **App silo** (`RuntimeBehavior="appSilo"`, `EntryPoint="Isolated.App"`). The isolated Win32 runtime builds on AppContainer. Windows can [redirect selected writes or broker specific operations](https://learn.microsoft.com/en-us/windows/apps/get-started/intro-pack-dep-proc#win32-app-isolation). An app can see its own change while other programs still see the original.
- **Mandatory integrity**. Windows normally starts [AppContainer processes at Low integrity](https://learn.microsoft.com/en-us/windows/win32/secauthz/implementing-an-appcontainer). The [default integrity rule](https://learn.microsoft.com/en-us/windows/win32/secauthz/mandatory-integrity-control) blocks direct writes to higher-integrity objects. Rustik cannot [inject code into Sam's Medium integrity editor](https://blogs.windows.com/windowsdeveloper/2023/06/14/public-preview-improve-win32-app-security-via-app-isolation/).
- **Windows permissions**. Sam's standard Win32 program already lacks the rights to replace a system DLL, change machine policy, [create a system service](https://learn.microsoft.com/en-us/windows/desktop/Services/service-security-and-access-rights), or install a kernel driver. Rustik has no elevated helper.

### Why Process Explorer shows AppContainer

Process Explorer can show **AppContainer** in the Integrity column to distinguish sandboxed processes from other processes at Low integrity. See chapter 3 of [Troubleshooting with the Windows Sysinternals Tools](https://www.microsoftpressstore.com/store/troubleshooting-with-the-windows-sysinternals-tools-9780133986532), under `Integrity Level`.

Windows reports the [mandatory integrity label](https://learn.microsoft.com/en-us/windows/security/threat-protection/auditing/event-4688) through `TokenIntegrityLevel`. Expect Medium (`S-1-16-8192`) for the standard process and Low (`S-1-16-4096`) for Rustik MSIX. Windows records AppContainer and app silo membership in [separate token fields](https://learn.microsoft.com/en-us/windows-hardware/drivers/ddi/ntifs/ne-ntifs-_token_information_class), `TokenIsAppContainer` and `TokenIsAppSilo`.

### Files and downloads

Rustik can read and write `servers.json`, `themes\Harbor.json`, and the optional `config.json` under `%LOCALAPPDATA%\Packages\<PackageFamilyName>\LocalState`. Sam's ordinary desktop programs can also access those files. Use `/theme path` to find the installed themes folder or [look up the package family name](../configuration.md#profile-lookup). Start Rustik outside sensitive folders because [console aliases can affect launch folder access](https://learn.microsoft.com/en-us/windows/uwp/launch-resume/console-uwp#uwp-console-app-behavior).

DCC transfers are disabled. The [save code](../../packaging/windows/README.md#attachment-handling-for-future-dcc-receives) can ask a [Windows broker](https://learn.microsoft.com/en-us/windows/uwp/files/file-access-permissions) to reserve one new file in `Downloads` without granting access to the other files. A name collision fails.

## Profile access

Run `/config` to see the active source. Rustik requires `LocalState` and ignores `RUSTIK_CONFIG`. It checks these locations in order.

1. **AppContainer registry**. Rustik calls [`GetAppContainerRegistryLocation`](../../src/config/package_registry.rs) to read `RustikProfile`. It requests write access only when saving and replaces the entire JSON profile in one `REG_SZ` value.
2. **Legacy registry**. Windows checks access to `HKCU\Software\rustik` separately for reads and writes. Permission to read the key alone cannot authorize a save. An interrupted save can leave partial changes.
3. **Package file**. Rustik reads `LocalState\config.json` if both registry profiles are absent.

Only a missing entry allows the next lookup. A damaged or unreadable profile [stops startup](../../packaging/windows/README.md#diagnosing-a-registry-denial). If all three are absent, first-run setup opens. Edits stay in the original store. Keep [passwords](../authentication.md#password-sources) separate.

### Where a registry write goes

The chart uses `HKCU\Software\Example\Theme` to illustrate [registry virtualization](https://blogs.windows.com/windowsdeveloper/2023/06/14/public-preview-improve-win32-app-security-via-app-isolation/). Each example starts with `Harbor`. A standard program saves `Dusk` directly. If Windows redirects the MSIX write, Rustik reads back `Dusk` from its private copy while the original stays `Harbor`.

Redirection depends on the [location and package configuration](https://learn.microsoft.com/en-us/windows/win32/secauthz/appcontainer-for-legacy-applications-). Rustik opens its private registry explicitly, so saving `RustikProfile` does not depend on redirection of the legacy key.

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

## Process protections

The last rows of the [access chart](#what-windows-keeps-separate) show what happens when Windows accepts [Rustik's four startup requests](../../src/windows_security.rs). These policies apply to the Rustik process independently of the sandbox. Rustik requests each one before reading your profile. **If one request fails, Rustik tries the others and continues startup.**

The [restricted DLL search](https://learn.microsoft.com/en-us/windows/win32/dlls/dynamic-link-library-security) includes the app directory, explicitly registered directories, and `System32`. Windows skips folders included only through the current directory or `PATH`. The image load policy prefers `System32` and blocks [remote libraries](https://learn.microsoft.com/en-us/defender-endpoint/exploit-protection-reference#block-remote-images) and [low-integrity libraries](https://learn.microsoft.com/en-us/defender-endpoint/exploit-protection-reference#block-low-integrity-images). Windows loads initial dependencies before Rustik can change these settings.

[Strict handle checks](https://learn.microsoft.com/en-us/defender-endpoint/exploit-protection-reference#validate-handle-usage) raise an exception for invalid handle use and stay on for the life of the process. [Arbitrary Code Guard](https://learn.microsoft.com/en-us/defender-endpoint/exploit-protection-reference#arbitrary-code-guard) blocks turning data into executable code. Rustik requests this policy with thread opt-outs and remote downgrades disabled.

Run `/security` to inspect the results. **Windows · MSIX build** identifies the executable. Rustik leaves AppContainer and app silo enforcement to Windows without querying either token flag.

- **DLL search** shows `set at startup` or `setup failed`.
- **Current policies** show `on`, `off`, or `unknown` if Windows cannot report a value. The report includes Control Flow Guard, Strict CFG, and the x64 user shadow stack or ARM64 user pointer authentication.

## What this protects

The sandbox limits damage to other applications and Windows. It cannot hide messages from the terminal, the IRC server, or privileged software on your PC. Keep unrelated secrets outside package storage.

[Installed alias test](../../packaging/windows/test-installed.ps1) · [Windows native tests](../../tests/README.md#windows-native-checks) · [Binary protections](builds.md#windows)
