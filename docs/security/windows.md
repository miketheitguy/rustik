# Windows isolation for the Rustik MSIX package

[Install the bundle](../../packaging/windows/README.md) · [Files](#what-windows-keeps-separate) · [Registry](#where-a-registry-write-goes) · [Permissions](#why-the-package-asks-for-three-permissions) · [Process protections](#process-protections)

## How Windows checks a private document

Sam can open `C:\Users\Sam\Documents\budget.xlsx`. A program running with Sam's normal permissions can open it too. Rustik runs under the same account, but Windows also checks the app's access. **None of Rustik's three capabilities grants access to Sam's spreadsheet.**

![Process Explorer can show AppContainer for Rustik MSIX while its token has Low integrity. Sam and a standard Win32 process can read Sam's private files. Rustik MSIX cannot.](windows-access-by-token.drawio.png)

**User (Sam)** shows Sam's account permissions. **Standard Win32** shows a program running as Sam without elevation or isolation. **Rustik MSIX** shows the same account with [package permissions](#why-the-package-asks-for-three-permissions) and sandbox restrictions. TCP rows show permission to try a connection. Firewall rules and server availability still apply. The starred registry example assumes [redirection](#where-a-registry-write-goes).

### Why Process Explorer shows AppContainer

Process Explorer can show **AppContainer** in the Integrity column to distinguish sandboxed processes from other processes at Low integrity. **The sandbox adds restrictions at the same integrity level.** See chapter 3 of [Troubleshooting with the Windows Sysinternals Tools](https://www.microsoftpressstore.com/store/troubleshooting-with-the-windows-sysinternals-tools-9780133986532), under `Integrity Level`.

Windows exposes [separate token fields](https://learn.microsoft.com/en-us/windows-hardware/drivers/ddi/ntifs/ne-ntifs-_token_information_class) for the [mandatory integrity label](https://learn.microsoft.com/en-us/windows/security/threat-protection/auditing/event-4688) and the sandbox flags. The table compares an ordinary unelevated process with the expected values when Windows starts Rustik through its installed MSIX alias.

| Token field | Standard Win32 | Rustik MSIX |
| --- | --- | --- |
| `TokenIntegrityLevel` | Medium (`S-1-16-8192`) | Low (`S-1-16-4096`) |
| `TokenIsAppContainer` | No | Yes |
| `TokenIsAppSilo` | No | Yes |

## How Windows starts Rustik

On Windows 11 24H2 (build 26100.2161 or later), run `rustik` through the installed alias in Windows Terminal. The [MSIX manifest](../../packaging/windows/AppxManifest.xml) selects [Win32 app isolation](https://learn.microsoft.com/en-us/windows/win32/secauthz/app-isolation-packaging-with-vs).

- **Integrity level.** Windows normally starts [AppContainer processes at Low integrity](https://learn.microsoft.com/en-us/windows/win32/secauthz/implementing-an-appcontainer). The [default integrity rule](https://learn.microsoft.com/en-us/windows/win32/secauthz/mandatory-integrity-control) blocks direct writes to higher-integrity objects. Reads still face permission checks.
- **AppContainer** (`TrustLevel="appContainer"`). Windows checks the [user and app identities](https://learn.microsoft.com/en-us/windows/win32/secauthz/implementing-an-appcontainer) in the process token. A direct file open needs permission for both. A file owner can grant the app access to a specific file.
- **App silo** (`RuntimeBehavior="appSilo"`, `EntryPoint="Isolated.App"`). Rustik keeps the AppContainer restrictions. Windows can [redirect selected writes or broker specific operations](https://learn.microsoft.com/en-us/windows/apps/get-started/intro-pack-dep-proc#win32-app-isolation).

The IRC client and optional ident listener share one process. If a hostile message gives someone control of that process, they could read chats, change writable settings, or send data over the network. Windows still restricts access to the rest of the PC.

## What Windows keeps separate

![Windows directory tree. Rustik can update servers.json and themes under LocalState. By default it cannot read Sam's private spreadsheet or SSH key or write to System32.](windows-msix-resources.drawio.png)

Use `/theme path` to find the installed themes folder. Replace `<PackageFamilyName>` with the [family name for your installation](../configuration.md#profile-lookup). Sam's files are examples with no extra access grants. As a precaution, start Rustik outside sensitive folders because [console aliases can affect launch folder access](https://learn.microsoft.com/en-us/windows/uwp/launch-resume/console-uwp#uwp-console-app-behavior).

| Target | Default restriction |
| --- | --- |
| An editor at medium integrity | Rustik cannot [inject code into the process](https://blogs.windows.com/windowsdeveloper/2023/06/14/public-preview-improve-win32-app-security-via-app-isolation/). |
| Windows services and drivers | The package has no elevated helper. Rustik cannot [create a system service](https://learn.microsoft.com/en-us/windows/desktop/Services/service-security-and-access-rights) or install a driver. |
| Camera and microphone | The package requests neither [device capability](https://learn.microsoft.com/en-us/windows/apps/package-and-deploy/app-capability-declarations). |
| `C:\Users\Sam\Downloads` | DCC transfers are disabled. The [save code](../../packaging/windows/README.md#attachment-handling-for-future-dcc-receives) can ask a [Windows broker](https://learn.microsoft.com/en-us/windows/uwp/files/file-access-permissions) to reserve one new file without granting access to other downloads. A name collision fails. |

## Where a registry write goes

Suppose Sam can edit the medium-integrity key `HKCU\Software\Example`. For this example only, Windows [virtualizes the write](https://blogs.windows.com/windowsdeveloper/2023/06/14/public-preview-improve-win32-app-security-via-app-isolation/) for the app silo.

Each column starts with `Theme` set to `Harbor` and shows the result of saving `Dusk`.

| `HKCU\Software\Example\Theme` | User (Sam) | Standard Win32 | Rustik MSIX |
| --- | --- | --- | --- |
| Original value after saving | Dusk | Dusk | Harbor |
| Private copy | — | — | Dusk |

Only the MSIX example leaves the original unchanged. Redirection depends on the location and [package configuration](https://learn.microsoft.com/en-us/windows/win32/secauthz/appcontainer-for-legacy-applications-). Rustik explicitly opens its private registry with `GetAppContainerRegistryLocation` for new profiles.

## Profile access

Run `/config` to see the active source. Rustik requires `LocalState` and ignores `RUSTIK_CONFIG`. It checks these locations in order.

```text
1  AppContainer registry     RustikProfile  (REG_SZ)
2  Legacy registry           HKCU\Software\rustik
3  Package file              LocalState\config.json
```

Only a missing entry allows the next lookup. A damaged or unreadable profile [stops startup](../../packaging/windows/README.md#diagnosing-a-registry-denial). If all are absent, first-run setup opens. Edits stay in the original store. The [private registry](../../src/config/package_registry.rs) saves the whole profile together. An interrupted legacy save can leave partial changes. Keep [passwords](../authentication.md#password-sources) separate.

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

Rustik [requests four protections](../../src/windows_security.rs) before reading your profile. **Startup continues if a request fails.** Rustik still tries the remaining protections.

| Protection | Example when active |
| --- | --- |
| [Default DLL search](https://learn.microsoft.com/en-us/windows/win32/api/libloaderapi/nf-libloaderapi-setdefaultdlldirectories) | Windows searches the app directory, registered directories, and `C:\Windows\System32`. It skips `C:\Users\Sam\Downloads` if its only role is the current folder or a `PATH` entry. |
| Library sources | Windows blocks remote libraries such as `\\fileserver\share\example.dll` and low-integrity images. It prefers `System32`. |
| Strict handles | Windows raises an exception for invalid handle use. This setting stays on for the life of the process. |
| Arbitrary Code Guard | Windows blocks turning ordinary data into executable code. Rustik disables thread opt-outs and remote downgrades. |

Windows loads initial dependencies before Rustik can change the DLL search path.

Run `/security` to inspect the results. **Windows · MSIX build** identifies the executable. Rustik leaves AppContainer and app silo enforcement to Windows without querying either token flag.

- **DLL search** shows `set at startup` or `setup failed`.
- **Current policies** show `on`, `off`, or `unknown` if Windows cannot report a value. The report includes Control Flow Guard, Strict CFG, and the x64 user shadow stack or ARM64 user pointer authentication.

## What this protects

The sandbox limits damage to other applications and Windows. It cannot hide messages from the terminal, the IRC server, or privileged software on your PC. Keep unrelated secrets outside package storage.

[Installed alias test](../../packaging/windows/test-installed.ps1) · [Windows native tests](../../tests/README.md#windows-native-checks) · [Binary protections](builds.md#windows)
