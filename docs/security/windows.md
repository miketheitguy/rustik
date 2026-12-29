# What the Rustik MSIX sandbox protects on Windows

If a malicious IRC message gives someone control of [Rustik MSIX](../../packaging/windows/README.md), they can read your chats, change Rustik's settings, and use the network. **Windows still blocks direct access to your private files by default.** The terminal, the IRC server, and privileged software on your PC can still see messages.

[Files](#files-and-folders) · [Registry](#registry-access) · [Other apps and devices](#processes-services-and-devices) · [Network and certificates](#why-the-package-asks-for-three-permissions) · [Process protections](#process-protections) · [Check your build](#check-your-build)

## What Windows keeps separate

Why can Sam's spreadsheet program read `C:\Users\Sam\Documents\budget.xlsx` when Rustik can't? Both programs run under Sam's account. Windows applies an extra permission check to Rustik.

![Windows lets Rustik read its server list and theme but blocks Sam's spreadsheet and SSH key.](windows-file-scope.drawio.png)

*Sam can read all four files. Rustik can read only the files inside the dashed outline.*

### How Windows checks access

**AppContainer limits what Rustik can open.** Windows checks [both Sam's permissions and the app's permissions](https://learn.microsoft.com/en-us/windows/win32/secauthz/implementing-an-appcontainer) for a direct read. Sam has permission to read the spreadsheet. Rustik doesn't. Both can read `LocalState`, the folder where Windows stores Rustik's app data.

**The app silo can change where a write goes.** It builds on AppContainer. Windows can [redirect a write or perform an operation on the app's behalf](https://learn.microsoft.com/en-us/windows/apps/get-started/intro-pack-dep-proc#win32-app-isolation). See how [a save can leave the original value untouched](#where-a-registry-write-goes).

<details>
<summary>Compare the Windows process tokens</summary>

The tables compare Sam's account permissions, a standard Win32 program running as Sam without elevation, and Rustik MSIX. **Mechanism** identifies what controls the MSIX result. A dash means the comparison doesn't apply.

The [MSIX manifest](../../packaging/windows/AppxManifest.xml) selects [Win32 app isolation](https://learn.microsoft.com/en-us/windows/win32/secauthz/app-isolation-packaging-with-vs) with `TrustLevel="appContainer"`, `RuntimeBehavior="appSilo"`, and `EntryPoint="Isolated.App"`.

| Token field | User (Sam) | Standard Win32 | Rustik MSIX | Mechanism |
| --- | --- | --- | --- | --- |
| `TokenIntegrityLevel` | — | Medium | Low | Mandatory integrity |
| `TokenIsAppContainer` | — | No | Yes | AppContainer |
| `TokenIsAppSilo` | — | No | Yes | App silo |

Windows records the [integrity label](https://learn.microsoft.com/en-us/windows/security/threat-protection/auditing/event-4688) and the two sandbox flags in [separate fields](https://learn.microsoft.com/en-us/windows-hardware/drivers/ddi/ntifs/ne-ntifs-_token_information_class). Medium is `S-1-16-8192`. Low is `S-1-16-4096`.

</details>

## Files and folders

**Keep unrelated secrets out of `LocalState`.** Rustik and ordinary programs running as you can read it. Run `/theme path` to locate your themes under that folder.

<details>
<summary>Compare file and folder permissions</summary>

| Operation | User (Sam) | Standard Win32 | Rustik MSIX | Mechanism |
| --- | --- | --- | --- | --- |
| Read `Documents\budget.xlsx` | Yes | Yes | No | AppContainer |
| Read `.ssh\id_ed25519` | Yes | Yes | No | AppContainer |
| List `Downloads` | Yes | Yes | No | AppContainer |
| Edit `LocalState\servers.json` | Yes | Yes | Yes | AppContainer storage |
| Edit `LocalState\themes\Harbor.json` | Yes | Yes | Yes | AppContainer storage |
| Edit `LocalState\config.json` | Yes | Yes | Yes | AppContainer storage |
| Replace `C:\Windows\System32\example.dll` | No | No | No | Windows permissions |

The first three paths start in `C:\Users\Sam`. `LocalState` is under `%LOCALAPPDATA%\Packages\<PackageFamilyName>`. See [how to find your package family name](../configuration.md#profile-lookup). The examples assume no extra grants. Editing includes reading and writing.

</details>

**Launch folder.** Start Rustik outside sensitive folders because [Windows console aliases can affect access to the launch folder](https://learn.microsoft.com/en-us/windows/uwp/launch-resume/console-uwp#uwp-console-app-behavior).

**Downloads.** DCC transfers are disabled. The [save code](../../packaging/windows/README.md#attachment-handling-for-future-dcc-receives) can ask a [Windows broker](https://learn.microsoft.com/en-us/windows/uwp/files/file-access-permissions) to reserve one new file without granting access to other downloads. If the name already exists, the request fails.

## Registry access

**By default, Rustik saves new profiles in its private registry.** It opens that location directly, so it doesn't depend on Windows redirecting a write to Sam's settings.

### Where a registry write goes

Suppose an app tries to change `HKCU\Software\Example\Theme` from `Harbor` to `Dusk`. A standard program with write access changes the original value. In this example, Windows [redirects the isolated program's write](https://blogs.windows.com/windowsdeveloper/2023/06/14/public-preview-improve-win32-app-security-via-app-isolation/) to a private copy.

![The save branches into a private copy with Dusk while the original stays at Harbor.](windows-registry-copy.drawio.png)

*The isolated program reads back Dusk. Other programs still see Harbor.*

Redirection depends on the [registry location and package configuration](https://learn.microsoft.com/en-us/windows/win32/secauthz/appcontainer-for-legacy-applications-).

<details>
<summary>Compare registry reads and writes</summary>

| Operation | User (Sam) | Standard Win32 | Rustik MSIX | Mechanism |
| --- | --- | --- | --- | --- |
| Read private `RustikProfile` | — | — | Yes | AppContainer storage |
| Write private `RustikProfile` | — | — | Yes | AppContainer storage |
| Read `HKCU\Software\rustik` | Yes | Yes | If granted | AppContainer |
| Write `HKCU\Software\rustik` | Yes | Yes | If granted | AppContainer and app silo |
| Write `HKLM\SOFTWARE\Policies\Example` | No | No | No | Windows permissions |

Rustik uses [`GetAppContainerRegistryLocation`](../../src/config/package_registry.rs) for the first two rows. It requests write access only when saving. Windows checks read and write access separately for the legacy key. An interrupted legacy save can leave partial changes.

</details>

### Profile access

Run `/config` to see the active source. Rustik saves edits there. Only a missing entry allows it to try the next location.

1. **Private registry.** `RustikProfile` holds the entire profile in one `REG_SZ` value.
2. **Legacy registry.** `HKCU\Software\rustik` holds individual settings.
3. **Package file.** `LocalState\config.json` holds the JSON profile.

If all three are missing, first-run setup opens. A damaged or unreadable profile [stops startup](../../packaging/windows/README.md#diagnosing-a-registry-denial) to prevent a silent change of identity. Rustik MSIX requires `LocalState` and ignores `RUSTIK_CONFIG`. Keep [passwords](../authentication.md#password-sources) separate.

## Processes, services, and devices

Windows normally starts Rustik at [Low integrity](https://learn.microsoft.com/en-us/windows/win32/secauthz/implementing-an-appcontainer). Sam's editor runs at Medium. The [default integrity rule](https://learn.microsoft.com/en-us/windows/win32/secauthz/mandatory-integrity-control) blocks writes to higher-integrity objects, so Rustik can't [inject code into the editor](https://blogs.windows.com/windowsdeveloper/2023/06/14/public-preview-improve-win32-app-security-via-app-isolation/).

Even without the sandbox, Sam's account lacks permission to [create a system service](https://learn.microsoft.com/en-us/windows/desktop/Services/service-security-and-access-rights) or install a kernel driver. Rustik has no elevated helper and requests no camera or microphone access.

<details>
<summary>Compare access to other processes, Windows, and devices</summary>

| Operation | User (Sam) | Standard Win32 | Rustik MSIX | Mechanism |
| --- | --- | --- | --- | --- |
| Inject code into Sam's editor | — | If granted | No | Low integrity |
| Create a system service | No | No | No | Windows permissions |
| Install a kernel driver | No | No | No | Windows permissions |
| Use the camera or microphone | If enabled | If enabled | No | AppContainer capabilities |

</details>

## Why the package asks for three permissions

The same [three Windows capabilities](https://learn.microsoft.com/en-us/windows/apps/package-and-deploy/app-capability-declarations) cover the whole process on x64 and ARM64, including the optional [ident listener](../identd.md). Turning off a feature leaves its permission in place.

| Permission | What Rustik uses it for | What else the permission allows |
| --- | --- | --- |
| Public networks (`internetClientServer`) | Connect to IRC and accept ident requests. | Connect to other internet hosts and listen on public networks. |
| Private networks (`privateNetworkClientServer`) | Reach local IRC servers and the router. | Connect to other devices and accept connections on home and work networks. |
| Personal certificates (`sharedUserCertificates`) | Request a TLS signature for [SASL EXTERNAL](../authentication.md). | Request signatures with other [shared user certificates](https://learn.microsoft.com/en-us/windows/apps/develop/security/certificates), including eligible smart cards. |

<details>
<summary>Compare connections, listeners, and signing requests</summary>

| Operation | User (Sam) | Standard Win32 | Rustik MSIX | Mechanism |
| --- | --- | --- | --- | --- |
| Connect to `irc.example.org:6697` | Yes | Yes | Yes | AppContainer public network grant |
| Connect to `192.168.1.20:6697` | Yes | Yes | Yes | AppContainer private network grant |
| Listen on TCP 113 | Yes | Yes | Yes | AppContainer network grants |
| Connect to `127.0.0.1:6697` | Yes | Yes | No | AppContainer loopback restriction |
| Sign with a `CurrentUser\My` certificate | If granted | If granted | If granted | AppContainer and key provider |

A network grant lets the program try. Firewall rules still apply. Windows [restricts loopback by default](https://learn.microsoft.com/en-us/windows/apps/develop/communication/interprocess-communication). Rustik requests no exemption, so a server on another PC can work while `localhost` fails.

</details>

### Does this open a port on my PC?

**No. Ident is off by default.** If you enable it, Rustik listens during registration, normally on TCP 113. It [checks the peer and both IRC ports](ident.md#minimize-listener-exposure) before replying and closes the listener after the last registration. Auto mode can request a [temporary router mapping or pinhole](ident.md#router-trust). Rustik never edits Windows Firewall rules. To disable ident, run `/set IdentEnabled off` and restart.

### Can Rustik use my other certificates?

**Yes, if Windows and the key provider allow it.** [Rustik chooses a certificate for each assigned host and port](credentials.md#endpoint-selection). Windows doesn't enforce that assignment. A compromised client could request signatures with other accessible keys.

Run `/cert show 1` with the certificate's number to check its protection and export policy. The [key provider](credentials.md#windows-providers) controls consent and export. A non-exportable key can still sign. A certificate created inside the package may be absent from the desktop certificate manager.

## Process protections

Before reading your profile, Rustik [requests four protections](../../src/windows_security.rs) against unsafe code loading, execution, and handle use. They work independently of the sandbox. **If one request fails, Rustik tries the others and continues startup.**

<details>
<summary>Compare DLL loading, invalid handles, and executable memory</summary>

The MSIX column shows what happens when each protection takes effect. The standard program uses Windows defaults, with no debugger attached.

| Operation | User (Sam) | Standard Win32 | Rustik MSIX | Mechanism |
| --- | --- | --- | --- | --- |
| Find a DLL via the current folder or `PATH` alone | — | Possible | Skipped | DLL search policy |
| Load `\\fileserver\share\example.dll` | — | If granted | Blocked | Image load policy |
| Load a low-integrity DLL | — | If granted | Blocked | Image load policy |
| Find a DLL in both the app folder and `System32` | — | App first | System32 first | Image load policy |
| Close an invalid handle | — | Error return | Exception | Strict handles |
| Make data pages executable | — | Possible | Blocked | Arbitrary Code Guard |

</details>

- **[DLL search](https://learn.microsoft.com/en-us/windows/win32/dlls/dynamic-link-library-security)** keeps the app directory, registered directories, and `System32`. Windows loads initial dependencies before Rustik can change the search path.
- **Image loading** prefers `System32` and blocks [remote libraries](https://learn.microsoft.com/en-us/defender-endpoint/exploit-protection-reference#block-remote-images) and [low-integrity libraries](https://learn.microsoft.com/en-us/defender-endpoint/exploit-protection-reference#block-low-integrity-images).
- **[Strict handle checks](https://learn.microsoft.com/en-us/defender-endpoint/exploit-protection-reference#validate-handle-usage)** raise an exception for invalid handle use and stay on for the life of the process.
- **[Arbitrary Code Guard](https://learn.microsoft.com/en-us/defender-endpoint/exploit-protection-reference#arbitrary-code-guard)** blocks turning data into executable code. Rustik requests it with thread opt-outs and remote downgrades disabled.

## Check your build

1. On Windows 11 24H2 (build 26100.2161 or later), run `rustik` through the installed alias in Windows Terminal.
2. Type `/security`. Look for **Windows · MSIX build**. This identifies the executable. Windows enforces the sandbox, and Rustik doesn't query either sandbox flag.
3. Check **Restricted DLL search** for `set at startup` or `setup failed`. Other policies show `on`, `off`, or `unknown` if Windows can't report the state.

The report also shows Control Flow Guard, Strict CFG, and either the x64 user shadow stack or ARM64 user pointer authentication.

[Installed alias test](../../packaging/windows/test-installed.ps1) · [Windows native tests](../../tests/README.md#windows-native-checks) · [Binary protections](builds.md#windows)
