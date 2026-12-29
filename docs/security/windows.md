# What the Rustik MSIX sandbox protects on Windows

If someone takes control of [Rustik MSIX](../../packaging/windows/README.md) through a malicious IRC message, **they can read your chats, change Rustik's settings, and use the network**. Windows still blocks direct access to private files like your SSH key by default.

The sandbox limits what Rustik can reach. Process protections limit what can run inside Rustik. Type `/security` to check them, even offline.

[Files](#files-and-folders) · [Registry](#registry-access) · [Other apps](#processes-services-and-devices) · [Network and certificates](#why-the-package-asks-for-three-permissions) · [Process protections](#process-protections) · [Check your build](#check-your-build)

## What Windows keeps separate

Sam opens `C:\Users\Sam\Documents\budget.xlsx` in a spreadsheet program. If Rustik tries to read the same file, Windows denies access. **Why do two programs running as Sam get different results?**

![Windows lets Rustik read its server list and theme but blocks Sam's spreadsheet and SSH key.](windows-file-scope.drawio.png)

*Sam can read all four files. Rustik can read only the files inside the dashed outline.*

### How Windows checks access

**AppContainer limits what Rustik can open.** Windows checks [both Sam's permissions and the app's permissions](https://learn.microsoft.com/en-us/windows/win32/secauthz/implementing-an-appcontainer) for a direct read. Sam has permission to read the spreadsheet. Rustik doesn't. Both can read `LocalState`, the folder where Windows stores Rustik's app data.

**The app silo can change where a write goes.** It builds on AppContainer. Windows can [redirect a write or perform an operation on the app's behalf](https://learn.microsoft.com/en-us/windows/apps/get-started/intro-pack-dep-proc#win32-app-isolation). For example, [a save can leave the original registry value untouched](#where-a-registry-write-goes).

<details>
<summary>Compare the Windows process tokens</summary>

**User (Sam)** shows account permissions. **Standard Win32** runs as Sam without elevation. **Mechanism** identifies what controls the MSIX result. A dash means the comparison doesn't apply.

The [MSIX manifest](../../packaging/windows/AppxManifest.xml) selects [Win32 app isolation](https://learn.microsoft.com/en-us/windows/win32/secauthz/app-isolation-packaging-with-vs) with `TrustLevel="appContainer"`, `RuntimeBehavior="appSilo"`, and `EntryPoint="Isolated.App"`.

| Token field | User (Sam) | Standard Win32 | Rustik MSIX | Mechanism |
| --- | --- | --- | --- | --- |
| `TokenIntegrityLevel` | — | Medium | Low | Mandatory integrity |
| `TokenIsAppContainer` | — | No | Yes | AppContainer |
| `TokenIsAppSilo` | — | No | Yes | App silo |

Windows records the [integrity label](https://learn.microsoft.com/en-us/windows/security/threat-protection/auditing/event-4688) and the two sandbox flags in [separate fields](https://learn.microsoft.com/en-us/windows-hardware/drivers/ddi/ntifs/ne-ntifs-_token_information_class). Medium is `S-1-16-8192`. Low is `S-1-16-4096`.

</details>

## Files and folders

**What if Sam copies the spreadsheet into `LocalState`?** If the copy inherits the folder's permissions, Rustik can read it there. Keep unrelated secrets out of `LocalState`. Run `/theme path` to find your themes inside that folder.

**Where should I start Rustik?** Use a folder that contains no secrets. [Windows console aliases can affect access to the launch folder](https://learn.microsoft.com/en-us/windows/uwp/launch-resume/console-uwp#uwp-console-app-behavior).

**Can Rustik browse Downloads?** By default, Windows blocks Rustik from listing the folder. DCC transfers are disabled. The [save code](../../packaging/windows/README.md#attachment-handling-for-future-dcc-receives) can ask a [Windows broker](https://learn.microsoft.com/en-us/windows/uwp/files/file-access-permissions) to reserve one new file. If `photo.jpg` already exists, the request fails. Rustik gets no permission to read the existing photo.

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

## Registry access

Run `/config` to see [where Rustik saves your settings](#profile-access). New profiles default to Rustik's private registry. Edits to an existing profile stay in its original location.

### Where a registry write goes

Suppose a program saves `Dusk` over `Harbor` in `HKCU\Software\Example\Theme`. A standard program with write access changes the original value. In this example, Windows [redirects the isolated program's write](https://blogs.windows.com/windowsdeveloper/2023/06/14/public-preview-improve-win32-app-security-via-app-isolation/) to a private copy.

![The save branches into a private copy with Dusk while the original stays at Harbor.](windows-registry-copy.drawio.png)

*The isolated program reads back Dusk. Other programs still see Harbor.*

Redirection depends on the [registry location and package configuration](https://learn.microsoft.com/en-us/windows/win32/secauthz/appcontainer-for-legacy-applications-). Rustik opens its own profile store directly, so it doesn't depend on this behavior.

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

Rustik looks for one complete profile, in this order. It moves on only when an entry is missing.

1. **Private registry.** `RustikProfile` holds the entire profile in one `REG_SZ` value.
2. **Legacy registry.** `HKCU\Software\rustik` holds individual settings.
3. **Package file.** `LocalState\config.json` holds the JSON profile.

If all three are missing, first-run setup opens. If Windows can't create the private value and it remains absent, [setup offers to save a file](../../src/config/setup.rs). A damaged or unreadable profile [stops startup](../../packaging/windows/README.md#diagnosing-a-registry-denial) so you don't silently switch identities.

The MSIX build requires `LocalState` and ignores `RUSTIK_CONFIG`. Keep [passwords](../authentication.md#password-sources) separate.

## Processes, services, and devices

**Can Rustik change the unsaved text in Sam's editor?** Windows blocks an attempt to change `notes.txt` by writing directly to the editor's memory.

![Rustik runs at Low integrity. Windows blocks its attempt to write to Sam's editor at Medium integrity.](windows-process-boundary.drawio.png)

*Sam's editor runs at Medium integrity, above Rustik's Low integrity level.*

The [default integrity rule](https://learn.microsoft.com/en-us/windows/win32/secauthz/mandatory-integrity-control) blocks writes to higher-integrity objects. This also prevents Rustik from [injecting code into the editor](https://blogs.windows.com/windowsdeveloper/2023/06/14/public-preview-improve-win32-app-security-via-app-isolation/).

Sam's standard account already lacks permission to [create a system service](https://learn.microsoft.com/en-us/windows/desktop/Services/service-security-and-access-rights) or install a kernel driver. Rustik has no elevated helper and requests no camera or microphone access.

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

Two permissions let Rustik use public and private networks. The third lets you sign in with a client certificate. The same [three Windows capabilities](https://learn.microsoft.com/en-us/windows/apps/package-and-deploy/app-capability-declarations) apply to the whole process on x64 and ARM64, including the optional [ident listener](../identd.md).

### Does this open a port on my PC?

**No. Ident is off by default.** Normally Rustik starts the connection to the IRC server. If you enable ident, the server can open a second connection back to Rustik during registration.

![Rustik connects to the IRC server on TCP 6697. The server can send an optional ident query back to TCP 113.](windows-irc-ident.drawio.png)

*The arrows show who starts each connection. Only the solid line uses TLS.*

Ident sends your chosen alias in cleartext, potentially before TLS verifies the server. Rustik [checks the peer and both IRC ports](ident.md#minimize-listener-exposure) and closes the listener when the last registration ends. Auto mode can request a [temporary router mapping or pinhole](ident.md#router-trust). Rustik never edits Windows Firewall rules.

To disable ident, run `/set IdentEnabled off` and restart. That stops Rustik from listening for ident. **Windows still permits the process to listen.** A compromised client could use other ports or contact hosts outside your server list, subject to firewall rules.

### Can Rustik use my other certificates?

**Yes, if Windows and the key provider allow it.** Suppose you [assign a certificate](credentials.md#endpoint-selection) to `irc.example.org:6697` for [SASL EXTERNAL](../authentication.md). Rustik follows that assignment during login. Windows doesn't limit certificate access to that host or fingerprint.

A compromised client could request signatures with other [shared user certificates](https://learn.microsoft.com/en-us/windows/apps/develop/security/certificates), including eligible smart cards. **A key can sign without leaving its provider.** The [key provider](credentials.md#windows-providers) controls consent and export.

Run `/cert show 1` with the certificate's number to check its protection and export policy. A certificate created inside the package may be absent from the desktop certificate manager.

<details>
<summary>Compare connections, listeners, and signing requests</summary>

| Package permission | What Windows allows |
| --- | --- |
| `internetClientServer` | Connect to internet hosts and listen on public networks. |
| `privateNetworkClientServer` | Reach local IRC servers, routers, and other devices and accept connections on home and work networks. |
| `sharedUserCertificates` | Access eligible user certificates and request signatures with their keys. |

| Operation | User (Sam) | Standard Win32 | Rustik MSIX | Mechanism |
| --- | --- | --- | --- | --- |
| Connect to `irc.example.org:6697` | Yes | Yes | Yes | AppContainer public network grant |
| Connect to `192.168.1.20:6697` | Yes | Yes | Yes | AppContainer private network grant |
| Listen on TCP 113 | Yes | Yes | Yes | AppContainer network grants |
| Connect to `127.0.0.1:6697` | Yes | Yes | No | AppContainer loopback restriction |
| Sign with a `CurrentUser\My` certificate | If granted | If granted | If granted | AppContainer and key provider |

Windows [restricts loopback by default](https://learn.microsoft.com/en-us/windows/apps/develop/communication/interprocess-communication). Rustik requests no exemption, so a server on another PC can work while `localhost` fails.

</details>

## Process protections

Before reading your profile, Rustik [requests four protections](../../src/windows_security.rs). They control which memory can run as code, where Windows searches for libraries, which libraries it can load, and how it handles invalid references.

**Startup continues if a request fails.** Rustik still tries the remaining protections. The examples below assume the relevant policies are active. [Check your build](#check-your-build) to see which ones took effect.

### Can someone run a chat message as code?

Rustik can read and display `Hello!`. If someone exploits a bug to request permission to run those bytes as instructions, [Arbitrary Code Guard](https://learn.microsoft.com/en-us/defender-endpoint/exploit-protection-reference#arbitrary-code-guard) blocks that change.

![The six bytes of Hello! can be read as text. Windows rejects a request to make their memory page executable.](windows-code-guard.drawio.png)

*Windows checks the permissions on the memory page. It doesn't inspect the message for malicious text.*

Existing code can still read messages and send data. Rustik asks Windows to prevent individual threads from opting out and other processes from weakening the policy.

### Which copy of a DLL can load?

A DLL is a library of code that a program can load. Suppose Sam starts Rustik in `Downloads`. Both that folder and `System32` contain `example.dll`. Which copy does Windows find when Rustik asks for the library by name?

![System32 is preferred. Rustik's restricted search skips the current folder. Windows blocks libraries on remote shares and those marked Low integrity.](windows-library-loading.drawio.png)

*Windows finds the System32 copy. Starting Rustik in Downloads doesn't add that folder to the search.*

- **[Restricted DLL search](https://learn.microsoft.com/en-us/windows/win32/dlls/dynamic-link-library-security)** keeps the app directory, explicitly registered directories, and `System32`. Windows skips a folder included only because it's the current directory or on `PATH`.
- **Image loading** prefers `System32` over the app folder. It blocks [remote libraries](https://learn.microsoft.com/en-us/defender-endpoint/exploit-protection-reference#block-remote-images) and [low-integrity libraries](https://learn.microsoft.com/en-us/defender-endpoint/exploit-protection-reference#block-low-integrity-images). These blocks apply even when a program supplies a full path. Windows calls executable files such as DLLs *images*.

Windows loads initial dependencies before Rustik can change these settings.

### What happens if Rustik closes a file twice?

When Rustik opens `servers.json`, Windows gives it a reference called a *handle*. Closing the handle releases that reference. Suppose a bug tries to close the same handle again while it's invalid.

![Opening servers.json gives Rustik a valid handle. The first close releases it. A second close of the invalid handle raises an exception.](windows-handle-lifetime.drawio.png)

*[Strict handle checks](https://learn.microsoft.com/en-us/defender-endpoint/exploit-protection-reference#validate-handle-usage) make Windows raise an exception on the second close.*

An unhandled exception can end the process. Once active, strict handle checks stay on until Rustik exits.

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

## Check your build

1. On Windows 11 24H2 (build 26100.2161 or later), run `rustik` through the installed alias in Windows Terminal.
2. Type `/security` and look for **Windows · MSIX build**. This identifies the executable. Rustik leaves AppContainer and app silo enforcement to Windows and doesn't query either token flag.
3. Read each result separately. If you see `Block remote images · on` alongside `Restricted DLL search · setup failed`, Windows still blocks remote DLLs. The attempt to narrow the search path failed.

| Result | What it means |
| --- | --- |
| `set at startup` or `setup failed` | Windows accepted or rejected the DLL search request at launch. |
| `on` | The current policy matches the setting Rustik checks. |
| `off` | The current policy doesn't fully match that setting. |
| `unknown` | Rustik couldn't determine the state. |

<details>
<summary>Match each /security result to the examples</summary>

| Look for | Effect when active |
| --- | --- |
| `Arbitrary Code Guard (no opt-out)` | Prevents [turning message data into executable code](#can-someone-run-a-chat-message-as-code). |
| `Restricted DLL search` | Skips [folders included only through the current directory or PATH](#which-copy-of-a-dll-can-load). |
| `Block remote images` | Rejects libraries on network shares. |
| `Block low-integrity images` | Rejects libraries marked Low integrity. |
| `Prefer System32` | Searches `System32` before the app folder. |
| `Strict handles` | Raises an exception on [invalid handle use](#what-happens-if-rustik-closes-a-file-twice). |

The report also shows Control Flow Guard, Strict CFG, and either the x64 user shadow stack or ARM64 user pointer authentication. Rustik reports these separately from its four startup requests.

</details>

The sandbox can't hide messages from your terminal, the IRC server, or privileged software on your PC. See the [security model](README.md#what-the-sandbox-cant-protect) for other limits.

[Installed alias test](../../packaging/windows/test-installed.ps1) · [Windows native tests](../../tests/README.md#windows-native-checks) · [Binary protections](builds.md#windows)
