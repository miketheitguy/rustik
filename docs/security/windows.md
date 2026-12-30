# What protects Rustik on Windows

Use this guide to check what the Windows build you run can access. If someone takes control of Rustik through a malicious IRC message, **they can read your chats, change Rustik's settings, and use the network**. Access to the rest of your computer depends on how you start Rustik.

| How you start Rustik | What protects you | Where to check |
| --- | --- | --- |
| [Installed MSIX alias](#running-the-isolated-build) | Windows applies AppContainer, an app silo, and Low integrity. By default, Rustik can't open private files such as your SSH key. | Run `/config` to identify the selected profile. Use the [installed alias test](../../packaging/windows/test-installed.ps1) to check package activation. |
| [Desktop executable](../../packaging/windows/README.md#process-hardening) | Rustik requests the same [process protections](#process-protections). It retains your account's ordinary file and registry access. | Check whether `RUSTIK_CONFIG` selects a file. Otherwise, Rustik looks in `HKCU\Software\rustik` and then `%APPDATA%\rustik\config.json`. |

Both builds run ident inside the client process. The [Ubuntu AppArmor profiles](linux.md#apparmor-on-ubuntu) apply only to the Linux executables. The Windows access examples below assume an installed MSIX package unless they specify the desktop build.

[Files](#files-and-folders) · [Registry](#registry-access) · [Other apps](#processes-services-and-devices) · [Network and certificates](#why-the-package-asks-for-three-permissions) · [Chat sessions](#chat-sessions-and-private-input) · [Process protections](#process-protections)

## What Windows keeps separate

Sam opens `C:\Users\Sam\Documents\budget.xlsx` in a spreadsheet program. If Rustik tries to read the same file, Windows denies access. **Why do two programs running as Sam get different results?**

![Windows lets Rustik read its server list and theme but blocks Sam's spreadsheet and SSH key.](windows-file-scope.drawio.png)

*Sam can read all four files. Rustik can read only the files inside the dashed outline.*

### How Windows checks access

Windows checks [both Sam's permissions and the app's permissions](https://learn.microsoft.com/en-us/windows/win32/secauthz/implementing-an-appcontainer). Each layer limits a different kind of damage.

| Protection | What it guards against | Why it helps |
| --- | --- | --- |
| AppContainer | Rustik opening a private file just because you can. | You can work on a spreadsheet while keeping it and your SSH key out of the chat client's reach. |
| [App silo](https://learn.microsoft.com/en-us/windows/apps/get-started/intro-pack-dep-proc#win32-app-isolation) | Changing a shared setting for every app. | When Windows [redirects a write](#where-a-registry-write-goes), other apps keep the original setting. |
| [Low integrity](#processes-services-and-devices) | Rustik writing directly into a standard desktop app's memory. | A bug in chat can't use that route to change unsaved work in your editor. |
| Limited device permissions | Rustik opening the camera or microphone through Windows. | Using chat doesn't give the app permission to record you. |
| Standard account permissions | Installing a driver or creating a system service. | Taking over the client doesn't give someone administrator rights on your PC. |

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

Windows gives Rustik a place to save its own data. The location of a file affects whether Rustik can open it.

| Protection | What it guards against | Why it helps |
| --- | --- | --- |
| App storage (`LocalState`) | Giving Rustik access to your whole home folder to save a theme. | The app can update its files while your unrelated documents stay private. |
| [Private registry](#profile-access) | Giving Rustik broad access to your Windows settings to save its profile. | Rustik can save its settings together in one value without changing other apps' settings. |
| [Profile checks](#profile-access) | Connecting with a different identity when the selected profile is damaged or unreadable. | Startup stops so you can fix the profile before signing in. |
| [Windows Downloads broker](https://learn.microsoft.com/en-us/windows/uwp/files/file-access-permissions) | Browsing Downloads or overwriting an existing file when saving a new one. | Windows can reserve one new name without exposing the rest of the folder. |

**Keep secrets out of `LocalState`.** If Sam copies the spreadsheet there and it inherits the folder's permissions, Rustik can read the copy. Run `/theme path` to find your themes inside that folder. Start Rustik in a folder without secrets because [Windows console aliases can affect access to the launch folder](https://learn.microsoft.com/en-us/windows/uwp/launch-resume/console-uwp#uwp-console-app-behavior).

**DCC transfers are disabled.** The [save code](../../packaging/windows/README.md#attachment-handling-for-future-dcc-receives) asks Windows to reserve one new file. If `photo.jpg` exists, the request fails.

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

### When two windows save settings

Suppose you change your nickname in one window and then save an older copy of the profile from another. Rustik checks the saved values again while it holds an edit lock. **If the values changed, restart the second instance before editing.** If the store is busy, wait for the other save to finish and retry.

| What you edit | How Rustik protects the save |
| --- | --- |
| Registry profile | Instances using the same data directory coordinate through `rustik-registry.lock`. MSIX reads back the private value to verify the save. The legacy key still uses separate values. |
| JSON profile | Rustik locks a file beside the profile, writes and flushes a new file, and checks the original values before replacing the profile. |
| Server list | Rustik locks `servers.json.lock` and checks for changes before replacing `servers.json`. If the list changed, repeat the `/servers` command after reviewing the entry. |

The empty lock files can remain after Rustik closes. Their presence alone doesn't mean a save is in progress. External editors can ignore these locks. See [profile editing](../../src/config/editor.rs) and [server list updates](../../src/servers.rs).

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

Ident sends your chosen alias in cleartext, potentially before TLS verifies the server. Windows sets the network boundary. Rustik adds checks during normal use.

| Protection | What it guards against | Why it helps |
| --- | --- | --- |
| [Windows loopback restriction](https://learn.microsoft.com/en-us/windows/apps/develop/communication/interprocess-communication) | Rustik connecting directly to a local server on `127.0.0.1` by default. | Services that trust connections from your own PC are harder to reach from chat. |
| [TLS server checks](transport.md) | A different server posing as your IRC server on a TLS connection. | Rustik checks the server's identity before sending login details. |
| [Ident query checks](ident.md#minimize-listener-exposure) | Disclosing your alias to an unrelated computer. | Rustik answers only when the address and ports match a live registration. |
| Temporary ident listener | Accepting new queries after registration. | The port closes after the last registration, even if you stay in chat for hours. |

Auto mode can request a [temporary router mapping or pinhole](ident.md#router-trust). If renewal fails, registrations sharing that listener revert to Direct mode. Rustik stops using the old translated port and checks the actual IRC source port. A late failure for an old listener can't change its replacement. The router may keep a mapping until it expires. Rustik never edits Windows Firewall rules.

To disable ident, run `/set IdentEnabled off` and restart. That stops Rustik from listening for ident. **Windows still permits the process to listen.** A compromised client could use other ports or contact hosts outside your server list, subject to firewall rules.

### Can Rustik use my other certificates?

**Yes, if Windows and the key provider allow it.** Suppose you [assign a certificate](credentials.md#endpoint-selection) to `irc.example.org:6697` for [SASL EXTERNAL](../authentication.md). Rustik follows that assignment during login. Windows doesn't limit certificate access to that host or fingerprint.

A compromised client could request signatures with other [shared user certificates](https://learn.microsoft.com/en-us/windows/apps/develop/security/certificates), including eligible smart cards. **A key can sign without leaving its provider.** The [key provider](credentials.md#windows-providers) controls consent and export.

These checks protect your identity at different points during login.

| Protection | What it guards against | Why it helps |
| --- | --- | --- |
| Certificate assignment | Offering your chosen identity to an unrelated IRC server during normal login. | You choose which server and port receive that identity. |
| Provider consent, when required | Using a key without your approval. | You can decline an unexpected signing request. |
| Non-exportable key | Copying the private key through the provider's export function. | It's harder to impersonate you later from another computer. |

Run `/cert show 1` with the certificate's number to check its protection and export policy. A certificate created inside the package may be absent from the desktop certificate manager.

Rustik looks for Windows store keys in `CurrentUser\My`. The selected Windows key provider handles signing. Rustik rejects Linux PEM client paths on Windows. Provider checks, enrollment, and [export encryption](credentials.md#export-protection) run in the background so other sessions can answer server keepalives. Wait for certificate setup to finish in every session before quitting. Even a raw `QUIT` command goes through this check.

**Before changing the saved server or port**, remove the existing SASL selection, server password setting, and custom CA if configured. This also applies to `/unset Port` when it changes the effective port. See [edit settings](../configuration.md#edit-settings-in-rustik).

A different destination doesn't inherit those credentials or the startup autojoin list. Check `/cert assignments` for explicit TLS destinations and press **F2** to confirm the active login. To share a YubiKey identity with another TLS destination through `/connectcert`, type the command directly. Rustik refuses to run it through an alias.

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

## Chat sessions and private input

These checks run in both Windows builds. They protect you during normal operation. A compromised process can still read text you enter.

| Situation | What Rustik does |
| --- | --- |
| You enter a channel key | Rustik masks keyed `JOIN` and `MODE` input, rejects it in aliases, and hides live key changes in scrollback. [Recall history](../commands.md#recall-a-line) keeps up to 100 lines or 32 KiB per conversation. Ordinary chat text can still contain secrets. |
| A terminal sends an incomplete navigation key | The [Windows input decoder](../../src/windows_input/vt.rs) expires the unfinished sequence so it won't consume your next character. |
| A server stops reading | Each [session](../../src/session.rs) keeps its own queue of up to 1,024 batches and 1 MiB total. A batch has a 10-second deadline. Partial writes resume at the next byte while other sessions keep working. |
| You send a long message | Rustik validates the entire batch and checks capacity before showing a local echo. An echo means Rustik accepted the message for sending. It can't prove the recipient received it. |
| You close a conversation before a reply arrives | Rustik tracks the original conversation. A late query reply goes to the server buffer if the original is gone, even if a new conversation has the same name. |
| A server floods the client with conversations or lists | At 256 buffers per session, Rustik warns and skips new conversations. Use `/close` to make room. Refresh an incomplete nickname list with `/names`. Check server replies if cached ban or exception lists may be stale. |

Rustik supports up to 16 [server sessions](../servers.md#connect-or-switch). Connecting elsewhere leaves a live session open. Reusing an offline session for another host, port, or transport clears its buffers, aliases, and ignores. Reconnecting to the same destination preserves drafts and rejoin requests. You may need to enter channel keys again. On exit, Rustik allows up to two seconds to finish sending across all sessions. Unsent messages can be lost.

## Process protections

Before reading your profile, both builds [request four protections](../../src/windows_security.rs). The image load policy has three rules for loading code libraries (DLLs).

**Startup continues if a request fails.** Rustik still tries the remaining protections. This table assumes Windows applied the relevant policy.

| Protection | What it guards against | Why it helps |
| --- | --- | --- |
| [Arbitrary Code Guard](#can-someone-run-a-chat-message-as-code) | Turning received data into instructions the processor can run. | An attacker needs more than the ability to write new instructions into memory. |
| [Restricted DLL search](#which-copy-of-a-dll-can-load) | Picking up a fake library from the folder where you started Rustik. | Starting Rustik in Downloads doesn't make that folder a source of code. |
| Prefer `System32` | A copy in the app folder taking the place of a Windows library with the same name. | Windows looks in its system folder first when choosing between those copies. |
| Block remote libraries | Loading code directly from a network share. | Someone who controls the share can't supply code to Rustik that way. |
| Block low-integrity libraries | Loading a library that Windows marks as low integrity. | A restricted app can't supply code to Rustik through a DLL with that label. |
| [Strict handle checks](#what-happens-if-rustik-closes-a-file-twice) | Ignoring an invalid reference, such as a second close of the same file. | Windows raises an error immediately so a file-handling bug is harder to miss. |

### Can someone run a chat message as code?

Rustik can read and display `Hello!`. If someone exploits a bug to request permission to run those bytes as instructions, [Arbitrary Code Guard](https://learn.microsoft.com/en-us/defender-endpoint/exploit-protection-reference#arbitrary-code-guard) blocks that change.

![The six bytes of Hello! can be read as text. Windows rejects a request to make their memory page executable.](windows-code-guard.drawio.png)

*Windows checks the permissions on the memory page. It doesn't inspect the message for malicious text.*

Existing code can still read messages and send data. Rustik asks Windows to prevent individual threads from opting out and other processes from weakening the policy.

### Which copy of a DLL can load?

Suppose Sam starts Rustik in `Downloads`. Both that folder and `System32` contain `example.dll`. Which copy does Windows find when Rustik asks for the library by name?

![System32 is preferred. Rustik's restricted search skips the current folder. Windows blocks libraries on remote shares and those marked Low integrity.](windows-library-loading.drawio.png)

*Windows finds the System32 copy. Starting Rustik in Downloads doesn't add that folder to the search.*

- **[Restricted DLL search](https://learn.microsoft.com/en-us/windows/win32/dlls/dynamic-link-library-security)** keeps the app directory, explicitly registered directories, and `System32`. Windows skips a folder included only because it's the current directory or on `PATH`.
- **Image loading** prefers `System32` over the app folder. It blocks [remote libraries](https://learn.microsoft.com/en-us/defender-endpoint/exploit-protection-reference#block-remote-images) and [low-integrity libraries](https://learn.microsoft.com/en-us/defender-endpoint/exploit-protection-reference#block-low-integrity-images). These blocks apply even when a program supplies a full path. Windows calls executable files such as DLLs *images*.

Windows loads initial dependencies before Rustik can request these settings. The [desktop release](builds.md#windows) embeds [startup search flags](https://learn.microsoft.com/en-us/cpp/build/reference/dependentloadflag?view=msvc-170) that exclude the working directory and `PATH` as search sources. Keep the executable in a trusted folder because its own directory is still eligible. MSIX uses the [packaged search order](https://learn.microsoft.com/en-us/windows/win32/dlls/dynamic-link-library-search-order#search-order-for-packaged-apps) so Windows can locate the Visual C++ runtime declared by the package.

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

### Protections built into the executable

The [release build](builds.md#windows) adds checks to desktop and MSIX executables. The linker treats warnings as errors. The build tests inspect both architectures for known build paths, startup search flags, and security metadata. Some protections also need support from Windows and your processor.

| Protection | What it guards against | Why it helps |
| --- | --- | --- |
| Build path removal | Including the builder's personal folders in error messages. | You can report a source location without sharing the builder's account name. |
| Rust safety checks | Some invalid memory operations, such as using a pointer with the wrong alignment. | The client can stop at the mistake before it corrupts other data. |
| Native C checks | Some buffer overruns on x64 and uninitialized data on ARM64. | Stricter stack checks on x64 help catch overwrites. On ARM64, Clang clears eligible local variables before use. |
| Address randomization and non-executable data | Predicting code locations or executing instructions from data pages. | Windows can vary the image address and enforce page permissions. |
| Control Flow Guard | A damaged function pointer sending execution to an unexpected address. | Windows checks indirect calls against allowed destinations. |
| Return protection | A change to the address where a function resumes its caller. | Compatible x64 systems can check a second copy of that address. ARM64 builds sign return addresses, even in functions that call no others. |

## Running the isolated build

On Windows 11 24H2 (build 26100.2161 or later), run `rustik` through the [installed alias](../../packaging/windows/README.md) in Windows Terminal. Windows enforces AppContainer and app silo isolation when it launches the package.

The [bundle checks](../../tests/msix.py) inspect x64 and ARM64 executables, the manifest, the alias, and the three capabilities. [Desktop tests](../../tests/README.md#windows-native-checks) use disposable profiles and loopback connections. To check a package access problem, reproduce it through the installed alias as the affected user. Check Windows Hello, smart card, and USB consent on the actual device.

The sandbox can't hide messages from your terminal, the IRC server, or privileged software on your PC. See the [security model](README.md#what-the-sandbox-cant-protect) for other limits.

[Installed alias test](../../packaging/windows/test-installed.ps1) · [Windows native tests](../../tests/README.md#windows-native-checks) · [Binary protections](builds.md#windows)
