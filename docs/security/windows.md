# Rustik on Windows

If you want Windows to keep Rustik out of your personal files, install the [MSIX package](../../packaging/windows/README.md) and start `rustik` in Windows Terminal.

Even inside the MSIX sandbox, someone who takes control of the client can read your chats, change your Rustik settings, and send data over the network.

[Watch the MSIX security animation](msix-isolation.gif) (5 minutes 55 seconds, plays once). The examples simulate requests from the installed Rustik package on x64 and ARM64. Follow a request from the AppContainer access token to the checks Windows makes on process memory, files, and network connections. The final scenes show what remains exposed if someone takes control of Rustik.

[Watch just the compiler and linker options](msix-compiler-options.gif) (1 minute 52 seconds). This excerpt keeps the slide numbers from the full animation.

[View the nested write isolation diagram](msix-write-isolation.png) from slide 3. The boxes group resources by the protections that apply to them. Rustik and Notepad run in separate processes.

<details>
<summary>Read the 43-slide walkthrough</summary>

**Slide 1 · Isolation**

2. **AppContainer isolation.** Suppose malicious code takes control of Rustik. It can read your open chats. Windows still checks requests to read other files or change another process.
3. **Windows write isolation.** Rustik can update its own settings and themes. In this example, process permissions and the default integrity policy protect the Notepad draft. The spreadsheet grants the app no write access. [User-mode memory protection](https://learn.microsoft.com/en-us/windows-hardware/drivers/gettingstarted/user-mode-and-kernel-mode) prevents direct writes to kernel memory. [Windows Resource Protection](https://learn.microsoft.com/en-us/windows/win32/Wfp/about-windows-file-protection) restricts changes to protected system files on disk.

**Slide 4 · AppContainer identity and permissions**

5. **MSIX app silo and AppContainer token.** Windows reads [Rustik's manifest](../../packaging/windows/AppxManifest.xml) and starts the installed app in an app silo. Its access token identifies your account, the AppContainer, its integrity level, and the package capabilities. Other MSIX packages can request different permissions.
6. **AppContainer security identifiers.** Windows identifies your account and groups separately from the app. It derives the package security identifier (SID) from the package family name. Capability SIDs identify the kinds of access the app can request.
7. **AppContainer capability checks.** The [three capabilities](#why-the-package-asks-for-three-permissions) cover public networks, private networks and eligible user certificates. None grants broad access to your files.
8. **Mandatory Integrity Control.** By default, Windows limits writes from lower to higher integrity processes. In this example, Rustik runs at Low, Notepad at Medium and an elevated PowerShell session at High. None has a special grant to modify another process.

**Slide 9 · Process memory**

10. **Process memory write protection.** Suppose you open Notepad and File Explorer normally. Both run at Medium integrity in this example. Windows blocks direct writes from the Low integrity client into either process. The unsaved grocery list and folder window stay unchanged. Access to the files in that folder is a separate question.
11. **Process memory read protection.** In this example, Rustik lacks permission to read memory from Notepad or File Explorer. Neither request returns data. The unsaved draft and the folder view stay private.

**Slide 12 · Files and registry**

13. **AppContainer access control lists.** For direct file access, Windows checks the file’s discretionary access control list (DACL) against the account and app identities. A grant to your account alone can leave Rustik unable to read a spreadsheet.
14. **AppContainer permission intersection.** The [rights shared by the account and app](#how-appcontainer-checks-a-file) set the upper limit. Giving the package write access cannot override a read-only account.
15. **AppContainer file access checks.** Rustik can read a theme in `LocalState`. Your account can open `Documents\budget.xlsx`, but the package lacks permission to read it. This example assumes you started Rustik outside Documents.
16. **AppContainer read-only access.** You can read and write a file. The app has read permission only. Windows returns the text to Rustik and denies an edit because the app lacks write permission.
17. **AppContainer launch folder permissions.** Windows checks file access separately. The app can't read the original in Documents in this example. It can read a copy in the launch folder if Windows grants access there.
18. **AppContainer storage isolation.** The package can't read the original file in this example. If you copy it into `LocalState`, malicious code inside Rustik can read the copy. Keep secrets out of [app storage and the launch folder](#files-and-folders).
19. **Registry virtualization.** When Windows [redirects a registry write](#profile-access), the isolated app sees its new theme, Dusk. Other apps still see Harbor. Rustik normally saves its profile directly in its private registry.

**Slide 20 · Networks and certificates**

21. **AppContainer network isolation.** The two [network permissions](#why-the-package-asks-for-three-permissions) apply to the whole process. Malicious code could send chats to an internet host or contact a local server. Firewall rules still apply.
22. **AppContainer loopback isolation.** A LAN server and a server on your own PC have different rules. Rustik requests no [loopback exemption](https://learn.microsoft.com/en-us/windows/uwp/communication/interprocess-communication) for localhost.
23. **Non-exportable signing keys.** A [key provider](#certificate-access) can sign without exporting a non-exportable private key. A compromised client can still request a signature. Decline unexpected prompts.

**Slide 24 · Process protections**

25. **DLL load restrictions.** Rustik [asks Windows](#dll-loading) to block remote DLLs and those marked Low integrity. Startup continues if the request fails.
26. **Data Execution Prevention and Arbitrary Code Guard.** [`/NXCOMPAT`](https://learn.microsoft.com/en-us/cpp/build/reference/nxcompat-compatible-with-data-execution-prevention) marks the executable as compatible with Data Execution Prevention, which blocks execution on a non-executable page. At startup, Rustik also requests [Arbitrary Code Guard](#executable-memory) to prevent making that page executable. Startup continues if Windows rejects the request.
27. **Strict handle checks.** With [strict handle checks](#invalid-handles) active, closing an already invalid handle raises an exception. An unhandled exception ends the process.

**Slide 28 · Compiler and linker options**

The [MSIX build](../../packaging/windows/build.ps1) runs the [release script](../../packaging/windows/release.ps1) for x64 and ARM64. The [Windows target flags](../../.cargo/config.toml) and [nightly settings](../../.cargo/windows-nightly.toml) apply to the packaged executables. The script also rebuilds the Rust standard library. The examples illustrate what the settings do. See [binary hardening and evidence](builds.md#windows) for checks on the actual binaries.

29. **Integer overflow checks.** The [release profile](../../Cargo.toml) sets `overflow-checks = true` and `panic = "abort"`. An ordinary unsigned 8-bit addition of 255 and 1 stops the client before it can use a wrapped result. An abort skips normal cleanup.
30. **Unsafe Rust precondition checks.** [`-Z ub-checks=yes`](https://doc.rust-lang.org/unstable-book/compiler-flags/ub-checks.html) enables selected checks. For example, a checked operation requiring four-byte alignment can reject a misaligned address. Other unsafe mistakes may go undetected.
31. **Stack canaries.** Rustik uses [`-Z stack-protector=all`](../../.cargo/windows-nightly.toml). A protected function checks a marker called a [canary](https://llvm.org/docs/LangRef.html#function-attributes) before it returns. If a write changed the marker, the process stops. A write that misses it can go undetected.
32. **Control Flow Guard.** In the MSIX package, [`-C control-flow-guard=yes`](https://doc.rust-lang.org/rustc/codegen-options/#control-flow-guard) adds checks and the linker enables [`/GUARD:CF`](https://learn.microsoft.com/en-us/cpp/build/reference/guard-enable-guard-checks). A checked call can reach a valid target. An invalid target ends the process. A valid address can still point to the wrong function.
33. **Address space layout randomization.** `/DYNAMICBASE` allows Windows to relocate the executable. [`/HIGHENTROPYVA`](https://learn.microsoft.com/en-us/cpp/build/reference/highentropyva) and `/LARGEADDRESSAWARE` support a wider range of possible addresses, making locations harder to guess. Windows can reuse addresses.
34. **x64 hardware shadow stacks.** [`/CETCOMPAT`](https://learn.microsoft.com/en-us/cpp/build/reference/cetcompat) marks the executable as compatible. When Windows and the processor enforce shadow stacks, a return address that differs from the protected copy triggers a fault.
35. **ARM64 branch target identification.** The [`bti` option](https://doc.rust-lang.org/unstable-book/compiler-flags/branch-protection.html) marks valid landing sites. When enforcement is active, an indirect call to an incompatible instruction in guarded code faults.
36. **ARM64 return address signing.** The other parts of `-Z branch-protection=bti,pac-ret,leaf,b-key` request B-key signatures on return addresses, including in functions that make no further calls. On supported hardware, changing a signed return address can make authentication fail.
37. **x64 native buffer overrun checks.** For AWS-LC C code, `/GS` adds a security cookie to selected functions. A change to the cookie can reveal an overwrite. [`/sdl`](https://learn.microsoft.com/en-us/cpp/build/reference/sdl-enable-additional-security-checks) tightens these checks and makes selected compiler warnings fatal.
38. **ARM64 native variable initialization.** `/clang:-ftrivial-auto-var-init=zero` clears eligible AWS-LC local variables before use. This reduces accidental disclosure of old stack data. Secrets still need clearing after use.
39. **Build path privacy.** [`trim-paths = "object"`](https://doc.rust-lang.org/cargo/reference/unstable.html#trim-paths) reduces exposure of local build paths in diagnostics. A source filename and line number can remain. Custom strings can still reveal paths.
40. **Fatal linker warnings.** [`/WX`](https://learn.microsoft.com/en-us/cpp/build/reference/wx-treat-linker-warnings-as-errors) stops the linker from producing an executable when it reports a warning. The [bundle tests](../../tests/msix.py) check the resulting binaries separately.

**Slide 41 · Limits after a compromise**

42. **TLS encryption in transit.** [TLS](transport.md) protects a message in transit. Once Rustik decrypts it for display, malicious code inside the client can read and copy it.
43. **AppContainer isolation limits.** Windows denies the request to read memory from Notepad, but Rustik can still read and send your messages. [Check which build you launch](#running-the-isolated-build) and start it in a folder without secrets.

</details>

## Running the isolated build

The package requires Windows 11 24H2, build 26100.2161 or later. If you've also installed the desktop build, check which copy PowerShell finds first.

```powershell
(Get-Command rustik.exe -CommandType Application).Source
```

The path should end in `\Microsoft\WindowsApps\rustik.exe` under your local app data folder. A path to a build or download folder means the desktop copy takes precedence. The [alias test](../../packaging/windows/test-installed.ps1) checks package registration and startup without connecting to IRC or creating a profile.

## What Windows keeps separate

The MSIX package runs in an [AppContainer](https://learn.microsoft.com/en-us/windows/win32/secauthz/implementing-an-appcontainer). Windows checks permissions for both your account and the app. That's why you can open a spreadsheet in Documents while Windows denies Rustik access to the same file.

![Rustik can read its themes and server list. Windows blocks access to a spreadsheet in Documents and a private SSH key.](windows-file-scope.drawio.png)

### How AppContainer checks a file

Windows attaches an access token to Rustik when you launch the installed package. For a direct file request, Windows compares two sets of identifiers in that token with the file's access list. One set represents your account and groups. The other represents the package and its capabilities. A package grant can name Rustik specifically. A capability grant can cover multiple apps.

[Microsoft's AppContainer access model](https://learn.microsoft.com/en-us/windows/win32/secauthz/implementing-an-appcontainer#appcontainer-overview) limits Rustik to the rights the two sets share. These examples assume no other restrictions.

| Your rights | App rights | What Rustik can do |
| --- | --- | --- |
| Read and write | None | Neither read nor write |
| Read and write | Read | Read only |
| Read | Read and write | Read only |
| Read and write | Read and write | Read and write |

A Low integrity AppContainer can write to a Medium integrity resource when the access list explicitly allows it through a package or capability SID and your account also has write access. Check the specific resource and requested operation before drawing conclusions from the integrity label.

### What can a Low integrity app read?

**Low integrity alone doesn't keep data private.** The [default Windows integrity rule](https://learn.microsoft.com/en-us/windows/win32/secauthz/mandatory-integrity-control) restricts writes to higher integrity targets. It can still allow reads. [AppContainer](https://learn.microsoft.com/en-us/windows/win32/secauthz/appcontainer-isolation) limits which resources the app can open.

| Can a compromised MSIX client read this? | What determines access |
| --- | --- |
| An unsaved Notepad draft or File Explorer's folder view | A direct memory read requires a handle with [`PROCESS_VM_READ`](https://learn.microsoft.com/en-us/windows/win32/procthread/process-security-and-access-rights) for that process. Without it, the read fails, even if you run both apps. |
| A saved copy of the draft | Windows checks permissions on the file. Rustik can read a copy you put in its app storage even when it can't read the original. |
| A chat message on your screen | Yes. Rustik already holds the text in memory. Windows doesn't isolate malicious code inside Rustik from the rest of that process. |

### Files and folders

The package keeps the server list and themes in `LocalState`. Run `/theme path` to find the folder. **Keep unrelated files out of it.** If you copy a private key there, Rustik may be able to read the copy.

Windows can also give a [console app access to its launch folder](https://learn.microsoft.com/en-us/windows/uwp/launch-resume/console-uwp#uwp-console-app-behavior). Start Rustik in a folder that doesn't contain secrets.

DCC transfers are disabled. The [Downloads code](../../packaging/windows/README.md#attachment-handling-for-future-dcc-receives) can ask Windows to reserve a new filename. It can't browse Downloads or replace an existing file through that request.

### Processes, services, and devices

The package runs at Low integrity. By default, Windows [blocks writes to processes at higher integrity](https://learn.microsoft.com/en-us/windows/win32/secauthz/mandatory-integrity-control), such as [File Explorer and apps you start normally](https://learn.microsoft.com/en-us/windows/security/identity-protection/user-account-control/how-user-account-control-works). For example, a compromised Rustik process cannot directly change an unsaved draft in a Medium integrity Notepad process. The integrity level belongs to the running process and can vary with how you launch it.

![Windows blocks Rustik from changing unsaved text in an editor running at Medium integrity.](windows-process-boundary.drawio.png)

Rustik has no elevated helper and asks for no camera or microphone access. A standard user account already lacks permission to install a driver or create a system service.

<details>
<summary>Windows settings behind the sandbox</summary>

The [manifest](../../packaging/windows/AppxManifest.xml) specifies `EntryPoint="Isolated.App"`, `TrustLevel="appContainer"`, and `RuntimeBehavior="appSilo"`. Windows applies these settings when it launches the package. Rustik doesn't check the token flags itself.

| [Token field](https://learn.microsoft.com/en-us/windows-hardware/drivers/ddi/ntifs/ne-ntifs-_token_information_class) | Desktop, unelevated | Installed MSIX |
| --- | --- | --- |
| `TokenIsAppContainer` | No | Yes |
| `TokenIsAppSilo` | No | Yes |
| `TokenIntegrityLevel` | Medium (`S-1-16-8192`) | Low (`S-1-16-4096`) |

The [bundle tests](../../tests/msix.py) inspect the x64 and ARM64 packages. To diagnose a permission error, reproduce it under the affected account through the installed alias. A [desktop test](../../tests/README.md#windows-native-checks) runs with different permissions.

</details>

## Profile access

Run `/config` before editing a file or registry value. It's easy to change the desktop profile while the package is reading its own settings.

Windows can let you open your desktop registry key while denying the MSIX app the same access. If Windows denies the initial HKCU lookup, Rustik checks its package-local JSON file without displaying a warning. If the file is missing, setup opens. Errors reading the private profile, reading an already opened key or parsing a profile still stop startup.

| Search order | Installed MSIX | Desktop |
| --- | --- | --- |
| 1 | Private registry value `RustikProfile` | Existing file named by `RUSTIK_CONFIG`, if set |
| 2 | `HKCU\Software\rustik`, if accessible | `HKCU\Software\rustik`, if accessible |
| 3 | `LocalState\config.json` | `%APPDATA%\rustik\config.json` |

MSIX ignores `RUSTIK_CONFIG` and requires a working `LocalState` folder. On desktop, an explicit `RUSTIK_CONFIG` must be an absolute path. If that file is missing, startup fails.

First-run setup defaults to the registry. If the package can't save `RustikProfile`, setup offers a JSON file only after checking that the value is still absent. See [registry errors](../../packaging/windows/README.md#diagnosing-a-registry-denial) and [profile locations](../configuration.md#profile-lookup).

### When two windows save settings

If you change your nickname in one window, another window might still have the old profile open. Rustik checks for changes before saving. If it reports a conflict, restart the second copy and try the edit again.

If the store is busy, wait for the other save to finish and retry. For a changed server list, review the entry with a command such as `/servers show Libera` before repeating the edit.

Rustik leaves empty `.lock` files in place. You don't need to delete them. Windows releases the lock when the writer closes the file. An external editor can ignore the lock.

<details>
<summary>Registry access and file replacement</summary>

MSIX stores the whole profile in one `REG_SZ` value and reads it back after saving. The legacy registry key stores each setting separately. An interrupted save to that key can leave some settings changed and others untouched.

Windows can [redirect a registry write](https://blogs.windows.com/windowsdeveloper/2023/06/14/public-preview-improve-win32-app-security-via-app-isolation/) to a private copy. In this example, the isolated app sees its new theme while other apps still see the original.

![The app reads Dusk from its private copy. The shared registry value stays Harbor.](windows-registry-copy.drawio.png)

Rustik [opens its private registry directly](../../src/config/package_registry.rs). Instances that share a data folder use `rustik-registry.lock` to coordinate saves.

For a [JSON profile](../../src/config/editor.rs) or the [server list](../../src/servers.rs), Rustik locks a file alongside the original, checks for competing edits, and replaces the original with a completed temporary file.

</details>

## Why the package asks for three permissions

The [package permissions](https://learn.microsoft.com/en-us/windows/apps/package-and-deploy/app-capability-declarations) apply to the whole process. On Windows, the optional ident listener runs inside Rustik.

| Permission | What it allows |
| --- | --- |
| `internetClientServer` | Connect to internet hosts and listen for incoming connections on public networks. |
| `privateNetworkClientServer` | Reach local IRC servers and routers and accept connections on private networks. |
| `sharedUserCertificates` | Use eligible certificates and ask their key providers to sign. |

If a local IRC server works in the desktop build but fails at `127.0.0.1` or `localhost` in MSIX, check the [Windows loopback restriction](https://learn.microsoft.com/en-us/windows/apps/develop/communication/interprocess-communication). Rustik requests no exemption.

### Incoming ident requests

**Ident is off by default.** When you enable it, the IRC server can connect back to your PC during registration. The reply contains your alias in cleartext, sometimes before Rustik has verified the server's TLS certificate.

![Rustik connects to IRC on TCP 6697. The server can make a separate ident connection back to TCP 113.](windows-irc-ident.drawio.png)

Rustik [checks the peer address and both ports](ident.md#minimize-listener-exposure). The listener closes after the last registration. If a router mapping fails to renew in [Auto mode](ident.md#router-trust), Rustik falls back to Direct mode and stops accepting the old translated port. The router may keep the mapping until it expires.

To stop answering ident requests, run `/set IdentEnabled off` and restart. This leaves the package's network permissions unchanged. A compromised client could still listen on other ports, subject to Windows Firewall. Rustik makes no firewall changes.

### Certificate access

A certificate can appear in Rustik even if you can't find it in the desktop certificate manager. Check `/cert show 1` with the number from your certificate list. It shows what the provider reports about key protection and export.

Rustik uses the current user's Personal certificate store (`CurrentUser\My`) and rejects PEM client key paths. A [Windows key provider](credentials.md#windows-providers) can sign with a non-exportable key without releasing the key itself. Decline any unexpected consent prompt.

Use `/cert assignments` to review which TLS hosts and ports get each identity. Rustik enforces those assignments during login. Windows may allow a compromised client to request signatures from other eligible certificates, including smart cards.

## Chat sessions and private input

Press **F2** to check the current server and account. You can have up to 16 connections open. Switching to another server changes which conversation you see, but `/set` still edits the same startup profile.

Before you [change the saved server or port](../configuration.md#edit-settings-in-rustik), clear SASL, the server password setting, and any custom CA. This applies to `/unset Port` if it changes the port.

Another server doesn't inherit your startup credentials or autojoin list. To share a YubiKey identity with another TLS destination, type `/connectcert` directly. Rustik rejects that command in aliases.

Rustik masks channel keys in `JOIN` and `MODE`, hides key changes in scrollback, and rejects keys in aliases. [Input history](../commands.md#recall-a-line) skips those keys but keeps ordinary messages, up to 100 lines or 32 KiB per conversation. `/clear` clears the current conversation and its history. Your terminal or the server may have kept a copy.

<details>
<summary>Slow connections, delayed replies, and busy terminals</summary>

- Each [connection](../../src/session.rs) can queue up to 1,024 batches and 1 MiB total. If one server stalls, Rustik keeps the other sessions running. A local echo means Rustik queued your message. Delivery can still fail.
- Each batch has a 10-second deadline. On exit, Rustik gives all connections up to two seconds to finish sending.
- A tracked reply follows the original conversation. If you closed it, the reply goes to the server window, even if you reopened a chat with the same name.
- The [Windows terminal decoder](../../src/windows_input/vt.rs) discards an unfinished navigation key sequence after a timeout so the next character reaches your draft.
- Rustik runs provider checks, certificate creation, and [export encryption](credentials.md#export-protection) in the background. Wait for setup to finish in every session before quitting. A raw `QUIT` goes through the same check.

At [256 buffers per session](input.md#resource-limits), use `/close` to make room. If a nickname list times out, refresh it with `/names`. Check the server's replies if Rustik warns that the cached ban or exception list may be stale.

When you [reconnect](../servers.md#connect-or-switch), Rustik keeps your drafts and tries to rejoin your channels. You may need to enter a channel key again. Reusing an offline session for another host, port, or transport clears its conversations, aliases, and ignores.

</details>

## Process protections

Before reading your profile, Rustik [asks Windows to restrict the running process](../../src/windows_security.rs). If a request fails, Rustik continues startup and tries the other protections.

### DLL loading

Opening a terminal in Downloads doesn't put that folder on Rustik's [library search path](https://learn.microsoft.com/en-us/windows/win32/dlls/dynamic-link-library-security). Putting `rustik.exe` itself there does. Keep the desktop executable in a trusted folder.

![Windows prefers the System32 copy of a library and blocks remote and low-integrity copies.](windows-library-loading.drawio.png)

Windows loads some libraries before Rustik starts. The desktop release embeds [search flags](https://learn.microsoft.com/en-us/cpp/build/reference/dependentloadflag?view=msvc-170) that exclude folders found only through the working directory or `PATH`. MSIX uses the [package dependency list](https://learn.microsoft.com/en-us/windows/win32/dlls/dynamic-link-library-search-order#search-order-for-packaged-apps) to find the Visual C++ runtime.

Once Rustik starts, it asks Windows to prefer `System32`, allow explicitly registered folders, and block libraries from remote shares or files marked Low integrity.

### Executable memory

[Arbitrary Code Guard](https://learn.microsoft.com/en-us/defender-endpoint/exploit-protection-reference#arbitrary-code-guard) stops a process from turning a page of chat text into executable code. Rustik asks Windows to prevent individual threads from opting out and other processes from weakening the rule. Code already running can still read and send messages.

![Windows rejects a request to make the memory containing Hello! executable.](windows-code-guard.drawio.png)

### Invalid handles

Windows gives Rustik a handle when it opens a file. If a bug makes Rustik close the same handle twice, [strict handle checks](https://learn.microsoft.com/en-us/defender-endpoint/exploit-protection-reference#validate-handle-usage) raise an exception. An unhandled exception ends the process. Once enabled, these checks last until Rustik exits.

![The first close releases the handle for servers.json. The second close raises an exception.](windows-handle-lifetime.drawio.png)

### Protections built into the executable

The [release builds](builds.md#windows) use address randomization, non-executable data pages, stack checks, and Control Flow Guard. On supported hardware, x64 can check return addresses against a second copy. ARM64 signs return addresses, including in functions that call no others.

The compiler adds checks for some unsafe Rust operations. Native C code gets stricter stack checks on x64. On ARM64, the compiler clears eligible local variables before use. Linker warnings stop the build. The [binary tests](builds.md#what-the-release-build-adds) also look for personal folder names left over from the build.

[Security model](README.md) · [Windows installation](../../packaging/windows/README.md) · [Troubleshooting](../troubleshooting.md)
