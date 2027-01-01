# Rustik on Windows

If you want Windows to keep Rustik out of your personal files, install the [MSIX package](../../packaging/windows/README.md) and start `rustik` in Windows Terminal. The standalone desktop executable can open the same files you can.

Even inside the MSIX sandbox, someone who takes control of the client can read your chats, change your Rustik settings, and send data over the network.

[Watch how Windows limits a compromised Rustik client](windows-reads-and-writes.gif) (2 minutes 51 seconds, plays once). The animation uses simulated requests on Windows x64 and ARM64. It shows what the installed MSIX sandbox contains and how both release builds try to prevent a takeover.

<details>
<summary>Read the 19 scenes</summary>

1. **A compromised client.** Suppose malicious code takes control of Rustik. It can read your open chats. Windows still checks requests to read other files or change another process.
2. **Package launch.** Windows reads [Rustik's manifest](../../packaging/windows/AppxManifest.xml) and starts the installed app in an app silo. Its access token identifies your account, the AppContainer, its integrity level, and the package capabilities. Other MSIX packages can request different permissions.
3. **Opening a spreadsheet.** Your account can read `Documents\budget.xlsx`. The desktop client can open it too. The installed MSIX app lacks permission, so Windows denies the request. This example assumes you started Rustik outside Documents.
4. **Integrity levels.** Windows checks integrity before ordinary permissions. Under the default rule, a Low integrity process can't write to a Medium integrity process. A Medium integrity process faces the same restriction when it tries to modify a High integrity process, such as PowerShell running as administrator. Matching levels alone don't grant access.
5. **Reading and changing the same file.** Suppose a Medium integrity file grants both you and the app read and write access. Under the default integrity policy, the Low integrity client can read the text. Windows blocks the write.
6. **Reading process memory.** In this example, Rustik lacks permission to read memory from Notepad or File Explorer. Neither request returns data. The unsaved draft and the folder view stay private.
7. **Reading a saved draft.** Windows checks file access separately. The app can't read the original in Documents in this example. It can read a copy in the launch folder if Windows grants access there.
8. **Reading chat text.** [TLS](transport.md) protects a message in transit. Once Rustik decrypts it for display, malicious code inside the client can read and copy it.
9. **Everyday apps.** Suppose you open Notepad and File Explorer normally. Both run at Medium integrity in this example. Windows blocks direct writes from the Low integrity client into either process. The unsaved grocery list and folder window stay unchanged. Access to the files in that folder is a separate question.
10. **A private SSH key.** The package can't read the original file in this example. If you copy it into `LocalState`, malicious code inside Rustik can read the copy. Keep secrets out of [app storage and the launch folder](#files-and-folders).
11. **Registry changes.** When Windows [redirects a registry write](#profile-access), the isolated app sees its new theme, Dusk. Other apps still see Harbor. Rustik normally saves its profile directly in its private registry.
12. **Signing keys.** A [key provider](#certificate-access) can sign without exporting a non-exportable private key. A compromised client can still request a signature. Decline unexpected prompts.
13. **Network access.** Both [network permissions](#why-the-package-asks-for-three-permissions) apply to the whole process. Malicious code could send chats to an internet host or contact a local server. Firewall rules still apply.
14. **Loading libraries.** Both builds [ask Windows](#dll-loading) to reject remote DLLs and those marked Low integrity. If Windows rejects the policy request, startup continues.
15. **Closing a file twice.** With [strict handle checks](#invalid-handles) active, closing an already invalid handle raises an exception. An unhandled exception ends the process.
16. **Returning from a function.** Both builds use [`-Z stack-protector=all`](../../.cargo/windows-nightly.toml). A protected function checks a marker called a [canary](https://llvm.org/docs/LangRef.html#function-attributes) before it returns. If a write changed the marker, the process stops. A write that misses it can go undetected.
17. **Calling a function through a pointer.** In both builds, [`-C control-flow-guard=yes`](https://doc.rust-lang.org/rustc/codegen-options/#control-flow-guard) adds checks and the linker enables [`/GUARD:CF`](https://learn.microsoft.com/en-us/cpp/build/reference/guard-enable-guard-checks). A checked call can reach a valid target. An invalid target ends the process. A valid address can still point to the wrong function.
18. **Trying to run chat text as code.** [`/NXCOMPAT`](https://learn.microsoft.com/en-us/cpp/build/reference/nxcompat-compatible-with-data-execution-prevention) marks both executables as compatible with Data Execution Prevention, which blocks execution on a non-executable page. At startup, Rustik also requests [Arbitrary Code Guard](#executable-memory) to prevent making that page executable. Startup continues if Windows rejects the request.
19. **What remains exposed.** The sandbox blocks the write into Notepad, but Rustik can still read and send your messages. [Check which build you launch](#running-the-isolated-build) and start it in a folder without secrets.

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

### What can a Low integrity app read?

**Low integrity alone doesn't keep data private.** The [default Windows integrity rule](https://learn.microsoft.com/en-us/windows/win32/secauthz/mandatory-integrity-control) blocks writes to higher integrity targets. It can still allow reads. [AppContainer](https://learn.microsoft.com/en-us/windows/win32/secauthz/appcontainer-isolation) limits which resources the app can open.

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

The package runs at Low integrity. Windows [blocks writes to processes at higher integrity](https://learn.microsoft.com/en-us/windows/win32/secauthz/mandatory-integrity-control), such as [File Explorer and apps you start normally](https://learn.microsoft.com/en-us/windows/security/identity-protection/user-account-control/how-user-account-control-works). For example, a compromised Rustik process cannot directly change an unsaved draft in a Medium integrity Notepad process. The integrity level belongs to the running process and can vary with how you launch it.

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

Windows can let you open your desktop registry key while denying the MSIX app the same access. If Windows denies the initial HKCU lookup, both builds check their own JSON file without displaying a warning. If the file is missing, setup opens. Errors reading the private profile, reading an already opened key or parsing a profile still stop startup.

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

Before reading your profile, both builds [ask Windows to restrict the running process](../../src/windows_security.rs). If a request fails, Rustik continues startup and tries the other protections.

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
