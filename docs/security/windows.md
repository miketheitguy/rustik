# Rustik on Windows

The installed MSIX alias starts Rustik inside an AppContainer. A developer running `rustik.exe` from a build directory gets a different access token. Reproduce file and process access problems using the same launch method as the report.

**Trace one operation.** Suppose a bug lets remote input run code in Rustik. That code can already read chat text and use the network. Opening a browser cookie database requires a new access check. Start with the [file decision](#how-appcontainer-checks-a-file), then compare it with [reading another process](#processes-services-and-devices).

### MSIX walkthrough

[Full animation · 3 min 25 s](msix-isolation.gif) · [Nested isolation diagram](msix-write-isolation.png)

| Question | Short animation | Implementation |
| --- | --- | --- |
| What can the package read or change? | [File and process access · 43 s](windows-reads-and-writes.gif) | [Manifest](../../packaging/windows/AppxManifest.xml) |
| How does Windows protect a signing key? | [Key providers · 53 s](msix-key-providers.gif) | [Provider comparison](credentials.md#windows-providers) |
| What about keys and local services? | [Isolation through networking · 1 min 47 s](msix-appcontainer.gif) | [Capability decisions](#why-the-package-asks-for-three-permissions) |
| Which operations can Windows block at runtime? | [Process policies · 25 s](windows-protections.gif) | [Policy requests](../../src/windows_security.rs) |
| Which checks come from the build? | [Compiler options · 61 s](msix-compiler-options.gif) | [Release evidence](builds.md#windows) |

The animations play once. The chapter clips use the full walkthrough’s numbering. Each incident illustrates a technique. The result describes the specific example operation under the stated policy. None of the incidents involved Rustik.

<details>
<summary>Find a case and its source in the 29-slide walkthrough</summary>

**Slides 1–6 · AppContainer isolation**

| Slide | Public example | What happens in Rustik |
| --- | --- | --- |
| 2 | [WannaCry](https://www.microsoft.com/en-us/wdsi/threats/malware-encyclopedia-description?Name=Ransom%3AWin32%2FWannaCrypt) · The ransomware encrypted spreadsheets and other files. | Rustik runs in user mode and cannot write directly to kernel memory. Windows protects system files and [restricts writes to higher integrity processes](#processes-services-and-devices). The boxes group resources by protection. |
| 3 | [AppContainer SID overlap](msix-sid-overlap.png) · The same spreadsheet. | The [user and package permissions](#how-appcontainer-checks-a-file) overlap on read access only. Rustik can read `budget.xlsx` but cannot encrypt it in place. |
| 4 | [RedLine Stealer](https://attack.mitre.org/software/S1240/) · The malware stole browser cookies used to stay signed in. | Your account can read the example cookie file. Rustik has [no applicable app grant](#how-appcontainer-checks-a-file), so the direct read fails. It can still open its own network list. |
| 5 | [QakBot](https://www.cisecurity.org/insights/blog/surge-of-qakbot-activity-using-malspam-malicious-xlsb-files) · The trojan used [process injection](https://attack.mitre.org/techniques/T1055/) to run code in Windows Explorer. | Rustik lacks the [process rights](#what-can-a-low-integrity-app-read) to read an unsaved Notepad draft or write code into File Explorer. Both examples use Medium integrity processes. |
| 6 | [Putter Panda](https://attack.mitre.org/groups/G0024/) · A registry Run entry let malware restart at sign-in. | In this [virtualized registry](https://learn.microsoft.com/en-us/windows/msix/msix-containerization-overview) example, the package writes to a private copy. The user's actual `Run` key gains no startup command. |

**Slides 7–14 · Network and key protection**

| Slide | Example | What happens in Rustik |
| --- | --- | --- |
| 8 | [Stuxnet](https://www.welivesecurity.com/2016/06/07/infrastructure-attacks-next-generation/) · Attackers signed malicious drivers with stolen credentials. | The [Windows provider](#certificate-access) can sign a challenge while refusing a [private key export](https://www.virusbulletin.com/virusbulletin/2016/01/paper-can-we-trust-trustee-depth-look-digitally-signed-malware-industry/). The Stuxnet example shows the value of stolen keys. How the attackers obtained them remains uncertain. |
| 9 | [Microsoft Passport Key Storage Provider](credentials.md#windows-hello-at-rest) · Someone copies the disk. | For a TPM-backed Hello key, the thief lacks the original device. A PIN or enrolled biometric authorizes use on that device. |
| 10 | [Microsoft Platform Crypto Provider](https://learn.microsoft.com/en-us/windows/security/hardware-security/tpm/how-windows-uses-the-tpm#platform-crypto-provider) · An app requests a signature. | The TPM signs locally. Rustik requests no additional Hello gesture for this key. |
| 11 | [Microsoft Software Key Storage Provider](https://learn.microsoft.com/en-us/windows/win32/seccertenroll/cng-key-storage-providers) · An app requests a private key export. | The default policy denies export. Adding `exportable` at creation permits an encrypted backup. |
| 12 | [Software provider with required VBS](credentials.md#vbs-and-virtual-trust-levels) · A kernel driver tries to read key memory. | The hypervisor blocks direct access from VTL0 to protected VTL1 pages. An authorized signing request returns a signature. |
| 13 | [Microsoft Smart Card Key Storage Provider](https://learn.microsoft.com/en-us/windows/security/identity-protection/smart-cards/smart-card-architecture) · Someone removes the physical card. | The public certificate cannot sign on its own. When the card is present, PIN caching can spare a repeat prompt. |
| 14 | [Logitech Options](https://digital.nhs.uk/cyber-alerts/2018/cc-2849) · A website could send commands to a local keyboard service. | [Loopback isolation](#why-the-package-asks-for-three-permissions) blocks the direct connection to `127.0.0.1` by default. |

**Slides 15–18 · Process protections**

These examples assume Windows enabled the requested [process mitigations](https://learn.microsoft.com/en-us/defender-endpoint/exploit-protection-reference).

| Slide | Public example | What happens in Rustik |
| --- | --- | --- |
| 16 | [CVE-2011-1980](https://learn.microsoft.com/en-us/security-updates/securitybulletins/2011/ms11-073) · Office could load a [planted DLL](https://learn.microsoft.com/en-us/windows/win32/dlls/dynamic-link-library-security) from a network share. | [Image load restrictions](#dll-loading) reject a DLL from a network share and a local DLL marked Low integrity. |
| 17 | [WebHancer](https://www.microsoft.com/en-us/wdsi/threats/malware-encyclopedia-description?Name=Spyware%3AWin32%2FWebHancer) · This spyware used a Winsock provider to monitor browsing. | With [legacy extension points disabled](https://learn.microsoft.com/en-us/windows/win32/api/processthreadsapi/nf-processthreadsapi-updateprocthreadattribute), Windows blocks DLL injection through global hooks and legacy Winsock layered service providers (LSPs). |
| 18 | [CVE-2010-3962](https://www.microsoft.com/en-us/msrc/blog/2010/11/dep-emet-protect-against-attacks-on-the-latest-internet-explorer-vulnerability/) · Microsoft reported that IE8’s default DEP setting would have blocked the observed heap spray attacks. | [Data Execution Prevention](#executable-memory) blocks execution from a non-executable buffer. Arbitrary Code Guard blocks the attempt to make it executable. |

**Slides 19–27 · Compiler and linker options**

The [MSIX release script](../../packaging/windows/release.ps1) uses the [Windows target flags](../../.cargo/config.toml) and [nightly settings](../../.cargo/windows-nightly.toml). See [Windows build checks](builds.md#windows) for the full list.

| Slide | Public example | What happens in Rustik |
| --- | --- | --- |
| 20 | [CVE-2013-7353](https://www.cve.org/CVERecord?id=CVE-2013-7353) · A crafted PNG caused an integer overflow in libpng. | With [release overflow checks](../../Cargo.toml), adding one to an 8-bit unsigned length of 255 aborts the process before the length wraps to zero. |
| 21 | [SQL Slammer](https://www.kb.cert.org/vuls/id/484891) · One network packet overflowed a SQL Server stack buffer. | An overwrite changes a marker called a canary on the stack. `-Z stack-protector=all` adds a check before return. The x64 native C build uses `/GS` and [`/sdl`](https://learn.microsoft.com/en-us/cpp/build/reference/sdl-enable-additional-security-checks). |
| 22 | [CVE-2012-4969](https://www.microsoft.com/en-us/msrc/blog/2012/09/more-information-on-security-advisory-2757760s-fix-it/) · A use-after-free bug in Internet Explorer let an attacker control a function pointer. | [Control Flow Guard](https://learn.microsoft.com/en-us/cpp/build/reference/guard-enable-guard-checks) blocks a call to an invalid target. On ARM64, [branch target identification](https://doc.rust-lang.org/unstable-book/compiler-flags/branch-protection.html) rejects an incompatible landing site when enforced. |
| 23 | [CVE-2013-3893](https://www.microsoft.com/en-us/msrc/blog/2013/09/cve-2013-3893-fix-it-workaround-available) · An Internet Explorer attack relied on fixed DLL addresses. | `/DYNAMICBASE` and [`/HIGHENTROPYVA`](https://learn.microsoft.com/en-us/cpp/build/reference/highentropyva) let Windows vary where it loads code. The attacker’s guessed address misses when the code moves. |
| 24 | [CVE-2014-1761](https://www.microsoft.com/en-us/msrc/blog/2014/03/security-advisory-2953095-recommendation-to-stay-protected-and-for-detections) · A malicious Word document used return-oriented programming to allocate executable memory. | With hardware enforcement, [x64 shadow stacks](https://learn.microsoft.com/en-us/cpp/build/reference/cetcompat) detect a changed return address. ARM64 [return address signing](https://doc.rust-lang.org/unstable-book/compiler-flags/branch-protection.html) detects a forged signature. |
| 25 | [Win32k leak](https://project-zero.issues.chromium.org/issues/42450198) · Project Zero found old stack data leaking from Windows 7. | In ARM64 AWS-LC code, `/clang:-ftrivial-auto-var-init=zero` clears the example local buffer before use. |
| 26 | [Spectre v1](https://learn.microsoft.com/en-us/cpp/build/reference/qspectre) · A processor could speculatively read beyond a buffer before the bounds check finished (CVE-2017-5753). | In x64 AWS-LC C code, [`/Qspectre`](https://learn.microsoft.com/en-us/cpp/build/reference/qspectre) adds barriers at selected bounds checks. Here `LFENCE` delays the read until the processor rejects index 12 for an eight-byte buffer. |
| 27 | [CVE-2020-13844](https://documentation-service.arm.com/static/6233364a8804d00769e9dbc1) · Arm CPUs could briefly run code after a return instruction. | In ARM64 AWS-LC C code, `/clang:-mharden-sls=retbr` adds barriers after returns and indirect branches. Here `DSB SY` and `ISB` stop the processor from speculatively executing the code that follows the return. |

**Slides 28–29 · A second access check**

On slide 29, suppose the parser fails and the attacker can run code in Rustik. Revisit slide 4’s [RedLine cookie theft example](https://attack.mitre.org/software/S1240/). The compromised process still presents the package token. If the browser file has no applicable app grant, the read fails. A chat message already in Rustik’s memory needs no such open.

</details>

## Running the isolated build

The package requires Windows 11 24H2, build 26100.2161 or later. If you've also installed the desktop build, check which copy PowerShell finds first.

```powershell
(Get-Command rustik.exe -CommandType Application).Source
```

The path should end in `\Microsoft\WindowsApps\rustik.exe` under your local app data folder. A path to a build or download folder means the desktop copy takes precedence. The [alias test](../../packaging/windows/test-installed.ps1) checks package registration and startup without connecting to IRC or creating a profile.

To inspect a running client, use the [live package check](../../tests/README.md#windows-native-checks). It checks the package identity, Low integrity, AppContainer, app silo and effective process mitigations from outside Rustik.

## What Windows keeps separate

The MSIX package runs in an [AppContainer](https://learn.microsoft.com/en-us/windows/win32/secauthz/implementing-an-appcontainer). Windows checks permissions for both your account and the app. That's why you can open a spreadsheet in Documents while Windows denies Rustik access to the same file.

![Rustik can read its themes and server list. Windows blocks access to a spreadsheet in Documents and a private SSH key.](windows-file-scope.drawio.png)

### How AppContainer checks a file

![Nested groups separate kernel memory, medium-integrity apps and Rustik. A spreadsheet write fails without the required permission.](msix-write-isolation.png)

The boxes group resources by the checks that protect them. They do not represent a process hierarchy. **User mode** separates ordinary code from kernel memory. **Integrity policy** limits writes across integrity levels. **AppContainer** adds a separate access check for package and capability identities.

Suppose the owner of `budget.xlsx` gives Rustik read access to this one spreadsheet. Windows checks the file's discretionary access control list (DACL) against security identifiers (SIDs) in Rustik’s access token. Here are two fictional SIDs and the permissions the file grants them.

| Identity in the token | Example SID | Allow entry on `budget.xlsx` |
| --- | --- | --- |
| User SID | `S-1-5-21-111-222-333-1001` | Read and write |
| Application SID (Rustik’s package SID) | `S-1-15-2-101-202-303-404-505-606-707` | Read |

![The user SID has read and write access. The application SID has read access. Rustik can only read the spreadsheet.](msix-sid-overlap.png)

[Windows checks the overlap](https://learn.microsoft.com/en-us/windows/win32/secauthz/implementing-an-appcontainer#appcontainer-overview) between the rights granted to the user and their groups and those granted to the app. A read succeeds because both sides allow it. An open requesting **read and write together** fails because the app lacks write access. Assume no other restrictions in these examples.

| File | User side | App side | Effective access |
| --- | --- | --- | --- |
| `budget.xlsx` | Read and write | Package SID grants read | Read only |
| Browser cookies | Read and write | No applicable grant | No access |
| Shared help file | Read and write | `ALL APPLICATION PACKAGES` grants read | Read only |
| Read-only account file | Read | Package SID grants read and write | Read only |
| Rustik settings | Read and write | Package SID grants read and write | Read and write |

Rustik uses the same token for each request. Each file has its own access list. A matching capability or a group such as [`ALL APPLICATION PACKAGES`](https://learn.microsoft.com/en-us/troubleshoot/windows-client/shell-experience/uwp-apps-fails-incorrect-registry-permissions) (`S-1-15-2-1`) can satisfy the app side even when the file has no entry naming Rustik. In the cookie example, none of those grants apply.

A Low integrity AppContainer can write to a Medium integrity resource when the access list explicitly allows it through a package or capability SID and your account also has write access. Check the specific resource and requested operation before drawing conclusions from the integrity label.

### What can a Low integrity app read?

**Low integrity alone doesn't keep data private.** The [default Windows integrity rule](https://learn.microsoft.com/en-us/windows/win32/secauthz/mandatory-integrity-control) restricts writes to higher integrity targets. It can still allow reads. [AppContainer](https://learn.microsoft.com/en-us/windows/win32/secauthz/appcontainer-isolation) limits which resources the app can open.

| Can a compromised MSIX client read this? | What determines access |
| --- | --- |
| A browser cache owned by your user | Who created the cache does not settle the question. Without a matching app grant, a direct read fails. A grant to an applicable group such as `ALL APPLICATION PACKAGES` can allow reads even without a Rustik-specific entry. |
| An unsaved Notepad draft or File Explorer's folder view | A direct memory read requires a handle with [`PROCESS_VM_READ`](https://learn.microsoft.com/en-us/windows/win32/procthread/process-security-and-access-rights) for that process. Without it, the read fails, even if you run both apps. |
| A saved copy of the draft | Windows checks permissions on the file. Rustik can read a copy you put in its app storage even when it can't read the original. |
| A chat message on your screen | Yes. Rustik already holds the text in memory. Windows doesn't isolate malicious code inside Rustik from the rest of that process. |

### Files and folders

The package keeps the server list and themes in `LocalState`. Run `/theme path` to find the folder. **Keep unrelated files out of it.** If you copy a private key there, Rustik may be able to read the copy.

Windows can also give a [console app access to its launch folder](https://learn.microsoft.com/en-us/windows/uwp/launch-resume/console-uwp#uwp-console-app-behavior). Start Rustik in a folder that doesn't contain secrets.

DCC transfers are disabled. The [Downloads code](../../packaging/windows/README.md#attachment-handling-for-future-dcc-receives) can ask Windows to reserve a new filename. It can't browse Downloads or replace an existing file through that request.

### Processes, services, and devices

For a direct [WriteProcessMemory](https://learn.microsoft.com/en-us/windows/win32/api/memoryapi/nf-memoryapi-writeprocessmemory) call, the handle needs both `PROCESS_VM_WRITE` and `PROCESS_VM_OPERATION`. A handle that can query a process does not automatically carry either right.

The package runs at Low integrity. By default, Windows [blocks writes to processes at higher integrity](https://learn.microsoft.com/en-us/windows/win32/secauthz/mandatory-integrity-control), such as [File Explorer and apps you start normally](https://learn.microsoft.com/en-us/windows/security/identity-protection/user-account-control/how-user-account-control-works). For example, a compromised Rustik process cannot directly change an unsaved draft in a Medium integrity Notepad process. The integrity level belongs to the running process and can vary with how you launch it.

![Reading a draft requires PROCESS_VM_READ. Writing with WriteProcessMemory requires PROCESS_VM_WRITE and PROCESS_VM_OPERATION.](windows-process-boundary.drawio.png)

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

![The app reads Dusk from its private copy. The original registry value stays Harbor.](windows-registry-copy.drawio.png)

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

**Server trust.** For every TLS connection, the desktop and MSIX clients use the [Windows certificate verifier](https://docs.rs/rustls-platform-verifier/latest/rustls_platform_verifier/) to check the certificate chain and the requested server name. Rustik has no fallback to embedded roots on Windows. Remove any `CaFile` value from the active registry or JSON profile before starting Rustik. Windows profiles that specify a CA file fail validation.

**Client identity.** The Personal store holds certificates you can use to sign in.

A certificate can appear in Rustik even if you can't find it in the desktop certificate manager. Check `/cert show 1` with the number from your certificate list. It shows what the provider reports about key protection and export.

Rustik uses the current user's Personal certificate store (`CurrentUser\My`) and rejects PEM client key paths. A [Windows key provider](credentials.md#windows-providers) can sign with a non-exportable key without releasing the key itself. Decline any unexpected consent prompt.

Use `/cert assignments` to review which TLS hosts and ports get each identity. Rustik enforces those assignments during login. Windows may allow a compromised client to request signatures from other eligible certificates, including smart cards.

## Chat sessions and private input

[Session state](../architecture.md#state-lifetime) and [input privacy](input.md#local-input) follow the same rules on every platform. Switching sessions changes the visible conversation. `/set` still edits the startup profile. See [endpoint selection](credentials.md#endpoint-selection) before sharing an identity.

The [Windows input decoder](../../src/windows_input/vt.rs) times out incomplete navigation sequences so the next character can reach the draft. Certificate setup and export work can continue in the background. Finish pending setup in every session before quitting.

## Process protections

Before reading your profile, Rustik [asks Windows to restrict the running process](../../src/windows_security.rs). If a request fails, Rustik continues startup and tries the other protections.

### DLL loading

Opening a terminal in Downloads doesn't put that folder on Rustik's [library search path](https://learn.microsoft.com/en-us/windows/win32/dlls/dynamic-link-library-security). Putting `rustik.exe` itself there does. Keep the desktop executable in a trusted folder.

![Windows prefers the System32 copy of a library and blocks remote and low-integrity copies.](windows-library-loading.drawio.png)

Windows loads some libraries before Rustik starts. The desktop release embeds [search flags](https://learn.microsoft.com/en-us/cpp/build/reference/dependentloadflag?view=msvc-170) that exclude folders found only through the working directory or `PATH`. MSIX uses the [package dependency list](https://learn.microsoft.com/en-us/windows/win32/dlls/dynamic-link-library-search-order#search-order-for-packaged-apps) to find the Visual C++ runtime.

Once Rustik starts, it asks Windows to prefer `System32`, allow explicitly registered folders, and block libraries from remote shares or files marked Low integrity.

Rustik also asks Windows to [disable legacy DLL extension points](https://learn.microsoft.com/en-us/windows/win32/api/winnt/ns-winnt-process_mitigation_extension_point_disable_policy). This reduces opportunities for unrelated programs to inject DLLs through legacy hooks.

### Executable memory

Data Execution Prevention (DEP) blocks instruction fetches from a non-executable page. What if code asks Windows to change the page permissions first?

[Arbitrary Code Guard](https://learn.microsoft.com/en-us/defender-endpoint/exploit-protection-reference#arbitrary-code-guard) stops a process from turning a page of chat text into executable code. Rustik asks Windows to prevent individual threads from opting out and other processes from weakening the rule. Code already running can still read and send messages.

![Windows rejects a request to make the memory containing Hello! executable.](windows-code-guard.drawio.png)

### Invalid handles

Windows gives Rustik a handle when it opens a file. If a bug makes Rustik close the same handle twice, [strict handle checks](https://learn.microsoft.com/en-us/defender-endpoint/exploit-protection-reference#validate-handle-usage) raise an exception. An unhandled exception ends the process. Once enabled, these checks last until Rustik exits.

![The first close releases the handle for servers.json. The second close raises an exception.](windows-handle-lifetime.drawio.png)

### Protections built into the executable

The [release builds](builds.md#windows) use address randomization, non-executable data pages, stack checks, and Control Flow Guard. On supported hardware, x64 can check return addresses against a second copy. ARM64 signs return addresses, including in functions that call no others.

The compiler adds checks for some unsafe Rust operations. Native C code gets stricter stack checks on x64. On ARM64, the compiler clears eligible local variables before use. Linker warnings stop the build. The [binary tests](builds.md#what-the-release-build-adds) also look for personal folder names left over from the build.

[Security model](README.md) · [Windows installation](../../packaging/windows/README.md) · [Troubleshooting](../troubleshooting.md)
