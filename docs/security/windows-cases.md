# Windows security case studies

[Documentation](../README.md) / [Security](README.md)

**Table of contents**

- [Watch the MSIX animations](#watch-the-msix-animations)
- [Incident index](#incident-index)
  - [AppContainer isolation](#appcontainer-isolation)
  - [Networks and keys](#networks-and-keys)
  - [Process protections](#process-protections)
  - [Compiler and linker safeguards](#compiler-and-linker-safeguards)
  - [Memory and processor safeguards](#memory-and-processor-safeguards)
  - [File access after compromise](#file-access-after-compromise)

## Watch the MSIX animations

[Full animation · 3 min 25 s](media/msix-isolation.gif) · [Nested isolation diagram](media/msix-write-isolation.png)

| Question | Short animation | Implementation |
| --- | --- | --- |
| What can the package read or change? | [File and process access · 43 s](media/windows-reads-and-writes.gif) | [Manifest](../../packaging/windows/AppxManifest.xml) |
| How does Windows protect a signing key? | [Key providers · 53 s](media/msix-key-providers.gif) | [Provider comparison](credentials.md#windows-providers) |
| What about keys and local services? | [Isolation through networking · 1 min 47 s](media/msix-appcontainer.gif) | [Capability decisions](windows.md#package-permissions) |
| Which operations can Windows block at runtime? | [Process policies · 25 s](media/windows-protections.gif) | [Policy requests](../../src/windows_security.rs) |
| Which checks come from the build? | [Compiler options · 61 s](media/msix-compiler-options.gif) | [Release evidence](builds.md#windows-safeguards) |

The animations play once. The chapter clips use the full walkthrough’s numbering. Each incident illustrates a technique. The result describes the specific example operation under the stated policy. None of the incidents involved Rustik.

## Incident index

Use the slide numbers to match each example to the full animation.

### AppContainer isolation

| Slide | Public example | What happens in Rustik |
| --- | --- | --- |
| 2 | [WannaCry](https://www.microsoft.com/en-us/wdsi/threats/malware-encyclopedia-description?Name=Ransom%3AWin32%2FWannaCrypt) · The ransomware encrypted spreadsheets and other files. | Rustik runs in user mode and cannot write directly to kernel memory. Windows protects system files and [restricts writes to higher integrity processes](windows.md#processes-services-and-devices). The boxes group resources by protection. |
| 3 | [AppContainer SID overlap](media/msix-sid-overlap.png) · The same spreadsheet. | The [user and package permissions](windows.md#file-permission-checks) overlap on read access only. Rustik can read `budget.xlsx` but cannot encrypt it in place. |
| 4 | [RedLine Stealer](https://attack.mitre.org/software/S1240/) · The malware stole browser cookies used to stay signed in. | Your account can read the example cookie file. Rustik has [no applicable app grant](windows.md#file-permission-checks), so the direct read fails. It can still open its own network list. |
| 5 | [QakBot](https://www.cisecurity.org/insights/blog/surge-of-qakbot-activity-using-malspam-malicious-xlsb-files) · The trojan used [process injection](https://attack.mitre.org/techniques/T1055/) to run code in Windows Explorer. | Rustik lacks the [process rights](windows.md#low-integrity-read-access) to read an unsaved Notepad draft or write code into File Explorer. Both examples use Medium integrity processes. |
| 6 | [Putter Panda](https://attack.mitre.org/groups/G0024/) · A registry Run entry let malware restart at sign-in. | In this [virtualized registry](https://learn.microsoft.com/en-us/windows/msix/msix-containerization-overview) example, the package writes to a private copy. The user's actual `Run` key gains no startup command. |

### Networks and keys

| Slide | Example | What happens in Rustik |
| --- | --- | --- |
| 8 | [Stuxnet](https://www.welivesecurity.com/2016/06/07/infrastructure-attacks-next-generation/) · Attackers signed malicious drivers with stolen credentials. | The [Windows provider](windows.md#certificate-access) can sign a challenge while refusing a [private key export](https://www.virusbulletin.com/virusbulletin/2016/01/paper-can-we-trust-trustee-depth-look-digitally-signed-malware-industry/). The Stuxnet example shows the value of stolen keys. How the attackers obtained them remains uncertain. |
| 9 | [Microsoft Passport Key Storage Provider](credentials.md#windows-hello-key-storage) · Someone copies the disk. | For a TPM-backed Hello key, the thief lacks the original device. A PIN or enrolled biometric authorizes use on that device. |
| 10 | [Microsoft Platform Crypto Provider](https://learn.microsoft.com/en-us/windows/security/hardware-security/tpm/how-windows-uses-the-tpm#platform-crypto-provider) · An app requests a signature. | The TPM signs locally. Rustik requests no additional Hello gesture for this key. |
| 11 | [Microsoft Software Key Storage Provider](https://learn.microsoft.com/en-us/windows/win32/seccertenroll/cng-key-storage-providers) · An app requests a private key export. | The default policy denies export. Adding `exportable` at creation permits an encrypted backup. |
| 12 | [Software provider with required VBS](credentials.md#vbs-and-trust-levels) · A kernel driver tries to read key memory. | The hypervisor blocks direct access from VTL0 to protected VTL1 pages. An authorized signing request returns a signature. |
| 13 | [Microsoft Smart Card Key Storage Provider](https://learn.microsoft.com/en-us/windows/security/identity-protection/smart-cards/smart-card-architecture) · Someone removes the physical card. | The public certificate cannot sign on its own. When the card is present, PIN caching can spare a repeat prompt. |
| 14 | [Logitech Options](https://digital.nhs.uk/cyber-alerts/2018/cc-2849) · A website could send commands to a local keyboard service. | [Loopback isolation](windows.md#package-permissions) blocks the direct connection to `127.0.0.1` by default. |

### Process protections

These examples assume Windows enabled the requested [process mitigations](https://learn.microsoft.com/en-us/defender-endpoint/exploit-protection-reference).

| Slide | Public example | What happens in Rustik |
| --- | --- | --- |
| 16 | [CVE-2011-1980](https://learn.microsoft.com/en-us/security-updates/securitybulletins/2011/ms11-073) · Office could load a [planted DLL](https://learn.microsoft.com/en-us/windows/win32/dlls/dynamic-link-library-security) from a network share. | [Image load restrictions](windows-process.md#dll-search-rules) reject a DLL from a network share and a local DLL marked Low integrity. |
| 17 | [WebHancer](https://www.microsoft.com/en-us/wdsi/threats/malware-encyclopedia-description?Name=Spyware%3AWin32%2FWebHancer) · This spyware used a Winsock provider to monitor browsing. | With [legacy extension points disabled](https://learn.microsoft.com/en-us/windows/win32/api/processthreadsapi/nf-processthreadsapi-updateprocthreadattribute), Windows blocks DLL injection through global hooks and legacy Winsock layered service providers (LSPs). |
| 18 | [CVE-2010-3962](https://www.microsoft.com/en-us/msrc/blog/2010/11/dep-emet-protect-against-attacks-on-the-latest-internet-explorer-vulnerability/) · Microsoft reported that IE8’s default DEP setting would have blocked the observed heap spray attacks. | [Data Execution Prevention](windows-process.md#executable-memory) blocks execution from a non-executable buffer. Arbitrary Code Guard blocks the attempt to make it executable. |

### Compiler and linker safeguards

The [MSIX release script](../../packaging/windows/release.ps1) uses the [Windows target flags](../../.cargo/config.toml) and [nightly settings](../../.cargo/windows-nightly.toml). See [Windows build checks](builds.md#windows-safeguards) for the full list.

| Slide | Public example | What happens in Rustik |
| --- | --- | --- |
| 20 | [CVE-2013-7353](https://www.cve.org/CVERecord?id=CVE-2013-7353) · A crafted PNG caused an integer overflow in libpng. | With [release overflow checks](../../Cargo.toml), adding one to an 8-bit unsigned length of 255 aborts the process before the length wraps to zero. |
| 21 | [SQL Slammer](https://www.kb.cert.org/vuls/id/484891) · One network packet overflowed a SQL Server stack buffer. | An overwrite changes a marker called a canary on the stack. `-Z stack-protector=all` adds a check before return. The x64 native C build uses `/GS` and [`/sdl`](https://learn.microsoft.com/en-us/cpp/build/reference/sdl-enable-additional-security-checks). |
| 22 | [CVE-2012-4969](https://www.microsoft.com/en-us/msrc/blog/2012/09/more-information-on-security-advisory-2757760s-fix-it/) · A use-after-free bug in Internet Explorer let an attacker control a function pointer. | [Control Flow Guard](https://learn.microsoft.com/en-us/cpp/build/reference/guard-enable-guard-checks) blocks a call to an invalid target. On ARM64, [branch target identification](https://doc.rust-lang.org/unstable-book/compiler-flags/branch-protection.html) rejects an incompatible landing site when enforced. |
| 23 | [CVE-2013-3893](https://www.microsoft.com/en-us/msrc/blog/2013/09/cve-2013-3893-fix-it-workaround-available) · An Internet Explorer attack relied on fixed DLL addresses. | `/DYNAMICBASE` and [`/HIGHENTROPYVA`](https://learn.microsoft.com/en-us/cpp/build/reference/highentropyva) let Windows vary where it loads code. The attacker’s guessed address misses when the code moves. |
| 24 | [CVE-2014-1761](https://www.microsoft.com/en-us/msrc/blog/2014/03/security-advisory-2953095-recommendation-to-stay-protected-and-for-detections) · A malicious Word document used return-oriented programming to allocate executable memory. | With hardware enforcement, [x64 shadow stacks](https://learn.microsoft.com/en-us/cpp/build/reference/cetcompat) detect a changed return address. ARM64 [return address signing](https://doc.rust-lang.org/unstable-book/compiler-flags/branch-protection.html) detects a forged signature. |

### Memory and processor safeguards

| Slide | Public example | What happens in Rustik |
| --- | --- | --- |
| 25 | [Win32k leak](https://project-zero.issues.chromium.org/issues/42450198) · Project Zero found old stack data leaking from Windows 7. | In ARM64 AWS-LC code, `/clang:-ftrivial-auto-var-init=zero` clears the example local buffer before use. |
| 26 | [Spectre v1](https://learn.microsoft.com/en-us/cpp/build/reference/qspectre) · A processor could speculatively read beyond a buffer before the bounds check finished (CVE-2017-5753). | In x64 AWS-LC C code, [`/Qspectre`](https://learn.microsoft.com/en-us/cpp/build/reference/qspectre) adds barriers at selected bounds checks. Here `LFENCE` delays the read until the processor rejects index 12 for an eight-byte buffer. |
| 27 | [CVE-2020-13844](https://documentation-service.arm.com/static/6233364a8804d00769e9dbc1) · Arm CPUs could briefly run code after a return instruction. | In ARM64 AWS-LC C code, `/clang:-mharden-sls=retbr` adds barriers after returns and indirect branches. Here `DSB SY` and `ISB` stop the processor from speculatively executing the code that follows the return. |

### File access after compromise

On slide 29, suppose the parser fails and the attacker can run code in Rustik. Revisit slide 4’s [RedLine cookie theft example](https://attack.mitre.org/software/S1240/). The compromised process still presents the package token. If the browser file has no applicable app grant, the read fails. A chat message already in Rustik’s memory needs no such open.
