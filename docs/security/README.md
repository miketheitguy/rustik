# Security model

A sandbox limits what Rustik can do on your computer if a bug gives someone control of the client. For the connection and login result, press **F2**.

[Documentation](../README.md) · [Configuration](../configuration.md) · [Troubleshooting](../troubleshooting.md)

## Where checks run

Consider a server that sends a malformed message. The parser can reject the input. If a bug instead corrupts a function pointer, a control-flow check may stop the call. Even if code runs, opening a file requires a separate operating system decision.

![Three independent failures can stop a bad frame, an invalid call or an unauthorized file open.](guards.drawio.png)

These checks run at different times. A parser test cannot tell you which files Windows grants the installed app. An executable header cannot tell you whether the Linux kernel accepted a sandbox rule.

| Developer question | Windows MSIX | Linux Strict |
| --- | --- | --- |
| When do restrictions start? | Windows issues the package token at launch. [Startup code](../../src/windows_security.rs) requests extra process policies. | Enforced AppArmor profiles apply at execution. [Rustik](../../src/linux.rs) installs Landlock and seccomp after preparing resources. |
| Who authorizes a new file open? | The account and AppContainer need applicable rights. Integrity policy can further restrict writes. | Normal file permissions, any active AppArmor policy and Landlock must allow the operation. |
| Who can listen for ident? | The packaged process uses its declared networking capabilities. | The separately confined `rustik-ident` worker listens. The client cannot listen. |
| How do I verify a change? | [Check the installed alias and token](windows.md#running-the-isolated-build). | [Check the kernel policy and package](linux.md#how-the-package-is-tested). |

Read the three-column diagrams from left to right. Blue identifies an operation, purple identifies a check or component, and the last box states the result. Green means allowed, red means blocked, amber means conditional and gray marks ordinary state.

## Choose a sandbox

Use the guide for the build you run. Each diagram opens in draw.io if you download the original `.drawio.png` file.

| Build | What protects your computer | What you can change |
| --- | --- | --- |
| [Windows MSIX](windows.md) | Windows [restricts access to files, other apps, and system settings](windows.md#what-windows-keeps-separate). The client and ident share one process. | The package fixes [three permissions](windows.md#why-the-package-asks-for-three-permissions). You decide whether to use ident or certificate login. |
| [Windows desktop](../../packaging/windows/README.md#process-hardening) | Rustik requests restrictions on loading and running code. The client retains your normal file access. | Install the MSIX build for app isolation. |
| [Linux](linux.md) | [Landlock](linux.md#what-landlock-protects) limits files and ports. [Seccomp](linux.md#what-seccomp-blocks) filters system calls. Only the optional [ident helper](linux.md#why-ident-runs-separately) can listen for TCP connections. | Keep Strict mode and [add only the ports you need](../configuration.md#linux-sandbox-settings). |

## Check a running client

Use these local checks to find out which settings took effect.

1. Run `/config` to find the profile Rustik loaded.
2. Press **F2** to check the server, TLS version, key exchange, SASL result, and account.
3. If you use certificates, run `/cert assignments` to check which servers can use them. For certificate details, use `/cert show 1` with your certificate's number.

## What the sandbox can't protect

Rustik needs to read your messages and send data over the network. A compromised client can misuse that access. Protect the profile, installed programs, and key providers you choose. The operating system, terminal, and privileged local software can also see sensitive data.

| Risk | What Rustik does | What remains exposed |
| --- | --- | --- |
| Someone intercepts traffic | [TLS verifies the server and encrypts the connection](transport.md). | IRC has no end-to-end encryption. Servers and recipients can retain messages. Plaintext IRC also exposes traffic in transit. |
| A different network asks for credentials | [Rustik ties credentials to a TLS host and port](credentials.md). | Reusing a certificate lets networks link your accounts. |
| Someone copies an encrypted signing key | [A YubiKey must authorize access](yubikey.md). | The client can use the key while it's unlocked. |
| A server sends hostile text | [Rustik limits and checks input](input.md). | Valid text can still mislead you. |
| Someone connects to ident | [Rustik checks the peer and the active connection](ident.md). | Ident sends your alias in cleartext. Leave it off unless required. |
| A bug corrupts memory | [Release builds add checks](builds.md). | Some checks depend on hardware or don't cover every library. |

If you suspect a credential leak, use a separate working login to revoke the certificate fingerprint or change the password on the network. Removing a local assignment only changes future Rustik connections. See [authentication](../authentication.md) and [YubiKey recovery](../yubikey.md#back-up-the-same-certificate).
