# Security architecture

[Documentation](../README.md) / Security

**Table of contents**

- [Start a review](#start-a-review)
- [Protection layers](#protection-layers)
- [Connection protocols](#connection-protocols)
- [Compare platform controls](#compare-platform-controls)
- [Verify the protections](#verify-the-protections)

Rustik limits what an IRC message can do on your computer. Anyone in a public channel can send you text. That access should never extend to your private files.

**The IRC server can read the conversation.** Transport Layer Security (TLS) protects messages on the way to that server. The operator can log them, and recipients can copy them. If your organization requires a conversation to stay private from the server operator, this connection cannot meet that requirement.

## Start a review

- **Can we use Rustik for this team?** Review [data exposure, deployment choices and evidence](deployment.md).
- **What happens when someone posts a malicious message?** Follow [one message through the client](message.md), then see [Windows incident examples](windows-cases.md).
- **Why can I connect but still appear as a guest?** Check [server trust and account sign-in](transport.md).

## Protection layers

A **process** is a running copy of a program. A **sandbox** limits what that process can do, even if a programming error gives someone control over it. The operating system enforces those limits independently of Rustik's message handling.

For example, Rustik can discard a malformed line. If a bug instead sends the processor to an unexpected address, Windows Control Flow Guard (CFG) can reject an invalid destination. If code still runs and tries to open a file, the operating system checks the process permissions.

![Three separate checks cover a malformed message, an invalid function call and a private file request.](media/guards.drawio.png)

| Protection | Design goal | Remaining exposure |
| --- | --- | --- |
| [Server verification](transport.md) | Check the server name and certificate using the operating system's trust settings. | A trusted server can send bad data. Explicit plaintext connections lack these checks. |
| [Account selection](credentials.md) | Keep saved credentials tied to an approved server name and port. | Reusing a public certificate can link identities across networks. |
| [Message handling](input.md) | Discard malformed lines and keep terminal commands out of displayed text. | A convincing impersonation can use ordinary text. |
| [Binary hardening](builds.md) | Detect some attempts to redirect program execution after memory corruption. | Coverage varies by code, processor and operating system. |
| [Windows](windows.md) and [Linux](linux.md) isolation | Restrict access to unrelated files and system operations. | The running client still needs chat text and network access. |

## Connection protocols

1. [Transport and registration](transport.md) explains how Rustik verifies the server and what happens when account sign-in fails.
2. [Credential selection](credentials.md) explains which server can use an identity. [YubiKey authorization](yubikey.md) covers the encrypted file, user consent and key lifetime.
3. [Ident](ident.md) explains why some networks ask for a separate connection back to the client.
4. [Message handling and privacy](input.md) covers malformed input, limits and history.

## Compare platform controls

| Question | Windows | Linux |
| --- | --- | --- |
| Which files and ports can the client access? | [Desktop and MSIX permissions](windows.md) | [Landlock and the ident helper](linux.md) |
| Can a bug make chat text executable? | [Process protections](windows-process.md) | [System calls and memory](linux-process.md) |
| How does the installed package change access? | [Illustrated incident examples](windows-cases.md) | [Ubuntu AppArmor profiles](apparmor.md) |
| What does the release build add? | [Windows compiler and linker checks](builds.md#windows-safeguards) | [Linux compiler and linker checks](builds.md#linux-safeguards) |

## Verify the protections

- **Running client** — Press **F2** to inspect the connection and account. Check [certificate assignments](../accounts/authentication.md#assign-certificates-to-networks) to see which endpoints can use each identity.
- **Installed sandbox** — Check the [Windows package and token](windows.md#verify-the-isolated-build) or the [Linux confinement tests](linux.md#package-tests).
- **Release or code change** — Review the [release checks](builds.md#verify-release-protections), [test procedures](../../tests/README.md), and [protocol coverage and gaps](../../CONFORMANCE.md).
