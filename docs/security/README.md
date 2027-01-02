# Security architecture

Rustik is a terminal client for Internet Relay Chat (IRC). Its security design starts with a practical problem. Anyone in a public channel can send data to your computer, but joining that channel should give them no access to your other files.

**The IRC server can read the conversation.** Transport Layer Security (TLS) protects messages on the way to that server. The operator can log them, and recipients can copy them. If your organization requires a conversation to stay private from the server operator, this connection cannot meet that requirement.

[Documentation](../README.md) · [Deployment review](deployment.md) · [Troubleshooting](../troubleshooting.md)

## Start with a decision

- **Can we use Rustik for this team?** Review [data exposure, deployment choices and evidence](deployment.md).
- **What happens when someone posts a malicious message?** Follow [one message through the client](message.md), then see [Windows incident examples](windows-cases.md).
- **Why can I connect but still appear as a guest?** Check [server trust and account sign-in](transport.md).

## Where checks run

A **process** is a running copy of a program. A **sandbox** limits what that process can do, even if a programming error gives someone control over it. The operating system enforces those limits independently of Rustik's message handling.

| Protection | Design goal | Remaining exposure |
| --- | --- | --- |
| [Server verification](transport.md) | Check the server name and certificate using the operating system's trust settings. | A trusted server can send bad data. Explicit plaintext connections lack these checks. |
| [Account selection](credentials.md) | Keep saved credentials tied to an approved server name and port. | Reusing a public certificate can link identities across networks. |
| [Message handling](input.md) | Discard malformed lines and keep terminal commands out of displayed text. | A convincing impersonation can use ordinary text. |
| [Binary hardening](builds.md) | Detect some attempts to redirect program execution after memory corruption. | Coverage varies by code, processor and operating system. |
| [Windows](windows.md) and [Linux](linux.md) isolation | Restrict access to unrelated files and system operations. | The running client still needs chat text and network access. |

## Connections, identities, and messages

Start with [how a connection becomes a signed-in session](transport.md). Then choose the question that matters for your deployment.

- [Who can use or copy a private key?](credentials.md#signing-boundaries) Compare Windows providers, Linux key files and tokens.
- [What does a YubiKey unlock?](yubikey.md) Trace when Rustik needs user approval and how long it can reuse that approval.
- [Which text stays in history?](input.md#local-input) Check what happens to chat, pasted text and passwords.
- [Why would a chat client accept an incoming connection?](ident.md) Review the optional ident service and router exposure.

## Verify the protections

- **Running client** — Press **F2** to inspect the connection and account. Check [certificate assignments](../authentication.md#assign-certificates-to-networks) to see which endpoints can use each identity.
- **Installed sandbox** — Check the [Windows package and token](windows.md#running-the-isolated-build) or the [Linux confinement tests](linux.md#how-the-package-is-tested).
- **Release or code change** — Review the [release checks](builds.md#release-checks), [test procedures](../../tests/README.md), and [protocol coverage and gaps](../../CONFORMANCE.md).
