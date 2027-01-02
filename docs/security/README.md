# Security architecture

Rustik's security design aims to protect your messages and credentials in transit, keep each identity tied to the servers you choose, and limit what a compromised IRC client can do on your computer. It combines checks in the application with operating system restrictions and processor protections.

TLS protects the connection to the IRC server. The server can still read and retain messages. A sandbox limits access to local resources, but a compromised client can still misuse the messages and network connections it needs to operate.

[Documentation](../README.md) · [Client architecture](../architecture.md) · [Security troubleshooting](../troubleshooting.md)

## Connections, identities, and messages

| Guide | Design questions |
| --- | --- |
| [Transport and IRC registration](transport.md) | How does Rustik verify the server using system trust? Why can TLS succeed while SASL fails? |
| [Credential scope and key custody](credentials.md) | Which host and port can use a credential? Where do private keys live, and which providers can sign or export them? |
| [YubiKey authorization](yubikey.md) | What does the authenticator unlock? When can Rustik request or reuse authorization? |
| [IRC input and terminal privacy](input.md) | How does Rustik handle malformed messages, bound resource use, and keep sensitive input out of history? |
| [Temporary ident access](ident.md) | Who can request an alias, when is the listener open, and what does a router mapping expose? |

## Where checks run

The application checks incoming data. Compiler and processor protections can stop some invalid operations if a bug corrupts memory. The operating system controls which resources the process can access.

| Guide | Scope |
| --- | --- |
| [Binary hardening](builds.md) | Compiler, linker, and CPU protections for x86-64 and ARM64, their coverage limits, and how to inspect a release binary. |
| [Windows MSIX](windows.md) | AppContainer isolation, package permissions, profile and certificate access, and the in-process ident listener. |
| [Windows desktop](../../packaging/windows/README.md#process-hardening) | Process protections in the desktop build, which retains the user's normal file access. |
| [Linux](linux.md) | Landlock file and port rules, seccomp filters, Ubuntu AppArmor profiles, and the separate ident worker. |

## Verify the protections

- **Running client** — Press **F2** to inspect the connection and account. Check [certificate assignments](../authentication.md#assign-certificates-to-networks) to see which endpoints can use each identity.
- **Installed sandbox** — Check the [Windows package and token](windows.md#running-the-isolated-build) or the [Linux confinement tests](linux.md#how-the-package-is-tested).
- **Release or code change** — Review the [release checks](builds.md#release-checks), [test procedures](../../tests/README.md), and [protocol coverage and gaps](../../CONFORMANCE.md).
