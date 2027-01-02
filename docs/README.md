# Rustik documentation

[Project home](../README.md) · [First connection](getting-started.md) · [Troubleshooting](troubleshooting.md)

## Understand Rustik's security design

Start with the [security overview](security/README.md). For a deployment review, use the [risk and evidence guide](security/deployment.md). To see how the controls work together, [follow a message from a server to your screen](security/message.md).

## Follow a change through the code

Start with the behavior you want to change. The examples assume you know how sockets and event loops work. You can follow them without prior IRC experience.

| Developer question | Read first | Verify next |
| --- | --- | --- |
| Why did a network connect at startup? | [Profile, directory and sessions](architecture.md#startup) | [Autoconnect settings](servers.md#autoconnect) |
| Where does an IRC message go? | [Trace an incoming and outgoing line](architecture.md#where-a-line-goes) | [Parser limits and recovery](security/input.md#incoming-bytes) |
| Why did TLS succeed but login fail? | [Transport and registration](security/transport.md) | [Credential selection](security/credentials.md#endpoint-selection) |
| Which process can open this file or port? | [Platform boundaries](security/README.md#where-checks-run) | [Windows](security/windows.md) or [Linux](security/linux.md) |
| How do I check a hardening flag? | [Compiler and linker checks](security/builds.md) | [Build and test](development.md) |

## Use Rustik

| I want to… | Guide |
| --- | --- |
| Choose a build and join a channel | [Get started](getting-started.md) |
| Switch conversations, recall a draft, copy text, or look up a command | [Keyboard and command reference](commands.md) |
| Connect by name or URL and manage the server list | [Servers and sessions](servers.md) |
| Find the active profile or edit registry and JSON settings | [Configuration reference](configuration.md) |
| Customize the interface | [Themes](themes.md) |
| Answer ident requests during registration | [Temporary ident service](identd.md) |

## Check your security settings

Press **F2** to check the connection and account.

| I want to… | Guide |
| --- | --- |
| Compare the desktop and sandboxed builds | [Security model](security/README.md) |
| Check which files, networks, and Windows resources Rustik can use | [Windows MSIX permissions and limits](security/windows.md) |
| See which files, ports, and system calls each Linux process can use | [Linux Landlock and seccomp diagrams](security/linux.md) |
| Check Ubuntu package confinement and custom path permissions | [AppArmor on Ubuntu](security/apparmor.md) |
| Add an IRC port or change the sandbox mode | [Linux sandbox settings](configuration.md#linux-sandbox-settings) |

## Manage identities

| Task | Guide |
| --- | --- |
| Choose an authentication method | [SASL, server passwords, and NickServ](authentication.md) |
| Create a certificate or select a token | [Windows and Linux providers](certificates.md) |
| Protect several identities with one USB key | [YubiKey enrollment, migration, and backup](yubikey.md) |
| Use different identities on different networks | [Certificate assignments](authentication.md#assign-certificates-to-networks) |

## Work on Rustik

- [Architecture](architecture.md) follows a connection from process startup to the terminal.
- [Development](development.md) covers source builds, release checks, and test selection.
- [Windows packaging](../packaging/windows/README.md) and [Linux packaging](../packaging/linux/README.md) cover platform prerequisites and deployment.
- [Compatibility](../COMPATIBILITY.md), [conformance](../CONFORMANCE.md), and [test procedures](../tests/README.md) distinguish implementation from test evidence.
- [Happy Eyeballs v3](happy-eyeballs.md) describes address racing, TLS fallback and remaining limitations.
