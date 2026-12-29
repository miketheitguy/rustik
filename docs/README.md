# Rustik documentation

[Project home](../README.md) · [First connection](getting-started.md) · [Troubleshooting](troubleshooting.md)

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

Type `/security` to see the Windows build and process protections or the Linux sandbox settings. Press **F2** to check the connection and account.

| I want to… | Guide |
| --- | --- |
| Compare the desktop and sandboxed builds | [Security model](security/README.md) |
| Check which files, networks, and Windows resources Rustik can use | [Windows MSIX permissions and limits](security/windows.md) |
| See which files and ports each Linux process can use | [Linux Landlock diagram](security/linux.md) |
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
- [Happy Eyeballs v3](happy-eyeballs.md) is a design proposal. The shipping dialer still tries addresses sequentially.
