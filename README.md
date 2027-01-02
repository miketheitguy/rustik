# Rustik

Rustik is a UTF-8 IRC client for Windows and Linux. Its Ratatui interface supports 24-bit color, up to 16 server connections, and separate conversations with their own drafts, input history, and scrollback.

**[Get started](docs/getting-started.md)** · [Commands](docs/commands.md) · [Configuration](docs/configuration.md) · [Security](docs/security/README.md) · [All documentation](docs/README.md)

**Developing Rustik?** [Trace a message through the client](docs/architecture.md#where-a-line-goes), [compare platform boundaries](docs/security/README.md#where-checks-run), or [choose a regression test](docs/development.md#choose-a-test-by-behavior).

## First connection

1. [Install or build Rustik](docs/getting-started.md#choose-a-build) for x64 or ARM64.
2. Start `rustik` in Windows Terminal or `./rustik` in a UTF-8 Linux terminal. On first launch, press **Enter** at each prompt to save Libera.Chat as your default TLS server, or choose your own nicknames and network.
3. Rustik starts offline. Enter `/connect` to connect now or press **F4** to [choose networks for startup](docs/servers.md#autoconnect).
4. Press **F2** to check the connection. Press **Esc**, then enter `/join #rust` to join a channel.

Use **Tab** to switch conversations, **↑** to recall input, and `/help` to see commands. Rustik takes no command-line arguments.

> [!IMPORTANT]
> If you use a YubiKey with Rustik 0.1.21 or earlier, [plan the switch to format v2](docs/yubikey.md#replace-a-version-1-identity) before upgrading. Rustik preserves the old files but cannot unlock them.

## Find a guide

| Task | Start here |
| --- | --- |
| Join another network or recover a connection | [Servers and sessions](docs/servers.md) |
| Sign in with SASL PLAIN or EXTERNAL | [Authentication](docs/authentication.md) |
| Use Windows Hello, a TPM, PKCS#11, or a YubiKey | [Certificate providers](docs/certificates.md) |
| Change colors or add a palette | [Themes](docs/themes.md) |
| Respond to ident checks | [Temporary ident service](docs/identd.md) |
| Diagnose setup, sign-in, or terminal issues | [Troubleshooting](docs/troubleshooting.md) |
| Check what Rustik can access on your computer | [Windows MSIX](docs/security/windows.md) · [Linux Landlock and seccomp](docs/security/linux.md) |
| Build, test, or change the client | [Development](docs/development.md) · [Architecture](docs/architecture.md) |

## Protocol coverage

Rustik follows [Modern IRC](https://modern.ircdocs.horse/) where it differs from the historical IRC RFCs. It requires valid UTF-8 even before registration. See [compatibility](COMPATIBILITY.md) for supported behavior and [conformance evidence](CONFORMANCE.md) for test scope and gaps.
