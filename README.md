# Rustik

Rustik is a terminal client for Internet Relay Chat (IRC) on Windows and Linux. Connect to up to 16 servers, switch between conversations and keep a separate draft and history in each one. Rustik supports UTF-8 and 24-bit color on x86-64 and ARM64.

**[Install Rustik](docs/install.md)** · [Documentation](docs/README.md) · [Commands](docs/chat/commands.md) · [Troubleshooting](docs/troubleshooting.md)

> [!IMPORTANT]
> If you use a YubiKey with Rustik 0.1.21 or earlier, [plan the switch to format v2](docs/accounts/yubikey.md#replace-a-version-1-identity) before upgrading. Rustik preserves the old files but cannot unlock them.

## Try a guest session

Start Rustik without arguments in a UTF-8 terminal. On first launch, accept the suggested profile to use Libera.Chat. Rustik starts offline. Enter these commands one at a time, waiting for the server welcome before joining.

```text
/connect
/join #rust
```

Press **F2** to check the connection, **Esc** to return to chat and **Tab** to switch conversations. The [first channel walkthrough](docs/getting-started.md) explains what other users can see and how to leave.

## Explore Rustik

- [Chat](docs/chat/README.md), [accounts](docs/accounts/README.md) and [settings](docs/settings/README.md) cover everyday use.
- [Security architecture](docs/security/README.md) explains what Rustik protects. The [deployment review](docs/security/deployment.md) covers organizational risks and verification.
- [Development](docs/development/README.md) covers source builds, testing and releases.

## Protocol coverage

Rustik follows [Modern IRC](https://modern.ircdocs.horse/) where it differs from the historical IRC RFCs. It requires valid UTF-8 even before registration. See [compatibility](COMPATIBILITY.md) for supported behavior and [conformance evidence](CONFORMANCE.md) for test scope and gaps.
