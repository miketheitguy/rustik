# rustik

A Windows-first IRC client written in Rust. Runs in Windows Terminal and UTF-8 xterm-compatible Linux terminals with 24-bit color. One connection per process, with separate channels and private conversations.

## Start chatting

Build with stable Rust and `cargo build --release --locked`. Windows builds use the MSVC toolchain and Visual Studio C++ Build Tools. Linux builds require a C compiler and standard build tools. Have CMake available for native dependencies.

Configure one profile, then launch `target\release\rustik.exe` on Windows or `target/release/rustik` on Linux. Rustik takes no command-line arguments.

- **Windows** reads `HKCU\Software\rustik`. Edit a copy of [config.example.reg](config.example.reg) before importing it, or create the values in Registry Editor. If the key is absent, rustik reads `%APPDATA%\rustik\config.json`.
- **Linux** reads `$XDG_CONFIG_HOME/rustik/config.json` or `~/.config/rustik/config.json` by default.
- **Both** accept an explicit absolute JSON path through the `RUSTIK_CONFIG` environment variable. This takes precedence over all other locations. Rustik reads one profile and stops if it is invalid.

For JSON, copy [config.example.json](config.example.json) to the desired location and replace the example server and nickname. Use UTF-8. The minimal profile is `{"Server":"irc.example.org","Nick":"YourNick"}`.

## Settings

The table gives the JSON property names and corresponding registry value types. Use JSON strings for REG_SZ, a string array for REG_MULTI_SZ, a number for Port and a boolean for UseServerPassword. Registry paths must be absolute. Relative paths in JSON resolve from the file's directory.

| Name | Registry type | Meaning |
| --- | --- | --- |
| Server, Nick | REG_SZ | Required server hostname or IP address and nickname |
| Port | REG_DWORD | TLS port, default 6697 |
| User, RealName | REG_SZ | Registration fields, both default to rustik |
| Join | REG_MULTI_SZ | Channels to join after welcome, one per line in Registry Editor |
| CaFile | REG_SZ | Optional PEM bundle replacing the WebPKI roots |
| UseServerPassword | REG_DWORD | Set to 1 to send PASS from `RUSTIK_SERVER_PASSWORD`. Default 0 |
| Sasl | REG_SZ | NONE (default), PLAIN or EXTERNAL |
| SaslAccount | REG_SZ | PLAIN account. Set the password in `RUSTIK_SASL_PASSWORD` |
| ClientCertThumbprint | REG_SZ | Windows EXTERNAL identity in the user's Personal store |
| ClientCert, ClientKey | REG_SZ | Alternative EXTERNAL identity using a PEM chain with leaf first and an unencrypted PEM key |
| SaslAuthzid | REG_SZ | Optional EXTERNAL authorization identity, empty by default |

Rustik requires verified TLS, prefers TLS 1.3 and accepts TLS 1.2 with ECDHE. The header shows the negotiated version and key exchange group. PLAIN and EXTERNAL stop login on failure. Omit fields for unused mechanisms. Keep passwords out of configuration files and private keys outside the repository.

## Windows client certificates

Run `target\release\rustik-cert.exe` as the user who will run rustik. Choose a provider and type `CREATE` to confirm. The helper uses the Windows PowerShell PKI module to create a one-year, self-signed client authentication certificate and a non-exportable signing key in `Cert:\CurrentUser\My`. It prints the Windows thumbprint and SHA-256 and SHA-512 fingerprints. It leaves your profile and trusted root stores unchanged.

| Choice | Windows provider | Key |
| --- | --- | --- |
| 1 | Microsoft Software Key Storage Provider | ECDSA P-256 |
| 2 | Microsoft Passport Key Storage Provider (Windows Hello) | RSA 2048 |
| 3 | Microsoft Platform Crypto Provider (TPM) | RSA 2048 |

Windows Hello requires a compatible enrollment and policy. The TPM provider requires a provisioned TPM. Windows may prompt for authorization. An unavailable provider ends creation. Existing certificates with an accessible CNG signing key also work through [rustls-cng](https://docs.rs/rustls-cng/0.8.0/rustls_cng/).

Register the public certificate fingerprint with your IRC network according to its instructions. To select it in the registry, set `Sasl` to `EXTERNAL` and `ClientCertThumbprint` to the printed thumbprint. The JSON equivalent is below. Replace the placeholder with the actual value.

```json
{
  "Server": "irc.example.org",
  "Nick": "YourNick",
  "Sasl": "EXTERNAL",
  "ClientCertThumbprint": "REPLACE_WITH_CERTIFICATE_THUMBPRINT"
}
```

The lookup accepts a full 40-digit Windows thumbprint (SHA-1), 64-digit SHA-256 fingerprint or 128-digit SHA-512 fingerprint, ignoring case, spaces, colons and hyphens. It requires exactly one match in the current user's Personal store. For SHA-512, rustik compares hashes of the public DER certificates before opening the matching key. The fingerprint format selects a local certificate independently of the network’s registration format. Signing uses Windows CNG directly. If the key is inaccessible or the certificate is missing, the connection fails. To rotate an identity, create a new one, register it with the network and update the thumbprint before retiring the old certificate.

## Terminal controls

| Input | Action |
| --- | --- |
| Tab / Shift+Tab | Switch conversations, keeping each draft |
| Page Up / Page Down | Move through the last 1,000 entries in this conversation |
| Left / Right, Home / End | Move the cursor |
| Ctrl+U / Ctrl+L | Clear the draft / redraw the screen |
| Ctrl+C or `/quit bye` | Send QUIT and restore the terminal |
| `/go 0`, `/go #lobby` | Select the server log or a named conversation |
| `/join #lobby`, `/part` | Join a channel or leave the current one |
| `/query Ada`, `/msg Ada hello` | Open a conversation or send a direct message |
| `/me waves`, `/rgb 59e4bf hello` | Send an action or an IRC hex-color message |
| `/find A*`, `/features` | Search current nicknames or inspect server features |
| `/help`, `/raw HELP` | Show local help or ask the server for help |

Type a message and press Enter. Start with `//` to send a literal slash. Standard commands such as `/whois Ada`, `/mode #lobby +o Ada` and `/topic #lobby Summer meetup` work directly. Use `/raw COMMAND arguments` for explicit IRC syntax. The server log shows general replies. Times are UTC.

## Encoding and compatibility

**UTF-8 is mandatory**, including before registration and on networks without `UTF8ONLY`. Rustik drops an invalid incoming line, displays a warning and resumes at the next line. A legacy server can work if it carries valid UTF-8. Long chat messages split at grapheme boundaries within IRC's byte limit. Use a font with glyphs for your languages.

See [protocol coverage](COMPATIBILITY.md) for supported behavior, remaining gaps and the source specifications. See [tests](tests/README.md) for verification instructions.
