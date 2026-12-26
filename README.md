# rustik

A Windows-first IRC client written in Rust with a Ratatui interface. Runs in Windows Terminal and UTF-8 xterm-compatible Linux terminals with 24-bit color. One connection per process, with separate channels and private conversations.

## Isolated Windows preview

The [Windows MSIX build](packaging/windows/README.md) uses Win32 app isolation and the `rustik.exe` console alias. It requires Windows 11 24H2 with app silo support and a trusted package signature. Configuration and the server directory live in the package's LocalState folder. The following setup instructions cover the ordinary unpackaged builds.

## Start chatting

Build with stable Rust and `cargo build --release --locked`. Windows builds use the MSVC toolchain and Visual Studio C++ Build Tools. Linux builds require a C compiler and standard build tools. Have CMake available for native dependencies.

Configure one profile, then launch `target\release\rustik.exe` on Windows or `target/release/rustik` on Linux. Rustik takes no command-line arguments.

- **Windows** reads `HKCU\Software\rustik`. Edit a copy of [config.example.reg](config.example.reg) before importing it, or create the values in Registry Editor. If the key is absent, rustik reads `%APPDATA%\rustik\config.json`.
- **Linux** reads `$XDG_CONFIG_HOME/rustik/config.json` or `~/.config/rustik/config.json` by default.
- **Both** accept an explicit absolute JSON path through the `RUSTIK_CONFIG` environment variable. This takes precedence over all other locations. Rustik reads one profile and stops if it is invalid.

For JSON, copy [config.example.json](config.example.json) to the desired location and replace the example server and nickname. Use UTF-8. For Libera.Chat, a minimal profile is `{"Server":"irc.libera.chat","Nick":"YourNick"}`. Choose your own nickname.

## Color themes

Type `/theme` to see the current theme and available names. Try `/theme Ember` for amber and sage, `/theme Dusk` for lavender and pink, `/theme Glacier` for bright cyan on near-black, or `/theme Paper` for dark text on ivory. Use `/theme Harbor` to return to navy and mint.

The change applies immediately to every buffer and lasts until you exit. To start with a particular theme, add `"Theme": "Ember"` to your JSON profile or set the Windows registry string `Theme` to `Ember`. IRC messages keep their explicit colors. When a sender specifies only a foreground with too little contrast, rustik adds a contrasting background to that text.

## Settings

The table gives the JSON property names and corresponding registry value types. Use JSON strings for REG_SZ, a string array for REG_MULTI_SZ, a number for Port and a boolean for UseServerPassword. Registry paths must be absolute. Relative paths in JSON resolve from the file's directory.

| Name | Registry type | Meaning |
| --- | --- | --- |
| Server, Nick | REG_SZ | Required server hostname or IP address and nickname |
| Theme | REG_SZ | Harbor (default), Dusk, Ember, Glacier or Paper. Names are case-insensitive. |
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

The configured profile requires verified TLS, prefers TLS 1.3 and accepts TLS 1.2 with ECDHE. The header shows the negotiated version and key exchange group. PLAIN and EXTERNAL stop login on failure. Omit fields for unused mechanisms. Keep passwords out of configuration files and private keys outside the repository.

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

## Servers and connections

Use `/disconnect` to leave the current server without exiting. The client also stays open after a network or registration error. Use `/connect` to return to the configured profile or `/reconnect` to retry the last destination. Reconnecting repeats registration, requests the configured and previously joined channels, and keeps drafts and history. Channels that require keys may need a manual JOIN. Switching to a different host, port or transport starts a fresh chat and clears the previous buffers, aliases and ignores.

| Command | Action |
| --- | --- |
| `/servers`, `/servers libera` | List networks or filter by network name or URL. Use Page Up to browse |
| `/servers show Libera` | Show every URL for Libera.Chat in preference order |
| `/servers add Office ircs://irc.example.org:7001` | Save a network or add another endpoint |
| `/servers remove Office` | Remove the network and all its endpoints |
| `/connect Libera`, `/connect Libera.Chat` | Select the preferred server by network name, ignoring case |
| `/connect ircs://irc.libera.chat:6697/%23rust` | Connect with TLS and request a channel after registration |
| `/connect irc.example.org 7001` | Connect to a host over TLS on a specific port |
| `/disconnect back later` | Send a QUIT reason and stay in the terminal |

The first directory lookup copies [servers.json](servers.json) to `~/.rustik/servers.json` on Linux or `%USERPROFILE%\.rustik\servers.json` on Windows. The file maps each network name to an array of URLs. Rustik rereads this UTF-8 file for each lookup. You can edit it directly. The bundled snapshot covers 40 ranked networks with available listings from [netsplit.de](https://netsplit.de/networks/). [The importer](tools/networks.py) includes additional TLS ports documented by network operators. It caches downloaded pages under `target/netsplit`. Run `python tools/networks.py` before building to regenerate the bundled copy. A rebuild leaves existing user lists intact.

**Connection security** — Network names select the first listed TLS server, preserving order within each transport. A TLS failure never triggers a plaintext retry. A network with only plaintext entries or an explicit `irc://` URL uses unencrypted IRC, labeled `PLAINTEXT`. Avoid sending secrets on those connections. Default ports are 6697 for `ircs://` and 6667 for `irc://`. URLs support bracketed IPv6 and one optional UTF-8 channel. Credentials in URLs are rejected. Only the configured TLS host and port receive the profile’s password, SASL settings, client certificate, private trust roots and autojoin list. Other destinations reuse the nickname.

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
| `/ignore Ada`, `/ignore *!*@*.example.org` | Hide matching messages, notices, tag messages and invitations |
| `/ignore`, `/unignore Ada` | List masks or remove a mask |
| `/clear`, `/clear -all` | Clear current or all conversation logs and unread counts |
| `/alias hi /msg $1 Hello $2`, `/hi Ada 🌍` | Define and run a shortcut |
| `/alias`, `/alias hi`, `/unalias hi` | List, inspect or remove aliases |
| `/op Ada Bob`, `/deop #lobby Ada` | Grant or remove channel operator status |
| `/voice Ada`, `/devoice Ada` | Grant or remove voice |
| `/ban`, `/ban Ada`, `/unban *!*@host` | Request the ban list, set a ban or remove a ban |
| `/except`, `/except Ada`, `/unexcept Ada` | Query, add or remove a ban exception |
| `/invex`, `/invex Ada`, `/uninvex Ada` | Query, add or remove an invite exception |
| `/masks [#room]` | Show locally observed masks, including live changes |
| `/join !!room`, `/creator !ABCDEroom` | Request creation of an RFC 2811 safe channel or look up its creator |
| `/silence +*!*@host` | Request server-side filtering where SILENCE is advertised |
| `/theme`, `/theme Dusk` | List themes or switch for the current session |
| `/help`, `/raw HELP` | Show local help or ask the server for help |

Aliases and ignores last for the current session across reconnects. Alias templates accept `$1` through `$9`, `$*` for all arguments and `$` for a dollar sign. Without placeholders the arguments are appended. Moderation shortcuts accept an optional leading channel and multiple targets. A bare nickname in a ban becomes `nick!*@*`. Use `/raw CONNECT` for the IRC operator command.

Type a message and press Enter. Start with `//` to send a literal slash. Standard commands such as `/whois Ada`, `/mode #lobby +o Ada` and `/topic #lobby Summer meetup` work directly. Use `/raw COMMAND arguments` for explicit IRC syntax. Queries such as `/whois Ada`, `/whowas Ada` and `/list` stream replies to the requesting conversation. WHOIS times out after 30 seconds. Use `/go 0` for unassociated replies and server extensions. Times are UTC.

## Encoding and compatibility

**UTF-8 is mandatory**, including before registration and on networks without `UTF8ONLY`. Rustik drops an invalid incoming line, displays a warning and resumes at the next line. A legacy server can work if it carries valid UTF-8. Long chat messages split at grapheme boundaries within IRC's byte limit. Use a font with glyphs for your languages.

## Resource and security limits

Release builds check integer overflow and abort on panic. The client bounds each JSON file and outbound batch to 1 MiB. Each of 256 buffers including the server retains up to 1,000 entries with a 256 KiB history budget. Large single entries can occupy a buffer alone. Excessive peer-controlled state can disconnect a session. Use `/close` to free unused buffers. Registration secrets and outbound buffers are zeroized on normal drop. Manually typed commands, process environment variables and OS buffers can still contain sensitive text.

See [protocol coverage](COMPATIBILITY.md) for supported behavior, remaining gaps and the source specifications. See [tests](tests/README.md) for verification instructions.
