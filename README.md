# rustik

A Windows-first IRC client written in Rust with a Ratatui interface. Runs in Windows Terminal and UTF-8 xterm-compatible Linux terminals with 24-bit color. Up to 16 simultaneous server sessions, each with its own channels and private conversations.

## Isolated Windows preview

The [Windows MSIX bundle](packaging/windows/README.md) includes native x64 and ARM64 builds with ident and Windows certificate-store support. It uses Win32 app isolation and the `rustik.exe` console alias. It requires Windows 11 24H2 with app silo support and a trusted package signature. The packaged client reads `HKCU\Software\rustik` first and falls back to `LocalState\config.json` when the key is absent or empty. If both are missing, it starts interactive registry setup. Server lists and themes stay in LocalState. The following setup instructions cover the ordinary unpackaged builds.

## Start chatting

On Windows, install Visual Studio C++ Build Tools, the Windows SDK and CMake. Build the x64 client and certificate helper from PowerShell with the pinned MSVC nightly and Rust sources.

```powershell
rustup toolchain install nightly-2026-10-01 --profile minimal --component rust-src
./packaging/windows/release.ps1
```

For native Windows ARM64 binaries, install the MSVC ARM64 build tools and C++ Clang Compiler for Windows. Run `./packaging/windows/release.ps1 -Architecture arm64` to build the client and certificate helper in `target\release\arm64`. AWS-LC needs `clang-cl.exe` for ARM64. If Clang is installed separately, point `$env:CC_aarch64_pc_windows_msvc` at its absolute path. The desktop executables require the ARM64 Visual C++ runtime.

Windows release and MSIX scripts enable `-Z stack-protector=all` for target Rust code, including the rebuilt standard library. The build checks for stack protection and the required MSVC flags. A direct stable `cargo build --release` is a development build without the nightly stack protection.

Both architectures use Control Flow Guard, ASLR and NX. The x64 linker marks CET compatibility. The ARM64 builds request branch target identification and B-key return-address signing for Rust and supply matching Clang options for native C compilation. Hardware and operating system support determine runtime enforcement.

On GNU/Linux x86-64 or ARM64, install GCC, GNU binutils, CMake, Python 3 and the usual build tools. Use the [Linux release and sandbox guide](packaging/linux/README.md) for cross-compilation, credentials and older kernels. Strict isolation is the default and requires Linux 6.12 or later with Landlock ABI 6 or newer, seccomp filters, MDWE and mseal.

```sh
rustup toolchain install nightly-2026-10-01 --profile minimal --component rust-src
bash packaging/linux/release.sh
```

The Linux release script enables LLVM Control-Flow Integrity (CFI) by default on x86-64 and ARM64. See [CFI coverage and build options](packaging/linux/README.md#llvm-control-flow-integrity).

Configure one profile, then launch `target\release\rustik.exe` on Windows or `target/linux/<target-triple>/release/rustik` on Linux. The Linux script prints the exact path. Rustik takes no command-line arguments.

- **Windows desktop and MSIX** use `HKCU\Software\rustik` by default. With no saved profile, Rustik asks for a server, TLS port and nickname. Press Enter three times to accept Libera.Chat, port 6697 and a random guest nickname. Rustik creates the key, saves your answers and reads them back before connecting. Run `/config` to check the source. Setup is per Windows user on each device.
- If the registry key is absent or empty, an existing UTF-8 JSON profile takes precedence over setup. Desktop builds check `%APPDATA%\rustik\config.json` and MSIX builds check `%LOCALAPPDATA%\Packages\<PackageFamilyName>\LocalState\config.json`. The unpackaged `RUSTIK_CONFIG` override still selects an explicit file. Restart Rustik after editing a profile externally.
- **Linux** reads `$XDG_CONFIG_HOME/rustik/config.json` or `~/.config/rustik/config.json` by default.
- **Unpackaged builds** accept an explicit absolute JSON path through the `RUSTIK_CONFIG` environment variable. This takes precedence over all other locations. Rustik reads one profile and stops if it is invalid.

For JSON, copy [config.example.json](config.example.json) to the desired location and replace the example server and nickname. Use UTF-8. For Libera.Chat, a minimal profile is `{"Server":"irc.libera.chat","Nick":"YourNick"}`. Choose your own nickname.

## Editing settings in Rustik

Use `/config` to see the startup profile's location and editable fields. `/config Nick` shows a saved value. `/set` saves one change immediately and `/unset` restores a default or removes an optional field. Names are case-insensitive. All sessions edit the same startup profile, even when viewing another network. These commands work offline.

| Example | Effect |
| --- | --- |
| `/set Nick Juniper` | Save the startup nickname. Use `/nick Juniper` separately to request a live change. |
| `/set User jun`, `/set RealName Juniper Lee` | Set registration details. `Username` and `Nickname` also work. |
| `/set Theme Dusk`, `/unset Theme` | Save and apply a theme in this session or restore Harbor. |
| `/set Server irc.libera.chat`, `/set Port 6697` | Set the TLS endpoint. Clear authentication and custom CA settings before switching hosts. |
| `/set Join #rust,#help`, `/unset Join` | Replace or remove the autojoin list. |
| `/set IdentUser jun`, then `/set IdentEnabled on` | Configure the alias before enabling ident. |
| `/set IdentUsers {"Libera.Chat":"work"}` | Replace the JSON object of per-network or per-URL aliases. |
| `/set IdentLocalPort 113`, `/set IdentGatewayMode Auto`, `/set IdentTimeoutSeconds 30` | Configure ident. Both IPv4 and IPv6 need port 113 in Auto mode. |
| `/set Thumbprint <hex>` | Select SASL EXTERNAL by SHA-256 or SHA-512 fingerprint. Windows also accepts 40-digit Personal store thumbprints. |
| `/set SaslAuthzid jun` | Choose an optional EXTERNAL authorization identity. |
| `/set Sasl PLAIN jun`, `/set Sasl NONE` | Select a PLAIN account or disable SASL. Switching methods clears incompatible identity settings. |
| `/set UseServerPassword on` | Enable PASS using the configured password source. |

Restart Rustik for connection, authentication and ident changes. Reconnecting keeps the running profile. Passwords stay outside the editor. On Linux, keep PEM paths and sandbox policy in the profile itself. Selecting a thumbprint replaces any PEM identity settings and leaves the files intact.

Each edit must leave a valid profile. For example, disable ident before removing its required alias. Rustik checks for external changes before writing and reports failures in the current buffer. Restart after editing in another program.

## Color themes

Use `/theme` to list the available palettes and `/theme Ember` to switch every buffer until you exit. To select one at startup, set `"Theme": "Ember"` in JSON or the `Theme` registry string. The default is Harbor.

Rustik copies missing [starter files](themes/) into the following folder at startup. Harbor, Dusk, Ember, Glacier and Paper use the same loader as any theme you add. You can edit them directly. Existing files are never overwritten. Removing a starter file restores its original colors on the next launch.

| Build | Theme folder |
| --- | --- |
| Windows MSIX | `%LOCALAPPDATA%\Packages\<PackageFamilyName>\LocalState\themes` |
| Windows unpackaged | `%USERPROFILE%\.rustik\themes` |
| Linux | `~/.rustik/themes` |

### Create a theme

1. Run `/theme export Harbor Midnight` to make a copy called `Midnight.json`. Use `/theme path` to find the folder.
2. Edit the copy with a UTF-8 text editor. You can also add your own JSON file using [Harbor.json](themes/Harbor.json) as a template. Give it a unique `Name`. Rustik selects themes by that field, ignoring case.
3. Run `/theme validate Midnight` to check the file on disk and see its minimum text contrast. A ratio below 4.5 to 1 produces a warning.
4. Run `/theme reload` and `/theme Midnight`. Later edits to the active theme only need `/theme reload`.

Use all seven colors in `#RRGGBB` format. `Base` and `Panel` are backgrounds, `Ink` is ordinary text, `Muted` covers timestamps and hints, `Accent` marks the current tab and your nickname, `Nick` colors other senders, and `Alert` highlights unread tabs and warnings. Explicit IRC colors stay intact. Rustik supplies a contrasting background if a sender specifies only a hard-to-read foreground.

Names can contain 1–48 letters, numbers, underscores or hyphens. Windows device names and the theme subcommands are reserved. Keep up to 128 JSON files (including starters) of at most 16 KiB each in the folder. Rustik skips invalid files, links and duplicate names after the first file in filename order. A failed edit leaves the active colors in place. If the configured theme is unavailable at startup, rustik falls back to Harbor.

## Settings

The table gives the JSON property names and corresponding registry value types. Use JSON strings for REG_SZ except for the IdentUsers object. Use an array for REG_MULTI_SZ, numbers for ports and timeouts, and booleans for switches. On Windows desktop, registry certificate paths must be absolute. In MSIX, all certificate file paths must be relative to LocalState, including those in the registry. Relative paths in ordinary JSON profiles resolve from the file's directory.

| Name | Registry type | Meaning |
| --- | --- | --- |
| Server, Nick | REG_SZ | Required server hostname or IP address and nickname |
| Theme | REG_SZ | Name of a [color theme](#color-themes). Defaults to Harbor |
| Port | REG_DWORD | TLS port, default 6697 |
| IdentEnabled | REG_DWORD | Enable [temporary ident replies](docs/identd.md) during registration, default 0 |
| IdentUser, IdentUsers | REG_SZ | Explicit alias and optional JSON object of network or URL overrides |
| IdentGatewayMode | REG_SZ | Direct (default) or Auto for temporary router leases |
| IdentLocalPort, IdentTimeoutSeconds | REG_DWORD | Defaults to TCP 113 and 30 seconds. Auto requires TCP 113 on both ends for IPv4 and IPv6 |
| User, RealName | REG_SZ | Registration fields, both default to rustik |
| Join | REG_MULTI_SZ | Channels to join after welcome, one per line in Registry Editor |
| CaFile | REG_SZ | Optional PEM bundle replacing the WebPKI roots |
| UseServerPassword | REG_DWORD | Set to 1 to send PASS from `RUSTIK_SERVER_PASSWORD`. Default 0 |
| Sasl | REG_SZ | NONE (default), PLAIN or EXTERNAL |
| SaslAccount | REG_SZ | PLAIN account. Set the password in `RUSTIK_SASL_PASSWORD` |
| ClientCertThumbprint | REG_SZ | Fingerprint in the Windows Personal store or Linux certificate catalogue |
| ClientCertProvider | Linux JSON | Optional PEM or PKCS11 filter for fingerprint lookup |
| ClientCertUri, ClientKeyUri | Linux JSON | Paired PKCS#11 selectors for the public certificate and signing key |
| ClientCert, ClientKey | Linux JSON | Alternative EXTERNAL identity using a PEM chain with leaf first and an unencrypted PEM key |
| SaslAuthzid | REG_SZ | Optional EXTERNAL authorization identity, empty by default |

The configured profile requires verified TLS, prefers TLS 1.3 and accepts TLS 1.2 with ECDHE. The header shows the negotiated version and key exchange group. PLAIN and EXTERNAL stop login on failure. Omit fields for unused mechanisms. Keep passwords out of configuration files and private keys outside the repository.

## Certificate commands

The IRC client manages certificates directly. Commands work offline and edit the startup profile. Existing IRC sessions keep their current credentials until Rustik restarts.

| Command | Result |
| --- | --- |
| `/cert providers`, `/cert list` | Show configured providers and the numbered startup catalogue |
| `/cert show [id]` | Display protection information and the SHA-256 and SHA-512 fingerprints. Omit the ID for the saved selection. |
| `/cert export [id]` | Prompt twice for a password and display an encrypted PKCS#8 key and its public leaf certificate locally. Omit the ID for the saved selection. |
| `/cert create software CREATE` | Windows only. Create a signing identity in the current user’s Personal store. |
| `/cert create`, then `/cert create Libera CREATE` | Linux only. Generate a one-year self-signed P-256 client certificate and unencrypted PEM key under a new name |
| `/cert select 1` | Save the identity and enable SASL EXTERNAL. Linux also accepts a unique name such as `/cert select Libera`. |
| `/cert fingerprint` | Display the saved selection’s SHA-512 fingerprint |
| `/cert clear` | Disable EXTERNAL and leave the certificate and key intact |

Numbers are local to the catalogue. Use the displayed fingerprint to verify an identity before selecting it. On Linux the client creates a private `certificates/<name>/` folder next to the JSON profile with `certificate.pem` and `private-key.pem`. Creation never replaces files or changes your account. Keep backups of the key private.

On Windows, client identities must be in `CurrentUser\My` with a CNG key. Both registry and JSON profiles reject `ClientCert` and `ClientKey`. Remove those settings and select a store certificate by thumbprint. `CaFile` is still available for public server trust anchors. See [Windows client certificates](#windows-client-certificates).

For either platform, specify `alg=P-256`, `P-384`, `P-521`, `RSA-2048`, `RSA-3072` or `RSA-4096` before the final `CREATE`. The provider must support the requested algorithm. Linux also accepts `Ed25519`. Optional subject fields are `cn`, `o`, `ou`, `l`, `st` and a two-letter `c`. Quote values containing spaces. The default subject is `CN=rustik IRC client`. Subject information is public to servers receiving the certificate.

```text
/cert create Libera alg=P-384 cn="IRC pseudonym" o=Example c=US CREATE
```

**Export** works for private Linux PEM files and Windows Software KSP keys with encrypted export permission. Rustik refuses PKCS#11, Hello, TPM and non-exportable keys. Use a strong, unique passphrase at the masked prompt. The local view shows Base64 PEM blocks labeled `ENCRYPTED PRIVATE KEY` and `CERTIFICATE`. The key uses PBES2 with AES-256-CBC and PBKDF2-HMAC-SHA256 (600,000 iterations, fresh salt and IV). The password uses UTF-8. Use at least 64 columns, scroll with PgUp/PgDn and dismiss with Esc. The view bypasses IRC and chat history. Terminal capture or clipboard history can still retain copies.

While already identified to [Libera.Chat](https://libera.chat/guides/certfp), use `/msg NickServ HELP CERT` and register the **public SHA-512 fingerprint** shown by `/cert show`. Verify registration before switching away from your working login. Never send a private key or PIN. Restart and check the SASL result with F2. Only the configured TLS host and port receive the identity.

## Linux client certificates

For a managed PEM identity, `/cert select` stores `Sasl` as `EXTERNAL`, `ClientCertProvider` as `PEM`, and the SHA-512 digest of the leaf certificate DER in `ClientCertThumbprint`. Existing `ClientCert` and `ClientKey` paths still work for external files and chains. Choose one method per profile. Restart after adding files or inserting a token.

For PKCS#11, set `RUSTIK_PKCS11_MODULE` to the absolute path of a trusted, installed module. Examples include [tpm2-pkcs11](https://github.com/tpm2-software/tpm2-pkcs11) for TPM 2.0 and [YKCS11](https://developers.yubico.com/yubico-piv-tool/YKCS11/) for YubiKey PIV. Provision the token with its vendor tools first. Rustik loads one module inside the client before sandboxing. It needs a public X.509 certificate and one P-256 or P-384 signing key with the same object ID and support for CKM_ECDSA. Device-specific middleware may require additional access. See [Linux isolation](packaging/linux/README.md#certificate-access).

Use `/cert list` and `/cert select <number>` to pin the certificate by SHA-512. Alternatively, specify a pair of [PKCS#11 URIs](https://www.rfc-editor.org/rfc/rfc7512.html) in the JSON profile. For example, a token named Rustik with binary ID 01 can use the following profile.

```json
{
  "Server": "irc.libera.chat",
  "Nick": "YourNick",
  "Sasl": "EXTERNAL",
  "ClientCertProvider": "PKCS11",
  "ClientCertUri": "pkcs11:token=Rustik;id=%01;type=cert",
  "ClientKeyUri": "pkcs11:token=Rustik;id=%01;type=private"
}
```

Each URI requires `token` or `serial`, `object` or `id`, and the matching `type`. Percent-encode spaces and binary IDs. Queries, PINs and module paths in URIs are rejected. An optional thumbprint further restricts the match. Missing or ambiguous identities fail closed. A token that requires login needs a protected authentication path or `RUSTIK_PKCS11_PIN_FILE` pointing to a private, user-owned, single-line file. Store that file outside Rustik’s writable directories.

## Windows client certificates

Rustik creates one-year self-signed client certificates directly in `CurrentUser\My`. Keys have signing usage and default to non-exportable. Creation leaves trusted roots and your selected identity unchanged. Type `/cert create` for syntax and finish the command with `CREATE` to confirm.

| Command | Provider and policy |
| --- | --- |
| `/cert create software CREATE` | Software KSP, P-256, prefer VBS |
| `/cert create software exportable alg=P-384 CREATE` | Software KSP, conventional software storage with encrypted export permission |
| `/cert create vbs alg=ML-DSA-87 cn="IRC pseudonym" CREATE` | Software KSP, require and verify VBS protection |
| `/cert create hello CREATE` | Microsoft Passport KSP, RSA-2048 by default |
| `/cert create tpm CREATE` | Microsoft Platform Crypto Provider, RSA-2048 by default |

Software and VBS also accept `ML-DSA-44`, `ML-DSA-65` and `ML-DSA-87` on compatible Windows builds. ML-DSA client authentication requires TLS 1.3 and a server offering the corresponding signature scheme. Hybrid ML-KEM key exchange alone does not establish that support. Every TLS client signature goes to the certificate’s KSP. SASL EXTERNAL then uses the identity authenticated by TLS.

Windows Hello needs compatible enrollment and policy. TPM keys require a provisioned TPM. Windows may request user authorization. Rustik checks the stored key’s provider and export policy and requires positive evidence of isolation for `vbs`. Use `/cert show 1` to inspect the actual provider, algorithm, protection and export permissions. Missing information is reported as unknown. Provider type alone cannot attest to a particular Hello key’s hardware backing.

Register the public certificate fingerprint with your IRC network according to its instructions. To select it in the registry, set `Sasl` to `EXTERNAL` and `ClientCertThumbprint` to a fingerprint from `/cert show`. The JSON equivalent is below. Replace the placeholder with the actual value.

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

Use `/connect` with a destination while connected to open another session. Rustik switches to it and keeps the other sessions running. Use `/quit` to exit all sessions. If you enable [ident](docs/identd.md), Rustik accepts queries only from the direct IRC peer IP and checks both ports. The alias is sent in cleartext and may be requested before the TLS handshake.

Use `/disconnect` to leave the current server without exiting. The client also stays open after a network or registration error. Use `/connect` to return to the configured profile or `/reconnect` to retry the last destination. Reconnecting repeats registration, requests the configured and previously joined channels, and keeps drafts and history. Channels that require keys may need a manual JOIN. Reusing an offline session for a different host, port or transport starts a fresh chat and clears the previous buffers, aliases and ignores.

| Command | Action |
| --- | --- |
| `/servers`, `/servers libera` | List networks or filter by network name or URL. Use Page Up to browse |
| `/servers show Libera` | Show every URL for Libera.Chat in preference order |
| `/servers add Office ircs://irc.example.org:7001` | Save a network or add another endpoint |
| `/servers remove Office` | Remove the network and all its endpoints |
| `/connect Libera`, `/connect Libera.Chat` | Select the preferred server by network name, ignoring case |
| `/connect ircs://irc.libera.chat:6697/%23rust` | Connect with TLS and request a channel after registration |
| `/connect irc.example.org 7001` | Connect to a host over TLS on a specific port |
| `/connections`, `/switch 2` | List server sessions or select one by number |
| `/dropserver` | Remove the selected offline session, keeping at least one session |
| `/disconnect back later` | Send a QUIT reason and stay in the terminal |

The first directory lookup copies [servers.json](servers.json) to `~/.rustik/servers.json` on Linux or `%USERPROFILE%\.rustik\servers.json` on Windows. The file maps each network name to an array of URLs. Rustik rereads this UTF-8 file for each lookup. You can edit it directly. The bundled snapshot covers 40 ranked networks with available listings from [netsplit.de](https://netsplit.de/networks/). [The importer](tools/networks.py) includes additional TLS ports documented by network operators. It caches downloaded pages under `target/netsplit`. Run `python tools/networks.py` before building to regenerate the bundled copy. A rebuild leaves existing user lists intact.

**Connection security** — Network names select the first listed TLS server, preserving order within each transport. A TLS failure never triggers a plaintext retry. A network with only plaintext entries or an explicit `irc://` URL uses unencrypted IRC, labeled `PLAINTEXT`. Avoid sending secrets on those connections. Default ports are 6697 for `ircs://` and 6667 for `irc://`. URLs support bracketed IPv6 and one optional UTF-8 channel. Credentials in URLs are rejected. Only the configured TLS host and port receive the profile’s password, SASL settings, client certificate, private trust roots and autojoin list. Other destinations reuse the nickname.

## Terminal controls

| Input | Action |
| --- | --- |
| F2 or `/status` | Show the selected server’s live status. Esc or F2 returns to chat |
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
| `/config [name]`, `/set name value`, `/unset name` | [Inspect and edit the saved startup profile](#editing-settings-in-rustik) |
| `/cert`, `/cert list`, `/cert select <id>` | [Manage SASL EXTERNAL certificates](#certificate-commands) |
| `/theme`, `/theme Dusk` | List themes or switch for the current session |
| `/theme path`, `/theme reload` | Show the theme folder or reread its files |
| `/theme validate Dusk` | Check the saved theme and its contrast without applying it |
| `/theme export Dusk [name]` | Save a copy of a loaded theme under a new name. The default copy is Dusk-copy |
| `/help`, `/raw HELP` | Show local help or ask the server for help |

The **status window** shows the connection state, network, endpoint, transport and TLS key exchange, nickname, SASL mechanism and result, and current account. Server software, user and channel counts, capabilities and the message of the day (MOTD) appear as the server reports them. SASL success describes the login exchange. The account field updates separately when you log out.

Use ↑/↓, Page Up/Page Down and Home/End to scroll. F2 preserves your current draft. The window uses the selected connection’s cached replies, so opening it sends nothing to the server. Use `/motd` in chat to request an update or `/go 0` to review the server log. Each connection retains up to 256 MOTD lines or 64 KiB until refreshed or disconnected.

Aliases and ignores last for the current session across reconnects. Alias templates accept `$1` through `$9`, `$*` for all arguments and `$` for a dollar sign. Without placeholders the arguments are appended. Moderation shortcuts accept an optional leading channel and multiple targets. A bare nickname in a ban becomes `nick!*@*`. Use `/raw CONNECT` for the IRC operator command.

Type a message and press Enter. Start with `//` to send a literal slash. Standard commands such as `/whois Ada`, `/mode #lobby +o Ada` and `/topic #lobby Summer meetup` work directly. Use `/raw COMMAND arguments` for explicit IRC syntax. Queries such as `/whois Ada`, `/whowas Ada` and `/list` stream replies to the requesting conversation. WHOIS times out after 30 seconds. Use `/go 0` for unassociated replies and server extensions. Times are UTC.

## Encoding and compatibility

**UTF-8 is mandatory**, including before registration and on networks without `UTF8ONLY`. Rustik drops an invalid incoming line, displays a warning and resumes at the next line. A legacy server can work if it carries valid UTF-8. Long chat messages split at grapheme boundaries within IRC's byte limit. Use a font with glyphs for your languages.

## Resource and security limits

Release builds check integer overflow and abort on panic. The client bounds each JSON file and outbound batch to 1 MiB. Each of 256 buffers including the server retains up to 1,000 entries with a 256 KiB history budget. Large single entries can occupy a buffer alone. Excessive peer-controlled state can disconnect a session. Use `/close` to free unused buffers. Registration secrets and outbound buffers are zeroized on normal drop. Manually typed commands, process environment variables and OS buffers can still contain sensitive text.

See [protocol coverage](COMPATIBILITY.md) for supported behavior, remaining gaps and the source specifications. See [tests](tests/README.md) for verification instructions.
