# rustik

A Windows-first IRC client written in Rust. Runs in Windows Terminal and UTF-8 xterm-compatible Linux terminals with 24-bit color. One connection per process, with separate channels and private conversations.

## Start chatting

Use stable Rust with Cargo. Windows builds use the MSVC toolchain and Visual Studio C++ Build Tools. On Linux install a C compiler and standard build tools. Have CMake available for native dependencies.

```sh
cargo build --release --locked
cargo run --release --locked -- irc.example.org YourNick --join "#lobby"
```

Replace the example hostname, nickname and channel with your network's values. Run `target\release\rustik.exe` on Windows or `target/release/rustik` on Linux. Use `--help` for all options.

Rustik requires TLS on every connection. It prefers TLS 1.3 and accepts TLS 1.2 with ECDHE. The default port is 6697. Use `--port` to change it. Certificate and hostname verification use the public WebPKI roots by default. For a private network, `--ca-file roots.pem` replaces those roots for this connection. The header shows the negotiated TLS version and key exchange group.

| Option | Behavior |
| --- | --- |
| `--join "#a,#b"` | Join after welcome. The option can be repeated. |
| `--user name --realname "Full Name"` | Set registration fields. Both default to rustik. |
| `--password` | Read the server password from `RUSTIK_SERVER_PASSWORD`. |
| `--sasl account` | Require SASL PLAIN using `RUSTIK_SASL_PASSWORD`. Missing support or authentication failure ends login. |
| `--sasl-external` | Require SASL EXTERNAL with `--client-cert chain.pem --client-key key.pem`. Use `--sasl-external=ACCOUNT` for an explicit authorization identity. |

Choose one SASL mechanism per connection. Both require verified TLS and stop on authentication failure. For EXTERNAL, register the certificate with the network first. Use a PEM certificate chain with the leaf first and a matching unencrypted PEM key. Keep the key private and outside the repository. The default empty authorization identity lets the server select the account associated with the certificate.

```sh
rustik irc.example.org YourNick --sasl-external --client-cert chain.pem --client-key key.pem
rustik irc.example.org YourNick --sasl YourAccount
```

Set passwords in the environment of the launching process. The program only reads them when the corresponding option is supplied. Manual commands are visible in the editor and can appear in scrollback.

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
