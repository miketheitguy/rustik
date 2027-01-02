# IRC compatibility

[Documentation](docs/README.md) · [Transport decisions](docs/security/transport.md) · [Input handling](docs/security/input.md)

**Table of contents**

- [Protocol scope](#protocol-scope)
- [TLS policy](#tls-policy)
- [Protocol coverage](#protocol-coverage)
  - [Channel and user events](#channel-and-user-events)
  - [Protocol and terminal tests](#protocol-and-terminal-tests)
- [Verification gaps](#verification-gaps)

The target is full client interoperability with the four RFCs and the [Modern IRC Client Protocol](https://modern.ircdocs.horse/). **Modern IRC takes precedence wherever the specifications conflict.** The [conformance report](CONFORMANCE.md) covers the fixes and the remaining verification work. Modern IRC is a living document, so the checks must evolve with it.

## Protocol scope

| Reference | Client behavior |
| --- | --- |
| [RFC 1459](https://www.rfc-editor.org/rfc/rfc1459.html) | Byte framing, prefixes, legacy commands and numerics, masks, case mapping and registration without CAP |
| [RFC 2810](https://www.rfc-editor.org/rfc/rfc2810.html) | Client on one server, direct and channel traffic, lists and server-directed queries |
| [RFC 2811](https://www.rfc-editor.org/rfc/rfc2811.html) | Regular, local, modeless and safe channel names, membership, topics, mode arguments and privileges |
| [RFC 2812](https://www.rfc-editor.org/rfc/rfc2812.html) | Connection, channel, query, service, operator and optional client commands, numeric replies and errors |
| [Modern IRC](https://modern.ircdocs.horse/) | Negotiation, extensible messages and numerics, advertised server features, contemporary limits and encoding |

Server routing, channel enforcement, service hosting and server-to-server links belong to servers. Operator permissions and optional command availability depend on the connected network.

## TLS policy

Profiles and bare hostnames require TLS before registration. Network names prefer TLS. Plaintext is available through an explicit `irc://` URL or a network with only plaintext entries. These connections have no configured credentials. TLS errors never fall back to plaintext. Rustik uses rustls with AWS-LC and certificate verification. TLS 1.3 is preferred and TLS 1.2 is the minimum. Only groups with an ephemeral elliptic-curve component are enabled. The client offers the following groups in order.

1. X25519MLKEM768
2. SecP384r1MLKEM1024
3. SecP256r1MLKEM768
4. X25519
5. P-256
6. P-384

The first three are [hybrid groups](https://datatracker.ietf.org/doc/rfc10024/). A server can select conventional ECDHE. Standalone ML-KEM and static RSA key exchange are excluded. The [provider's cipher suites](https://docs.rs/rustls/0.23.49/rustls/crypto/aws_lc_rs/cipher_suite/index.html) use AES-256-GCM, AES-128-GCM or ChaCha20-Poly1305. TLS 1.2 uses ECDHE with ECDSA or RSA authentication.

Certificate verification uses the [provider defaults](https://docs.rs/rustls-webpki/latest/webpki/aws_lc_rs/index.html), including ECDSA, Ed25519, RSA and ML-DSA. Exact handshake signature choices depend on the TLS version and certificate. Client certificates are configured explicitly for SASL EXTERNAL.

## Protocol coverage

- The reader assembles fragmented messages before decoding. It accepts CRLF and lone LF, skips empty lines, rejects NUL and bounds partial frames. Outgoing lines use CRLF and a 512-byte base limit. [Message tags](https://ircv3.net/specs/extensions/message-tags) have separate budgets of 8,191 incoming and 4,096 outgoing bytes including delimiters. Input accepts more than 15 parameters. Client lines reject source prefixes and numeric commands.
- [CAP 302](https://ircv3.net/specs/extensions/capability-negotiation) starts before optional PASS, NICK and USER. Negotiation handles multiline LS and LIST, REQ, ACK, NAK, NEW, DEL and END. ACCOUNT, AWAY, CHGHOST and SETNAME updates are displayed in shared conversations. PING works throughout registration. Optional [IRCv3 SASL](https://ircv3.net/specs/extensions/sasl-3.1) supports PLAIN and [EXTERNAL](https://www.rfc-editor.org/rfc/rfc4422.html#appendix-A) with 400-byte chunks, empty responses and optional EXTERNAL authorization identities. A non-CAP server can proceed directly to welcome when SASL is off.
- Parsed 005 tokens are available via `/features`, including updates and removal. Names can include dots and slashes. Remote 105 replies leave local features unchanged. CASEMAPPING, CHANTYPES, CHANMODES, PREFIX, STATUSMSG, ELIST, TARGMAX, MAXTARGETS and NETWORK guide specific client behavior. The fallback is `#&`. CHANLIMIT applies per advertised prefix. The client checks advertised nickname, username, channel, topic, kick and away lengths. ASCII, RFC1459 and strict RFC1459 comparisons are supported. Servers advertising the proposed rfc7613 mapping, rfc8265 or precis select the PRECIS UsernameCaseMapped profile for Unicode identifier segments. Comparisons preserve the original wire spelling. Unsupported identifiers retain their original Unicode characters with ASCII case folding.

### Channel and user events

- JOIN, PART, KICK, QUIT, NICK, NAMES, MODE, TOPIC and away replies update local state. PRIVMSG, NOTICE and CTCP ACTION route to conversations. TAGMSG stays out of chat. Sending tags requires message-tags. Time tags and echo-message affect display. Other replies remain available in the server log. General command support includes raw wire syntax. Special handling is separate from the ability to send a command.
- Rustik rate limits automatic CTCP replies and sends them privately. It answers CLIENTINFO, PING, TIME and VERSION. FINGER and USERINFO both return the fixed text `Private`.

### Protocol and terminal tests

- The numeric test exercises codes 000 through 999 with missing and additional parameters. It checks tolerant handling, with separate assertions for selected state changes. It does not prove every numeric's semantics.
- [UTF8ONLY](https://ircv3.net/specs/extensions/utf8-only) is honored from the first byte, regardless of advertisement. This deliberately omits the optional Latin-1 fallback discussed in [Modern IRC](https://modern.ircdocs.horse/#character-encodings). Invalid UTF-8 frames produce a warning. Invalid decoded ISUPPORT values are ignored. ASCII is a subset of UTF-8.
- The terminal emits 24-bit SGR colors, handles grapheme-aware editing and wraps by display width. [IRC formatting](https://modern.ircdocs.horse/formatting.html) includes indexed colors, hex RGB, reset, reverse, bold, italic, underline and strike-through. Terminal support for styles, font coverage and character widths varies.

## Verification gaps

- Basic chat passed on local ngIRCd and InspIRCd servers. Confirm behavior with real SASL accounts and a legacy server behind TLS. The native end-to-end tests use local TLS servers with temporary certificates and synthetic credentials. Automated SASL currently covers PLAIN and EXTERNAL during registration.
- Windows EXTERNAL has been tested with the Software KSP and a non-exportable P-256 key. Verify the Passport and Platform provider paths on an enrolled Windows Hello device and a TPM-equipped device before relying on them.
- Replies without a unique identifier can be ambiguous. The client uses FIFO matching and displays general replies in protocol form. The channel mask cache is bounded to 2,048 records per buffer across active and pending sets. A refresh that runs out of space keeps the previous snapshot with a stale-data warning. NAMES snapshots expire after 30 seconds. Local chat echoes indicate admission to the outgoing queue. Delivery can still fail. MAXLIST limits additions in one request, including moderation shortcuts. The server remains authoritative for cumulative limits and permissions.
- The secure transport uses direct verified TLS. [Deprecated STARTTLS](https://ircv3.net/specs/extensions/tls-3.1.html) numerics are displayed as protocol data. An in-band upgrade is unsupported.
- Verify the complete command and feature matrix with network operators and restricted accounts. Generic command forwarding cannot establish successful execution. The linked IRCv3 extension catalog is broader than the Modern IRC client document.
- Exercise standalone xterm and additional Windows terminal versions, fonts, input methods, paste behavior and resizing. A pseudo-terminal with xterm settings verifies emitted bytes and keyboard interaction, not an emulator's pixel rendering.
