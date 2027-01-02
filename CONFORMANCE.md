# IRC conformance report

[Documentation](docs/README.md) · [Compatibility policy](COMPATIBILITY.md) · [Reproduce the audit](tests/README.md#audit-protocol-support)

**Table of contents**

- [Latest audit results](#latest-audit-results)
- [Protocol priorities](#protocol-priorities)
- [Regression results](#regression-results)
- [Test coverage](#test-coverage)
  - [Terminal tests](#terminal-tests)
- [Session behavior](#session-behavior)
- [Test results](#test-results)
- [Evidence limits](#evidence-limits)

## Latest audit results

On 2026-12-26 the x86-64 and ARM64 Linux 0.1.15 releases each passed **90 of 90** [terminal audit checks](tests/conformance.py) in isolated QEMU guests running the same Debian Linux revision `7.4-1~exp1`. The guests reported `7.4-amd64` and `7.4-arm64` respectively. Both reported Landlock ABI 12 and passed the strict client and ident policy tests, CFI probe, first-run setup, terminal interaction, IPv4 and IPv6 ident, and SASL EXTERNAL using managed certificates over TLS 1.2 and 1.3.

Separate checks covered ARM64 on Linux 7.0 with Landlock ABI 8 and x86-64 PKCS#11 authentication with SoftHSM using P-256 and P-384. These tests used loopback peers and simulated gateways. Four ident tests failed on the default WSL network and passed unchanged in a private network namespace as well as in both guests.

On 2026-12-25 the [terminal audit](tests/conformance.py) passed **78 of 78** checks on both Windows x64 and Linux x64 under WSL. The previous report in commit `44bec13` recorded eight failures in 36 checks. All eight have regression coverage. This report separates the finite sets tested exhaustively from the behavior still requiring verification.

## Protocol priorities

[Modern IRC](https://modern.ircdocs.horse/) takes precedence over conflicting RFC text. [RFC 1459](https://www.rfc-editor.org/rfc/rfc1459.html) and [RFC 2812](https://www.rfc-editor.org/rfc/rfc2812.html) supply additional client messages. [RFC 2810](https://www.rfc-editor.org/rfc/rfc2810.html) describes the network architecture and [RFC 2811](https://www.rfc-editor.org/rfc/rfc2811.html) supplies channel semantics. Server routing, operator authorization and server-to-server replication are outside the client's role.

- Accept more than 15 inbound parameters within the frame budget. Limit outgoing commands to 15 and send one token in PONG.
- Require [UTF-8](https://modern.ircdocs.horse/#character-encodings) throughout. Warn and drop invalid input. The user requirement overrides the recommendation to try a legacy fallback.
- [Channel types](https://modern.ircdocs.horse/#chantypes-parameter) revert to `#&` after token removal. Advertisements can add `+` and `!`.

## Regression results

| Previously failing input | Verified result |
| --- | --- |
| LIST with a negative condition and only ELIST M | Refused until [ELIST N](https://modern.ircdocs.horse/#elist-parameter) is advertised, even when ! is a channel prefix |
| Safe-channel creator grant | Refused +O and -O, preserved the [creator query](https://www.rfc-editor.org/rfc/rfc2811.html#section-4.1.1) |
| Four variable modes without MODES | Applied the [default of three](https://modern.ircdocs.horse/#modes-parameter) |
| Three variable modes with MODES=2 | Rejected oversized explicit MODE, split shortcuts, honored higher and unlimited limits |
| Message to @#lab without STATUSMSG | Refused before local echo or transmission |
| Removal of CHANTYPES | Treated +work as topic text in #lab |
| Two JOIN targets under JOIN:1 | Split with corresponding keys and preserved empty key slots |
| Channel mask in /op | Preserved the server mask in MODE |

The 42 comparisons added since the original 36 include CAP NEW/ACK/DEL, tag validation, channel counts, topic and nickname lengths, keyed JOIN and PART, raw limits, USERHOST batching, UTF-8 USERLEN handling, fragmented CAP LIST, grouped MAXLIST, SILENCE, safe-channel creation, creator queries and a replay of the numeric inventory. The harness uses PING as a synchronization marker and compares the actual CRLF-framed bytes over loopback TLS.

## Test coverage

[The inventory](tests/spec-index.json) pins SHA-256 hashes for all five references. [The generator](tools/spec_index.py) extracts commands, numerics and Modern IRC parameter headings. [Rust checks](src/conformance.rs) tie those sets to the parser and command paths. RFC 2810 and RFC 2811 do not contribute separate command tables.

| Set | Checks |
| --- | --- |
| 49 distinct command identifiers | Parse lowercase forms and serialize an example for every name except server-link SERVER. Includes generic raw commands. |
| 195 documented numeric identifiers | [Synthetic examples](tests/numerics.txt) cover every identifier, including reserved codes. Each runs with a server prefix, without a prefix and with tags for 585 framed inputs. Check state changes or visibility and a following PING. Separately exercise codes 000 through 999 at each arity from 0 through 18, totaling 19,000 inputs. |
| 24 named ISUPPORT parameters | Exercise add, replace, escape decoding, remote 105 isolation and removal via 005. Include a vendor token and a one-word trailing description. |
| 12 optional CAP requests | All 4,096 subsets through LS and the applicable REQ, ACK, DEL and END paths. Configured SASL has separate tests. |
| ELIST and STATUSMSG | All 32 subsets of each five-symbol set on representative commands. |
| MODE | 10,368 cases covering every four-letter string over b, k, l, i, o, v with both signs and limits one through four. |
| TARGMAX | Every target count 1–16 and limit 1–8 for JOIN, PART, NOTICE and PRIVMSG through direct and raw input. |
| UTF-8 | Every invalid standalone byte 0x80–0xFF followed by a valid frame, plus malformed sequences and grapheme splits. |

### Terminal tests

The [terminal integration suite](tests/terminal.py) exercised TLS 1.2 and 1.3, SASL PLAIN and certificate EXTERNAL, Unicode editing, 24-bit output and reconnects in Windows ConPTY and an Ubuntu 26.04 PTY. Windows exercised all three hybrid groups. [ngIRCd 27 and InspIRCd 4.7.0](tests/interop.py) independently relayed channel and private traffic, nick changes and PART to a second client on isolated plaintext loopback. Both passed WHOIS with a Unicode real name, operator grants, topic changes, ban addition and removal, KICK, INVITE and rejoining.

## Session behavior

- [Query routing](src/replies.rs) tracks 21 command families. Each defined row and end marker has a dispatch test. Tests include interleaving across tabs, a missing LIST start, per-nick terminators, unknown replies, expiry and cancellation. Requests without a unique identifying field use FIFO matching. There are at most 64 pending queries and their deadlines are 30 seconds.
- [Roster tests](src/conformance.rs) cover renames, nickname reuse, departures, simultaneous joins and prefix changes between 353 and 366. Unjoined channels in a network-wide NAMES stream do not allocate conversation buffers.
- [Access-list handling](src/masks.rs) uses the server's EXCEPTS and INVEX letters. Tests cover empty results, optional metadata, live updates and entries beyond the local MAXLIST value. The server decides what a client may see or change. A bounded cache cannot establish the total number of masks.
- Safe-channel tests cover !! creation, the assigned identifier, creator lookup and changes, anonymity warnings and reconnect selection. These use synthetic server replies.

## Test results

The ordinary Rust suite passed 62 tests on each platform. The Windows registry test also passed separately using a disposable key. The Windows MSIX feature passed 64 tests both normally and with AddressSanitizer. Formatting, Clippy with warnings denied and the locked dependency advisory check passed. Both unsigned packages passed the offline manifest and payload checks. The nightly sanitizer build reports an unused winreg dependency because the isolated variant uses package storage. The Windows terminal runs exercised the unpackaged release executable. Linux used the debug executable under WSL.

## Evidence limits

The inventory measures identifiers. Generic numeric display and successful serialization do not verify every semantic sequence or server authorization. A single-server daemon test cannot establish split and rejoin behavior across federated networks. Additional live validation includes safe-channel collisions and delay policy, restricted network operator commands, hardware-backed identities and real SASL accounts. No public IRC account was used. This is not a universal conformance certification.

[Run and reproduce the checks](tests/README.md#audit-protocol-support).
