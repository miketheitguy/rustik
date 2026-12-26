# IRC client conformance report

On 2026-12-25 the [terminal audit](tests/conformance.py) passed **52 of 52** checks on both Windows x64 and Linux x64 under WSL. The previous report in commit `44bec13` recorded eight failures in 36 checks. All eight have regression coverage. This report separates the finite sets tested exhaustively from the behavior still requiring verification.

## Interpreting the specifications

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

The additional 16 comparisons include CAP NEW/ACK/DEL, tag validation, channel counts, topic and nickname lengths, keyed JOIN and PART, raw limits and safe-channel queries. The harness uses PING as a synchronization marker and compares the actual CRLF-framed bytes over loopback TLS.

## Finite coverage

[The inventory](tests/spec-index.json) pins SHA-256 hashes for all five references. [The generator](tools/spec_index.py) extracts commands, numerics and Modern IRC parameter headings. [Rust checks](src/conformance.rs) tie those sets to the parser and command paths. RFC 2810 and RFC 2811 do not contribute separate command tables.

| Set | Checks |
| --- | --- |
| 49 distinct command identifiers | Parse lowercase forms and serialize an example for every name except server-link SERVER. Includes generic raw commands. |
| 195 documented numeric identifiers | Check parser dispatch. Separately exercise codes 000 through 999 at each arity from 0 through 18, totaling 19,000 inputs. |
| 24 named ISUPPORT parameters | Exercise add, replace, escape decoding, remote 105 isolation and removal via 005. Include a vendor token and a one-word trailing description. |
| 12 optional CAP requests | All 4,096 subsets through LS and the applicable REQ, ACK, DEL and END paths. Configured SASL has separate tests. |
| ELIST and STATUSMSG | All 32 subsets of each five-symbol set on representative commands. |
| MODE | 10,368 cases covering every four-letter string over b, k, l, i, o, v with both signs and limits one through four. |
| TARGMAX | Every target count 1–16 and limit 1–8 for JOIN, PART, NOTICE and PRIVMSG through direct and raw input. |
| UTF-8 | Every invalid standalone byte 0x80–0xFF followed by a valid frame, plus malformed sequences and grapheme splits. |

The [terminal integration suite](tests/terminal.py) exercised TLS 1.2 and 1.3, SASL PLAIN and certificate EXTERNAL, Unicode editing, 24-bit output and reconnects in Windows ConPTY and an Ubuntu 26.04 PTY. Windows exercised all three hybrid groups. [ngIRCd 27 and InspIRCd 4.7.0](tests/interop.py) independently relayed channel and private traffic, nick changes and PART to a second client on isolated plaintext loopback.

## Limits of this evidence

The inventory measures identifiers. Generic numeric display and successful serialization do not verify every semantic sequence or server authorization. Concurrent changes during NAMES are replayed through end-of-names. Further live validation includes split networks, complete safe-channel lifecycles, access-list management, operator-only flows, hardware-backed identities and real SASL accounts. No public IRC account was used. This is not a universal conformance certification.

[Run and reproduce the checks](tests/README.md#protocol-audit).
