# IRC client conformance audit

**Result on 2026-12-25 — full conformance fails.** The audited application was `a4cf3bd753eaddf8d6b3d46cb6f060bde710880d`. Windows and Linux produced the same 28 passes and eight failures in [36 focused checks](tests/conformance.py). A prohibited LIST request alone rules out full compliance. The counts include recommendations and usability checks. They do not measure the percentage of the specifications implemented.

## Which rules apply

[Modern IRC](https://modern.ircdocs.horse/) takes precedence in conflicts. Use the four RFCs for applicable client behavior it leaves open. Server routing, enforcing operator permissions and storing network-wide state belong to the servers. The Modern IRC HTML retrieved for this audit has SHA-256 `9a81b988d131899e42a8bfddc0e8ed1b8a816513827fc0dee2e65d735763999e`. The site is a living document.

| Decision | Basis and observed outcome |
| --- | --- |
| Parse any number of incoming parameters | [Modern parameters](https://modern.ircdocs.horse/#parameters) supersede the [RFC 2812 §2.3.1](https://www.rfc-editor.org/rfc/rfc2812.html#section-2.3.1) 15-parameter grammar. The existing parser test passes. |
| Omit the server field in client PONG | [Modern PONG](https://modern.ircdocs.horse/#pong-message) supersedes older two-field syntax. A registration PING with an embedded space was echoed as one token. A two-argument client PONG was rejected. |
| Respect advertised variable-mode limits | [Modern MODES](https://modern.ircdocs.horse/#modes-parameter) takes precedence over [RFC 1459 §4.2.3.1](https://www.rfc-editor.org/rfc/rfc1459.html#section-4.2.3.1) and [RFC 2812 §3.2.3](https://www.rfc-editor.org/rfc/rfc2812.html#section-3.2.3). An absent token defaults to three. A present token with no value means unlimited. With `MODES=4`, a four-target `/op` correctly produced one command. |
| Default to `#&` without CHANTYPES | [Modern CHANTYPES](https://modern.ircdocs.horse/#chantypes-parameter) takes precedence over the four types described in [RFC 2811 §2.1](https://www.rfc-editor.org/rfc/rfc2811.html#section-2.1). Explicitly advertised `+` and `!` remain valid. The fallback fails after removal. |
| Keep UTF-8 mandatory | The project requires strict UTF-8. The [encoding appendix](https://modern.ircdocs.horse/#character-encodings) recommends a legacy fallback. Rustik deliberately drops invalid UTF-8 with a warning. This is a documented departure from guidance. |

## Reproduced failures

The TLS fixture types ordinary slash commands into the running terminal and captures the emitted IRC frames. A subsequent PING provides a boundary when a command should send nothing. The fixture simulates both a non-CAP registration and subsequent 005 feature changes. All test identities and destinations are local.

| Check | Observed result | Rule and impact |
| --- | --- | --- |
| Negative LIST condition | With `CHANTYPES=#&!+` and only `ELIST=M`, `/list #lab !#hidden` sent `LIST #lab !#hidden`. | **Mandatory failure.** [LIST](https://modern.ircdocs.horse/#list-message) forbids unadvertised conditions. In the second argument this is an [ELIST N](https://modern.ircdocs.horse/#elist-parameter) filter. [Features::check_list](src/features.rs) treats the leading `!` as a possible channel prefix even there. |
| Safe-channel creator status | With `!` advertised, `/mode !ABCDEroom +O Ada` sent the attempted grant. | [RFC 2811 §4.1.1](https://www.rfc-editor.org/rfc/rfc2811.html#section-4.1.1) reserves this status for servers on RFC safe channels. The test checks the client guard. It does not demonstrate that any server accepted the change. A network may assign different meanings to other modes. |
| Default mode limit | `/mode #lab +oooo A B C D` sent all four operator changes in one command without a MODES token. | [MODES recommendation](https://modern.ircdocs.horse/#modes-parameter). The matching `/op` split correctly. |
| Advertised mode limit | With `MODES=2`, `/mode #lab +vvv A B C` sent three changes at once. | Same recommendation. The matching `/voice` split correctly. Both limit checks allow local rejection or splitting. |
| Unadvertised status target | `/msg @#lab before` emitted `PRIVMSG @#lab :before` before STATUSMSG was advertised. | [PRIVMSG](https://modern.ircdocs.horse/#privmsg-message) advises against this. The positive control after `STATUSMSG=@` passed. |
| Channel prefix removal | After `-CHANTYPES`, `/topic +work` in #lab still sent `TOPIC +work` instead of setting #lab's topic. | The [default](https://modern.ircdocs.horse/#chantypes-parameter) is a recommendation. The implementation removes the advertised value but falls back to `#&+!`. |
| JOIN target count | With `TARGMAX=privmsg:2,JOIN:1`, `/join #one,#two` emitted a single two-target JOIN. | [Advertised target limit](https://modern.ircdocs.horse/#targmax-parameter) exceeded. The same advertisement correctly limited PRIVMSG. |
| Channel mask in moderation shortcut | `/op #room:*.example.org Ada` emitted nothing. The equivalent `/mode` succeeded on the wire. | Shortcut limitation. [Modern channel syntax](https://modern.ircdocs.horse/#channels) permits the colon, also used for [RFC 2811 masks](https://www.rfc-editor.org/rfc/rfc2811.html#section-2.1). [The moderation shortcut](src/commands/moderation.rs) rejects it. |

The generic [command path](src/commands.rs) and the dedicated moderation and message paths enforce different rules. The negative results above apply to the indicated input paths. A successful send establishes the bytes sent, not permission to carry out an operation.

## Other evidence and limits

| Scope | Evidence | Still open |
| --- | --- | --- |
| [RFC 1459](https://www.rfc-editor.org/rfc/rfc1459.html) | CRLF, command parsing, prefix validation, registration following CAP rejection, PING, NOTICE and basic chat | Complete legacy server and operator behavior |
| [RFC 2810](https://www.rfc-editor.org/rfc/rfc2810.html#section-4) | Two clients used a server to relay channel and private traffic on two independent daemons | Multi-server paths, service clients and network splits |
| [RFC 2811](https://www.rfc-editor.org/rfc/rfc2811.html) | JOIN, PART, KICK, mode changes and channel-mask probes | Full safe-channel lifecycle, access lists and anonymity warnings |
| [RFC 2812](https://www.rfc-editor.org/rfc/rfc2812.html) | Registration, nick changes, channel commands, query serialization and numeric parsing | The 000–999 robustness sweep does not verify the semantics of each numeric or complete reply sequences |
| [Modern IRC](https://modern.ircdocs.horse/) | Parser vectors, CAP, SASL, tags, 005/105, feature changes and command limits | Full feature interactions, interleaved rosters, extension-specific semantics and every optional command |

Additional source findings outside the 36 checks include [005 token names](https://modern.ircdocs.horse/#rplisupport-005) containing dots or slashes being discarded in [Features::update](src/features.rs), and no dedicated [RFC 2811 §7.3](https://www.rfc-editor.org/rfc/rfc2811.html#section-7.3) anonymity warning. These findings are based on inspection.

The ordinary suite passed 41 tests on each platform. Windows skipped its opt-in registry test. The [terminal suite](tests/terminal.py) passed in Windows ConPTY with the release binary and in an Ubuntu 26.04 xterm-compatible PTY under WSL with the debug binary. Both exercised TLS 1.2, TLS 1.3, PLAIN, certificate-based EXTERNAL, UTF-8, truecolor and reconnects. The Windows run also exercised the three hybrid groups. Hardware-backed identities and real network accounts were outside this run.

[Independent server tests](tests/interop.py) passed against ngIRCd 27 and InspIRCd 4.7.0 on Ubuntu. A second local client observed registration through JOIN, UTF-8 channel and direct messages, a nickname change and PART. Rustik also received a Greek channel message and exited normally. These daemon tests used isolated plaintext loopback connections. TLS and SASL were tested separately against synthetic peers.

[Run the checks](tests/README.md#protocol-audit). The negative audit exits with status 1 while any comparison fails. A future green run would establish only the scenarios exercised here.
