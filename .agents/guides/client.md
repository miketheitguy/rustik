# IRC client and terminal

Follow the [repository instructions](../../AGENTS.md). Code paths and commands start at the repository root.

## Runtime and ownership

- `src/main.rs` owns startup, the current-thread Tokio runtime, terminal lifetime, session selection and outbound batch validation. Poll sessions fairly, keep connection futures alive across select cancellation and restore the terminal on exit. Run slow setup and attachment review off the network loop. Synchronous signing in a provider can still block, so test interactive providers separately.
- `src/session.rs` owns a connection attempt, transport, registration, keepalives, timeouts and reconnect behavior. `src/login.rs` owns CAP and SASL. `src/chat.rs` and `src/chat/` hold per-session chat, channel and status state. `src/replies.rs` associates response sequences with their requesting buffer. `src/ui.rs` and `src/ui/` render that state and handle interaction.
- Support up to 16 sessions. `/connect` with a destination can add a session. `/disconnect` leaves the TUI running, `/reconnect` retries the last destination, `/switch` selects a session and `/quit` closes all sessions. Preserve drafts, history, aliases and ignores across a same-target reconnect. Reset conversation state when reusing a session for another host, port or transport.
- Rejoin configured and previously joined channels after welcome. For RFC 2811 safe channels reconnect using the assigned identifier so a reconnect cannot accidentally create another channel.
- Bound peer-controlled memory and work. Current limits include 256 buffers per session, 1,000 entries and a 256 KiB history budget per buffer, 8,192 UTF-8 bytes per draft and 1 MiB per outbound batch. Check sizes in bytes before writing. Validate the entire batch before sending its first line. Keep secret-bearing buffers short-lived and zeroize them on drop.
- Preserve separate deadlines for dialing and TLS (20 seconds each), writes (10 seconds) and registration (120 seconds). After registration probe an idle server after 120 seconds and report a timeout at 240 seconds without inbound traffic. Distinguish a server ERROR from EOF, TLS failures and local timeouts.

## Wire format and negotiation

- `src/wire.rs` frames bytes before decoding. Handle fragmented reads, CRLF and lone LF. Reject NUL, bound incomplete frames, warn on invalid UTF-8 and resume at the next frame. Never reinterpret input as Latin-1. Send CRLF. Split long chat at grapheme boundaries within the 512-byte base line budget including CRLF. Tags have separate incoming and outgoing budgets of 8,191 and 4,096 bytes respectively.
- Accept extensible messages and more than 15 parameters. Reject client-supplied prefixes, numeric commands and line injection even through `/raw`. Preserve unknown replies in the server log. `/raw` support alone does not implement a command's semantics.
- Start CAP LS 302 before optional PASS, NICK and USER. Handle multiline capability lists, ACK/NAK and later NEW/DEL. Permit legacy registration without CAP when SASL is off. Answer server PING during registration and normal operation independently of CTCP. Count PONGs only after successful writes.
- `src/features.rs` interprets local 005 ISUPPORT updates and removals. Remote 105 replies cannot change local policy. Respect advertised CASEMAPPING, PREFIX, CHANMODES, CHANTYPES, STATUSMSG, target and length limits. Preserve original spelling on the wire. Use negotiated case mapping for comparisons, including supported PRECIS mappings. Do not assume every network uses ASCII, `#`, `@` and `+`.

## Channels, status and commands

- Maintain membership from NAMES and live JOIN, PART, KICK, QUIT, NICK and MODE events. Show the nicklist on the left, sorted by highest negotiated rank and then network-folded nickname. Prioritize chat in narrow terminals. Pin and wrap the topic above chat. Automatic NAMES, topic metadata, channel metadata and keepalives should update state quietly. Explicit queries still get visible answers.
- F2 or `/status` uses cached data for the selected server. Show endpoint, negotiated TLS group, connection, SASL result, current account, server information, MOTD, successful PONG count and disconnect reason. Keep the reason available until the next attempt. Route SaslServ notices and messages to the server log and status without opening a query. Service text cannot establish authentication success.
- `src/commands.rs` separates local actions from wire commands. Keep configuration, certificate, theme and connection commands local even when offline. Use `//` for a literal slash and `/raw CONNECT` for the remote operator command. Protect reserved commands against alias shadowing. Reject newlines, NUL, cycles and expansion beyond eight aliases. Apply ignores before opening new conversations. Batch moderation commands according to negotiated limits.

## Terminal input and history

- `src/windows_input.rs` and `src/windows_input/vt.rs` handle Windows console and VT input. ConPTY may interleave a key release between UTF-16 surrogate halves. Filter releases before decoding to preserve supplementary characters. Test pasted text, combining marks, emoji and cursor positions in terminal cells.
- Keep `/help` readable with real line breaks. Preserve independent drafts, scroll positions, wheel and drag behavior, and Older/Newer controls. F3 releases input capture for terminal selection. A bracketed paste goes into the draft for review with line breaks and tabs flattened. Touch depends on the terminal forwarding pointer events. Treat remote escape sequences as untrusted data.
- Store submitted input in memory per conversation, capped at 100 lines and 32 KiB of text. Record it before dispatch can change the active buffer. Exclude credentials and inspect aliases after expansion. Up/Down recall input, Esc restores the draft and cursor, and Ctrl+Up/Down scroll the nicklist. Keep status, export and PIN prompts independent. Clear input history with the matching scrollback.

## CTCP replies

- `src/chat/ctcp.rs` follows [Modern CTCP](https://modern.ircdocs.horse/ctcp.html) with [draft-oakley-irc-ctcp-02](https://datatracker.ietf.org/doc/html/draft-oakley-irc-ctcp-02) compatibility for empty actions and missing closing delimiters. Always close outgoing frames. Render ACTION, echo PING exactly, answer VERSION, TIME in UTC and CLIENTINFO. FINGER and USERINFO return only `Private`.
- Reply privately even to channel CTCP requests. Limit automatic responses to six per connection per ten seconds. Never auto-reply to notices, ignored senders, self echoes, unknown requests or DCC offers.
