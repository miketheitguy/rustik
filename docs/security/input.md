# IRC input and terminal privacy

[Documentation](../README.md) / [Security](README.md)

**Table of contents**

- [Message boundaries](#message-boundaries)
- [Resource limits](#resource-limits)
- [Local input](#local-input)
- [Network delays](#network-delays)
- [Automatic responses](#automatic-responses)

A terminal uses the same stream for visible text and instructions such as moving the cursor. A remote user who sets a channel topic should have no control over your terminal. Rustik checks message boundaries before decoding text and decides which formatting reaches the screen.

[Follow an example message](message.md) for the design rationale. For an accidental disclosure, start with [what stays in local history](#local-input).

## Message boundaries

**Test recovery with two lines.** Feed the parser a line containing a NUL, followed by `PING :ok` on its own line. The first line must disappear, including everything after the NUL. The next line must parse normally. [The fuzz fixture](../../fuzz/fuzz_targets/irc.rs) checks this recovery after each generated input.

[The framer](../../src/wire.rs) collects bytes through LF, removes a trailing CR, and then decodes UTF-8. A multibyte character can cross TCP reads. Invalid UTF-8 produces a warning and drops that line. Oversized input or a NUL is discarded through the next delimiter so a partial tail cannot become a separate command.

[The renderer](../../src/style.rs) translates supported IRC formatting into Ratatui styles and removes other control characters. This keeps terminal escape commands out of displayed remote text. Valid Unicode can still contain visually confusing characters.

## Resource limits

| Scope | Bound | Reason |
| --- | --- | --- |
| IRC message body | 510 bytes before CRLF | Preserve wire framing. Long chat text splits at grapheme boundaries. |
| IRCv3 tag section | Up to 8,191 inbound bytes including the separator and 4,096 outbound including the separator | Budget tag data separately from message text |
| Draft | 8,192 UTF-8 bytes | Bound editing and paste work |
| Outbound batch | 1 MiB | Validate the batch before writing it to the socket |
| Conversation | 1,000 log entries and a 256 KiB retention budget | Bound scrollback. A single large entry can occupy a buffer alone. |
| Recalled input | 100 lines or 32 KiB per conversation | Keep editable history separate from remote text |
| Session | 256 buffers including the server | Bound growth from incoming conversations |
| Client | 16 server sessions | Bound concurrent work |

See [chat state](../../src/chat.rs), [input history](../../src/chat/recall.rs), and [outbound writes](../../src/main.rs). Excessive state can stop a session. Use `/close` for unused queries.

## Local input

- [Bracketed paste](../../src/ui.rs) flattens line breaks and tabs into spaces. Review the draft before pressing Enter. Terminal support matters.
- Rustik masks channel keys in `JOIN` and `MODE` and hides key changes in scrollback. If you paste a password into ordinary chat text, the client cannot infer that it is a secret.
- [History eligibility](../../src/commands.rs) checks expanded aliases before recording the original spelling. Sensitive service commands, raw input, and keyed joins are excluded. A private conversation still retains ordinary messages.
- [Service shortcuts](../../src/services.rs) use destinations from the local profile and server directory. A server cannot reroute `/ns` by changing its advertised `NETWORK` name.
- Recognized credential commands require TLS and a single recipient. Unknown service syntax or arbitrary server replies can still expose sensitive data.
- PIN and export dialogs consume input outside the normal chat editor. `/clear` removes the current history and scrollback. It cannot erase terminal recordings, clipboard history, remote logs, or an already sent message.

## Network delays

[Each connection](../../src/session.rs) holds at most 1,024 batches and 1 MiB of queued data. A batch has a ten-second write deadline. Rustik retains the byte offset across partial writes so it can poll another session without resending the prefix. On shutdown all connections share two seconds to finish.

- A local echo means the batch entered the queue. A later write can still fail.
- [Reply routing](../../src/replies.rs) tracks the original conversation. If you close it, a delayed reply goes to the server window even if you reopen a chat with the same name.
- Use `/names` to refresh an incomplete roster. Check server replies before relying on a stale ban or exception list.
- [Reconnect](../chat/servers.md#connect-or-switch-servers) preserves drafts for the same destination. Reusing the session for a different host, port or transport resets conversation state.

## Automatic responses

[CTCP](../../src/chat/ctcp.rs) responds privately, including to requests in joined channels. Six replies per ten seconds per connection limit amplification. FINGER and USERINFO return `Private`. VERSION identifies the client, TIME reports UTC, and PING echoes its payload. Unknown commands and notices receive no automatic reply. DCC offers initiate no transfer.

IRC server PING is separate from CTCP. The [terminal test](../../tests/terminal.py) checks that Rustik answers a local server while you scroll or select text. The [handshake test](../../src/vault/tests/handshake.rs) simulates a slow YubiKey prompt and checks that the runtime can still handle `/status` and generate a PONG.
