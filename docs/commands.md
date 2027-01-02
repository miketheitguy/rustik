# Keyboard and command reference

Enter slash commands in the input box. Press Enter to submit. Start a message with `//` to send a literal slash. Type `/help` for the in-client list.

[Documentation](README.md) · [Connections](servers.md) · [Profile](configuration.md) · [Certificates](certificates.md) · [Themes](themes.md)

Jump to [keys](#keyboard-and-mouse), [messages](#conversations-and-messages), [aliases](#aliases-and-services), [moderation](#channel-moderation), [CTCP](#ctcp), or [status](#server-status).

## Keyboard and mouse

| Input | Action |
| --- | --- |
| F4 or `/networks` | [Choose networks for autoconnect](servers.md#autoconnect). Space toggles, Enter saves, Esc cancels |
| F2 or `/status` | Show the selected server’s live status. Esc or F2 returns to chat |
| Tab / Shift+Tab | Switch conversations, keeping each draft |
| Wheel or vertical drag | Scroll chat, the nicklist, F2 status or local certificate output |
| Older / Newer | Move eight rows through chat |
| Up / Down | Recall older or newer messages and commands from this conversation |
| Esc while browsing input | Restore the unsent draft and cursor. Down past the newest line also restores them |
| Ctrl+Up / Ctrl+Down | Scroll the channel nicklist one row at a time |
| Page Up / Page Down | Move through the last 1,000 entries in this conversation |
| Left / Right, Home / End | Move the cursor |
| Ctrl+U / Ctrl+L | Clear the draft / redraw the screen |
| F3 | Pause for terminal selection. F3 or Esc resumes |
| Ctrl+Q or `/quit bye` | Send QUIT and restore the terminal. Ctrl+C also quits on Linux |

The wheel scrolls three rows in the pane under the pointer. **Older** and **Newer** appear at 34 columns or wider. Dragging stays in the original pane until you release. Touch support depends on the terminal forwarding pointer events.

### Recall a line

Each server log, channel, and private conversation has its own input history. Press **↑**, edit the recalled line, then press Enter. **Esc** or **↓** past the newest entry restores the draft and cursor. Edits leave the original history entry intact.

Rustik keeps up to 100 lines or 32 KiB per conversation in memory. It skips blank lines, consecutive duplicates, recognized credentials, keyed joins, raw commands, alias definitions, and `/set` changes. Rustik masks keyed JOIN and MODE input, refuses it in aliases and hides parameters of live channel key changes in scrollback. Ordinary messages can still contain secrets. Use `/clear` to clear history and scrollback.

### Copy and paste

In [Windows Terminal](https://learn.microsoft.com/en-us/windows/terminal/selection), use these [clipboard shortcuts](https://learn.microsoft.com/en-us/windows/terminal/customize-settings/actions).

| Task | Keys |
| --- | --- |
| Select during live chat | Hold **Shift** and drag |
| Select a stable view | Press **F3**, drag, then press **Ctrl+Shift+C** to copy. **Esc** resumes live updates. |
| Paste at the cursor | Press **Ctrl+Shift+V**, review the draft, then press Enter |

Rustik keeps answering PINGs during selection. Bracketed paste flattens line breaks and tabs into spaces. Drafts accept up to 8,192 UTF-8 bytes.

If a touchscreen scrolls the host terminal, use the on-screen paging controls or the [Windows virtual touchpad](https://support.microsoft.com/en-us/windows/hardware/input-devices/enable-and-disable-the-virtual-touchpad-in-windows).

## Conversations and messages

| Command | Action |
| --- | --- |
| `/go 0`, `/go #lobby` | Select the server log or a named conversation |
| `/join #lobby`, `/part` | Join a channel or leave the current one |
| `/query Ada`, `/msg Ada hello` | Open a conversation or send a direct message |
| `/me waves`, `/rgb 59e4bf hello` | Send an action or an IRC hex-color message |
| `/go 2`, `/close` | Select a buffer by number or close a query or parted channel |
| `/notice Ada hello`, `/say hello` | Send a notice or send text to the current conversation |
| `/whois Ada`, `/whowas Ada`, `/list` | Show replies in the requesting conversation |
| `/nick Juniper`, `/away In a meeting`, `/away` | Request a live nickname, set away, or return |
| `/names #lobby`, `/topic #lobby` | Request names or the topic explicitly |
| `/find A*`, `/features` | Count matches and show up to 100 nicknames within 8 KiB, or inspect server features |
| `/ignore Ada`, `/ignore *!*@*.example.org` | Hide matching messages, notices, tag messages and invitations |
| `/ignore`, `/unignore Ada` | List masks or remove a mask |
| `/clear`, `/clear -all` | Clear scrollback, input history and unread counts for this conversation or all conversations on this server |
| `/help`, `/help topic`, `/raw HELP` | Read local help or ask the server for help |

The topic stays above chat. The nicklist uses the server’s highest prefix rank first, then its nickname ordering. Below 24 columns Rustik hides the list to preserve chat space. Server timestamps use UTC.

## Aliases and services

| Command | Action |
| --- | --- |
| `/alias hi /msg $1 Hello $2`, `/hi Ada 🌍` | Define and run a shortcut. Local session commands remain local. Type /connectcert directly |
| `/alias`, `/alias hi`, `/unalias hi` | List, inspect or remove aliases |
| `/services`, `/ns HELP CERT` | List the current service targets or ask NickServ about certificates |

Aliases and ignores survive a reconnect in the same session. Templates accept `$1` through `$9`, `$*` for all arguments, and `$$` for a literal dollar sign. With no placeholder, Rustik appends the arguments. Keep credentials out of aliases.

On Libera.Chat, `/ns HELP CERT` and `/nickserv HELP CERT` both send `PRIVMSG NickServ :HELP CERT`. With no arguments, shortcuts send `HELP`. A server's own NS command is available through `/raw NS HELP` when supported.

| Short | Long | Default target |
| --- | --- | --- |
| `/ns` | `/nickserv` | NickServ |
| `/cs` | `/chanserv` | ChanServ |
| `/ms` | `/memoserv` | MemoServ |
| `/os` | `/operserv` | OperServ |
| `/hs` | `/hostserv` | HostServ |
| `/bs` | `/botserv` | BotServ |

To change a target or disable a shortcut, see [Service routing](servers.md#service-routing).

## Channel moderation

Many networks require channel privileges for these commands. Shortcuts accept an optional channel before the targets. A bare nickname in a ban becomes `nick!*@*`.

| Command | Action |
| --- | --- |
| `/op Ada Bob`, `/deop #lobby Ada` | Grant or remove channel operator status |
| `/voice Ada`, `/devoice Ada` | Grant or remove voice |
| `/ban`, `/ban Ada`, `/unban *!*@host` | Request the ban list, set a ban or remove a ban |
| `/except`, `/except Ada`, `/unexcept Ada` | Query, add or remove a ban exception |
| `/invex`, `/invex Ada`, `/uninvex Ada` | Query, add or remove an invite exception |
| `/masks [#room]` | Show locally observed masks, including live changes |
| `/join !!room`, `/creator !ABCDEroom` | Request creation of an RFC 2811 safe channel or look up its creator |
| `/silence +*!*@host` | Request server-side filtering where SILENCE is advertised |
| `/kick #lobby Ada reason`, `/mode #lobby +o Ada` | Kick a member or set a mode |
| `/topic #lobby Summer meetup` | Set the channel topic |

## CTCP

Use the client-to-client protocol (CTCP) for actions and client queries.

| Command | Action |
| --- | --- |
| `/ctcp Ada PING` | Measure round-trip time to Ada. Add a custom token after PING if desired. |
| `/ctcp Ada VERSION`, `/ctcp Ada TIME`, `/ctcp Ada CLIENTINFO` | Ask for client software, the time, or supported CTCP commands |
| `/ctcp Ada FINGER`, `/ctcp Ada USERINFO` | Ask for user information. Rustik answers both with `Private`. |
| `/ctcp #lab ACTION waves`, `/ctcpreply Ada PING hello` | Send an action to a specific target or a private CTCP reply |

Incoming PING echoes its payload, VERSION reports the client version, TIME uses UTC, and CLIENTINFO lists supported commands. ACTION displays an emote. FINGER and USERINFO return `Private`. DCC offers never start a transfer.

See [reply limits](security/input.md#automatic-responses), [Modern CTCP](https://modern.ircdocs.horse/ctcp.html), and the [compatibility draft](https://datatracker.ietf.org/doc/html/draft-oakley-irc-ctcp-02).

## Server status

**F2** shows the selected server’s endpoint, TLS details, account, SASL result, and message of the day (MOTD). Opening it reads cached replies. Use `/motd` for a fresh copy.

- Use **↑/↓**, **Page Up/Page Down**, or **Home/End** to scroll status. **Esc** returns to your draft.
- Status retains up to 256 MOTD lines or 64 KiB and the latest 16 SaslServ messages. A service message alone does not change the recorded SASL result.
- **PONGs sent** counts successful replies to server PINGs. After a disconnect, the count and reason remain until the next attempt.

Use `/go 0` for unassociated replies. To send an IRC command directly, use `/raw COMMAND arguments` or `/quote COMMAND arguments`. For example, an IRC operator can use `/raw CONNECT hub 6697` to ask the server to connect to a server named `hub`. Rustik still validates outbound lines.
