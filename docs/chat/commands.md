# Command reference

[Documentation](../README.md) / [Chat](README.md)

**Table of contents**

- [Messages and conversations](#messages-and-conversations)
  - [Channel and user commands](#channel-and-user-commands)
- [Aliases and services](#aliases-and-services)
- [Channel moderation](#channel-moderation)
- [CTCP requests](#ctcp-requests)
- [Server status](#server-status)

Enter slash commands in the input box. Press Enter to submit. Start a message with `//` to send a literal slash. Type `/help` for the in-client list.

See [keyboard controls](keyboard.md) for shortcuts. For network commands such as `/connect` and `/switch`, see [servers and sessions](servers.md#connect-or-switch-servers). For persistent settings, see [profile commands](../settings/configuration.md#edit-your-profile) and [certificate commands](../accounts/certificates.md#certificate-commands).

## Messages and conversations

| Command | Action |
| --- | --- |
| `/go 0`, `/go #lobby` | Select the server log or a named conversation |
| `/join #lobby`, `/part` | Join a channel or leave the current one |
| `/query Ada`, `/msg Ada hello` | Open a conversation or send a direct message |
| `/me waves`, `/rgb 59e4bf hello` | Send an action or an IRC hex-color message |
| `/go 2`, `/close` | Select a buffer by number or close a query or parted channel |
| `/notice Ada hello`, `/say hello` | Send a notice or send text to the current conversation |
| `/whois Ada`, `/whowas Ada`, `/list` | Show replies in the requesting conversation |

### Channel and user commands

| Command | Action |
| --- | --- |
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

To change a target or disable a shortcut, see [Service routing](servers.md#service-destinations).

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

## CTCP requests

Use the client-to-client protocol (CTCP) for actions and client queries.

| Command | Action |
| --- | --- |
| `/ctcp Ada PING` | Measure round-trip time to Ada. Add a custom token after PING if desired. |
| `/ctcp Ada VERSION`, `/ctcp Ada TIME`, `/ctcp Ada CLIENTINFO` | Ask for client software, the time, or supported CTCP commands |
| `/ctcp Ada FINGER`, `/ctcp Ada USERINFO` | Ask for user information. Rustik answers both with `Private`. |
| `/ctcp #lab ACTION waves`, `/ctcpreply Ada PING hello` | Send an action to a specific target or a private CTCP reply |

Incoming PING echoes its payload, VERSION reports the client version, TIME uses UTC, and CLIENTINFO lists supported commands. ACTION displays an emote. FINGER and USERINFO return `Private`. DCC offers never start a transfer.

See [reply limits](../security/input.md#automatic-responses), [Modern CTCP](https://modern.ircdocs.horse/ctcp.html), and the [compatibility draft](https://datatracker.ietf.org/doc/html/draft-oakley-irc-ctcp-02).

## Server status

**F2** shows the selected server’s endpoint, TLS details, account, SASL result, and message of the day (MOTD). Opening it reads cached replies. Use `/motd` for a fresh copy.

- Use **↑/↓**, **Page Up/Page Down**, or **Home/End** to scroll status. **Esc** returns to your draft.
- Status retains up to 256 MOTD lines or 64 KiB and the latest 16 SaslServ messages. A service message alone does not change the recorded SASL result.
- **PONGs sent** counts successful replies to server PINGs. After a disconnect, the count and reason remain until the next attempt.

Use `/go 0` for unassociated replies. To send an IRC command directly, use `/raw COMMAND arguments` or `/quote COMMAND arguments`. For example, an IRC operator can use `/raw CONNECT hub 6697` to ask the server to connect to a server named `hub`. Rustik still validates outbound lines.
