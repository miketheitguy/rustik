# Servers and sessions

A server session owns its connection, channels, and private conversations. Use `/connections` to find a server and **Tab** to switch conversations within it. Rustik supports up to 16 sessions.

[Documentation](README.md) · [Commands](commands.md) · [Connection security](security/transport.md)

## Connect or switch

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
| `/connect`, `/reconnect` | Return to the saved startup destination or retry the last destination |
| `/quit bye` | Close all sessions and exit |

Connecting to another destination while online leaves the original session running. Reconnecting preserves drafts and history and requests configured and previously joined channels. An interrupted rejoin preserves the assigned safe-channel name. Rejoin keyed channels manually if needed. At the buffer limit Rustik warns in the server log and skips new conversations. Close an unused buffer to make room. Reusing an offline session for another host, port, or transport resets its buffers, aliases, and ignores.

## Choose a transport

| Input | Selection |
| --- | --- |
| Network name | First TLS entry, or plaintext if the list contains only plaintext URLs |
| Host with optional port | TLS. If you omit the port, Rustik uses the saved port for your startup host and 6697 for other hosts. |
| `ircs://irc.libera.chat:6697/%23rust` | TLS and an optional channel. An `ircs://` URL without a port always uses 6697. `%23` encodes the leading `#` |
| `irc://irc.example.org` | Plaintext, default port 6667 |

URLs accept bracketed IPv6 addresses and one UTF-8 channel. Rustik rejects embedded credentials. A failed TLS handshake never triggers a plaintext retry. Check **F2** before sending private information.

The startup password, custom Linux trust roots, automatic joins, and SASL settings stay with the configured TLS endpoint. Use [certificate assignments](authentication.md#assign-certificates-to-networks) to authenticate elsewhere.

## Edit the directory

Rustik seeds `servers.json` from the [bundled list](../servers.json) on first use and rereads it on lookup. Use `/servers show Libera.Chat` to check the order. Rustik keeps the order within each transport and puts TLS first.

| Platform | Directory |
| --- | --- |
| Windows desktop | `%USERPROFILE%\.rustik\servers.json` |
| Windows MSIX | `LocalState\servers.json` in the package |
| Linux | `~/.rustik/servers.json` |

Each entry maps a network name to an array of URLs. For example, this is a complete one-network directory.

```json
{
  "Libera.Chat": ["ircs://irc.libera.chat:6697"]
}
```

On Linux, restart after introducing a port outside the [startup port list](security/linux.md#network-access). Editing the directory cannot widen the running sandbox.

## Service routing

Use `/services` for live destinations and `/config ServiceAliases` for saved mappings. The following command replaces the entire map. Restart to apply it.

```text
/set ServiceAliases {"ExampleNet":{"ns":"Accounts","os":null},"ircs://irc.example.org:6697":{"cs":"Channels@services.example.org"}}
```

Each mapping applies to both spellings of a shortcut. Use one nickname or a network-supported `nick@server` target. A JSON `null` disables the pair. A URL rule takes precedence over a network rule for the same service. Names come from the local server list. Direct URLs and startup profiles inherit network rules only when the endpoint uniquely matches a directory entry. `/unset ServiceAliases` restores the defaults on restart.

Use [SASL](authentication.md) for automatic sign-in. A shortcut such as `/ns` sends a message to a network service. Its destination matters when you supply account information.
