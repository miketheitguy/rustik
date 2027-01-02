# Servers and sessions

[Documentation](../README.md) / [Chat](README.md)

**Table of contents**

- [Enable automatic connections](#enable-automatic-connections)
- [Connect or switch servers](#connect-or-switch-servers)
- [Choose a transport](#choose-a-transport)
- [Edit the server directory](#edit-the-server-directory)
- [Service destinations](#service-destinations)

A server session owns its connection, channels, and private conversations. Use `/connections` to find a server and **Tab** to switch conversations within it. Rustik supports up to 16 sessions.

## Enable automatic connections

Rustik starts offline by default. Type `/connect` to use your saved server now. To add a custom server to the menu, use `/servers add Office ircs://irc.example.org:7001`.

1. Press **F4** or enter `/networks`. Type part of a network name to filter the list. Backspace removes a character.
2. Use **↑** and **↓** or **Page Up** and **Page Down** to move. Press **Space** to toggle each network. Check the preferred URL before enabling a network. **PLAIN** connections are unencrypted.
3. Press **Enter** to save or **Esc** to discard changes. Current sessions stay open.

At the next launch Rustik opens one session per checked network in directory order, up to 16. Use `/connections` and `/switch 2` to move between them. Uncheck all networks to start offline again. If you manually enable more than 16, Rustik stays offline until you reduce the selection.

**Debug a missing connection.** Use `/connections` to distinguish an offline session from an inactive one. Check the preferred URL with `/servers show Office` and compare it with `/cert assignments`. A changed endpoint can trigger the [assignment check](../security/credentials.md#endpoint-selection) before Rustik opens a socket. For the implementation, follow [the startup path](../development/architecture.md#startup-sequence).

## Connect or switch servers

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

Windows and Linux support **6660–6669, 6697, and 7000** by default. Choose the transport explicitly on any of these ports. For example, `/connect ircs://irc.example.org:6667` uses TLS and `/connect irc://irc.example.org:7000` sends plaintext. Use the transport the server offers. A bare hostname with a port uses TLS.

For a hostname, Rustik [tries IPv6 and IPv4 addresses](../development/happy-eyeballs.md) automatically. If one route stalls, another address can connect while the first is pending. After changing VPNs, use `/reconnect` to refresh the addresses.

URLs accept bracketed IPv6 addresses and one UTF-8 channel. Rustik rejects embedded credentials. A failed TLS handshake never triggers a plaintext retry. Check **F2** before sending private information.

The startup password, automatic joins, and SASL settings stay with the configured TLS endpoint. Use [certificate assignments](../accounts/authentication.md#assign-certificates-to-networks) to authenticate elsewhere.

## Edit the server directory

Rustik seeds `servers.json` from the [bundled list](../../servers.json) on first use and rereads it on lookup. Use `/servers show Libera.Chat` to check the order. Rustik keeps the order within each transport and puts TLS first.

| Platform | Directory |
| --- | --- |
| Windows desktop | `%USERPROFILE%\.rustik\servers.json` |
| Windows MSIX | `LocalState\servers.json` in the package |
| Linux | `~/.rustik/servers.json` |

An array of URLs keeps the network manual. The menu saves enabled networks with `AutoConnect` and `Servers` in the same file. This example connects to Libera.Chat on startup and leaves Office offline.

```json
{
  "Libera.Chat": {"AutoConnect": true, "Servers": ["ircs://irc.libera.chat:6697"]},
  "Office": ["ircs://irc.example.org:7001"]
}
```

On Linux, restart after introducing a port outside the [startup port list](../security/linux.md#network-access). Editing the directory cannot widen the running sandbox.

## Service destinations

Use `/services` for live destinations and `/config ServiceAliases` for saved mappings. The following command replaces the entire map. Restart to apply it.

```text
/set ServiceAliases {"ExampleNet":{"ns":"Accounts","os":null},"ircs://irc.example.org:6697":{"cs":"Channels@services.example.org"}}
```

Each mapping applies to both spellings of a shortcut. Use one nickname or a network-supported `nick@server` target. A JSON `null` disables the pair. A URL rule takes precedence over a network rule for the same service. Names come from the local server list. Direct URLs and startup profiles inherit network rules only when the endpoint uniquely matches a directory entry. `/unset ServiceAliases` restores the defaults on restart.

Use [SASL](../accounts/authentication.md) for automatic sign-in. A shortcut such as `/ns` sends a message to a network service. Its destination matters when you supply account information.
