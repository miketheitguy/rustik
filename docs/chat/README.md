# Chat and connections

[Documentation](../README.md) / Chat

A **session** is your connection to a server. Each session has a server log, channels and private conversations. You can join several channels without opening another connection.

## Find your way around

Imagine you're writing in `#rust` when someone sends you a private message.

1. Press **Tab** to switch conversations. Rustik keeps the unfinished draft in the channel.
2. Check the selected conversation before replying. Everyone in a channel can see what you send there. A private message still passes through the server.
3. Enter `/go #rust` to return to your draft. Press **↑** to recall a previous line or **Esc** while browsing history to recover the draft.
4. To see replies from the server, enter `/go 0`. For connection and account details, press **F2**.

## Switch networks

Use `/connections` to list sessions and `/switch 2` to select the second one. **Tab** stays within the selected session. If a server disconnects, use `/reconnect` to retry that destination. Use **F4** to [choose which networks start next time](servers.md#autoconnect).

## Leave at the right level

| Command | What ends | What stays open |
| --- | --- | --- |
| `/part` | Your membership in the current channel | The connection and other channels |
| `/disconnect` | The selected server connection | Rustik and your other sessions |
| `/quit` | All server connections and Rustik | Your saved profile remains on disk or in the registry |

## Look up a control

- [Keyboard, mouse and clipboard](keyboard.md) covers scrolling, copying and draft history.
- [Commands](commands.md) covers messages, aliases, moderation and status.
- [Servers and sessions](servers.md) covers connection commands, network URLs and the server directory.
- [Troubleshoot the terminal](../troubleshooting.md#terminal) if input or display behaves unexpectedly.
