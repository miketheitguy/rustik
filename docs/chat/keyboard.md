# Keyboard, mouse and clipboard

[Documentation](../README.md) / [Chat](README.md)

**Table of contents**

- [Keyboard and mouse controls](#keyboard-and-mouse-controls)
  - [Recall a line](#recall-a-line)
  - [Copy and paste text](#copy-and-paste-text)

Each conversation has its own draft and history. Switch with **Tab** and return with **Shift+Tab**. Press **Esc** while browsing old input to recover your draft.

## Keyboard and mouse controls

| Input | Action |
| --- | --- |
| F4 or `/networks` | [Choose networks for autoconnect](servers.md#enable-automatic-connections). Space toggles, Enter saves, Esc cancels |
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

### Copy and paste text

In [Windows Terminal](https://learn.microsoft.com/en-us/windows/terminal/selection), use these [clipboard shortcuts](https://learn.microsoft.com/en-us/windows/terminal/customize-settings/actions).

| Task | Keys |
| --- | --- |
| Select during live chat | Hold **Shift** and drag |
| Select a stable view | Press **F3**, drag, then press **Ctrl+Shift+C** to copy. **Esc** resumes live updates. |
| Paste at the cursor | Press **Ctrl+Shift+V**, review the draft, then press Enter |

Rustik keeps answering PINGs during selection. Bracketed paste flattens line breaks and tabs into spaces. Drafts accept up to 8,192 UTF-8 bytes.

If a touchscreen scrolls the host terminal, use the on-screen paging controls or the [Windows virtual touchpad](https://support.microsoft.com/en-us/windows/hardware/input-devices/enable-and-disable-the-virtual-touchpad-in-windows).
