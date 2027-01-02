# Customize themes

[Documentation](../README.md) / [Settings](README.md)

Use `/theme` to list palettes. Try `/theme Ember` in this session or use `/set Theme Ember` to keep it at startup. `/unset Theme` restores Harbor.

## Create a theme

Rustik loads the [starter palettes](../../themes/) and user themes through the same JSON loader. Each launch restores missing starters and preserves existing files.

| Build | Theme folder |
| --- | --- |
| Windows MSIX | `%LOCALAPPDATA%\Packages\<PackageFamilyName>\LocalState\themes` |
| Windows unpackaged | `%USERPROFILE%\.rustik\themes` |
| Linux | `~/.rustik/themes` |

1. Run `/theme export Harbor Midnight` to make a copy called `Midnight.json`. Use `/theme path` to find the folder.
2. Edit the copy with a UTF-8 text editor. You can also add your own JSON file using [Harbor.json](../../themes/Harbor.json) as a template. Give it a unique `Name`. Rustik selects themes by that field, ignoring case.
3. Run `/theme validate Midnight` to check the file on disk and see its minimum text contrast. A ratio below 4.5 to 1 produces a warning.
4. Run `/theme reload` and `/theme Midnight`. Later edits to the active theme only need `/theme reload`.

## Palette fields

All seven colors use `#RRGGBB`. The [Harbor palette](../../themes/Harbor.json) provides a complete example.

| Field | Use |
| --- | --- |
| `Base`, `Panel` | Chat and panel backgrounds |
| `Ink`, `Muted` | Ordinary text, timestamps, and hints |
| `Accent`, `Nick` | Active tab and your nickname, then other senders |
| `Alert` | Unread tabs and warnings |

Rustik preserves explicit IRC colors. It can supply a contrasting background for a sender’s foreground color.

## Restore a theme

- Use 1–48 letters, numbers, underscores, or hyphens for the name. Avoid Windows device names and theme subcommands.
- Limit the directory to 128 JSON files including starters, each up to 16 KiB.
- Check for links, invalid JSON, and duplicate names. Rustik keeps the first matching name in filename order.
- A failed edit leaves the active colors in place. An unavailable startup theme falls back to Harbor.

To verify the saved choice, restart and run `/config Theme`.
