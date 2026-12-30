# Profiles, networks and themes

Follow the [repository instructions](../../AGENTS.md). Code paths and commands start at the repository root.

## Setup and storage

- `src/config.rs`, `src/config/setup.rs` and `src/config/editor.rs` implement one startup profile shared across sessions. Select one source. A missing profile permits fallback. A malformed or unreadable profile must fail visibly to avoid silently switching identities. Validate every edit, check for competing edits and verify first-run persistence before connecting.
- First launch asks for Nick, AltNick, User, RealName and a local-only Email with a generated `@example.invalid` default. Keep email out of the connection configuration. List bundled TLS networks with Libera.Chat first and allow a custom TLS endpoint. Accept defaults with Enter or cancel before saving with `/quit`. Never require manual profile creation. Retry AltNick only once for a rejection of the pending nickname before welcome.
- Desktop Windows defaults to `HKCU\Software\rustik`, then `%APPDATA%\rustik\config.json`. Linux uses `$XDG_CONFIG_HOME/rustik/config.json` or `~/.config/rustik/config.json` with private first-run directory/file modes 0700/0600. Only unpackaged builds honor an explicit absolute `RUSTIK_CONFIG`. The selected file must exist.
- Isolated Windows first reads `RustikProfile` from `GetAppContainerRegistryLocation`. It holds the entire JSON profile in one `REG_SZ` so related SASL fields change together. Only if absent, check legacy HKCU, then `LocalState\config.json`, then setup. Preserve existing sources. Offer JSON explicitly if first-run registry creation fails and the value is still absent.
- On both Windows builds, if the initial HKCU open returns `ERROR_ACCESS_DENIED`, silently try the default JSON file, then setup. Desktop setup may create a missing key. Check for existing settings before writing. Errors reading an opened key, accessing the private store or verifying a save must fail the operation.
- Keep `src/config/package_registry.rs` separate from desktop registry code. AppContainer and HKCU are distinct stores. Do not depend on automatic merging, broad HKCU grants or transacted registry calls in MSIX. Error 6801 occurred on the transacted path. Query on read, request write rights only when saving, re-read after initialization and report the actual failing operation.
- `/config`, `/set` and `/unset` edit saved settings locally, including offline. Serialize the startup profile, never a session target that may have another host and stripped credentials. A saved nick differs from a live `/nick`. Restart for transport, credentials, ident and sandbox changes. A reconnect uses the running profile. Keep passwords out of profiles, command history and aliases. Clear authentication and custom trust settings before changing the saved endpoint.

## Servers and connections

- `src/servers.rs` loads editable `servers.json` under `~/.rustik` on ordinary builds and LocalState on MSIX. Seed only when missing. `/servers` manages the list. `tools/networks.py` refreshes the bundled [netsplit.de](https://netsplit.de/networks/) snapshot with operator-documented TLS ports. Review the diff and retain Libera.Chat support.
- Accept network names, hostnames and full IRC URLs including bracketed IPv6 and an optional UTF-8 channel. Reject embedded credentials. Prefer the first TLS endpoint in directory order. Profiles and bare hosts use TLS. Explicit `irc://` or plaintext-only directory entries use visibly labeled plaintext without profile credentials. URL defaults are 6697 and 6667. A bare startup hostname inherits its saved port. Other bare hosts default to 6697. Never retry TLS failure as plaintext.

## Service commands and themes

- `src/services.rs` implements `/ns`, `/nickserv` and related shortcuts as local PRIVMSG mappings. URL overrides beat network overrides. Require a unique directory match to infer a network. Mask recognized credential commands, refuse them on plaintext or with multiple recipients and never automate NickServ password submission.
- `src/theme.rs` loads Harbor, Dusk, Ember, Glacier and Paper through the same UTF-8 JSON loader as custom themes. Seed missing files under the data directory's `themes/` without overwriting edits. Preserve the last usable palette on reload failure. Harbor is the default. `/theme` changes the running UI and `/set Theme` persists the choice.
