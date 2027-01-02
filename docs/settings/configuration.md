# Find and edit your profile

[Documentation](../README.md) / [Settings](README.md)

**Table of contents**

- [Profile lookup order](#profile-lookup-order)
- [Create a JSON profile](#create-a-json-profile)
- [Edit your profile](#edit-your-profile)
  - [Change servers and channels](#change-servers-and-channels)
  - [Configure ident](#configure-ident)
  - [Set account credentials](#set-account-credentials)

Run `/config` to see which profile Rustik loaded. All sessions edit that same startup profile, including while offline. A connection to another server does not change the file or registry location.

The profile stores identity, the default TLS destination and authentication. [`servers.json`](../chat/servers.md#edit-the-server-directory) stores network URLs and autoconnect selections. Changing the default server does not enable autoconnect.

## Profile lookup order

Rustik reads one complete profile. If it can’t read or parse the selected profile, startup stops. It never merges sources. Some errors, such as spaces in a username, surface when Rustik prepares to register. The session stays offline. Correct the setting and restart.

| Build | Lookup order |
| --- | --- |
| Windows desktop | `RUSTIK_CONFIG` → `HKCU\Software\rustik` → `%APPDATA%\rustik\config.json` → first-run setup |
| Windows MSIX | AppContainer registry value `RustikProfile` → accessible `HKCU\Software\rustik` → `LocalState\config.json` → first-run setup |
| Linux | `RUSTIK_CONFIG` → `$XDG_CONFIG_HOME/rustik/config.json` or `~/.config/rustik/config.json` → first-run setup |

If Windows denies access when Rustik first opens `HKCU\Software\rustik`, Rustik silently checks the JSON file listed for your build. If the file is missing, first-run setup opens.

- **Desktop** tries to create the registry key when you save. It checks for existing settings before writing and reads back the saved profile before connecting.
- **MSIX** saves a separate private profile. Your desktop settings stay where they are.

If you use a custom Linux path, check the [Ubuntu AppArmor rules](../security/apparmor.md#allow-a-custom-file) before upgrading or changing the profile location.

On unpackaged builds, `RUSTIK_CONFIG` must name an existing file by absolute path. MSIX uses the package state directory under `%LOCALAPPDATA%\Packages\PACKAGE_FAMILY_NAME\LocalState`. Find the family name with `Get-AppxPackage Rustik.Client | Select-Object PackageFamilyName`.

Windows setup defaults to the registry. The AppContainer stores the complete JSON document in one string value. The desktop registry uses individual named values. See [Windows profile access](../security/windows.md#profile-access) for the difference.

## Create a JSON profile

Save UTF-8 JSON up to 1 MiB. Use the exact field names shown below. Rustik rejects unknown fields. Replace `YourNick` with a valid nickname.

```json
{
  "Server": "irc.libera.chat",
  "Nick": "YourNick"
}
```

See the [JSON example](../../config.example.json) and [desktop registry example](../../config.example.reg) for additional fields.

## Edit your profile

Rustik coordinates file edits through locks. Windows registry edits share a lock when both copies use the same data folder. If another copy is saving, wait and try again. Restart to reload a stale profile. Leave the empty lock files beside Windows JSON profiles and `servers.json` in place. External editors can ignore these locks.

Use `/config Nick` to read a value. `/set` saves immediately. `/unset` removes an optional value or restores its default. Names are case-insensitive in the editor.

| Example | Effect |
| --- | --- |
| `/set Nick Juniper` | Save the startup nickname. Use `/nick Juniper` separately to request a live change. |
| `/set AltNick Juniper_` | Save a backup nickname. Use `/unset AltNick` to disable the retry. |
| `/unset Email` | Remove the local email address from the saved profile. |
| `/set User jun`, `/set RealName Juniper Lee` | Set registration details. `Username` and `Nickname` also work. |
| `/set Theme Dusk`, `/unset Theme` | Save and apply a theme in this session or restore Harbor. |

### Change servers and channels

| Example | Effect |
| --- | --- |
| `/set Server irc.libera.chat`, `/set Port 6697` | Set the TLS endpoint. Clear authentication before switching hosts or ports, including `/unset Port`. |
| `/set Join #rust,#help`, `/unset Join` | Replace or remove the autojoin list. |

### Configure ident

| Example | Effect |
| --- | --- |
| `/set IdentUser jun`, then `/set IdentEnabled on` | Configure the alias before enabling ident. |
| `/set IdentUsers {"Libera.Chat":"work"}` | Replace the JSON object of per-network or per-URL aliases. |
| `/set IdentLocalPort 113`, `/set IdentGatewayMode Auto`, `/set IdentTimeoutSeconds 30` | Configure ident. Both IPv4 and IPv6 need port 113 in Auto mode. |

### Set account credentials

| Example | Effect |
| --- | --- |
| `/set Thumbprint <hex>` | Select SASL EXTERNAL by SHA-256 or SHA-512 fingerprint. Windows also accepts 40-digit Personal store thumbprints. |
| `/set SaslAuthzid jun` | Choose an optional EXTERNAL authorization identity. |
| `/set Sasl PLAIN jun`, `/set Sasl NONE` | Select a PLAIN account or clear the direct login. [Certificate assignments](../accounts/authentication.md#assign-certificates-to-networks) still apply. |
| `/set UseServerPassword on` | Enable PASS using the configured password source. |

Each edit must leave a valid profile. Disable ident before removing its alias. Restart after changing connection settings or editing the file externally. Reconnecting uses the running profile. On Linux, edit PEM paths and sandbox policy in JSON.

See [all profile fields](fields.md#field-types) or [allow another Linux port](sandbox.md#allow-extra-linux-ports).
