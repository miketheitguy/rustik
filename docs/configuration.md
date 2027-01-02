# Configuration reference

Run `/config` to see which profile Rustik loaded. All sessions edit that same startup profile, including while offline. A connection to another server does not change the file or registry location.

**Which file should I edit?** The profile stores identity, the default TLS destination and authentication. [`servers.json`](servers.md#edit-the-directory) stores network URLs and autoconnect selections. Changing the default server does not enable autoconnect.

[Documentation](README.md) · [Authentication](authentication.md) · [Themes](themes.md) · [Ident](identd.md)

## Profile lookup

Rustik reads one complete profile. If it can’t read or parse the selected profile, startup stops. It never merges sources. Some errors, such as spaces in a username, surface when Rustik prepares to register. The session stays offline. Correct the setting and restart.

| Build | Lookup order |
| --- | --- |
| Windows desktop | `RUSTIK_CONFIG` → `HKCU\Software\rustik` → `%APPDATA%\rustik\config.json` → first-run setup |
| Windows MSIX | AppContainer registry value `RustikProfile` → accessible `HKCU\Software\rustik` → `LocalState\config.json` → first-run setup |
| Linux | `RUSTIK_CONFIG` → `$XDG_CONFIG_HOME/rustik/config.json` or `~/.config/rustik/config.json` → first-run setup |

If Windows denies access when Rustik first opens `HKCU\Software\rustik`, Rustik silently checks the JSON file listed for your build. If the file is missing, first-run setup opens.

- **Desktop** tries to create the registry key when you save. It checks for existing settings before writing and reads back the saved profile before connecting.
- **MSIX** saves a separate private profile. Your desktop settings stay where they are.

If you use a custom Linux path, check the [Ubuntu AppArmor rules](security/apparmor.md#allow-a-custom-file) before upgrading or changing the profile location.

On unpackaged builds, `RUSTIK_CONFIG` must name an existing file by absolute path. MSIX uses the package state directory under `%LOCALAPPDATA%\Packages\PACKAGE_FAMILY_NAME\LocalState`. Find the family name with `Get-AppxPackage Rustik.Client | Select-Object PackageFamilyName`.

Windows setup defaults to the registry. The AppContainer stores the complete JSON document in one string value. The desktop registry uses individual named values. See [Windows profile access](security/windows.md#profile-access) for the difference.

## Minimal JSON profile

Save UTF-8 JSON up to 1 MiB. Use the exact field names shown below. Rustik rejects unknown fields. Replace `YourNick` with a valid nickname.

```json
{
  "Server": "irc.libera.chat",
  "Nick": "YourNick"
}
```

See the [JSON example](../config.example.json) and [desktop registry example](../config.example.reg) for additional fields.

## Edit settings in Rustik

Rustik coordinates file edits through locks. Windows registry edits share a lock when both copies use the same data folder. If another copy is saving, wait and try again. Restart to reload a stale profile. Leave the empty lock files beside Windows JSON profiles and `servers.json` in place. External editors can ignore these locks.

Use `/config Nick` to read a value. `/set` saves immediately. `/unset` removes an optional value or restores its default. Names are case-insensitive in the editor.

| Example | Effect |
| --- | --- |
| `/set Nick Juniper` | Save the startup nickname. Use `/nick Juniper` separately to request a live change. |
| `/set AltNick Juniper_` | Save a backup nickname. Use `/unset AltNick` to disable the retry. |
| `/unset Email` | Remove the local email address from the saved profile. |
| `/set User jun`, `/set RealName Juniper Lee` | Set registration details. `Username` and `Nickname` also work. |
| `/set Theme Dusk`, `/unset Theme` | Save and apply a theme in this session or restore Harbor. |
| `/set Server irc.libera.chat`, `/set Port 6697` | Set the TLS endpoint. Clear authentication before switching hosts or ports, including `/unset Port`. |
| `/set Join #rust,#help`, `/unset Join` | Replace or remove the autojoin list. |
| `/set IdentUser jun`, then `/set IdentEnabled on` | Configure the alias before enabling ident. |
| `/set IdentUsers {"Libera.Chat":"work"}` | Replace the JSON object of per-network or per-URL aliases. |
| `/set IdentLocalPort 113`, `/set IdentGatewayMode Auto`, `/set IdentTimeoutSeconds 30` | Configure ident. Both IPv4 and IPv6 need port 113 in Auto mode. |
| `/set Thumbprint <hex>` | Select SASL EXTERNAL by SHA-256 or SHA-512 fingerprint. Windows also accepts 40-digit Personal store thumbprints. |
| `/set SaslAuthzid jun` | Choose an optional EXTERNAL authorization identity. |
| `/set Sasl PLAIN jun`, `/set Sasl NONE` | Select a PLAIN account or clear the direct login. [Certificate assignments](authentication.md#assign-certificates-to-networks) still apply. |
| `/set UseServerPassword on` | Enable PASS using the configured password source. |

Each edit must leave a valid profile. Disable ident before removing its alias. Restart after changing connection settings or editing the file externally. Reconnecting uses the running profile. On Linux, edit PEM paths and sandbox policy in JSON.

## Sandbox settings

**Windows.** Your profile can't change [MSIX package permissions](security/windows.md). To stop answering ident requests, run `/set IdentEnabled off` and restart Rustik.

### Linux sandbox settings

Keep `Strict` unless you've reviewed [what Compatibility gives up](security/linux.md#strict-and-compatibility-modes). To connect on an extra TCP port, edit the Linux JSON profile. You don't need to relax the other protections.

1. Run `/config` to find the active file.
2. Close Rustik with `/quit`.
3. Add or update the `LinuxSandbox` object in that file. Keep your other settings. This example adds port 7001 for IRC.

   ```json
   {
     "Server": "irc.libera.chat",
     "Nick": "YourNick",
     "LinuxSandbox": {
       "Mode": "Strict",
       "ExtraPorts": [7001]
     }
   }
   ```

4. Restart Rustik. Check the sandbox mode in the startup messages, then retry the connection on the port you added.

The names and mode values are case-sensitive. Each list applies to a different process.

| Field | When to change it |
| --- | --- |
| `Mode` | `Strict` is the default. Choose `Compatibility` only if you accept weaker protection on a system missing required features. |
| `ExtraPorts` | Add up to 128 TCP ports from 1 to 65535 for IRC. Rustik already includes 6660–6669, 6697, 7000, the profile port, certificate assignment ports, and server directory ports. The combined limit is 512 distinct IRC ports. |
| `IdentGatewayPorts` | In [Auto mode](identd.md#configuration), replace the helper's default router ports `[2189, 5000, 5431, 49000]` with up to 16 verified TCP ports from 1 to 65535. Use `[]` to block all outgoing TCP from the helper. UDP router requests can still work. Direct always blocks outgoing TCP. |

Allowing a port applies to any host using that port. The list doesn't select a server, turn on ident, or change where Rustik sends credentials. See [Linux network access](security/linux.md#network-access).

## Settings

The registry types apply to desktop HKCU. For JSON, use strings, booleans for switches, numbers for ports and timeouts, and a string array for `Join`. Use JSON objects for `IdentUsers` and `ServiceAliases` and an array for `CertificateAssignments`. In HKCU, encode those three structures as JSON strings.

| Name | Registry type | Meaning |
| --- | --- | --- |
| Server, Nick | REG_SZ | Required server hostname or IP address and nickname |
| AltNick | REG_SZ | Optional second nickname. Rustik tries it once during registration if the server rejects the primary nickname. Each new connection starts with `Nick`. |
| Email | REG_SZ | Optional local profile field. IRC registration uses `User` and `RealName` independently. |
| Theme | REG_SZ | Name of a [color theme](themes.md). Defaults to Harbor |
| Port | REG_DWORD | TLS port, default 6697 |
| IdentEnabled | REG_DWORD | Enable [temporary ident replies](identd.md) during registration, default 0 |
| IdentUser, IdentUsers | REG_SZ | Explicit alias and optional JSON object of network or URL overrides |
| ServiceAliases | REG_SZ | JSON object of [service shortcuts](servers.md#service-routing) by directory name or server URL |
| IdentGatewayMode | REG_SZ | Direct (default) or Auto for temporary router leases |
| IdentLocalPort, IdentTimeoutSeconds | REG_DWORD | Defaults to TCP 113 and 30 seconds. Auto requires TCP 113 on both ends for IPv4 and IPv6 |
| User, RealName | REG_SZ | Registration fields, both default to rustik |
| Join | REG_MULTI_SZ | Channels to join after welcome, one per line in Registry Editor |
| UseServerPassword | REG_DWORD | Set to 1 to send PASS from `RUSTIK_SERVER_PASSWORD`. Default 0 |
| Sasl | REG_SZ | NONE (default), PLAIN or EXTERNAL |
| SaslAccount | REG_SZ | PLAIN account. Set the password in `RUSTIK_SASL_PASSWORD` |
| ClientCertThumbprint | REG_SZ | Fingerprint of the selected client certificate |
| CertificateAssignments | REG_SZ | JSON array of [per-network certificate assignments](authentication.md#assign-certificates-to-networks) |
| ClientCertProvider | REG_SZ | Rustik sets `YUBIKEY:<file SHA-256>` for portable identities. Linux also accepts PEM or PKCS11. |
| ClientCertUri, ClientKeyUri | Linux JSON | Paired PKCS#11 selectors for the public certificate and signing key |
| ClientCert, ClientKey | Linux JSON | Alternative EXTERNAL identity using a PEM chain with leaf first and an unencrypted PEM key |
| SaslAuthzid | REG_SZ | Optional EXTERNAL authorization identity, empty by default |
| LinuxSandbox | Linux JSON | [Sandbox mode and allowed ports](#linux-sandbox-settings). Omit for Strict mode and the default ports. |

Relative paths in Linux JSON resolve from the profile directory. Rustik verifies TLS servers with the Windows trust store on Windows and the [system CA bundle](security/linux.md#certificate-files-and-native-libraries) on Linux. Remove any `CaFile` setting from your registry or JSON profile before starting Rustik. Windows also rejects PEM client keys. Keep passwords out of profiles and choose a [password source](authentication.md#password-sources).

After a change, check `/config` and restart. Connect manually if the network has [autoconnect](servers.md#autoconnect) disabled. Press **F2** to confirm the live connection.
