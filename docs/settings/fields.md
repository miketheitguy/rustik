# Profile field reference

[Documentation](../README.md) / [Settings](README.md)

Use [profile lookup](configuration.md#profile-lookup) to identify your storage format before editing. The Windows package stores one JSON document in its private registry.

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
| ServiceAliases | REG_SZ | JSON object of [service shortcuts](../chat/servers.md#service-routing) by directory name or server URL |
| IdentGatewayMode | REG_SZ | Direct (default) or Auto for temporary router leases |
| IdentLocalPort, IdentTimeoutSeconds | REG_DWORD | Defaults to TCP 113 and 30 seconds. Auto requires TCP 113 on both ends for IPv4 and IPv6 |
| User, RealName | REG_SZ | Registration fields, both default to rustik |
| Join | REG_MULTI_SZ | Channels to join after welcome, one per line in Registry Editor |
| UseServerPassword | REG_DWORD | Set to 1 to send PASS from `RUSTIK_SERVER_PASSWORD`. Default 0 |
| Sasl | REG_SZ | NONE (default), PLAIN or EXTERNAL |
| SaslAccount | REG_SZ | PLAIN account. Set the password in `RUSTIK_SASL_PASSWORD` |
| ClientCertThumbprint | REG_SZ | Fingerprint of the selected client certificate |
| CertificateAssignments | REG_SZ | JSON array of [per-network certificate assignments](../accounts/authentication.md#assign-certificates-to-networks) |
| ClientCertProvider | REG_SZ | Rustik sets `YUBIKEY:<file SHA-256>` for portable identities. Linux also accepts PEM or PKCS11. |
| ClientCertUri, ClientKeyUri | Linux JSON | Paired PKCS#11 selectors for the public certificate and signing key |
| ClientCert, ClientKey | Linux JSON | Alternative EXTERNAL identity using a PEM chain with leaf first and an unencrypted PEM key |
| SaslAuthzid | REG_SZ | Optional EXTERNAL authorization identity, empty by default |
| LinuxSandbox | Linux JSON | [Sandbox mode and allowed ports](sandbox.md#linux-sandbox-settings). Omit for Strict mode and the default ports. |

Relative paths in Linux JSON resolve from the profile directory. Rustik verifies TLS servers with the Windows trust store on Windows and the [system CA bundle](../security/linux.md#certificate-files-and-native-libraries) on Linux. Remove any `CaFile` setting from your registry or JSON profile before starting Rustik. Windows also rejects PEM client keys. Keep passwords out of profiles and choose a [password source](../accounts/authentication.md#password-sources).

After a change, check `/config` and restart. Connect manually if the network has [autoconnect](../chat/servers.md#autoconnect) disabled. Press **F2** to confirm the live connection.
