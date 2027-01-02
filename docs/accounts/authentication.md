# Sign in to a network

[Documentation](../README.md) / [Accounts](README.md)

**Table of contents**

- [Choose a password source](#choose-a-password-source)
- [Set up SASL EXTERNAL](#set-up-sasl-external)
- [Assign certificates to networks](#assign-certificates-to-networks)

Choose the login method your network supports. A server password controls access to the server. SASL authenticates an account during IRC registration. A network can require both.

| Method | Use it when | Profile |
| --- | --- | --- |
| Guest | The network accepts unauthenticated users | `Sasl` defaults to `NONE` |
| SASL PLAIN | You have an account and password | `/set Sasl PLAIN jun` and a password source |
| SASL EXTERNAL | The network recognizes a client certificate | `/cert use`, `/cert select 1`, or a network assignment |
| Server PASS | The server itself requires a password | `/set UseServerPassword on` and a separate password source |

Rustik requires TLS for configured credentials. A failed PLAIN login stops registration. If EXTERNAL fails or is unavailable, Rustik shows a notice and continues registration. The server may let you join as a guest or may require an account. Check **F2** for the result and account.

If you decline a signing prompt or your client key fails to sign, Rustik can [retry TLS once](../development/happy-eyeballs.md#connection-sequence) without a client certificate. It still verifies the server and attempts EXTERNAL if available. Use `/disconnect` to cancel the connection. Server passwords and automatic channel joins still apply to the configured endpoint.

## Choose a password source

Set passwords outside Rustik before launching it. The account name belongs in the profile. **Never enter a password in `/set` or a shell command that records the literal value.**

| Purpose | Windows or Linux environment | Linux file path variable |
| --- | --- | --- |
| SASL PLAIN | `RUSTIK_SASL_PASSWORD` | `RUSTIK_SASL_PASSWORD_FILE` |
| Server PASS | `RUSTIK_SERVER_PASSWORD` | `RUSTIK_SERVER_PASSWORD_FILE` |

Use one source per password. On Windows, set the variable in the process that launches Rustik. On Linux, keep [private password files](../../packaging/linux/README.md#configure-password-files) outside Rustik’s writable folders. If Ubuntu enforces AppArmor, [allow the client to read each password file](../security/apparmor.md#allow-a-custom-file). A server PASS must fit on one IRC line, so the password can contain at most 504 UTF-8 bytes.

For PLAIN, substitute your account for `jun` in `/set Sasl PLAIN jun`. Restart Rustik with the password available. If the server is offline, run `/connect`. Check **F2** for the result.

To sign in as a guest, run `/set Sasl NONE` and check `/cert assignments`. A certificate assigned to your startup host and port still enables EXTERNAL. Remove that binding with `/cert unassign` followed by the name or URL shown in the list. Restart Rustik.

## Set up SASL EXTERNAL

Keep a working way to sign in until you verify the certificate. For [Libera.Chat](https://libera.chat/guides/certfp), sign in to the account that should own the fingerprint first.

1. Enter `/cert setup`. Choose a [provider](certificates.md) and run its creation command. You can also use an existing certificate.
2. Run `/cert list`, then `/cert show 1` with the number for your certificate. Verify the provider and copy the **public certificate fingerprint**.
3. Check `/services` and ask the network for its syntax with `/ns HELP CERT`. If the service accepts an explicit fingerprint, use `/ns CERT ADD FINGERPRINT`. Replace `FINGERPRINT` with the public digest the network requires. Rustik displays SHA-512 and SHA-256.
4. Wait for the service to confirm registration. Rustik sends no registration request automatically.
5. For the matching startup endpoint, run `/cert use` in the creation session or `/cert select 1` for an existing identity. This replaces saved SASL settings, including PLAIN.
6. Restart Rustik, connect to the assigned endpoint, and verify **F2** shows the intended account and successful EXTERNAL authentication.

The setup hint appears once after a TLS login when the server explicitly advertises EXTERNAL and the connection uses another method. Use `/cert later` to dismiss it. You can run `/cert setup` offline or when the server advertises only `sasl`.

## Assign certificates to networks

A single startup profile can hold up to 64 certificate assignments. Check the preferred destination with `/servers show Libera.Chat`. Review the certificates with `/cert list` and `/cert show 1` before assigning anything.

```text
/cert assign Libera.Chat 1
/cert assign ircs://irc.example.org:6697 2
/cert assignments
```

Replace the example URL and numbers with your network and catalogue entries. If the startup endpoint already uses SASL, keep its existing selection and assign other endpoints. To replace it with an assignment, clear the competing selection with `/unset Sasl` first.

Restart and connect by network name or by the same TLS host and port. Check **F2** on each connection.

- **Directory changes.** A name pins the TLS endpoint resolved when you assign it. If the destination changes, review the new address, run `/cert unassign Libera.Chat`, and assign again.
- **Rotation.** Register and test the new fingerprint before retiring the old one. Repeat `/cert assign` with the replacement number.
- **Removal.** `/cert clear` clears the startup EXTERNAL selection. `/cert unassign` removes a specific binding. Both leave key material intact.

To deliberately share the startup YubiKey identity for specific connections, see [explicit sharing](yubikey.md#share-an-identity-explicitly).
