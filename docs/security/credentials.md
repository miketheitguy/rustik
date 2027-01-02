# Credential scope and key custody

A client certificate is a stable public identifier. The security decisions here control where Rustik presents it, which component signs, and what a copied file exposes.

[Security model](README.md) · [Configure sign-in](../authentication.md) · [Certificate commands](../certificates.md)

## Endpoint selection

![Matching TLS endpoints can use the saved login. Another endpoint can use its own assigned identity. An unassigned endpoint receives no profile secrets.](identity.drawio.png)

**Example.** Your profile names `irc.example.org:6697`. You enable Office in `/networks`. If Office points to `irc.example.org:7001`, the matching hostname alone cannot authorize the profile password. If you pinned a different client certificate to Office, Rustik checks that assignment before signing in.

[Assignments](../../src/config/assignments.rs) store a canonical TLS host and port plus a SHA-512 certificate fingerprint. A network name is an optional label. Binding by endpoint prevents an edited directory entry from silently sending the identity to another server.

| Connection | Credential behavior |
| --- | --- |
| Startup TLS host and port | Use the saved selection or its nonconflicting assignment |
| Different destination | Omit startup authentication, server password, authorization ID, and autojoin list |
| Assigned TLS endpoint | Select the assigned identity for EXTERNAL, including when reached by a direct URL |
| Assigned network whose preferred endpoint changed | Stop and require review |
| Explicit `/connectcert` | Allow the selected startup YubiKey identity on named TLS URLs. Reject conflicting assignments. |

The fingerprint pins the **client** certificate. Server validation still uses the [transport trust policy](transport.md#destination-and-trust). A person who can rewrite the profile and replace its pins controls local selection. Keep configuration and backups private.

### Why a network rename and an endpoint change differ

```mermaid
flowchart TD
    A["Resolve a named network"] --> B{"Pinned name now points elsewhere?"}
    B -->|Yes| C["Stop and review the assignment"]
    B -->|No| D{"TLS endpoint?"}
    D -->|No| E["Omit profile credentials"]
    D -->|Yes| F{"Matches saved host and port?"}
    F -->|Yes| G["Apply saved login policy"]
    F -->|No| H{"Explicit assignment?"}
    H -->|Yes| I["Use assigned identity for EXTERNAL"]
    H -->|No| J["Connect without profile login"]
```

A direct TLS URL can still match the same pinned endpoint after a rename. A matching label alone cannot authorize a changed endpoint. To debug a mismatch, compare `/servers show Office` with `/cert assignments` before editing the pin. [Session::resolve](../../src/session.rs) checks the name before selecting credentials.

## Signing boundaries

| Provider | What the client handles | Why choose it |
| --- | --- | --- |
| Windows CNG | Certificate chain, provider key handle, and signatures | Persisted keys can stay under provider access and export policy |
| Linux managed PEM | Plaintext key file and software signer | Works without token middleware. File theft exposes the key. |
| Linux PKCS#11 | Native module, token session, and public certificate | Delegate ECDSA signing to an existing token. The module runs inside Rustik. |
| [YubiKey PRF](yubikey.md) | Encrypted seed, then software signing material during authorization | Use a USB authenticator for portable access and support a separate backup device |

### Windows providers

[Setup](../../src/cert/windows/setup.rs) checks Windows Hello availability and probes an unfinalized Passport RSA key. For VBS it checks the provider isolation flag and probes P-256 isolation. These probes rank options without keeping a test key. Enrollment still depends on consent, hardware, algorithm support, and policy.

- **Hello** uses the Passport KSP. Windows controls prompts. Provider identity alone cannot attest that a particular key lives in hardware.
- **VBS** requires positive isolation evidence. **Software** prefers isolation when compatible. The explicit `exportable` option selects conventional software storage with encrypted export permission.
- **TPM** uses the Microsoft Platform Crypto Provider and requires a provisioned TPM.

[Enrollment](../../src/cert/windows/signing.rs) signs the certificate with the selected key and verifies the result. For a Hello RSA PKCS#1 failure with `0x80280082`, Rustik retries once with RSA-PSS on the same key. It never switches providers automatically. [TLS signing](../../src/cert/windows.rs) delegates client signatures to CNG.

[Certificate lookup](../../src/tls.rs) requires a unique match in `CurrentUser\My`. SHA-1 is a legacy local Windows selector. For SHA-512, Rustik hashes the public DER certificates before acquiring the matching key. Selecting a digest format does not change the TLS signature algorithm.

### Linux providers

[Managed certificates](../../src/cert.rs) live beside the profile. The client prepares its catalogue and configured credentials before confinement. The sandbox limits later access. It cannot protect an unencrypted PEM file from a separate process with read permission.

A PKCS#11 module is trusted native code. Rustik selects matching certificate and private-key objects, retains a session, and verifies the returned ECDSA signatures. A module that needs new files, devices, or threads after confinement can fail. See [Linux certificate access](../../packaging/linux/README.md#certificate-access).

## Lifetime and rotation

[Generated certificates](../../src/cert.rs) expire on the twentieth UTC anniversary of their validity start. February 29 becomes February 28 if the target year has no leap day. A long lifetime reduces forced fingerprint changes on IRC services. It increases the importance of removing lost or compromised identities promptly. Renewal can change the certificate fingerprint even when the public key stays the same.

## Export protection

[Export](../../src/cert/export.rs) accepts eligible Linux PEM keys and exportable Windows software keys. The [local dialog](../../src/ui/export.rs) collects the password twice. Rustik encrypts the PKCS#8 private key with PBES2, PBKDF2-HMAC-SHA256 at 600,000 iterations, a fresh salt, and AES-256-CBC with a fresh IV. The certificate is public.

The password protects a portable copy outside provider policy. Use a unique high-entropy password. This CBC format has no independent authentication tag. Protect backup integrity separately. Terminal capture and clipboard history can retain the export. The [YubiKey envelope](yubikey.md) uses a separate authenticated format.
