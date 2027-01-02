# Credentials and key custody

[Documentation](../README.md) / [Security](README.md)

**Table of contents**

- [Endpoint selection](#endpoint-selection)
  - [Network names and endpoints](#network-names-and-endpoints)
- [Key providers](#key-providers)
  - [Windows providers](#windows-providers)
    - [Windows Hello key storage](#windows-hello-key-storage)
    - [VBS and trust levels](#vbs-and-trust-levels)
  - [Linux providers](#linux-providers)
- [Certificate lifetime and renewal](#certificate-lifetime-and-renewal)
- [Key export safeguards](#key-export-safeguards)

A client certificate is a public identifier. Its matching private key lets you prove that the certificate belongs to you by signing data during the secure connection. A copy of the public certificate alone cannot produce that signature.

Two decisions protect different parts of your identity. **Endpoint selection** determines which server can ask Rustik to use the identity. **Key custody** determines where the private key lives and which component can sign. Even a key that never leaves a device can identify you across networks if you reuse the same certificate.

## Endpoint selection

![Matching TLS endpoints can use the saved login. Another endpoint can use its own assigned identity. An unassigned endpoint receives no profile secrets.](media/identity.drawio.png)

**Example.** Your profile names `irc.example.org:6697`. You enable Office in `/networks`. If Office points to `irc.example.org:7001`, the matching hostname alone cannot authorize the profile password. If you pinned a different client certificate to Office, Rustik checks that assignment before signing in.

[Assignments](../../src/config/assignments.rs) store a canonical TLS host and port plus a SHA-512 certificate fingerprint. A network name is an optional label. Binding by endpoint prevents an edited directory entry from silently sending the identity to another server.

| Connection | Credential behavior |
| --- | --- |
| Startup TLS host and port | Use the saved selection or its nonconflicting assignment |
| Different destination | Omit startup authentication, server password, authorization ID, and autojoin list |
| Assigned TLS endpoint | Select the assigned identity for EXTERNAL, including when reached by a direct URL |
| Assigned network whose preferred endpoint changed | Stop and require review |
| Explicit `/connectcert` | Allow the selected startup YubiKey identity on named TLS URLs. Reject conflicting assignments. |

The fingerprint pins the **client** certificate. Server validation still uses the [transport trust policy](transport.md#server-identity-and-trust). A person who can rewrite the profile and replace its pins controls local selection. Keep configuration and backups private.

### Network names and endpoints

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

## Key providers

| Provider | What the client handles | Why choose it |
| --- | --- | --- |
| Windows CNG | Certificate chain, provider key handle, and signatures | Persisted keys can stay under provider access and export policy |
| Linux managed PEM | Plaintext key file and software signer | Works without token middleware. File theft exposes the key. |
| Linux PKCS#11 | Native module, token session, and public certificate | Delegate ECDSA signing to an existing token. The module runs inside Rustik. |
| [YubiKey PRF](yubikey.md) | Encrypted seed, then software signing material during authorization | Use a USB authenticator for portable access and support a separate backup device |

### Windows providers

[Watch the Windows key providers (53 s)](media/msix-key-providers.gif) · [Certificate commands](../accounts/certificates.md)

[Setup](../../src/cert/windows/setup.rs) checks Windows Hello availability and probes an unfinalized Passport RSA key. For VBS it checks the provider isolation flag and probes P-256 isolation. These probes rank options without keeping a test key. Enrollment still depends on consent, hardware, algorithm support, and policy.

- **Hello** uses the Passport KSP. Windows controls prompts. Provider identity alone cannot attest that a particular key lives in hardware.
- **VBS** requires positive isolation evidence. **Software** prefers isolation when compatible. The explicit `exportable` option selects conventional software storage with encrypted export permission.
- **TPM** uses the Microsoft Platform Crypto Provider and requires a provisioned TPM. Rustik requests no Hello prompt for this option.
- **Smart card** requires an existing certificate with an accessible CNG signing key. Rustik has no smart card enrollment command. Remove a physical card holding the only private key and new signatures fail. [Windows can cache the PIN](https://learn.microsoft.com/en-us/windows/security/identity-protection/smart-cards/smart-card-architecture#pin-caching) while the card is present.

[Enrollment](../../src/cert/windows/signing.rs) signs the certificate with the selected key and verifies the result. For a Hello RSA PKCS#1 failure with `0x80280082`, Rustik retries once with RSA-PSS on the same key. It never switches providers automatically. [TLS signing](../../src/cert/windows.rs) delegates client signatures to CNG.

[Certificate lookup](../../src/tls.rs) requires a unique match in `CurrentUser\My`. SHA-1 is a legacy local Windows selector. For SHA-512, Rustik hashes the public DER certificates before acquiring the matching key. Selecting a digest format does not change the TLS signature algorithm.

#### Windows Hello key storage

Suppose someone copies your disk and knows your PIN. With a TPM-backed Passport key, they still need the original TPM. Copying the public certificate and encrypted files to another computer cannot reproduce the device's signing capability.

Microsoft describes [how Hello protects its keys](https://learn.microsoft.com/en-us/windows/security/identity-protection/hello-for-business/how-it-works#provisioning). Each gesture protects a separate copy of an authentication key that unlocks the identity keys. For the PIN path, the TPM seals that authentication key using the PIN as an input. An enrolled face or fingerprint can unlock a different copy. The [Passport provider](https://learn.microsoft.com/en-us/windows/security/identity-protection/hello-for-business/rdp-sign-in#how-it-works) handles the gesture.

If policy permits [software-backed Hello](https://learn.microsoft.com/en-us/windows/apps/develop/security/windows-hello), Windows can store encrypted key material on disk without a TPM. The software PIN path uses a PIN-derived key to encrypt the authentication key. The TPM binding in slide 9 applies only to the hardware-backed case.

[`/cert create hello`](../../src/cert/windows.rs) checks the provider name and non-exportable policy. `/cert show 1` reports the provider's hardware flag when available. Neither check proves that the individual key is TPM-backed.

#### VBS and trust levels

`/cert create vbs` uses the Software provider and [requires virtualization-based security](https://learn.microsoft.com/en-us/windows/win32/api/ncrypt/nf-ncrypt-ncryptcreatepersistedkey). Rustik rejects enrollment if it cannot verify isolation. The ordinary `software` option only prefers it.

1. **VTL0** runs Rustik, ordinary Windows processes, drivers and the normal kernel. Rustik asks Windows for a TLS signature.
2. **VTL1** hosts the secure kernel and isolated signing process. The [hypervisor protects VTL1 memory](https://learn.microsoft.com/en-us/windows/win32/procthread/isolated-user-mode--ium--processes) from direct reads by even a compromised VTL0 kernel.
3. **Back in VTL0**, Rustik receives the signature. An attacker with permission to use the key could still request signatures. Memory isolation protects the key bytes.

### Linux providers

[Managed certificates](../../src/cert.rs) live beside the profile. The client prepares its catalogue and configured credentials before confinement. The sandbox limits later access. It cannot protect an unencrypted PEM file from a separate process with read permission.

A PKCS#11 module is trusted native code. Rustik selects matching certificate and private-key objects, retains a session, and verifies the returned ECDSA signatures. A module that needs new files, devices, or threads after confinement can fail. See [Linux certificate access](../../packaging/linux/README.md#certificate-access).

## Certificate lifetime and renewal

[Generated certificates](../../src/cert.rs) expire on the twentieth UTC anniversary of their validity start. February 29 becomes February 28 if the target year has no leap day. A long lifetime reduces forced fingerprint changes on IRC services. It increases the importance of removing lost or compromised identities promptly. Renewal can change the certificate fingerprint even when the public key stays the same.

## Key export safeguards

[Export](../../src/cert/export.rs) accepts eligible Linux PEM keys and exportable Windows software keys. The [local dialog](../../src/ui/export.rs) collects the password twice. Rustik encrypts the PKCS#8 private key with PBES2, PBKDF2-HMAC-SHA256 at 600,000 iterations, a fresh salt, and AES-256-CBC with a fresh IV. The certificate is public.

The password protects a portable copy outside provider policy. Use a unique high-entropy password. This CBC format has no independent authentication tag. Protect backup integrity separately. Terminal capture and clipboard history can retain the export. The [YubiKey envelope](yubikey.md) uses a separate authenticated format.
