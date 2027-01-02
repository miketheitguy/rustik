# Manage certificates

[Documentation](../README.md) / [Accounts](README.md)

**Table of contents**

- [Choose a provider](#choose-a-provider)
- [Select a Windows key](#select-a-windows-key)
- [Create Linux PEM files](#create-linux-pem-files)
- [Choose certificate options](#choose-certificate-options)
- [Configure PKCS#11 on Linux](#configure-pkcs11-on-linux)
- [Export an eligible key](#export-an-eligible-key)
- [Certificate commands](#certificate-commands)
  - [Create and select certificates](#create-and-select-certificates)

Use this guide to create, inspect, or export a client certificate. Register the public fingerprint with the network before you [enable SASL EXTERNAL](authentication.md#set-up-sasl-external). Generated certificates last 20 calendar years. Rotation and revocation remain your responsibility.

Use `/cert create` for help. Adding a provider or Linux identity name starts creation immediately. Commands, provider names, options, and algorithms are case-insensitive. Rustik preserves Linux filenames and subject text as typed, except that country codes are uppercased.

## Choose a provider

| Where the signing key lives | Platform | Starting command |
| --- | --- | --- |
| Windows key storage provider (KSP) | Windows | `/cert setup` |
| Private PEM file | Linux | `/cert create Libera` |
| Existing PKCS#11 token | Linux | Configure the module, then `/cert list` |
| Encrypted Rustik file unlocked by a FIDO2 key | Both | [`/cert create yubikey`](yubikey.md) |

Certificate numbers can change between launches. Confirm the fingerprint before selecting one. The subject is visible to servers that receive the certificate. Use a pseudonym if appropriate.

## Select a Windows key

Rustik creates signing keys through Windows Cryptography Next Generation (CNG) and adds certificates to the current user's Personal store, `CurrentUser\My`. Creation leaves trusted roots and the active selection unchanged.

| Command | Provider and policy |
| --- | --- |
| `/cert create software` | Software KSP, P-256, prefer VBS |
| `/cert create software exportable alg=P-384` | Software KSP, conventional software storage with encrypted export permission |
| `/cert create vbs alg=ML-DSA-87 cn="IRC pseudonym"` | Software KSP, require and verify VBS protection |
| `/cert create hello` | Microsoft Passport KSP, RSA-2048 by default |
| `/cert create tpm` | Microsoft Platform Crypto Provider, RSA-2048 by default |

[Compare the key protections](../security/credentials.md#windows-providers) or [watch the 53-second walkthrough](../security/media/msix-key-providers.gif).

The setup checks recommend Windows Hello, required virtualization-based security (VBS), then software, in that order when available. You can select a Trusted Platform Module (TPM) explicitly. Availability checks cannot guarantee that device policy permits enrollment. Use `/cert show 1` to inspect actual protection and export permissions.

The Software provider can also accept `ML-DSA-44`, `ML-DSA-65`, or `ML-DSA-87` on compatible Windows versions. These signatures require TLS 1.3 and compatible server support. Windows rejects file-based PEM client keys.

To select an existing store certificate, use `/cert select 1` or `/set Thumbprint HEX`. Replace `HEX` with the full SHA-1 (40 hex digits), SHA-256 (64), or SHA-512 (128) digest. Rustik accepts spaces, colons, and hyphens. Exactly one certificate must match, and its CNG key must be accessible.

## Create Linux PEM files

For a managed identity, choose a unique name and run a command such as the following.

```text
/cert create Libera alg=P-384 cn="IRC pseudonym" o=Example c=US
```

Rustik creates `certificates/Libera/certificate.pem` and `certificates/Libera/private-key.pem` beside the profile. The private key is **unencrypted**. Keep the directory private and protect backups. Creation refuses to replace existing files. Wait for the completion message before quitting. If creation is interrupted, Rustik preserves an unfinished, marked directory under a unique .incomplete- name on the next startup. Retry creation after recovery. If even the marker could not be written, inspect the unmarked directory or choose a different name. Rustik leaves unmarked directories in place. Review any preserved files as private material.

For a managed PEM identity, `/cert select` stores `Sasl` as `EXTERNAL`, `ClientCertProvider` as `PEM`, and the SHA-512 digest of the leaf certificate DER in `ClientCertThumbprint`. Existing `ClientCert` and `ClientKey` paths still work for external files and chains. Choose one method per profile. Restart after adding files or inserting a token.

## Choose certificate options

For Windows KSP and Linux PEM creation, put options after the provider or identity name. Support depends on the provider.

- `alg` accepts `P-256`, `P-384`, `P-521`, `RSA-2048`, `RSA-3072`, or `RSA-4096`. Linux also accepts `Ed25519`. See the Windows table for provider defaults.
- `cn`, `o`, `ou`, `l`, `st`, and a two-letter `c` set subject fields. Quote values that contain spaces. The default common name is `rustik IRC client`.

## Configure PKCS#11 on Linux

Certificates on the same token share one authenticated session. Rustik resolves each signing key separately.

1. Provision the token with the vendor’s tools. You need a public X.509 certificate and a P-256 or P-384 private key with the same object ID and `CKM_ECDSA` support.
2. Set `RUSTIK_PKCS11_MODULE` to the absolute path of a trusted module such as [tpm2-pkcs11](https://github.com/tpm2-software/tpm2-pkcs11) or [YKCS11](https://developers.yubico.com/yubico-piv-tool/YKCS11/). The module loads before the [Linux sandbox](../../packaging/linux/README.md#certificate-access).
3. If the token requires login, use its protected authentication path or set `RUSTIK_PKCS11_PIN_FILE` to a private, user-owned, single-line file outside writable state.
4. Restart and check `/cert list` for the expected token.

Use `/cert list` and `/cert select <number>` to pin the certificate by SHA-512. Alternatively, specify a pair of [PKCS#11 URIs](https://www.rfc-editor.org/rfc/rfc7512.html) in the JSON profile. For example, a token named Rustik with binary ID 01 can use the following profile.

```json
{
  "Server": "irc.libera.chat",
  "Nick": "YourNick",
  "Sasl": "EXTERNAL",
  "ClientCertProvider": "PKCS11",
  "ClientCertUri": "pkcs11:token=Rustik;id=%01;type=cert",
  "ClientKeyUri": "pkcs11:token=Rustik;id=%01;type=private"
}
```

Each URI requires `token` or `serial`, `object` or `id`, and the matching `type`. Percent-encode spaces and binary IDs. Queries, PINs and module paths in URIs are rejected. An optional thumbprint further restricts the match. Missing or ambiguous identities fail closed.

## Export an eligible key

Only private Linux PEM keys and Windows software keys with encrypted export permission qualify.

1. Use a terminal at least 64 columns wide. Disable recording and check clipboard history settings.
2. Enter `/cert export 1` with the correct certificate number. Enter a strong, unique password twice at the masked prompts.
3. Save both PEM blocks from the local view, including the markers for `ENCRYPTED PRIVATE KEY` and `CERTIFICATE`. Use **Page Up** and **Page Down** to scroll.
4. Press **Esc** to dismiss the view. Check your backup before relying on it.

Rustik keeps this output out of IRC and chat history. Terminal capture can still retain it. See [export protection](../security/credentials.md#key-export-safeguards).

## Certificate commands

| Command | Result |
| --- | --- |
| `/cert setup`, `/cert later` | Show available methods or dismiss the hint for this connection |
| `/cert use` | Select the newly created certificate for the matching startup TLS host and port |
| `/cert providers`, `/cert list` | Show configured providers and the numbered startup catalogue |
| `/cert yubikey` | Show [USB FIDO2 enrollment, backup and unlock commands](yubikey.md) |
| `/cert show [id]` | Display protection information and the SHA-256 and SHA-512 fingerprints. Omit the ID for the saved selection. |
| `/cert export [id]` | Prompt twice for a password and display an encrypted PKCS#8 key and its public leaf certificate locally. Omit the ID for the saved selection. |

### Create and select certificates

| Command | Result |
| --- | --- |
| `/cert create software` | Windows only. Create a signing identity in the current user’s Personal store. |
| `/cert create`, then `/cert create Libera` | Linux only. Generate a 20-year self-signed P-256 client certificate and unencrypted PEM key under a new name |
| `/cert select 1` | Save the identity and enable SASL EXTERNAL. Linux also accepts a unique name such as `/cert select Libera`. |
| `/cert fingerprint [id]` | Display the SHA-512 fingerprint of the specified certificate or the saved selection |
| `/cert clear` | Remove the startup EXTERNAL selection. Per-network assignments stay in place. |
| `/cert assign Libera.Chat 1` | Pin certificate 1 to the network's preferred TLS host and port |
| `/cert assign ircs://chat.example.org:7001 2` | Pin certificate 2 to that specific TLS endpoint |
| `/cert assignments` | Show saved networks, endpoints, providers and SHA-512 fingerprints |
| `/cert unassign Libera.Chat` | Remove a binding by its saved name or TLS URL without deleting the key |
