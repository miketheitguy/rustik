# YubiKey authorization and envelope v2

[Documentation](../README.md) / [Security](README.md)

**Table of contents**

- [Derive a key-specific input](#derive-a-key-specific-input)
- [Enroll with fewer prompts](#enroll-with-fewer-prompts)
- [Protect the envelope](#protect-the-envelope)
- [Request consent for signatures](#request-consent-for-signatures)
- [Limit authorization reuse](#limit-authorization-reuse)

Rustik stores an encrypted signing key in a file called an **envelope**. Copying that file alone leaves the key locked. To unlock it, Rustik asks an enrolled USB authenticator to verify the user. Rustik then uses the decrypted key in computer memory to prove the client's identity during TLS.

This distinction matters on a shared computer. The USB device helps protect a stolen file. A compromised client could still use the key while it is unlocked. [Unplugging the device](#limit-authorization-reuse) does not cancel an authorization already granted.

The rest of this page describes the version 2 file format. The device's FIDO2 credential supplies a reproducible secret for a particular input through a pseudorandom function (PRF). The separate IRC signing key signs the TLS handshake.

## Derive a key-specific input

The fixed relying party `rustik.invalid` and label `Rustik` keep the credential independent of IRC hostnames. [Endpoint assignments](credentials.md#endpoint-selection) control where the identity can be used.

The [envelope code](../../src/vault.rs) parses the leaf certificate and extracts the complete DER SubjectPublicKeyInfo (SPKI), including its algorithm identifier. For the formulas below, `||` concatenates bytes and `\0` is one zero byte.

```text
input     = SHA-256("rustik.irc.external.v1\0" || DER(SPKI))
ctap_salt = SHA-256("WebAuthn PRF\0" || input)
```

The label versions the input calculation independently of the file format. Different signing keys get different inputs under a shared credential. Reissuing a certificate with the same SPKI preserves the input. The public input alone cannot decrypt a file.

[Windows WebAuthn](../../src/vault/windows.rs) consumes the logical input. [Linux libfido2](../../src/vault/linux/ffi.rs) receives the transformed salt. Applying the [WebAuthn PRF transform](https://www.w3.org/TR/webauthn-3/#prf-extension) exactly once keeps the two paths interoperable.

## Enroll with fewer prompts

| Available capability | Operation |
| --- | --- |
| Registration returns a PRF output | Validate the registration and the output |
| Registration returns no output | Make one fresh signed assertion |
| Reuse an existing credential | Make one fresh signed assertion without registration |

- **Windows.** Request PRF evaluation with [WebAuthn API 8 and later](https://github.com/microsoft/webauthn/blob/master/webauthn.h). Read the returned pointer only from attestation version 7 or later. USB transport is required. The PRF flag is diagnostic.
- **Linux.** Check for the optional [libfido2 functions](https://github.com/Yubico/libfido2/blob/main/src/fido.h) and the device’s `hmac-secret-mc` extension before requesting a registration result.

A malformed output fails enrollment.

[Authenticator checks](../../src/vault/auth.rs) require the expected relying-party hash, user presence, user verification, and a device-bound credential. For assertions, Rustik checks the credential ID and verifies ES256 over authenticator data and the hash of fresh client data. It requires exactly 32 PRF bytes and rejects an all-zero value. Rustik does not validate manufacturer attestation.

## Protect the envelope

1. Generate a fresh signing seed for P-384 or ML-DSA-87. A backup rewraps the same seed and certificate for a different credential.
2. Derive a 32-byte wrapping key with HKDF-SHA-256 from the PRF output and a fresh 32-byte salt. The domain string is `rustik.invalid\0IRC EXTERNAL\0FIDO2 PRF\0AES-256-GCM\0v2`.
3. Encrypt the seed with AES-256-GCM and a fresh 12-byte nonce. Authenticate the serialized header, including version, algorithm, certificate, credential ID and public key, salt, and nonce.
4. Decrypt locally with the same wrapping key and verify the recovered key matches the certificate before saving. This avoids another hardware prompt. Only a later independent unlock proves the authenticator can reproduce the result.
5. Pin the exact file bytes by SHA-256 and the certificate by SHA-512. Reformatting the JSON invalidates the file pin. Version 1 random-input files require [re-enrollment](../accounts/yubikey.md#replace-a-version-1-identity).

The file contains public metadata. Copies can reveal that identities share a credential. A second copy of the file alone does not provide an independent recovery key.

## Request consent for signatures

Rustls can resolve a certificate request before authenticating the server. [The deferred signer](../../src/tls/deferred.rs) exposes the public certificate and supported signing scheme first. Only the signature callback requests an unlock. A missing request, incompatible signature scheme, or failed server verification should cause zero prompts.

Rustik disables TLS resumption for this provider. If the server accepts TLS without a client signature, Rustik continues to SASL EXTERNAL. A declined unlock or failed signature allows [one fresh TLS connection](../development/happy-eyeballs.md#connection-sequence) without a client certificate. Handshake and hardware work run on separate blocking workers. The 120-second authorization budget is separate from the 20-second TLS network budget.

## Limit authorization reuse

[The five-second window](../../src/vault/grace.rs) belongs to a pinned slot. Concurrent requests for the same slot can share one prompt. Different slots queue independently, even on the same USB key. A successful unlock starts the window. Reuse never extends it.

Each admitted handshake receives a [single-use signer](../../src/vault/sign.rs). `/cert yubikey lock` blocks future grants. A signer already issued can finish. Unplugging the device does not invalidate an existing grant. Enrollment and backup bypass this cache.

This tradeoff reduces prompt bursts during parallel connections. It also permits another eligible connection during the window. A compromised process can access unlocked material. Test both devices and the exact files before retiring another sign-in method.

Review the implementation notes for [P-256](https://docs.rs/p256/0.14.0/p256/), [P-384](https://docs.rs/p384/0.14.0/p384/), and [ML-DSA](https://docs.rs/ml-dsa/0.1.3/ml_dsa/). The [loopback tests](../../src/vault/tests/handshake.rs) exercise protocol behavior. They do not constitute an independent cryptographic audit.
