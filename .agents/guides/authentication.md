# TLS, SASL and client identities

Follow the [repository instructions](../../AGENTS.md). Code paths and commands start at the repository root.

## Transport and login

- `src/tls.rs` uses rustls with AWS-LC. Verify the original hostname and certificate chain. `CaFile` replaces the default WebPKI roots. Prefer TLS 1.3, require at least TLS 1.2 and an ephemeral elliptic-curve component. Retain AEAD suites using AES-GCM or ChaCha20-Poly1305.
- Offer X25519MLKEM768, SecP384r1MLKEM1024, SecP256r1MLKEM768, X25519, P-256 and P-384 in that order. Hybrid support is mandatory on the client. Servers may select classical ECDHE. Display the actual group. Exclude static RSA exchange and standalone ML-KEM. Key exchange, certificate signatures and symmetric encryption are separate negotiations.
- Support SASL NONE, PLAIN and EXTERNAL. Fail registration on configured authentication failure. Preserve 400-byte AUTHENTICATE chunks, empty or exact-multiple terminators and optional EXTERNAL authorization identity. TLS proves possession of the client key. SASL EXTERNAL uses that authenticated identity.

- Scope PASS, SASL, client identity, custom CA roots and profile autojoin to the configured TLS host and port. A matching display name is insufficient. Explicit `CertificateAssignments` enable only SASL EXTERNAL at additional pinned TLS host and port pairs. Save the preferred TLS endpoint, optional directory name, provider and SHA-512 leaf fingerprint. Refuse directory drift and competing assignments. Never select by a server-advertised NETWORK value. Prepare Linux managed signers before confinement and leave unavailable assignments unresolved so TLS refuses them. Queue device prompts across slots and share grace only for the same pinned slot. Lock all slots together.

## Certificate management

- `/cert setup` is offered once after TLS login when the server explicitly advertises EXTERNAL and the connection isn't using it. Bare `sasl` is insufficient for the automatic hint. Support manual setup offline. Bare `/cert create` shows help. `/cert create <provider-or-name> [options]` and `/cert yubikey add-backup <number> [new|reuse=<number>]` start directly. Match command words and options case-insensitively while preserving user-supplied names and subject text. Show the public SHA-512 fingerprint of the leaf DER and let the user register it with the network. `/cert use` explicitly selects the new identity for the matching startup endpoint. Never send fingerprints automatically or silently replace a working login.
- Certificate management belongs in the client. Keep OS-specific commands gated or give a clear unsupported-platform error. No separate certificate helper. Keep optional subject fields and algorithm choices provider-specific. Public certificate subjects are visible to the server.

- Generate client certificates with a 20-calendar-year validity period, clamping February 29 when necessary. Keep existing certificates unchanged.

- `/cert export` asks twice using masked input. Allow eligible Linux PEM keys and explicitly exportable Windows Software KSP keys. Reject hardware, token and non-exportable keys. Show only encrypted PKCS#8 and public leaf PEM in a local, dismissible view outside chat history and IRC. Preserve PBES2, AES-256-CBC, PBKDF2-HMAC-SHA256 with 600,000 iterations, fresh salt and IV. Clipboard or terminal capture can still expose output.

## Windows providers

- Windows store identities come exclusively from `CurrentUser\My` with CNG keys. Reject PEM client paths even in JSON. Accept unique SHA-1 store thumbprints or SHA-256/SHA-512 fingerprints. For SHA-512 hash public DER before acquiring the one matching private key. Use Windows cryptography APIs for enrollment and send every store-backed TLS signature through the selected KSP.

- Recommend usable Passport/Hello first, then required VBS isolation, then Software KSP. TPM via the Platform Crypto Provider is also available explicitly. Check current-user Hello availability and probe unfinalized keys without persisting them. A successful probe cannot guarantee enrollment or a consent prompt. Require a positive isolation check for `vbs`. `/cert show` reports observed protection and export policy, including unknowns. Never silently choose a weaker method.
- Hello and TPM default to RSA-2048. Reopen a finalized Hello key and verify its public key. For the specific Hello PKCS#1 signing error `0x80280082`, rebuild both certificate algorithm identifiers and retry once with RSA-PSS on the same key. Never retry denied consent. Preserve API names and error codes in diagnostics. Software/VBS can support ML-DSA-44/65/87 where available. TLS client use also needs TLS 1.3 and a matching server signature scheme.

## Linux providers

- Linux supports managed PEM identities beside the profile, explicit PEM chains and keys, and existing PKCS#11 credentials. Create new private directories and files exclusively. Keep keys outside the writable theme tree. Load only a trusted PKCS#11 module before sandboxing. Match certificate and key uniquely, retain the signing session and verify returned signatures. Keep PINs out of URIs.

## USB authenticators and the portable vault

- `src/vault` is the explicit portable exception. The USB authenticator gates a software signing key. Keep the generic Rustik label and `rustik.invalid` RP stable. Never include the IRC hostname in the credential, PRF input, KDF or authenticated envelope. Windows WebAuthn transforms the input automatically. Linux applies the WebAuthn PRF transform once before calling system libfido2. Pre-open only filtered USB FIDO devices before confinement, keep the PIN prompt modal and use locked memory. Keep Windows PIN entry in the OS.

- Envelope v2 derives its PRF input as `SHA-256("rustik.irc.external.v1\0" || DER(SPKI))`. Reject v1 and leave it on disk. Pin the exact encrypted file and certificate separately. Generate fresh signing material per identity, plus independent HKDF salts and GCM nonces per envelope. A FIDO credential may protect multiple identities. Reuse the sole eligible credential automatically, require a choice when ambiguous and exclude known credentials for new enrollments. Use another physical key for each backup.
- For Windows enrollment request both `bEnablePrf` and the explicit `hmac-secret` Win32 BOOL. Read only fields supported by the returned structure version. Report the version, PRF flag and transport locally. Require USB at registration and on each assertion. Treat the flag as diagnostic. Request PRF at registration on WebAuthn API 8+ or when libfido2 and the key both support hmac-secret-mc. Use one verified ES256 assertion when registration has no result or when reusing a credential. Require UP, UV and one nonzero 32-byte result. Reject malformed output. Authenticate the full header and check decryption and key binding locally before persistence. The first independent unlock verifies hardware recovery. Never export a seed or cache enrollment grants. Keep PINs, PRF values and credential IDs out of diagnostics.
- For YubiKey TLS, preflight only the pinned envelope and public leaf. rustls may resolve a CertificateRequest before authenticating the server. Only its CertificateVerify signing callback can request a grant. Keep the handshake and token operations on separate blocking workers so the current-thread runtime can service PIN input, redraws and other sessions. Allow 120 seconds for authorization separately from the 20-second TLS network budget.
- Allow five seconds of non-sliding reuse per pinned slot, with one prompt for concurrent attempts and one signer per handshake. `/cert yubikey lock` invalidates future grants across all slots. Disable TLS resumption for this provider and verify a signature occurred before registration. `/connectcert` is explicit consent for named TLS URLs only and must reject conflicting assignments. Ordinary connections to other endpoints remain credential-free unless assigned.
