# Transport and IRC registration

Rustik separates reaching a TCP endpoint, authenticating a TLS peer, and signing in to an IRC account. A successful connection at one stage cannot establish the next.

[Security model](README.md) · [Server selection](../servers.md) · [Account setup](../authentication.md)

## Destination and trust

1. [Resolve the destination](../../src/servers.rs). Network names prefer `ircs://`. The startup profile uses TLS. A plaintext-only directory entry or explicit `irc://` selects plaintext.
2. [Apply endpoint policy](../../src/session.rs). Compare transport, host, and port before carrying over startup secrets. A numeric IP obtained from DNS does not replace the selected TLS name.
3. [Validate the server](../../src/tls.rs). Rustik verifies the configured server name. On [Windows desktop and MSIX](windows.md#certificate-access), Rustik uses the Windows certificate chain engine and trust store. It rejects `CaFile`. Linux uses WebPKI roots by default. A configured PEM `CaFile` **replaces** those roots for that profile. Empty or invalid bundles fail.
4. [Begin IRC registration](../../src/login.rs) only after the selected transport succeeds. TLS errors stop the attempt. A user must explicitly select a different transport.

On Linux, a custom CA expands trust in whoever controls that CA for the selected endpoint. Protect the file and its directory. Windows Personal store lookup is for client identity and does not supply the default TLS server root list.

## TLS policy

Rustik uses rustls with the AWS-LC provider. The [provider tests](../../src/tls.rs) check both the permitted suites and key exchange order.

| Decision | Configuration | Why |
| --- | --- | --- |
| Protocol | Prefer TLS 1.3, allow TLS 1.2 | Keep compatibility with ECDHE-capable networks while excluding older TLS versions |
| TLS 1.3 groups | Offer hybrid groups first, then classical curves | Prefer hybrid key establishment without requiring every IRC network to deploy it |
| TLS 1.2 suites | ECDHE with ECDSA or RSA authentication | Require ephemeral key agreement. RSA here authenticates signatures. |
| Record encryption | AES-256-GCM, AES-128-GCM, or ChaCha20-Poly1305 | Require authenticated encryption for both protocol versions |
| ML-DSA identities | TLS 1.3 only | A server must offer a compatible client signature scheme |

The configured group order is explicit.

```text
X25519MLKEM768
SECP384R1MLKEM1024
SECP256R1MLKEM768
X25519
SECP256R1
SECP384R1
```

**Why does F2 say X25519?** The client supports hybrid exchange, but the server can select classical X25519. The negotiated group, the server certificate algorithm, and the client certificate signature are separate choices. Check the [TLS 1.3 handshake](https://www.rfc-editor.org/rfc/rfc8446.html#section-4) for their roles.

## SASL and failure handling

```mermaid
sequenceDiagram
    participant C as Rustik
    participant S as IRC server
    C->>S: TCP connection and TLS ClientHello
    S-->>C: Server authentication and optional CertificateRequest
    C->>S: Finish TLS, with client proof when requested
    C->>S: IRC capability negotiation and registration
    S-->>C: Advertised SASL mechanisms
    C->>S: Request configured mechanism
    S-->>C: Challenge
    C->>S: AUTHENTICATE response
    S-->>C: SASL result
    C->>S: CAP END on success
    S-->>C: 001 welcome
```

This sequence shows a successful TLS connection with required SASL. TLS 1.2 and 1.3 order handshake messages differently. A guest skips SASL.

- **PASS** supplies the separate server password. The client refuses configured PASS or SASL on plaintext.
- **[PLAIN](https://www.rfc-editor.org/rfc/rfc4616.html)** carries account and password inside TLS. Base64 is reversible and supplies no confidentiality.
- **[EXTERNAL](https://www.rfc-editor.org/rfc/rfc4422.html#appendix-A)** uses the identity established by TLS. The SASL response supplies an optional authorization identity. The private key stays out of IRC messages.
- **[Capability negotiation](https://ircv3.net/specs/extensions/sasl-3.2)** must satisfy the configured mechanism. Missing required support, a failed challenge, or premature registration stops login. Rustik does not silently proceed as a guest.

A service notice and an authenticated account are distinct. Inspect **F2** for the recorded protocol result. For deferred client signing, see [YubiKey authorization](yubikey.md#defer-authorization-until-signing).
