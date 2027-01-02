# Transport and IRC registration

[Documentation](../README.md) / [Security](README.md)

**Table of contents**

- [Server identity and trust](#server-identity-and-trust)
- [TLS policy](#tls-policy)
- [SASL outcomes](#sasl-outcomes)
  - [Compare authentication methods](#compare-authentication-methods)

You can see a welcome message and still be a guest. To understand why, follow the three decisions Rustik and the server make during a secure connection.

| Question | What answers it | What success means |
| --- | --- | --- |
| Can we exchange bytes? | TCP, the network connection | A computer answered at the chosen address and port. |
| Is this the intended server? | TLS, the encrypted connection | Rustik verified the server certificate against the selected name and system trust. The server can also request a client certificate. |
| Which account can I use? | SASL, the account sign-in exchange during IRC registration | The network accepted your account credentials. Check **F2** for the outcome. |

**If sign-in fails**, the mechanism matters. Rustik stops login when a required password exchange (PLAIN) fails. If certificate-based sign-in (EXTERNAL) fails, Rustik warns you and the server may still welcome you as a guest. Rustik never switches to a password automatically.

## Server identity and trust

1. [Resolve the destination](../../src/servers.rs). Network names prefer `ircs://`. The startup profile uses TLS. A plaintext-only directory entry or explicit `irc://` selects plaintext.
2. [Apply endpoint policy](../../src/session.rs). Compare transport, host, and port before carrying over startup secrets. A numeric IP obtained from DNS does not replace the selected TLS name.
3. [Validate the server](../../src/tls.rs). Rustik verifies the configured server name. On [Windows desktop and MSIX](windows.md#certificate-access), Rustik uses the Windows certificate chain engine and trust store. On [Linux](linux.md#certificates-and-native-libraries), rustls verifies the chain against the system CA bundle loaded at startup. Rustik rejects `CaFile` on all platforms and has no embedded fallback roots.
4. [Begin IRC registration](../../src/login.rs) only after the selected transport succeeds. The [dialer](../development/happy-eyeballs.md) can switch addresses on a transport stall or network failure before client authentication. Certificate rejection and TLS protocol errors end the connection. A user must explicitly select a different transport.

Server trust applies across endpoints. Client certificates, including those in the Windows Personal store, identify you to a server. They do not establish trust in that server.

![Windows uses its platform verifier. Linux loads the CA bundle at startup and verifies against the retained roots after confinement.](media/trust.drawio.png)

**Debug a trust change.** On Linux, [startup](../../src/linux/trust.rs) opens the system bundle once. A reconnect shares that in-memory set. Restart after updating the bundle. On Windows, [the TLS builder](../../src/tls.rs) delegates server verification to the platform. Importing a client certificate into the Personal store solves a different problem.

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

**F2 group selection.** The client supports hybrid exchange, but the server can select classical X25519. The negotiated group, the server certificate algorithm, and the client certificate signature are separate choices. Check the [TLS 1.3 handshake](https://www.rfc-editor.org/rfc/rfc8446.html#section-4) for their roles.

## SASL outcomes

```mermaid
sequenceDiagram
    participant C as Rustik
    participant S as IRC server
    C->>S: TCP connection and TLS ClientHello
    S-->>C: Server authentication and optional CertificateRequest
    alt Server verification fails
        C--xS: Close before IRC registration
    else Server verification succeeds
        C->>S: Complete TLS with client proof if requested
        C->>S: CAP LS 302, NICK and USER
        S-->>C: Advertise SASL
        C->>S: CAP REQ for sasl
        S-->>C: CAP ACK
        C->>S: AUTHENTICATE with mechanism
        S-->>C: Challenge
        C->>S: AUTHENTICATE response
        alt SASL succeeds
            S-->>C: 903 success
            C->>S: CAP END
            S-->>C: 001 welcome
        else EXTERNAL fails
            C->>C: Show a notice and mark EXTERNAL failed
            C->>S: CAP END
            S-->>C: 001 welcome if the server permits guest access
        else PLAIN fails
            C--xS: Stop login
        end
    end
```

This example assumes configured SASL and no server password. A server certificate error ends the attempt before registration. A local signing error or declined prompt during TLS allows one fresh TLS connection to the same address without a client certificate. Rustik verifies the server again. A server that requires a client certificate can reject the connection.

### Compare authentication methods

- **PASS** supplies the separate server password. The client refuses configured PASS or SASL on plaintext.
- **[PLAIN](https://www.rfc-editor.org/rfc/rfc4616.html)** carries account and password inside TLS. Base64 is reversible and supplies no confidentiality.
- **[EXTERNAL](https://www.rfc-editor.org/rfc/rfc4422.html#appendix-A)** uses the identity established by TLS. The SASL response supplies an optional authorization identity. The private key stays out of IRC messages.
- **[Capability negotiation](https://ircv3.net/specs/extensions/sasl-3.2)** requires PLAIN to succeed when configured. If EXTERNAL is unavailable or fails, Rustik shows a notice and continues registration without switching mechanisms. The server decides whether to admit the client.

A service notice and an authenticated account are distinct. Inspect **F2** for the recorded protocol result. For deferred client signing, see [YubiKey authorization](yubikey.md#request-consent-for-signatures).
