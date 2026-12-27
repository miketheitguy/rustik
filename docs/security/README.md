# Security model

Rustik trusts the local profile, installed binaries, operating system, and selected key providers. It treats IRC traffic, DNS answers, and router responses as untrusted. This guide maps each decision to the code that enforces it and the risk that remains.

[Documentation](../README.md) · [Architecture](../architecture.md) · [Test procedures](../../tests/README.md)

## Trust boundaries

```mermaid
flowchart LR
    T[Terminal] -->|draft or local command| C[Rustik client]
    P[Profile and assignments] -->|endpoint policy| C
    C -->|TLS handshake and IRC| S[IRC server]
    C -->|signature request| K["CNG or PKCS#11 provider"]
    C -->|PRF request| U[USB authenticator]
    E[Encrypted signing seed] -->|local decryption| C
    C -->|optional registration| I[Ident worker]
    S -->|TCP 113 callback| I
    I -->|optional temporary lease| G[Gateway]
```

The diagram shows authentication and ident paths. Linux PEM keys and unlocked YubiKey signing keys are used inside the client. The ident worker shares the Windows process and runs separately on Linux. Explicit plaintext IRC also exists.

| Threat | Decision and rationale | Remaining exposure |
| --- | --- | --- |
| Impersonated server or downgrade | [Validate the endpoint and require TLS for configured credentials](transport.md) | A trusted server can read messages. Plaintext IRC offers no network confidentiality. |
| Identity sent to the wrong network | [Bind credentials to a TLS host and port](credentials.md) | Reusing a certificate lets servers correlate you. |
| Theft of an encrypted key file | [Require a verified, device-bound FIDO2 credential](yubikey.md) | A compromised client can access the key during authorized use. |
| Hostile IRC input | [Bound and validate bytes before rendering or sending](input.md) | Valid text can still mislead people. Terminal recording is outside Rustik. |
| Unwanted inbound connections | [Limit ident to active registrations and direct peers](ident.md) | A listener can receive connection attempts. Ident has no TLS. |
| Compromised process | [Windows app isolation](windows.md) or [Linux resource and syscall policies](linux.md) | Granted resources, loaded modules, and inherited handles remain relevant. |
| Memory corruption | [Release hardening and verification](builds.md) | Native libraries, hardware, and runtime coverage vary. |

## Check a running client

1. Run `/config` to verify which profile controls the connection.
2. Run `/security` for local process policies. On Linux the report records startup state. On Windows some policies can report `unknown`.
3. Press **F2** for the actual TLS version, negotiated group, SASL result, and account.
4. Run `/cert assignments` and `/cert show 1` with the relevant local catalogue number to review credential selection.

Each check answers a different question. A hybrid group says nothing about key storage. An isolated process can still connect to a malicious server. A successful TLS connection alone does not confirm an IRC account.

## Scope

TLS protects the connection to the IRC server. IRC messages are **not end-to-end encrypted**. The server, network services, and recipients can retain them. The operating system, terminal, and privileged local software can observe input or output.

If a credential might be exposed, use an independent working login to revoke its fingerprint or rotate its password on the network. Removing a local assignment only changes future Rustik connections. See [authentication](../authentication.md) and [recovery](../yubikey.md#back-up-the-same-certificate).
