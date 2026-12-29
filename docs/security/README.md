# Security model

A sandbox limits what Rustik can do on your computer if a bug gives someone control of the client. Type `/security` to see the Windows build and process policies or the Linux sandbox settings, even while offline. For the connection and login result, press **F2**.

[Documentation](../README.md) · [Configuration](../configuration.md) · [Troubleshooting](../troubleshooting.md)

## Choose a sandbox

Use the guide for the build you run. Each diagram opens in draw.io if you download the original `.drawio.png` file.

| Build | What protects your computer | What you can change |
| --- | --- | --- |
| [Windows MSIX](windows.md) | Windows [restricts access to files, other apps, and system settings](windows.md#what-windows-keeps-separate). The client and ident share one process. | The package fixes [three permissions](windows.md#why-the-package-asks-for-three-permissions). You decide whether to use ident or certificate login. |
| [Windows desktop](../../packaging/windows/README.md#process-hardening) | Rustik requests restrictions on loading and running code. The client retains your normal file access. | Install the MSIX build for app isolation. |
| [Linux](linux.md) | Landlock limits files and ports. Only the optional ident helper can listen for TCP connections. | Keep Strict mode and [add only the ports you need](../configuration.md#linux-sandbox-settings). |

## Check a running client

Use these local checks to find out which settings took effect.

1. Run `/config` to find the profile Rustik loaded.
2. Run `/security` to check the Windows build and process policies or the Linux sandbox at startup.
3. Press **F2** to check the server, TLS version, key exchange, SASL result, and account.
4. If you use certificates, run `/cert assignments` to check which servers can use them. For certificate details, use `/cert show 1` with your certificate's number.

## What the sandbox can't protect

Rustik needs to read your messages and send data over the network. A compromised client can misuse that access. Protect the profile, installed programs, and key providers you choose. The operating system, terminal, and privileged local software can also see sensitive data.

| Risk | What Rustik does | What remains exposed |
| --- | --- | --- |
| Someone intercepts traffic | [TLS verifies the server and encrypts the connection](transport.md). | IRC has no end-to-end encryption. Servers and recipients can retain messages. Plaintext IRC also exposes traffic in transit. |
| A different network asks for credentials | [Rustik ties credentials to a TLS host and port](credentials.md). | Reusing a certificate lets networks link your accounts. |
| Someone copies an encrypted signing key | [A YubiKey must authorize access](yubikey.md). | The client can use the key while it's unlocked. |
| A server sends hostile text | [Rustik limits and checks input](input.md). | Valid text can still mislead you. |
| Someone connects to ident | [Rustik checks the peer and the active connection](ident.md). | Ident sends your alias in cleartext. Leave it off unless required. |
| A bug corrupts memory | [Release builds add checks](builds.md). | Some checks depend on hardware or don't cover every library. |

If you suspect a credential leak, use a separate working login to revoke the certificate fingerprint or change the password on the network. Removing a local assignment only changes future Rustik connections. See [authentication](../authentication.md) and [YubiKey recovery](../yubikey.md#back-up-the-same-certificate).
