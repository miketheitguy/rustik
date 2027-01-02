# Security review for a Rustik deployment

[Security overview](README.md) · [Message walkthrough](message.md) · [Installation](../getting-started.md)

Consider a support team that uses IRC to coordinate an outage. An engineer pastes a customer access token into a channel. Even with every protection below active, the server and recipients can receive the token. Clearing the screen cannot recall it. Treat the token as exposed and follow your organization's revocation process.

Use these questions to decide which conversations belong on the network and which controls to verify on staff computers.

## 1. Who may see the conversation?

Choose a server operator whose access and retention practices fit the data. Include channel members, bots and any logging or forwarding services in the review. A private message still passes through the IRC server.

Use a TLS destination (`ircs://`). A plaintext destination (`irc://`) exposes chat to observers on the network path. Rustik uses operating system trust for server certificates. It rejects profile-specific trust files. On Linux, restart Rustik after changing the system trust bundle.

Record the intended hostname and port, then check the actual connection in **F2**. Check retention with the operator separately. [Review the connection policy](transport.md).

## 2. Whose identity is in use?

A server can admit a guest even when certificate-based account sign-in fails. Check the account result in **F2** before relying on network privileges. Review [certificate assignments](../authentication.md#assign-certificates-to-networks) when a network changes hosts or ports.

Choose key storage based on what a stolen copy would expose.

| If you need to… | Check this before rollout |
| --- | --- |
| Prevent copying a Windows private key | Inspect the provider and export policy with `/cert show`. A program with permission to sign might still use a key it cannot export. |
| Back up Linux file-based identities | Managed PEM files store unencrypted private keys. Protect the backup as carefully as the original. |
| Use a USB authenticator across computers | Rustik's [YubiKey vault](yubikey.md) unlocks a software key in memory. Plan [recovery with a second device](../yubikey.md) before the first is lost. |

## 3. What else could a compromised client reach?

Prefer a restricted client when chat shares a computer with business files. Test the same package, architecture and launch method that staff will use.

| Deployment | What to expect | What to verify |
| --- | --- | --- |
| [Windows MSIX](windows.md#running-the-isolated-build) | Windows applies package restrictions through AppContainer and the app silo. | Confirm that the alias launched the installed package. Inspect the running process token and policies. |
| [Windows desktop](windows.md#process-protections) | The client retains the user's ordinary file access. Both Windows builds request process protections independently and can start if a request fails. | Check effective policies. If package isolation is required, use the installed MSIX alias. |
| [Linux Strict](linux.md#strict-and-compatibility-modes) | Rustik stops if required kernel features are missing. | Check the startup notice and warnings. On Ubuntu, verify [AppArmor enforcement](apparmor.md#check-enforcement) separately for each running program. |
| [Linux Compatibility](linux.md#strict-and-compatibility-modes) | Rustik can start with fewer protections. Without Landlock or an enforcing file policy, ordinary account permissions may allow access to unrelated files. | Record each warning and decide whether the missing protection is acceptable. |

A port rule alone cannot identify a trusted server. If policy requires access only to approved destinations, verify that restriction in your network controls. Leave [ident](ident.md) disabled unless a network requires the plaintext callback. Direct client-to-client file transfers (DCC) are disabled.

## 4. What does the evidence prove?

Keep the version, architecture, launch method and observed controls with the review. Omit passwords, private keys and chat transcripts. Repeat the relevant check when the package, operating system or network configuration changes.

A [release inspection](builds.md#release-checks) can show that a binary includes a protection. A [live process check](../../tests/README.md) shows what the operating system enforced on the tested machine. Neither establishes the server's retention policy or confirms that a particular user signed in.
