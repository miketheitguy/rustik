# Accounts and sign-in

[Documentation](../README.md) / Accounts

A **nickname** is the public name people see in chat. An **account** belongs to a network and can carry permissions across connections. Seeing your preferred nickname on screen doesn't prove you signed in.

## Choose a sign-in method

| What the network gave you | What to do |
| --- | --- |
| Guest access | [Connect and join a channel](../getting-started.md). You can add an account later. |
| An account name and password | Set up [SASL PLAIN and a password source](authentication.md#choose-a-password-source). Rustik sends the sign-in exchange over TLS. |
| Instructions to register a certificate | [Choose where to keep the private key](certificates.md#choose-a-provider), then [set up SASL EXTERNAL](authentication.md#set-up-sasl-external). |
| A separate password to enter the server | Configure [the server password](authentication.md). The network may also require an account. |

SASL lets a client sign in while it joins the network. Press **F2** to check the account result. If you see a welcome message but no account, [check the sign-in stage](../troubleshooting.md#resolve-connection-and-login-failures).

## Preserve account access

- **Another network** — [Assign certificates by host and port](authentication.md#assign-certificates-to-networks) to control where an identity is used.
- **Another device** — [Enroll a YubiKey and add a backup](yubikey.md) before losing access to the first device. Keep the matching encrypted file.
- **An older installation** — If you used a YubiKey with Rustik 0.1.21 or earlier, [plan the version 1 migration](yubikey.md#replace-a-version-1-identity) before upgrading.

For a security review, read [how Rustik selects credentials](../security/credentials.md) and [what a YubiKey unlocks](../security/yubikey.md).
