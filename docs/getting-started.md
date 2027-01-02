# Join your first channel

[Documentation](README.md)

**Table of contents**

- [Create a profile](#create-a-profile)
- [Join a channel](#join-a-channel)

Connect to Libera.Chat and join a channel using a guest nickname. You need a UTF-8 terminal and outbound access to TCP port 6697. No IRC account is required for this walkthrough. Some channels restrict participation to registered accounts.

[Install Rustik](install.md#choose-a-build) if you have not already done so. A **network** connects people through one or more servers. A **channel** is a shared conversation on a network. Its name usually starts with `#`.

## Create a profile

Start Rustik without arguments. If a profile exists, Rustik uses it immediately. Run `/config` to check the active source.

On first launch, press **Enter** at each prompt to use the suggestions. Type `/quit` at any prompt to cancel before saving.

| Prompt | What to enter |
| --- | --- |
| Nickname | Pick a public name or keep the generated guest nickname. |
| Alternate nickname | Pick a different name. If the server rejects your first choice during registration, Rustik tries this one once. |
| IRC username | A short name without spaces, such as `rustik`. Other users may see it. |
| Real name | An alias is fine. This field can appear in a WHOIS reply. |
| Email | For privacy, keep the generated address ending in `@example.invalid`. You can enter another address. Rustik saves it locally and never sends it during IRC registration. |
| Network | Press **Enter** for **Libera.Chat** (recommended), type another listed number or name, or enter `0` for a custom TLS host and port. |

Rustik saves the profile and stays offline. Type `/connect` to connect to the saved server. Use **F4** or `/networks` to [choose networks for future launches](chat/servers.md#enable-automatic-connections). Press **F2** to check the network, TLS version and registration status. Press **Esc** to return to chat. Use `/go 0` for server replies.

## Join a channel

Enter each command on its own line in Rustik.

```text
/join #rust
/names #rust
```

Look for the channel tab and nicklist. Read the topic before posting. An explicit `/names` request prints the list. Automatic join replies update the sidebar quietly.

| To… | Use |
| --- | --- |
| Switch conversations | **Tab** or **Shift+Tab** |
| Return to the channel | `/go #rust` |
| Save the channel for future launches | `/set Join #rust` replaces the autojoin list |
| Leave the channel | `/part` in the channel |
| End all sessions | `/quit` |

Next, [switch conversations and manage drafts](chat/README.md), [set up an account](accounts/README.md) or [connect to another network](chat/servers.md). If you never saw the welcome message, [check your connection](troubleshooting.md#resolve-connection-and-login-failures).
