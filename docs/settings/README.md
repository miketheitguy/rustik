# Settings

[Documentation](../README.md) / Settings

Enter `/config` to find the active profile. All open sessions share it. Other preferences live in the network directory or in theme files.

## Choose what to change

| Goal | Change it here | When it takes effect |
| --- | --- | --- |
| Use another nickname in the current connection | [`/nick Juniper`](../chat/commands.md#messages-and-conversations) | When the server accepts it |
| Save a nickname for future launches | [`/set Nick Juniper`](configuration.md#edit-your-profile) | Saved immediately. Restart to use it at startup. |
| Connect to a network automatically | [F4 or `/networks`](../chat/servers.md#enable-automatic-connections) | Next launch |
| Add a network address | [Server directory](../chat/servers.md#edit-the-server-directory) | Check the saved address with `/servers show` followed by the network name. |
| Change colors | [Themes](themes.md) | Preview a palette with `/theme` followed by its name. Use `/set Theme` with the name to save it. |
| Allow an extra Linux port | [Sandbox settings](sandbox.md) | Restart so the kernel rules include the port. |
| Answer a network's ident request | [Temporary ident service](identd.md) | Restart after changing the profile. Leave it disabled unless required. |

## Edit files or registry values

Start with [profile lookup and examples](configuration.md). The Windows desktop build, installed Windows package and Linux client store profiles in different places. Check [field names and types](fields.md) before editing. Set up [password sources](../accounts/authentication.md#choose-a-password-source) separately.

If a change appears to have no effect, [check the active profile and startup errors](../troubleshooting.md#fix-startup-and-storage-errors).
