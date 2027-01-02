# Sandbox settings

[Documentation](../README.md) / [Settings](README.md)

Use this page when a server needs a port outside the startup list. A file permission error on Ubuntu calls for a separate [AppArmor check](../security/apparmor.md#check-enforcement).

## Windows package permissions

Your profile can't change [MSIX package permissions](../security/windows.md). To stop answering ident requests, run `/set IdentEnabled off` and restart Rustik.

## Allow extra Linux ports

Keep `Strict` unless you've reviewed [what Compatibility gives up](../security/linux.md#strict-and-compatibility-modes). To connect on an extra TCP port, edit the Linux JSON profile. You don't need to relax the other protections.

1. Run `/config` to find the active file.
2. Close Rustik with `/quit`.
3. Add or update the `LinuxSandbox` object in that file. Keep your other settings. This example adds port 7001 for IRC.

   ```json
   {
     "Server": "irc.libera.chat",
     "Nick": "YourNick",
     "LinuxSandbox": {
       "Mode": "Strict",
       "ExtraPorts": [7001]
     }
   }
   ```

4. Restart Rustik. Check the sandbox mode in the startup messages, then retry the connection on the port you added.

## Linux port rules

The names and mode values are case-sensitive. Each list applies to a different process.

| Field | When to change it |
| --- | --- |
| `Mode` | `Strict` is the default. Choose `Compatibility` only if you accept weaker protection on a system missing required features. |
| `ExtraPorts` | Add up to 128 TCP ports from 1 to 65535 for IRC. Rustik already includes 6660–6669, 6697, 7000, the profile port, certificate assignment ports, and server directory ports. The combined limit is 512 distinct IRC ports. |
| `IdentGatewayPorts` | In [Auto mode](identd.md#configure-ident), replace the helper's default router ports `[2189, 5000, 5431, 49000]` with up to 16 verified TCP ports from 1 to 65535. Use `[]` to block all outgoing TCP from the helper. UDP router requests can still work. Direct always blocks outgoing TCP. |

Allowing a port applies to any host using that port. The list doesn't select a server, turn on ident, or change where Rustik sends credentials. See [Linux network access](../security/linux.md#network-access).
