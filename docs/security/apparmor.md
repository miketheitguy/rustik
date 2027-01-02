# AppArmor on Ubuntu

[Documentation](../README.md) / [Security](README.md)

**Table of contents**

- [Check enforcement](#check-enforcement)
- [Allow a custom file](#allow-a-custom-file)
- [Package upgrades](#package-upgrades)

A custom profile can fail before the first chat window opens. Check which program Ubuntu confined before changing any file permissions. The client and its optional ident helper have different jobs and separate access rules.

The Ubuntu package includes two profiles on both amd64 and arm64. When AppArmor enforces them, the restrictions start as soon as Linux runs each program.

- [`/usr/bin/rustik`](../../packaging/linux/apparmor/usr.bin.rustik) can use your terminal, read and save settings, manage certificates, look up hostnames, and connect to IRC. The only other program it can start is `rustik-ident`.
- [`/usr/bin/rustik-ident`](../../packaging/linux/apparmor/usr.bin.rustik-ident) can answer [ident requests](linux.md#ident-worker-isolation). It can't open your profile, keys, passwords, or terminal.

The client must switch the child process to the worker's profile. If you disable only that profile, ident can fail to start. Rustik reports the problem and you can still use IRC.

## Check enforcement

With Rustik running, open a second terminal.

```sh
sudo aa-status
sudo ps -C rustik,rustik-ident -o pid,comm,label
```

`aa-status` lists the profiles loaded on the system. Check the `LABEL` column from `ps` to see which one a running process uses. Look for `rustik (enforce)`. You'll see `rustik-ident (enforce)` only if you enabled ident and the worker started.

A profile in `complain` mode logs missing permissions and usually allows the operation. A copy of Rustik that you run from a build directory won't match the installed path.

## Allow a custom file

If Rustik stopped opening your configuration after an upgrade, check the kernel log first.

```sh
sudo journalctl -k -b --grep='apparmor="DENIED".*profile="rustik(-ident)?"'
```

Look for the profile name, file path, and operation. The client expects `~/.config/rustik/config.json` and `~/.rustik/`. If you set `RUSTIK_CONFIG` or `XDG_CONFIG_HOME`, your file may be elsewhere. Changing Rustik to Compatibility mode won't fix an AppArmor denial.

This example lets Rustik edit `work.json` and read a private server password file. Ask an administrator to add only the rules you need.

1. Create `/etc/apparmor.d/local/` if it doesn't exist.
2. Add the following rules to `/etc/apparmor.d/local/usr.bin.rustik`. Substitute the paths from your installation.

   ```text
   owner @{HOME}/.config/chat/work.json rwk,
   owner @{HOME}/.config/rustik/server-password r,
   ```

   `owner` limits each rule to files owned by the account running Rustik. The profile needs read (`r`), write (`w`), and lock (`k`) access. The password file needs only read access. Set `RUSTIK_SERVER_PASSWORD_FILE` to the full path of `server-password` before launching Rustik. For SASL PLAIN, use a separate file and `RUSTIK_SASL_PASSWORD_FILE`.

3. Reload the client profile.

   ```sh
   sudo apparmor_parser -r -T -W /etc/apparmor.d/usr.bin.rustik
   ```

4. Restart Rustik, run `/config`, and retry the operation.

For [managed certificates](linux.md#certificates-and-usb-keys), adapt the directory rules in the [client profile](../../packaging/linux/apparmor/usr.bin.rustik) to the folder beside your configuration file. A password or PIN file needs read access only. For a trusted PKCS#11 module, grant `mr` only on the module and the libraries it needs. This lets Linux read the files and map their code into memory.

Keep overrides under administrator control. Never put the PIN or password itself in a rule. The worker has its own override at `/etc/apparmor.d/local/usr.bin.rustik-ident` and needs no access to your credentials.

## Package upgrades

On a system with AppArmor enabled, the parser installed, and policy ABI 4.0 available, the [installer](../../packaging/linux/apparmor/postinst) loads the worker profile first, then the client. Both default to enforce mode. The installer respects `disable/` and `force-complain/`. If parsing fails, fix the reported error and run `sudo dpkg --configure rustik`.

`dpkg` tracks the two profiles and their [shared rules](../../packaging/linux/apparmor/rustik-runtime) as configuration files. Removing the package keeps these files. Purging it removes them and their caches, but keeps your overrides in `local/`. Loaded rules can stay in effect until reboot to protect sessions that are still running.

<details>
<summary>Offline installs and custom builds</summary>

The package doesn't enable AppArmor system-wide. If AppArmor is disabled, Rustik still applies its built-in sandbox. An offline install with `DPKG_ROOT` skips policy changes on the running host. Check the target after boot.

For a [custom package](../../packaging/linux/README.md#apparmor-profiles), `RUSTIK_APPARMOR=0` leaves out the profiles and installer scripts. It doesn't unload existing rules. See [Ubuntu's AppArmor guide](https://ubuntu.com/server/docs/how-to/security/apparmor/) for system settings.

</details>
