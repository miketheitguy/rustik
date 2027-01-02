# Rustik on Linux

Start `/usr/bin/rustik` as your regular user. Look for a line like this when Rustik starts.

```text
Linux sandbox · strict · Landlock ABI 7 · seccomp
```

`strict` is the default. Landlock limits which files and ports Rustik can use. Seccomp blocks operations such as starting a shell. The ABI number tells you which Landlock features your kernel supports. For example, ABI 7 can restrict TCP ports but leaves UDP ports unrestricted.

On Ubuntu, [check AppArmor separately](#check-enforcement). It can block access to a file before Rustik even reads your settings.

Even with all three protections, a compromised client can read your chats, change writable settings, and send data over the network.

## Certificate files and native libraries

Rustik reads the system CA bundle at `/etc/ssl/certs/ca-certificates.crt` once before applying Landlock and seccomp. The `ca-certificates` package supplies this file. The file and its parent directories must belong to root and must not allow group or other writes. Rustik refuses to start if the bundle is missing, empty, or contains an invalid certificate.

AppArmor allows the client to read this file at startup. Landlock grants no access to reopen it. Reconnects and new sessions use the same roots in memory. Restart Rustik after the system trust store changes. Remove `CaFile` from existing profiles. Neither `SSL_CERT_FILE` nor `SSL_CERT_DIR` changes server trust.

Use regular files for PEM client certificates, private keys and token PINs. Rustik rejects `..` and symbolic links anywhere in these paths. If a path used to point through a symbolic link, configure its real path. Relative certificate paths start at the profile directory. Absolute paths are still supported.

Install PKCS#11 modules and libfido2 in system directories. Rustik resolves distribution symlinks and checks that root owns the library and every directory in the resolved path. Group and other users must have no write permission there. A module in a user-writable directory will fail this check.

## AppArmor on Ubuntu

The Ubuntu package includes two profiles on both amd64 and arm64. When AppArmor enforces them, the restrictions start as soon as Linux runs each program.

- [`/usr/bin/rustik`](../../packaging/linux/apparmor/usr.bin.rustik) can use your terminal, read and save settings, manage certificates, look up hostnames, and connect to IRC. The only other program it can start is `rustik-ident`.
- [`/usr/bin/rustik-ident`](../../packaging/linux/apparmor/usr.bin.rustik-ident) can answer [ident requests](#why-ident-runs-separately). It can't open your profile, keys, passwords, or terminal.

The client must switch the child process to the worker's profile. If you disable only that profile, ident can fail to start. Rustik reports the problem and you can still use IRC.

### Check enforcement

With Rustik running, open a second terminal.

```sh
sudo aa-status
sudo ps -C rustik,rustik-ident -o pid,comm,label
```

`aa-status` lists the profiles loaded on the system. Check the `LABEL` column from `ps` to see which one a running process uses. Look for `rustik (enforce)`. You'll see `rustik-ident (enforce)` only if you enabled ident and the worker started.

A profile in `complain` mode logs missing permissions and usually allows the operation. A copy of Rustik that you run from a build directory won't match the installed path.

### Allow a custom file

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

For [managed certificates](#certificates-and-usb-keys), adapt the directory rules in the [client profile](../../packaging/linux/apparmor/usr.bin.rustik) to the folder beside your configuration file. A password or PIN file needs read access only. For a trusted PKCS#11 module, grant `mr` only on the module and the libraries it needs. This lets Linux read the files and map their code into memory.

Keep overrides under administrator control. Never put the PIN or password itself in a rule. The worker has its own override at `/etc/apparmor.d/local/usr.bin.rustik-ident` and needs no access to your credentials.

### Installation and upgrades

On a system with AppArmor enabled, the parser installed, and policy ABI 4.0 available, the [installer](../../packaging/linux/apparmor/postinst) loads the worker profile first, then the client. Both default to enforce mode. The installer respects `disable/` and `force-complain/`. If parsing fails, fix the reported error and run `sudo dpkg --configure rustik`.

`dpkg` tracks the two profiles and their [shared rules](../../packaging/linux/apparmor/rustik-runtime) as configuration files. Removing the package keeps these files. Purging it removes them and their caches, but keeps your overrides in `local/`. Loaded rules can stay in effect until reboot to protect sessions that are still running.

<details>
<summary>Offline installs and custom builds</summary>

The package doesn't enable AppArmor system-wide. If AppArmor is disabled, Rustik still applies its built-in sandbox. An offline install with `DPKG_ROOT` skips policy changes on the running host. Check the target after boot.

For a [custom package](../../packaging/linux/README.md#apparmor), `RUSTIK_APPARMOR=0` leaves out the profiles and installer scripts. It doesn't unload existing rules. See [Ubuntu's AppArmor guide](https://ubuntu.com/server/docs/how-to/security/apparmor/) for system settings.

</details>

## What Landlock protects

Your account may be able to read both `~/.rustik/servers.json` and `~/.ssh/id_ed25519`. Once Rustik applies [Landlock](https://docs.kernel.org/userspace-api/landlock.html), it can open the server list but can't open an unrelated SSH key.

![Landlock allows Rustik to read servers.json and denies access to the SSH key. Seccomp blocks a shell launch.](linux-access-checks.drawio.png)

The [client](../../src/main.rs) drops inherited capabilities before it reads your profile. It opens the profile, prepares keys and providers, and starts the optional ident worker before applying its own Landlock and seccomp rules. It connects only on request or for networks with [autoconnect](../servers.md#autoconnect) enabled. AppArmor, when enforced, covers that startup work too.

## File access

### Saving settings

Rustik keeps `config.json` open. That's why `/set` can save a nickname even though Rustik can't create `notes.txt` beside the profile.

![AppArmor can restrict access from launch. Rustik opens config.json before applying Landlock and keeps the file open so /set can save changes.](linux-profile.drawio.png)

Run `/config` to find the active profile. A read-only profile works at startup. To save changes, the [editor](../../src/config/editor.rs) needs a writable regular file with one link.

- If another instance is saving, wait and retry.
- If the file changed, was replaced, or gained another link, inspect it and restart Rustik before editing.
- If a write fails, Rustik tries to restore the old contents. A crash can still leave a partial file. Keep a private backup.

The [server list](../../src/servers.rs) uses a different save method. Rustik locks `servers.json.lock`, checks for competing edits, then replaces `servers.json` with a completed temporary file. Leave the empty lock file in place. External editors can ignore the lock.

### Files under `~/.rustik`

Keep unrelated secrets out of this directory. Landlock lets Rustik read, write, create, and remove regular files throughout the tree. It can list `themes/` but can't list the top-level folder. Knowing a filename can be enough to open it.

The packaged AppArmor profile narrows access to the server list, its lock and temporary files, JSON themes, and encrypted YubiKey records. Theme extensions can use any mix of upper and lower case. Keep the original `yubikey-<hash>.json` filename, including all 64 lowercase hexadecimal digits. Both policies must allow a file operation.

### Certificates and USB keys

[Linux PEM keys](../certificates.md#linux-pem-files) are **unencrypted on disk**. Keep the `certificates/` folder beside your profile private. Protect backups the same way.

If certificate creation stops halfway through, restart Rustik. It preserves a marked, unfinished directory under a name starting with `.incomplete-`. Inspect the contents before you retry `/cert create`. A private key may already be there. Rustik leaves unmarked directories alone.

<details>
<summary>Which keys and devices the client can use</summary>

- **PEM files.** Rustik locks `certificates/.enroll.lock` during creation and recovery. It marks a new directory as pending, writes the certificate and key, then marks it complete. After setup, Landlock lets Rustik create new files without giving it general permission to list, read, delete, or truncate existing keys. Selected keys get individual read permissions.
- **PKCS#11.** A [token module](../../packaging/linux/README.md#certificate-access) runs inside the client. Use a provider you trust. Certificates on the same token share a login, and Rustik selects each signing key separately. `RUSTIK_PKCS11_STORE` gives the provider read and listing access to one private directory under Landlock.
- **YubiKey.** Connect the key before starting Rustik. The AppArmor profile allows reads of Yubico USB metadata and report descriptors. Rustik checks the vendor and FIDO usage before opening a `/dev/hidraw` device. The device name alone can't identify a YubiKey. Normal device permissions still apply.

Restart after changing devices or replacing a key file. A Landlock rule can still refer to the old file even when the replacement has the same name.

</details>

Certificate creation and [export encryption](credentials.md#export-protection) run in the background so the client can answer IRC keepalives. Wait for setup to finish in all sessions before quitting. A raw `QUIT` goes through the same check.

## Network access

If `/connect` fails because a port is outside the sandbox, add the port to [`LinuxSandbox.ExtraPorts`](../configuration.md#linux-sandbox-settings) and restart. Rustik builds its port list at startup. Adding a server to the directory while Rustik is running won't open a new port.

Landlock checks the port. It can't tell which IRC server you meant to reach. If TCP 6697 is allowed, a compromised client could contact another host on 6697. [TLS](transport.md) verifies the server during a normal secure connection.

![Both hosts are reachable on TCP 6697. The connection to port 7001 fails because the port is missing from the startup list.](linux-tcp-ports.drawio.png)

<details>
<summary>IRC ports and DNS</summary>

The [startup list](../../src/linux.rs) includes TCP 6667 and 6697, the profile port, certificate assignment ports, server directory ports, and up to 128 extra ports. The combined limit is 512 distinct IRC ports.

DNS can use TCP 53. From Landlock ABI 10, the client can send UDP only to port 53, using a local port chosen by Linux. On older kernels, Landlock doesn't restrict UDP ports.

The client can read selected resolver settings, including `/etc/hosts` and `/etc/resolv.conf`. From ABI 9, it can use `/run/systemd/resolve/io.systemd.Resolve` and `/run/nscd/socket` when present. A resolver that uses a different socket path can fail.

</details>

## Why ident runs separately

**Leave ident off unless your network needs it.** The IRC client can't listen for incoming TCP connections. When you enable ident, Rustik starts a [separate worker](../../src/bin/rustik-ident.rs) to answer the server during registration.

![The client connects to IRC on TCP 6697. The server calls back to rustik-ident on TCP 113.](linux-ident.drawio.png)

The client sends your alias, addresses, and ports to the worker over a private connection. The worker checks the [peer and ports](ident.md#minimize-listener-exposure) before replying. Your alias travels in cleartext, sometimes before TLS verifies the server. The worker closes the listener when the last registration finishes.

Never run Rustik as root or give the client `CAP_NET_BIND_SERVICE`. If your system requires that privilege for TCP 113, only the [installed worker](../../packaging/linux/README.md#ident) may retain it. The installer grants no capability and makes no firewall changes.

| Worker permission | Direct | Auto |
| --- | --- | --- |
| Listen on TCP | 113 or one configured high port forwarded from 113 | 113 |
| Connect to TCP | No | Only `LinuxSandbox.IdentGatewayPorts` |
| Read routing information | No | IPv4 and IPv6 routes and IPv6 interface addresses |
| UDP destinations from ABI 10 | 53 | 53, 5351, and 1900 |

Direct uses port 53 to select a local address without sending a packet. Auto also uses UDP for router discovery and mapping. The default gateway TCP ports are 2189, 5000, 5431, and 49000. Rustik [checks the gateway address](ident.md#router-trust) separately.

If renewal fails, the worker switches that listener to Direct mode and stops accepting the old translated port. A late failure can't change a replacement listener. The router may keep the mapping until its lease expires.

## Chat sessions and private input

Press **F2** to check the active server and account. You can open up to 16 sessions. They all share the profile shown by `/config`.

If Rustik refuses a [server or port change](../configuration.md#edit-settings-in-rustik), check the saved login settings. Clear SASL and the server password setting before changing the destination. Even `/unset Port` can switch you to a different port.

Your startup credentials and autojoin list stay with the original TLS host and port. Check `/cert assignments` for other servers that can use a certificate. To share a YubiKey identity through `/connectcert`, type the command directly. Rustik rejects it in aliases.

Channel keys in `JOIN` and `MODE` stay out of aliases and [input history](../commands.md#recall-a-line). Rustik masks them as you type and hides live key changes in scrollback. A password pasted into an ordinary message can still end up in the last 100 lines or 32 KiB of recalled input. `/clear` can't erase a terminal recording or a server log.

<details>
<summary>Delayed messages and reconnects</summary>

Each [session](../../src/session.rs) has room for up to 1,024 outgoing batches and 1 MiB in total. Rustik checks the whole batch before showing a local echo. That confirms the message entered the queue. Delivery can still fail.

Each batch has a 10-second deadline. Rustik keeps track of the bytes already sent while other sessions continue. On exit, it gives all sessions up to two seconds to finish sending.

If you close a conversation before a query reply arrives, look for the reply in the server window. Reopening a chat with the same name won't move the reply there.

At [256 buffers per session](input.md#resource-limits), Rustik warns and skips new conversations. Use `/close` to make room. Refresh an incomplete nickname list with `/names`. If Rustik warns about a stale ban or exception list, check the server's replies.

When you [reconnect](../servers.md#connect-or-switch), Rustik keeps your drafts and tries to rejoin your channels. You may need to enter a channel key again. Reusing an offline session for a different host, port, or transport clears its conversations, aliases, and ignores.

</details>

## What seccomp blocks

Rustik needs to know the size of your terminal to lay out a chat. Linux uses the same system call, `ioctl`, to read or change the size. The [seccomp filter](../../src/linux/filter.rs) checks which operation Rustik asked for.

![Seccomp allows TIOCGWINSZ to read the terminal size and blocks TIOCSWINSZ from changing it.](linux-terminal.drawio.png)

Both programs filter every thread. A blocked call returns `ENOSYS`. Neither program can start another executable, trace another process, or ask for executable memory after the filter takes effect.

<details>
<summary>System calls allowed in each process</summary>

| Operation | Client | Ident worker |
| --- | --- | --- |
| Create an IPv4 or IPv6 socket | TCP or UDP | TCP or UDP |
| Create a Unix socket or socket pair | Streams and datagrams. Enforced package policy limits this to streams. | Uses the inherited stream only |
| Listen for TCP connections | No | One port |
| Use `ioctl` | Selected terminal and file controls | `FIONBIO` for nonblocking I/O |
| Use `flock` | Take a nonblocking exclusive lock or release it | No |
| Start a thread | Restricted `clone` flags | No |

The client can use `/dev/tty`, wait for its own worker with `wait4`, and lock up to 16 KiB per `mlock` request. Seccomp can check arguments to `openat`, but it can't read the filename through a pointer. That's why Rustik also uses Landlock.

</details>

## Strict and Compatibility modes

Keep **Strict** mode for normal use. It requires Linux 6.12 or later with `procfs` on x86-64 or ARM64. Rustik checks the actual kernel features at startup. A version number alone doesn't tell you which ones are enabled.

| Missing feature | Strict | Compatibility |
| --- | --- | --- |
| Landlock ABI 6 or later | Stops | Warns and uses available rules. ABI 0 means no Landlock. |
| [Memory protection and code seals](#memory-and-system-calls) (`MDWE` or `mseal`) | Stops | Warns and continues with the remaining protections. |
| Protected storage for a configured password | Stops | Warns and can keep the password in unlocked memory. |

Both modes require Rustik to drop capabilities, prevent privilege gains (`no_new_privs`), disable crash dumps, and apply seccomp to every thread. If Rustik detects Landlock but can't install its rules, startup fails in either mode.

Without Landlock, seccomp still blocks shell launches. If AppArmor is also inactive, the client can open files your account can read. The ident worker always requires Landlock ABI 6 or later, memory protection, and executable seals.

<details>
<summary>Landlock features by ABI</summary>

The [policy](../../src/linux/landlock_policy.rs) uses the features available on your kernel. Each row adds to the earlier ones.

| ABI | What Rustik can restrict |
| --- | --- |
| 1–3 | File access, directory listings, and file changes, including truncation from ABI 3 |
| 4 | TCP connection and listening ports |
| 5 | Device controls on newly opened files |
| 6 | Signals to outside processes and access to abstract Unix sockets |
| 8 | All existing threads. Earlier versions require one thread when the rules take effect. |
| 9 | Local sockets named by a filesystem path |
| 10 | UDP source and destination ports |
| 12 | Capabilities and namespaces |

Before ABI 8, Rustik checks `/proc/self/task` and stops if a provider has already started another thread.

</details>

## Memory and system calls

Rustik asks Linux to [prevent data pages from becoming executable](https://man7.org/linux/man-pages/man2/PR_SET_MDWE.2const.html) (MDWE). It uses [`mseal`](https://docs.kernel.org/userspace-api/mseal.html) to stop changes to protected parts of its own executable. Seccomp also rejects `mmap` and `mprotect` requests that include `PROT_EXEC`.

![Rustik can display Hello! but can't make the page containing the message executable.](linux-memory.drawio.png)

For [passwords it keeps in memory](../../src/linux/secret.rs), Rustik tries `memfd_secret` first, then locked pages excluded from dumps. It wipes that copy during normal cleanup. Temporary copies, environment variables, and private keys can have different protections.

The [release checks](builds.md#linux) cover both executables. They require position-independent code, read-only relocation data, and a non-executable stack. They reject memory segments that allow both writing and execution. The build stops on linker warnings and checks for personal paths in the binaries.

Rust checks indirect calls, with [exceptions for some libraries and providers](../../packaging/linux/cfi.ignore). GCC clears eligible local C variables before use. ARM64 builds request branch target checks and signed return addresses. Guarded Control Stack support depends on the compiler, linked code, and hardware.

## How the package is tested

The [Ubuntu tests](../../tests/README.md#installed-apparmor-profiles) install the package on native amd64 and arm64 runners. They check both process labels in complain and enforce modes. Separate probes check that AppArmor blocks unrelated files and shell launches even without Landlock or seccomp.

The tests run first launch, TLS, SoftHSM, IPv4 and IPv6 ident, and IRC sessions. They install two earlier test versions built from the same binaries, first without profiles and then with older policy. During the upgrade to the current package, they check the running client and worker, local edits, and overrides. They also test removal and purge.

The file tests cover YubiKey filenames, theme extensions, and read-only access to a password file. The USB tests check sample device paths against the loaded policy and initialize libfido2. Testing a real key or router still requires hardware.

[Linux installation](../../packaging/linux/README.md) · [Sandbox settings](../configuration.md#linux-sandbox-settings) · [Troubleshooting](../troubleshooting.md)
