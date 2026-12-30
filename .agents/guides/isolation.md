# Platform isolation

Follow the [repository instructions](../../AGENTS.md). Code paths and commands start at the repository root.

## Windows desktop and MSIX

- See [packaging/windows/README.md](../../packaging/windows/README.md). Build one MSIX bundle containing native x64 and ARM64 packages with the same functionality, identity and version. Keep the `rustik.exe` console app execution alias and Windows 11 24H2 app silo requirements in `packaging/windows/AppxManifest.xml`.
- Windows applies AppContainer trust and the app silo runtime through the MSIX manifest. Keep these declarations in package tests. Rustik does not query either token flag at startup. `src/config.rs` requires an absolute package-local folder before profile access. Never add a full-trust fallback.
- Preserve `internetClientServer` for IRC and inbound ident, `privateNetworkClientServer` for local network and router access, and `sharedUserCertificates` for user certificates. Keep profile-relative files inside LocalState. Use the Downloads broker for files the user agrees to receive. Avoid broad filesystem grants.
- An isolated certificate can appear in Rustik but be absent from the desktop certificate manager. Preserve the existing store behavior. A Windows Hello prompt depends on OS and provider policy. Reproduce package-specific issues under the installed alias and distinguish them from ordinary desktop or temporary AppContainer results.
- Before configuration or worker startup, both Windows builds request ACG without opt-outs, strict handles, image load restrictions and restricted DLL search. Treat each request independently. Continue startup on failure and preserve unrelated policy bits. Test irreversible settings in a fresh process. ARM64 PAC-RET includes leaf functions.

## Windows file handling for future DCC transfers

- **DCC transfers remain disabled.** `src/attachment.rs` provides only the Windows save boundary. Future receivers must obtain consent and verify completion before `PendingDownload::finish`. Accept a validated leaf name only. Stage privately, reject reparse paths, reserve a new `Windows.Storage.DownloadsFolder` file with `FailIfExists` and clean up partial failures.
- Use `IAttachmentExecute::Save` with the real local path and stable client GUID. Leave source and referrer unset because DCC supplies no verifiable URL. With Win32 access review the destination. For broker-only access review the staged file first and copy it over only the empty reservation. Never retry a rejected review or execute a download. Check Mark of the Web in tests. Windows policy controls marking and scanning, so do not promise SmartScreen enforcement.

## GNU/Linux client and ident worker

- Ship the AppArmor source profiles in `packaging/linux/apparmor` by default. Keep the client and worker in separate profiles from exec. Use a mandatory `Px` transition and preserve administrator overrides. AppArmor adds to the controls below. Never derive privileged policy from a user profile or grant the client low-port capabilities. Exercise the installed package in complain and enforce modes on both native Ubuntu architectures.

- See [packaging/linux/README.md](../../packaging/linux/README.md). Use the same kernel feature baseline on both architectures. Strict mode defaults to Linux 6.12+ with Landlock ABI 6+, MDWE, mseal, procfs, synchronized seccomp filters and protected password storage. Probe runtime capabilities and use supported newer rights. A kernel version string alone is insufficient.
- Drop client capabilities before reading the profile. Prepare trusted resources, pin the profile, load selected certificate material and start any ident worker before confinement. Apply policy before IRC connections. Explicit Compatibility mode can warn about missing features. Both modes require no_new_privs, disabled dumps and syscall filtering. Never ignore failure to apply a detected Landlock policy.
- Landlock and seccomp-BPF serve different purposes. `src/linux/landlock_policy.rs` builds a common deny-by-default ruleset with different grants per binary. `src/linux/filter.rs` restricts syscalls and arguments, including inherited terminal ioctls, sockets, thread creation and executable mappings. Keep runtime MDWE and sealing alongside these checks.
- Scope signals and abstract sockets. Before ABI 8 require a single thread at Landlock installation. Use synchronization on ABI 8+, UDP restrictions on ABI 10+ and namespace/capability restrictions on ABI 12+. Preserve DNS and terminal functionality when tightening access.
- The client cannot listen. Limit TCP destinations to configured and directory ports, defaults, explicit `LinuxSandbox.ExtraPorts` and DNS. Freeze grants at startup. Keep writable theme/server data separate from checked private keys and PIN files. Prefer `memfd_secret` for retained passwords with locked, non-dumpable pages as fallback.
- The ident worker requires ABI 6+ even in Compatibility mode. Limit binding to the configured port, retaining only a necessary, already granted low-port capability. Deny outbound TCP in Direct. In Auto mode, limit gateway HTTP ports separately with `IdentGatewayPorts`. Validate gateway addresses in application code because a port rule alone cannot pin the peer.
