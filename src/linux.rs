//! Restrict the client before starting DNS workers or terminal threads.
mod capabilities;
mod filter;
mod kernel;
mod landlock_policy;
pub use kernel::user_id;
mod secret;
#[cfg(test)]
mod tests;
pub(crate) mod trust;

use crate::{
    config::{Authentication, Config, Identity},
    servers::Directory,
};
use anyhow::{Context, Result, ensure};
use landlock::{
    ABI, AccessFs as Fs, AccessNet as Net, NetPort, PathBeneath, PathFd, RulesetCreatedAttr,
};
pub use secret::{LockedPin, Password};
use serde::Deserialize;
use std::{
    collections::BTreeSet,
    fs,
    os::unix::fs::{DirBuilderExt, MetadataExt, OpenOptionsExt},
    path::Path,
};

#[derive(Clone, Copy, Default, Deserialize, PartialEq, Eq)]
pub enum Mode {
    #[default]
    Strict,
    Compatibility,
}

#[derive(Clone, Default, Deserialize)]
#[serde(deny_unknown_fields, rename_all = "PascalCase")]
pub struct Policy {
    #[serde(default)]
    mode: Mode,
    #[serde(default)]
    extra_ports: Vec<u16>,
    #[serde(default)]
    ident_gateway_ports: crate::ident::GatewayPorts,
}

#[derive(Clone, Default)]
pub struct State {
    pub cert_dir: Option<std::path::PathBuf>,
    pub managed_keys: Vec<std::path::PathBuf>,
    pub token_store: Option<std::path::PathBuf>,
    policy: Policy,
    ports: BTreeSet<u16>,
    pub server: Option<Password>,
    pub sasl: Option<Password>,
}

fn default_irc_ports() -> impl Iterator<Item = u16> {
    (6660..=6669).chain([6697, 7000])
}

impl State {
    pub fn ident_gateway_ports(&self) -> &crate::ident::GatewayPorts {
        &self.policy.ident_gateway_ports
    }

    pub fn new(policy: Policy) -> Result<Self> {
        ensure!(
            policy.extra_ports.len() <= 128 && !policy.extra_ports.contains(&0),
            "Invalid LinuxSandbox ExtraPorts"
        );
        Ok(Self {
            policy,
            ..Default::default()
        })
    }
    pub fn check_port(&self, port: u16) -> Result<()> {
        ensure!(
            self.ports.is_empty() || self.ports.contains(&port),
            "Port {port} is outside the Linux sandbox. Add it to LinuxSandbox.ExtraPorts and restart"
        );
        Ok(())
    }
}

pub fn drop_capabilities() -> Result<()> {
    capabilities::restrict(None).context("Dropping inherited client capabilities")?;
    Ok(())
}

// Resolve distribution symlinks once. Load the resolved name only after
// checking every directory from the root down, then the library itself.
pub fn trusted_module(path: &Path) -> Result<std::path::PathBuf> {
    ensure!(path.is_absolute(), "Expected absolute module path");
    let resolved = path.canonicalize()?;
    let mut part = std::path::PathBuf::new();
    for name in resolved.components() {
        part.push(name);
        let meta = part.symlink_metadata()?;
        ensure!(
            meta.uid() == 0
                && meta.mode() & 0o022 == 0
                && if part == resolved {
                    meta.is_file()
                } else {
                    meta.is_dir()
                },
            "Native library and parent directories must be root-owned and protected from group and other writes"
        );
    }
    Ok(resolved)
}

// Check the same directory descriptor that Landlock receives. A symlink
// substituted for an application directory must not expand the policy.
fn directory(path: &Path, private: bool) -> Result<fs::File> {
    let file = fs::OpenOptions::new()
        .read(true)
        .custom_flags(libc::O_PATH | libc::O_DIRECTORY | libc::O_NOFOLLOW)
        .open(path)
        .with_context(|| format!("Opening sandbox directory {}", path.display()))?;
    let meta = file.metadata()?;
    let forbidden = if private { 0o077 } else { 0o022 };
    ensure!(
        meta.uid() == kernel::user_id() && meta.mode() & forbidden == 0,
        "Unsafe sandbox directory {}",
        path.display()
    );
    Ok(file)
}

fn client_policy(options: &Config, root: &Path, version: i32) -> Result<()> {
    let abi = ABI::from(version);
    let mut rules = landlock_policy::base(abi)?;
    // Theme exports and the temporary file for atomic server list replacement
    // use create_new. Existing files never need to be truncated in place.
    let writable = Fs::ReadFile | Fs::WriteFile | Fs::MakeReg | Fs::RemoveFile;
    rules = rules.add_rule(PathBeneath::new(directory(root, false)?, writable))?;
    rules = rules.add_rule(PathBeneath::new(
        directory(&root.join("themes"), false)?,
        Fs::ReadDir,
    ))?;
    if let Some(dir) = &options.linux.token_store {
        rules = rules.add_rule(PathBeneath::new(
            directory(dir, true)?,
            Fs::ReadFile | Fs::ReadDir,
        ))?;
    }
    if let Some(dir) = &options.linux.cert_dir {
        // No directory enumeration, read, unlink, rename or truncate rights.
        // Newly generated keys are held in locked memory for same-session export.
        rules = rules.add_rule(PathBeneath::new(
            directory(dir, true)?,
            Fs::WriteFile | Fs::MakeDir | Fs::MakeReg,
        ))?;
    }
    for path in [
        "/etc/hosts",
        "/etc/resolv.conf",
        "/etc/host.conf",
        "/etc/nsswitch.conf",
        "/etc/gai.conf",
        "/etc/services",
        "/etc/localtime",
        "/dev/urandom",
        "/dev/random",
    ] {
        if Path::new(path).is_file() || path.starts_with("/dev/") && Path::new(path).exists() {
            rules = rules.add_rule(PathBeneath::new(PathFd::new(path)?, Fs::ReadFile))?;
        }
    }
    if abi >= ABI::V9 {
        for path in [
            "/run/systemd/resolve/io.systemd.Resolve",
            "/run/nscd/socket",
        ] {
            if Path::new(path).exists() {
                rules = rules.add_rule(PathBeneath::new(PathFd::new(path)?, Fs::ResolveUnix))?;
            }
        }
    }
    let mut terminal = Fs::ReadFile | Fs::WriteFile;
    if abi >= ABI::V5 {
        terminal |= Fs::IoctlDev;
    }
    rules = rules.add_rule(PathBeneath::new(PathFd::new("/dev/tty")?, terminal))?;
    let mut files: Vec<_> = options.linux.managed_keys.iter().collect();
    if let Authentication::External {
        identity: Identity::Pem { cert, key },
        ..
    } = &options.auth
    {
        files.extend([cert, key]);
    }
    for file in files {
        let checked =
            crate::certificate_file::open(file).context("Checking TLS file for Landlock")?;
        rules = rules.add_rule(PathBeneath::new(checked, Fs::ReadFile))?;
    }
    if abi >= ABI::V4 {
        for port in options.linux.ports.iter().copied().chain([53]) {
            rules = rules.add_rule(NetPort::new(port, Net::ConnectTcp))?;
        }
    }
    if abi >= ABI::V10 {
        rules = rules
            .add_rule(NetPort::new(0, Net::BindUdp))?
            .add_rule(NetPort::new(53, Net::ConnectSendUdp))?;
    }
    landlock_policy::enforce(rules, version, false)
}

fn apply(label: &str, result: Result<()>, strict: bool, notices: &mut Vec<String>) -> Result<()> {
    if let Err(e) = result {
        if strict {
            return Err(e).with_context(|| format!("Linux sandbox requires {label}"));
        }
        notices.push(format!("WARNING · {label} unavailable · {e}"));
    }
    Ok(())
}

pub fn prepare(
    mut options: Config,
    root: &Path,
    child: Option<u32>,
) -> Result<(Config, Vec<String>)> {
    // Read once, before Landlock. No directory or bundle grant survives startup.
    options.server_roots = Some(trust::load()?);
    let strict = options.linux.policy.mode == Mode::Strict;
    let mut notices = vec![kernel::hardware_status()];
    kernel::set(libc::PR_SET_NO_NEW_PRIVS, 1).context("Setting no_new_privs")?;
    kernel::set(libc::PR_SET_DUMPABLE, 0).context("Disabling process dumps")?;
    if let Err(e) = crate::vault::linux::prepare() {
        notices.push(format!("YubiKey unavailable · {e}"));
    }
    apply(
        "MDWE",
        kernel::set(libc::PR_SET_MDWE, libc::PR_MDWE_REFUSE_EXEC_GAIN.into()).map_err(Into::into),
        strict,
        &mut notices,
    )?;
    apply("mseal", kernel::seal_executable(), strict, &mut notices)?;
    if options.use_server_password {
        options.linux.server = Some(Password::load(
            "RUSTIK_SERVER_PASSWORD",
            strict,
            &mut notices,
        )?);
    }
    if matches!(options.auth, Authentication::Plain(_)) {
        options.linux.sasl = Some(Password::load(
            "RUSTIK_SASL_PASSWORD",
            strict,
            &mut notices,
        )?);
    }
    fs::DirBuilder::new()
        .mode(0o700)
        .recursive(true)
        .create(root)?;
    directory(root, false)?;
    let themes = root.join("themes");
    if !themes.try_exists()? {
        fs::DirBuilder::new().mode(0o700).create(themes)?;
    }
    let state = &mut options.linux;
    state.ports.extend(default_irc_ports());
    state.ports.insert(options.port);
    state
        .ports
        .extend(options.assignments.0.iter().map(|binding| binding.port));
    state.ports.extend(&state.policy.extra_ports);
    match Directory::open() {
        Ok(dir) => state.ports.extend(dir.ports()),
        Err(e) => notices.push(format!("Server directory unavailable · {e}")),
    }
    ensure!(state.ports.len() <= 512, "Too many distinct server ports");
    let version = match kernel::landlock_abi() {
        Ok(version) => version,
        Err(e) if matches!(e.raw_os_error(), Some(libc::ENOSYS | libc::EOPNOTSUPP)) => 0,
        Err(e) => return Err(e).context("Checking Landlock support"),
    };
    ensure!(
        !strict || version >= 6,
        "Strict mode requires Landlock ABI 6 or later (Linux 6.12+)"
    );
    if version > 0 {
        client_policy(&options, root, version).context("Applying client Landlock policy")?;
    }
    if version < 6 {
        notices.push(format!(
            "WARNING · reduced isolation · Landlock ABI {version}"
        ));
    }
    if version < 10 {
        notices.push("Landlock UDP port filtering unavailable (requires ABI 10)".into());
    }
    if version < 9 {
        notices.push("Landlock pathname socket filtering unavailable (requires ABI 9)".into());
    }
    if version < 12 {
        notices
            .push("Landlock capability and namespace rules unavailable (requires ABI 12)".into());
    }
    #[cfg(test)]
    if strict {
        kernel::check_memory_policy();
    }
    filter::install(false, child).context("Installing seccomp filter")?;
    let mode = if strict { "strict" } else { "compatibility" };
    notices.push(format!(
        "Linux sandbox · {mode} · Landlock ABI {version} · seccomp"
    ));
    Ok((options, notices))
}
