//! Restrict the process before starting Tokio, DNS workers or terminal threads.
mod filter;
mod kernel;
pub use kernel::user_id;
mod secret;
#[cfg(test)]
mod tests;

use crate::{
    config::{Authentication, Config, Identity},
    servers::Directory,
};
use anyhow::{Context, Result, ensure};
use landlock::{
    ABI, Access, AccessFs as Fs, AccessNet as Net, CompatLevel, Compatible, NetPort, PathBeneath,
    PathFd, RestrictSelfAttr, Ruleset, RulesetAttr, RulesetCreatedAttr, RulesetStatus, Scope,
};
pub use secret::Password;
use serde::Deserialize;
use std::{
    collections::BTreeSet,
    fs,
    os::unix::fs::{DirBuilderExt, MetadataExt},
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

fn protect_files(options: &Config, root: &Path, abi: ABI) -> Result<()> {
    let mut rules = Ruleset::default()
        .set_compatibility(CompatLevel::HardRequirement)
        .handle_access(Fs::from_all(abi))?;
    if abi >= ABI::V4 {
        rules = rules.handle_access(Net::from_all(abi))?;
    }
    if abi >= ABI::V6 {
        rules = rules.scope(Scope::Signal | Scope::AbstractUnixSocket)?;
    }
    let mut rules = rules.create()?;
    // Theme exports and the temporary file for atomic server list replacement
    // use create_new. Existing files never need to be truncated in place.
    let writable = Fs::ReadFile | Fs::ReadDir | Fs::WriteFile | Fs::MakeReg | Fs::RemoveFile;
    rules = rules.add_rule(PathBeneath::new(PathFd::new(root)?, writable))?;
    if let Some(dir) = &options.linux.token_store {
        rules = rules.add_rule(PathBeneath::new(
            PathFd::new(dir)?,
            Fs::ReadFile | Fs::ReadDir,
        ))?;
    }
    if let Some(dir) = &options.linux.cert_dir {
        // No directory enumeration, read, unlink, rename or truncate rights.
        // Newly generated keys are held in locked memory for same-session export.
        rules = rules.add_rule(PathBeneath::new(
            PathFd::new(dir)?,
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
    if let Some(ca) = &options.ca_file {
        files.push(ca);
    }
    if let Authentication::External {
        identity: Identity::Pem { cert, key },
        ..
    } = &options.auth
    {
        files.extend([cert, key]);
    }
    for file in files {
        ensure!(file.is_file(), "Expected regular TLS file");
        rules = rules.add_rule(PathBeneath::new(PathFd::new(file)?, Fs::ReadFile))?;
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
    if abi >= ABI::V8 {
        rules = rules.all_threads(true)?;
    }
    let state = rules.restrict_self()?;
    ensure!(
        state.ruleset == RulesetStatus::FullyEnforced && state.no_new_privs,
        "Incomplete Landlock rules"
    );
    Ok(())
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
    let strict = options.linux.policy.mode == Mode::Strict;
    let mut notices = vec![kernel::hardware_status()];
    kernel::set(libc::PR_SET_NO_NEW_PRIVS, 1).context("Setting no_new_privs")?;
    kernel::set(libc::PR_SET_DUMPABLE, 0).context("Disabling process dumps")?;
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
    let meta = root.symlink_metadata()?;
    ensure!(
        meta.is_dir() && meta.uid() == kernel::user_id() && meta.mode() & 0o022 == 0,
        "Expected a private ~/.rustik directory"
    );
    let themes = root.join("themes");
    if !themes.try_exists()? {
        fs::DirBuilder::new().mode(0o700).create(themes)?;
    }
    let state = &mut options.linux;
    state.ports.extend([6667, 6697, options.port]);
    state.ports.extend(&state.policy.extra_ports);
    match Directory::open() {
        Ok(dir) => state.ports.extend(dir.ports()),
        Err(e) => notices.push(format!("Server directory unavailable · {e}")),
    }
    ensure!(state.ports.len() <= 512, "Too many distinct server ports");
    let version = kernel::landlock_abi().unwrap_or(0);
    ensure!(
        !strict || version >= 6,
        "Strict mode requires Landlock ABI 6 or later (Linux 6.12+)"
    );
    if version > 0 {
        protect_files(&options, root, ABI::from(version)).context("Applying Landlock policy")?;
        if version >= 12 {
            kernel::restrict_namespaces_and_capabilities(false)
                .context("Restricting capabilities")?;
        }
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
    filter::install(false, child).context("Installing seccomp filter")?;
    let mode = if strict { "strict" } else { "compatibility" };
    notices.push(format!(
        "Linux sandbox · {mode} · Landlock ABI {version} · seccomp"
    ));
    Ok((options, notices))
}
