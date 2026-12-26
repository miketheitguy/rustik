//! Linux-only ident worker. No configuration, passwords, IRC parser or terminal.
#[cfg(target_os = "linux")]
#[path = "../linux/filter.rs"]
mod filter;
#[cfg(target_os = "linux")]
#[allow(dead_code)]
#[path = "../linux/kernel.rs"]
mod kernel;
#[cfg(target_os = "linux")]
#[path = "../ident/protocol.rs"]
mod protocol;
#[cfg(target_os = "linux")]
#[path = "../ident/worker.rs"]
mod worker;

#[cfg(not(target_os = "linux"))]
fn main() {}

#[cfg(target_os = "linux")]
fn main() -> anyhow::Result<()> {
    use anyhow::ensure;
    use landlock::{
        ABI, Access, AccessFs as Fs, AccessNet as Net, CompatLevel, Compatible, NetPort,
        PathBeneath, PathFd, Ruleset, RulesetAttr, RulesetCreatedAttr, RulesetStatus, Scope,
    };
    use protocol::Mode;
    use std::os::{fd::AsFd, unix::net::UnixStream};
    ensure!(std::env::args_os().len() == 1, "No command-line options");
    let stream = UnixStream::from(std::io::stdin().as_fd().try_clone_to_owned()?);
    stream.peer_addr()?;
    stream.set_nonblocking(true)?;
    let port = std::env::var("RUSTIK_IDENT_PORT")?.parse::<u16>()?;
    ensure!(port == 113 || port >= 1024, "Invalid ident port");
    let auto = std::env::var("RUSTIK_IDENT_AUTO").as_deref() == Ok("1");
    ensure!(!auto || port == 113, "Automatic ident requires TCP 113");
    kernel::set(libc::PR_SET_NO_NEW_PRIVS, 1)?;
    kernel::set(libc::PR_SET_DUMPABLE, 0)?;
    kernel::set(libc::PR_SET_MDWE, libc::PR_MDWE_REFUSE_EXEC_GAIN.into())?;
    kernel::seal_executable()?;
    let abi = ABI::from(kernel::landlock_abi()?);
    ensure!(abi >= ABI::V6, "Ident needs Landlock ABI 6");
    // Only Auto needs HTTP connections to the selected IGD's advertised control port.
    let mut net = Net::from_all(abi);
    if auto {
        net.remove(Net::ConnectTcp);
    }
    let mut rules = Ruleset::default()
        .set_compatibility(CompatLevel::HardRequirement)
        .handle_access(Fs::from_all(abi))?
        .handle_access(net)?
        .scope(Scope::Signal | Scope::AbstractUnixSocket)?
        .create()?
        .add_rule(NetPort::new(port, Net::BindTcp))?;
    if auto {
        for path in [
            "/proc/net/route",
            "/proc/net/ipv6_route",
            "/proc/net/if_inet6",
        ] {
            if let Ok(fd) = PathFd::new(path) {
                rules = rules.add_rule(PathBeneath::new(fd, Fs::ReadFile))?;
            }
        }
    }
    if abi >= ABI::V10 {
        rules = rules
            .add_rule(NetPort::new(0, Net::BindUdp))?
            .add_rule(NetPort::new(53, Net::ConnectSendUdp))?;
        if auto {
            for port in [5351, 1900] {
                rules = rules.add_rule(NetPort::new(port, Net::ConnectSendUdp))?;
            }
        }
    }
    ensure!(
        rules.restrict_self()?.ruleset == RulesetStatus::FullyEnforced,
        "Incomplete helper sandbox"
    );
    filter::install(true, None)?;
    tokio::runtime::Builder::new_current_thread()
        .enable_all()
        .build()?
        .block_on(async {
            let stream = tokio::net::UnixStream::from_std(stream)?;
            worker::run(stream, if auto { Mode::Auto } else { Mode::Direct }, port).await
        })
}
