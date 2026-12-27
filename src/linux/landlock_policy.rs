//! Common deny-by-default policy. Each binary supplies its own grants.
use super::kernel;
use anyhow::{Context, Result, ensure};
use landlock::{
    ABI, Access, AccessFs, AccessNet, CompatLevel, Compatible, RestrictSelfAttr, Ruleset,
    RulesetAttr, RulesetCreated, RulesetStatus, Scope,
};

pub fn base(abi: ABI) -> Result<RulesetCreated> {
    let mut rules = Ruleset::default()
        .set_compatibility(CompatLevel::HardRequirement)
        .handle_access(AccessFs::from_all(abi))?;
    if abi >= ABI::V4 {
        rules = rules.handle_access(AccessNet::from_all(abi))?;
    }
    if abi >= ABI::V6 {
        rules = rules.scope(Scope::Signal | Scope::AbstractUnixSocket)?;
    }
    Ok(rules.create()?)
}

pub fn enforce(mut rules: RulesetCreated, version: i32, allow_bind: bool) -> Result<()> {
    if version >= 8 {
        rules = rules.all_threads(true)?;
    } else {
        // A PKCS#11 module can start threads before the sandbox. Older
        // kernels can only confine the current thread and its descendants.
        let mut tasks = std::fs::read_dir("/proc/self/task")?;
        ensure!(
            tasks.next().transpose()?.is_some() && tasks.next().is_none(),
            "Landlock ABI 8 or newer is required when other threads are already running"
        );
    }
    let state = rules.restrict_self()?;
    ensure!(
        state.ruleset == RulesetStatus::FullyEnforced && state.no_new_privs,
        "Incomplete Landlock enforcement"
    );
    // Keep the kernel version separate from the crate's highest known ABI.
    if version >= 12 {
        kernel::restrict_namespaces_and_capabilities(allow_bind)
            .context("Restricting capabilities and namespace acquisition")?;
    }
    Ok(())
}
