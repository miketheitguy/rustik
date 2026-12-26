//! Interactive provisioning is deliberately separate from connecting to IRC.
#[cfg(not(windows))]
fn main() -> anyhow::Result<()> {
    anyhow::bail!("rustik-cert requires the Windows current-user certificate store")
}

#[cfg(windows)]
fn main() -> anyhow::Result<()> {
    use anyhow::{Context, ensure};
    use std::{
        env,
        io::{self, Write},
        path::PathBuf,
        process::Command,
    };
    ensure!(env::args_os().len() == 1, "rustik-cert takes no arguments");
    println!("rustik  /  Create a SASL EXTERNAL identity in CurrentUser\\My");
    println!(
        "1   Software KSP\n2   Windows Hello (Passport KSP)\n3   TPM (Platform Crypto Provider)"
    );
    print!("Choose a provider or press Enter to cancel > ");
    io::stdout().flush()?;
    let mut choice = String::new();
    io::stdin().read_line(&mut choice)?;
    let provider = match choice.trim() {
        "1" => "Microsoft Software Key Storage Provider",
        "2" => "Microsoft Passport Key Storage Provider",
        "3" => "Microsoft Platform Crypto Provider",
        "" => return Ok(()),
        _ => anyhow::bail!("Unknown provider"),
    };
    println!(
        "This creates a new non-exportable signing key and a one-year self-signed client certificate."
    );
    println!("Provider  {provider}");
    print!("Type CREATE to continue > ");
    io::stdout().flush()?;
    choice.clear();
    io::stdin().read_line(&mut choice)?;
    if choice.trim() != "CREATE" {
        return Ok(());
    }
    let shell = PathBuf::from(env::var_os("SystemRoot").context("Missing SystemRoot")?)
        .join(r"System32\WindowsPowerShell\v1.0\powershell.exe");
    // The script is embedded at build time. No profile, certificate subject or
    // other user input is interpolated into PowerShell code.
    let result = Command::new(shell)
        .args([
            "-NoLogo",
            "-NoProfile",
            "-NonInteractive",
            "-Command",
            include_str!("create-certificate.ps1"),
        ])
        .env("RUSTIK_KSP", provider)
        .status()
        .context("Starting the Windows PKI module")?;
    ensure!(
        result.success(),
        "Certificate setup failed for {provider}. Check provider availability, enrollment and policy."
    );
    Ok(())
}
