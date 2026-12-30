//! First launch runs before client Landlock, seccomp, terminal raw mode or networking. AppArmor may already apply.
#[cfg(all(windows, feature = "msix"))]
use super::package_registry;
#[cfg(all(windows, not(feature = "msix")))]
use super::registry;
use super::{Config, Editor, Values, load_file};
use anyhow::{Context, Result, ensure};
use std::{
    fs,
    io::{self, BufRead, IsTerminal, Read, Write},
    path::Path,
};
use tokio_rustls::rustls::pki_types::ServerName;

#[cfg(all(windows, feature = "msix"))]
const LABEL: &str = package_registry::LABEL;
#[cfg(all(windows, not(feature = "msix")))]
const LABEL: &str = r"HKCU\Software\rustik";
#[cfg(target_os = "linux")]
const LABEL: &str = "your private config.json";

#[cfg(target_os = "linux")]
pub(super) fn linux_profile(file: &Path) -> Result<(Config, Editor)> {
    match file.symlink_metadata() {
        Ok(_) => return load_file(file),
        Err(e) if e.kind() == io::ErrorKind::NotFound => {}
        Err(e) => return Err(e).with_context(|| format!("Checking {}", file.display())),
    }
    ensure!(
        io::stdin().is_terminal() && io::stdout().is_terminal(),
        "First launch requires an interactive UTF-8 terminal to create {}",
        file.display()
    );
    let values = prompt(&mut io::stdin().lock(), &mut io::stdout().lock())?;
    let profile = save_linux(file, &values)?;
    println!(
        "Saved and verified {}",
        crate::style::clean(&file.display().to_string())
    );
    Ok(profile)
}

#[cfg(target_os = "linux")]
fn save_linux(file: &Path, values: &Values) -> Result<(Config, Editor)> {
    use std::os::unix::fs::{DirBuilderExt, MetadataExt, OpenOptionsExt};
    let dir = file.parent().context("Missing profile directory")?;
    let data = serde_json::to_vec_pretty(values)?;
    super::json(&data, dir)?.validate_registration()?;
    fs::DirBuilder::new()
        .recursive(true)
        .mode(0o700)
        .create(dir)?;
    let meta = dir.symlink_metadata()?;
    ensure!(
        meta.is_dir() && meta.uid() == crate::linux::user_id() && meta.mode() & 0o022 == 0,
        "Expected a user-owned configuration directory without group or other write access"
    );
    let mut output = fs::OpenOptions::new()
        .create_new(true)
        .write(true)
        .mode(0o600)
        .open(file)
        .with_context(|| format!("Creating {}", file.display()))?;
    output.write_all(&data)?;
    output.sync_all()?;
    drop(output);
    load_file(file)
}

#[cfg(windows)]
pub(super) fn load_or_prompt(base: &Path, file: &Path) -> Result<(Config, Editor)> {
    if file
        .try_exists()
        .with_context(|| format!("Checking {}", file.display()))?
    {
        return load_file(file);
    }
    ensure!(
        io::stdin().is_terminal() && io::stdout().is_terminal(),
        "First launch requires an interactive UTF-8 terminal to set up {LABEL}"
    );
    configure(
        #[cfg(feature = "msix")]
        package_registry::initialize,
        #[cfg(not(feature = "msix"))]
        registry::PATH,
        base,
        file,
        &mut io::stdin().lock(),
        &mut io::stdout().lock(),
    )
}

#[cfg(windows)]
pub(super) fn configure(
    #[cfg(feature = "msix")] initialize: impl FnOnce(&Values) -> Result<()>,
    #[cfg(not(feature = "msix"))] path: &str,
    base: &Path,
    file: &Path,
    input: &mut impl BufRead,
    output: &mut impl Write,
) -> Result<(Config, Editor)> {
    let values = prompt(input, output)?;
    #[cfg(feature = "msix")]
    let editor = Editor::package_registry(base, values.clone());
    #[cfg(not(feature = "msix"))]
    let editor = Editor::registry(path, base, values.clone());
    let config = editor.validate()?;
    config.validate_registration()?;
    #[cfg(feature = "msix")]
    let saved = initialize(&values);
    #[cfg(not(feature = "msix"))]
    let saved = registry::initialize(path, &values);
    match saved {
        Ok(()) => {
            writeln!(output, "Saved and verified {LABEL}")?;
            Ok((config, editor))
        }
        Err(error) => {
            // Do not mask a competing profile, invalid data, or partial write.
            #[cfg(feature = "msix")]
            let allow_file = package_registry::unconfigured()?;
            #[cfg(not(feature = "msix"))]
            let allow_file = error.downcast_ref::<io::Error>().is_some_and(|e| {
                e.kind() == io::ErrorKind::PermissionDenied
                    || e.raw_os_error()
                        == Some(windows_sys::Win32::Foundation::ERROR_RM_NOT_ACTIVE as i32)
            }) && registry::unconfigured(path)?;
            if !allow_file {
                return Err(error).with_context(|| format!("Setting up {LABEL}"));
            }
            writeln!(output, "Windows could not save {LABEL}.")?;
            writeln!(output, "{error:#}")?;
            let question = format!("Save a UTF-8 profile in {} instead? (y/N)", file.display());
            let answer = ask(input, output, &question, "N")?;
            ensure!(
                answer.eq_ignore_ascii_case("y") || answer.eq_ignore_ascii_case("yes"),
                "Setup cancelled"
            );
            fs::create_dir_all(file.parent().context("Missing profile directory")?)?;
            let data = serde_json::to_vec_pretty(&values)?;
            let mut out = fs::File::create_new(file)
                .with_context(|| format!("Creating {}", file.display()))?;
            out.write_all(&data)?;
            out.sync_all()?;
            drop(out);
            load_file(file)
        }
    }
}

fn ask(
    input: &mut impl BufRead,
    output: &mut impl Write,
    label: &str,
    default: &str,
) -> Result<String> {
    write!(output, "{label} [{default}]  ")?;
    output.flush()?;
    let mut line = String::new();
    input.take(1025).read_line(&mut line)?;
    ensure!(line.len() <= 1024, "Input exceeds 1024 bytes");
    ensure!(line.ends_with('\n'), "Setup cancelled");
    let value = line.trim();
    ensure!(!value.eq_ignore_ascii_case("/quit"), "Setup cancelled");
    Ok(if value.is_empty() { default } else { value }.into())
}

fn prompt(input: &mut impl BufRead, output: &mut impl Write) -> Result<Values> {
    let mut bytes = [0; 4];
    getrandom::fill(&mut bytes).map_err(|_| anyhow::anyhow!("Cannot generate guest nickname"))?;
    let guest = format!("Rustik{:08x}", u32::from_be_bytes(bytes));
    writeln!(
        output,
        "Welcome to Rustik. Press Enter for each default or type /quit to cancel."
    )?;
    writeln!(
        output,
        "Rustik will save your settings in {LABEL} and connect over TLS."
    )?;
    let host = loop {
        let value = ask(input, output, "Server", "irc.libera.chat")?;
        if ServerName::try_from(value.as_str()).is_ok() {
            break value;
        }
        writeln!(output, "Enter a hostname or IP address without a port.")?;
    };
    let port = loop {
        let value = ask(input, output, "TLS port", "6697")?;
        if let Ok(n @ 1..) = value.parse::<u16>() {
            break n;
        }
        writeln!(output, "Enter a port from 1 to 65535.")?;
    };
    let nick = loop {
        let value = ask(input, output, "Nickname", &guest)?;
        if !value.chars().any(char::is_control)
            && crate::features::Features::default()
                .check_nick(&value)
                .is_ok()
            && crate::wire::validate(&format!("NICK {value}")).is_ok()
        {
            break value;
        }
        writeln!(output, "Enter a valid IRC nickname.")?;
    };
    Ok(Values::from_iter([
        ("Server".into(), host.into()),
        ("Port".into(), port.into()),
        ("Nick".into(), nick.into()),
    ]))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn defaults_are_valid_for_tls_without_credentials() -> Result<()> {
        let mut output = Vec::new();
        let values = prompt(&mut &b"\r\n\r\n\r\n"[..], &mut output)?;
        let output = String::from_utf8(output)?;
        assert_eq!(
            output.contains(r"HKCU\Software\rustik"),
            cfg!(all(windows, not(feature = "msix")))
        );
        assert_eq!(
            output.contains("AppContainer registry"),
            cfg!(all(windows, feature = "msix"))
        );
        let config = super::super::json(&serde_json::to_vec(&values)?, Path::new(""))?;
        config.validate_registration()?;
        assert_eq!(config.server, "irc.libera.chat");
        assert_eq!(config.port, 6697);
        assert!(config.nick.starts_with("Rustik") && config.tls);
        assert!(matches!(config.auth, crate::config::Authentication::None));
        Ok(())
    }

    #[test]
    #[cfg(target_os = "linux")]
    fn linux_first_launch_is_private_and_never_overwrites() -> Result<()> {
        use std::os::unix::fs::MetadataExt;
        let root = std::env::temp_dir().join(format!("rustik-setup-{}", std::process::id()));
        fs::create_dir(&root)?;
        let file = root.join("rustik/config.json");
        let values = prompt(&mut "\n\nÉtoile\n".as_bytes(), &mut Vec::new())?;
        let (config, _) = save_linux(&file, &values)?;
        assert_eq!(config.nick, "Étoile");
        assert_eq!(file.metadata()?.mode() & 0o777, 0o600);
        assert_eq!(root.join("rustik").metadata()?.mode() & 0o777, 0o700);
        assert!(save_linux(&file, &values).is_err());
        assert_eq!(linux_profile(&file)?.0.nick, "Étoile");
        fs::remove_dir_all(root)?;
        Ok(())
    }

    #[test]
    fn retries_invalid_answers_and_accepts_utf8() -> Result<()> {
        let mut answers =
            "bad host\nirc.example.org\n0\n65536\n7000\nbad nick\nÉtoile\n".as_bytes();
        let values = prompt(&mut answers, &mut Vec::new())?;
        assert_eq!(values["Server"], "irc.example.org");
        assert_eq!(values["Port"], 7000);
        assert_eq!(values["Nick"], "Étoile");
        Ok(())
    }

    #[test]
    fn cancellation_and_eof_do_not_produce_a_profile() {
        for text in ["", "/quit\n", "\n/quit\n", "\n\n/quit\n", "\n\npartial"] {
            assert!(prompt(&mut text.as_bytes(), &mut Vec::new()).is_err());
        }
    }
}
