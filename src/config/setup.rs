//! Interactive Windows setup runs before Tokio, terminal raw mode or networking.
use super::{Config, Editor, Values, load_file, registry};
use anyhow::{Context, Result, ensure};
use std::{
    fs,
    io::{self, BufRead, IsTerminal, Read, Write},
    path::Path,
};
use tokio_rustls::rustls::pki_types::ServerName;

pub(super) fn load_or_prompt(path: &str, base: &Path, file: &Path) -> Result<(Config, Editor)> {
    if file
        .try_exists()
        .with_context(|| format!("Checking {}", file.display()))?
    {
        return load_file(file);
    }
    ensure!(
        io::stdin().is_terminal() && io::stdout().is_terminal(),
        "First launch requires an interactive UTF-8 terminal to set up HKCU\\{path}"
    );
    configure(
        path,
        base,
        file,
        &mut io::stdin().lock(),
        &mut io::stdout().lock(),
    )
}

pub(super) fn configure(
    path: &str,
    base: &Path,
    file: &Path,
    input: &mut impl BufRead,
    output: &mut impl Write,
) -> Result<(Config, Editor)> {
    let values = prompt(input, output)?;
    let editor = Editor::registry(path, base, values.clone());
    let config = editor.validate()?;
    config.validate_registration()?;
    match registry::initialize(path, &values) {
        Ok(()) => {
            writeln!(output, r"Saved and verified HKCU\{path}")?;
            Ok((config, editor))
        }
        Err(error) => {
            // Do not mask a competing profile, invalid data, or partial write.
            if !error
                .downcast_ref::<io::Error>()
                .is_some_and(|e| e.kind() == io::ErrorKind::PermissionDenied)
                || !registry::unconfigured(path)?
            {
                return Err(error).with_context(|| format!(r"Setting up HKCU\{path}"));
            }
            writeln!(output, r"Windows denied registry setup at HKCU\{path}.")?;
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
        r"Rustik will save your settings in HKCU\Software\rustik and connect over TLS."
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
        let values = prompt(&mut &b"\r\n\r\n\r\n"[..], &mut Vec::new())?;
        let config = Editor::registry("unused", Path::new(""), values).validate()?;
        config.validate_registration()?;
        assert_eq!(config.server, "irc.libera.chat");
        assert_eq!(config.port, 6697);
        assert!(config.nick.starts_with("Rustik") && config.tls);
        assert!(matches!(config.auth, crate::config::Authentication::None));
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
