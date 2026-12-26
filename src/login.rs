use crate::wire::{Message, validate};
use anyhow::{Context, Result, bail, ensure};
use base64::{Engine, engine::general_purpose::STANDARD};
use clap::Parser;
use std::{
    collections::{BTreeMap, BTreeSet},
    env,
};

#[derive(Parser)]
#[command(version, about)]
pub struct Options {
    /// Server hostname or IP address
    pub server: String,
    /// Nickname to register
    pub nick: String,
    /// TLS port (TLS 1.3 preferred, TLS 1.2 minimum)
    #[arg(short, long, default_value_t = 6697)]
    pub port: u16,
    /// Use this PEM trust bundle instead of the public WebPKI roots
    #[arg(long)]
    pub ca_file: Option<std::path::PathBuf>,
    /// IRC username
    #[arg(short, long, default_value = "rustik")]
    user: String,
    /// Real name sent in USER
    #[arg(long, default_value = "rustik")]
    realname: String,
    /// Join after welcome (repeat or separate channels with commas)
    #[arg(short, long, value_delimiter = ',')]
    pub join: Vec<String>,
    /// Send PASS from RUSTIK_SERVER_PASSWORD over TLS
    #[arg(long)]
    password: bool,
    /// Require SASL PLAIN with this account and RUSTIK_SASL_PASSWORD over TLS
    #[arg(long, value_name = "ACCOUNT")]
    sasl: Option<String>,
    /// Require certificate-based SASL EXTERNAL, optionally with an authorization identity
    #[arg(long,conflicts_with="sasl",requires_all=["client_cert","client_key"],num_args=0..=1,require_equals=true,default_missing_value="",value_name="AUTHZID")]
    sasl_external: Option<String>,
    /// PEM client certificate chain, leaf first
    #[arg(long, requires = "sasl_external")]
    pub client_cert: Option<std::path::PathBuf>,
    /// Matching unencrypted PEM private key
    #[arg(long, requires = "sasl_external")]
    pub client_key: Option<std::path::PathBuf>,
}

impl Options {
    pub fn registration(&self) -> Result<(Login, Vec<String>)> {
        for s in [&self.nick, &self.user] {
            ensure!(
                !s.is_empty() && !s.starts_with(':') && !s.contains([' ', '@', '!', '*', '?', ',']),
                "Invalid nick or username"
            );
        }
        for channel in &self.join {
            ensure!(
                !channel.is_empty() && !channel.contains(' '),
                "Invalid channel"
            );
            validate(&format!("JOIN {channel}"))?;
        }
        let mut lines = vec!["CAP LS 302".to_string()];
        if self.password {
            let secret =
                env::var("RUSTIK_SERVER_PASSWORD").context("Set RUSTIK_SERVER_PASSWORD")?;
            ensure!(!secret.is_empty(), "Empty server password");
            lines.push(format!("PASS :{secret}"));
        }
        lines.push(format!("NICK {}", self.nick));
        lines.push(format!("USER {} 0 * :{}", self.user, self.realname));
        for line in &lines {
            validate(line)?;
        }
        let mut login = Login::default();
        if let Some(account) = &self.sasl {
            let secret = env::var("RUSTIK_SASL_PASSWORD").context("Set RUSTIK_SASL_PASSWORD")?;
            ensure!(
                !account.is_empty() && !secret.is_empty(),
                "Empty SASL credentials"
            );
            login.auth = Auth::Waiting(Mechanism::Plain(account.clone(), secret));
        } else if let Some(identity) = &self.sasl_external {
            login.auth = Auth::Waiting(Mechanism::External(identity.clone()));
        }
        Ok((login, lines))
    }
}

#[derive(Default)]
enum Auth {
    #[default]
    Off,
    Waiting(Mechanism),
    Challenge(Mechanism),
    Sent,
}

enum Mechanism {
    Plain(String, String),
    External(String),
}

impl Mechanism {
    fn name(&self) -> &'static str {
        match self {
            Self::Plain(..) => "PLAIN",
            Self::External(_) => "EXTERNAL",
        }
    }

    fn response(self) -> Vec<String> {
        let payload = match self {
            Self::Plain(user, password) => format!("\0{user}\0{password}"),
            Self::External(identity) => identity,
        };
        authenticate(&payload)
    }
}

#[derive(Default)]
pub struct Login {
    pub ready: bool,
    ended: bool,
    auth: Auth,
    offered: BTreeMap<String, String>,
    pub enabled: BTreeSet<String>,
}

fn authenticate(payload: &str) -> Vec<String> {
    let data = STANDARD.encode(payload);
    let mut lines = Vec::new();
    // Base64 is ASCII, and a short final chunk terminates the exchange.
    for i in (0..data.len()).step_by(400) {
        lines.push(format!(
            "AUTHENTICATE {}",
            &data[i..data.len().min(i + 400)]
        ));
    }
    if data.len().is_multiple_of(400) {
        lines.push("AUTHENTICATE +".into());
    }
    lines
}

impl Login {
    fn finish(&mut self) -> Vec<String> {
        if self.ready || self.ended {
            return vec![];
        }
        self.ended = true;
        vec!["CAP END".into()]
    }

    pub fn receive(&mut self, m: &Message<'_>) -> Result<Vec<String>> {
        match m.command.as_str() {
            "PING" if !m.arg(0).is_empty() => {
                let token = m.arg(0);
                // A full-size PING without a trailing colon has room for one extra byte.
                let colon = if token.len() == 505 && !token.starts_with(':') && !token.contains(' ')
                {
                    ""
                } else {
                    ":"
                };
                let pong = format!("PONG {colon}{token}");
                if pong.len() <= 510 {
                    return Ok(vec![pong]);
                }
            }
            "001" => {
                ensure!(
                    matches!(self.auth, Auth::Off),
                    "Server registered without required SASL"
                );
                self.ready = true;
            }
            "421" if m.arg(1).eq_ignore_ascii_case("CAP") => {
                ensure!(matches!(self.auth, Auth::Off), "Server lacks required SASL");
            }
            "CAP" => return self.cap(m),
            "AUTHENTICATE" if matches!(self.auth, Auth::Challenge(..)) => {
                ensure!(m.arg(0) == "+", "Unexpected SASL challenge");
                if let Auth::Challenge(mechanism) = std::mem::replace(&mut self.auth, Auth::Sent) {
                    return Ok(mechanism.response());
                }
            }
            "903" if matches!(self.auth, Auth::Sent) => {
                self.auth = Auth::Off;
                return Ok(self.finish());
            }
            "902" | "904" | "905" | "906" | "907" if !matches!(self.auth, Auth::Off) => {
                bail!("SASL failed ({})", m.command)
            }
            _ => {}
        }
        Ok(vec![])
    }

    fn cap(&mut self, m: &Message<'_>) -> Result<Vec<String>> {
        let caps = m
            .params
            .last()
            .copied()
            .unwrap_or_default()
            .split_ascii_whitespace();
        let op = m.arg(1).to_ascii_uppercase();
        match op.as_str() {
            "LS" | "NEW" => {
                for cap in caps {
                    let (key, val) = cap.split_once('=').unwrap_or((cap, ""));
                    self.offered.insert(key.into(), val.into());
                }
                if m.arg(2) == "*" {
                    return Ok(vec![]);
                }
                let mut wanted: Vec<_> = [
                    "multi-prefix",
                    "userhost-in-names",
                    "extended-join",
                    "message-tags",
                    "server-time",
                    "echo-message",
                    "account-tag",
                    "away-notify",
                    "account-notify",
                    "chghost",
                    "invite-notify",
                    "setname",
                ]
                .into_iter()
                .filter(|c| self.offered.contains_key(*c) && !self.enabled.contains(*c))
                .collect();
                if let Auth::Waiting(mechanism) = &self.auth {
                    let mechanisms = self
                        .offered
                        .get("sasl")
                        .context("Server lacks required SASL")?;
                    ensure!(
                        mechanisms.is_empty()
                            || mechanisms.split(',').any(|s| s == mechanism.name()),
                        "SASL {} unavailable",
                        mechanism.name()
                    );
                    wanted.push("sasl");
                }
                if !wanted.is_empty() {
                    return Ok(vec![format!("CAP REQ :{}", wanted.join(" "))]);
                }
                if op == "LS" {
                    return Ok(self.finish());
                }
            }
            "ACK" | "DEL" => {
                for cap in caps {
                    let name = cap
                        .trim_start_matches('-')
                        .split('=')
                        .next()
                        .unwrap_or_default();
                    if op == "DEL" {
                        self.offered.remove(name);
                        self.enabled.remove(name);
                    } else if cap.starts_with('-') {
                        self.enabled.remove(name);
                    } else {
                        self.enabled.insert(name.to_string());
                    }
                }
                if op == "ACK" {
                    if matches!(self.auth, Auth::Waiting(..))
                        && self.enabled.contains("sasl")
                        && let Auth::Waiting(mechanism) = std::mem::take(&mut self.auth)
                    {
                        let name = mechanism.name();
                        self.auth = Auth::Challenge(mechanism);
                        return Ok(vec![format!("AUTHENTICATE {name}")]);
                    }
                    if matches!(self.auth, Auth::Off) {
                        return Ok(self.finish());
                    }
                }
            }
            "NAK" => {
                ensure!(
                    matches!(self.auth, Auth::Off),
                    "Required SASL negotiation rejected"
                );
                return Ok(self.finish());
            }
            _ => {}
        }
        Ok(vec![])
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    fn receive(login: &mut Login, line: &str) -> Result<Vec<String>> {
        login.receive(&Message::parse(line).unwrap())
    }
    #[test]
    fn legacy_server_and_ping_during_login() {
        let mut l = Login::default();
        let token = "x".repeat(505);
        assert_eq!(
            receive(&mut l, &format!("PING {token}")).unwrap(),
            [format!("PONG {token}")]
        );
        assert!(
            receive(&mut l, ":s 421 a CAP :Unknown command")
                .unwrap()
                .is_empty()
        );
        assert_eq!(receive(&mut l, "PING :one two").unwrap(), ["PONG :one two"]);
        receive(&mut l, ":s 001 nick :hello").unwrap();
        assert!(l.ready);
    }
    #[test]
    fn multiline_caps_and_sasl() {
        let mut l = Login {
            auth: Auth::Waiting(Mechanism::Plain("me".into(), "secret".into())),
            ..Default::default()
        };
        assert!(
            receive(&mut l, "CAP * LS * :sasl=EXTERNAL,PLAIN")
                .unwrap()
                .is_empty()
        );
        assert_eq!(
            receive(&mut l, "CAP * LS :multi-prefix unknown").unwrap(),
            ["CAP REQ :multi-prefix sasl"]
        );
        assert_eq!(
            receive(&mut l, "CAP * ACK :multi-prefix sasl").unwrap(),
            ["AUTHENTICATE PLAIN"]
        );
        assert_eq!(
            receive(&mut l, "AUTHENTICATE +").unwrap(),
            ["AUTHENTICATE AG1lAHNlY3JldA=="]
        );
        assert!(receive(&mut l, "AUTHENTICATE +").unwrap().is_empty());
        assert_eq!(receive(&mut l, ":s 903 me :ok").unwrap(), ["CAP END"]);
        receive(&mut l, ":s 001 me :hello").unwrap();
        assert_eq!(
            receive(&mut l, "CAP me NEW :echo-message").unwrap(),
            ["CAP REQ :echo-message"]
        );
        assert!(
            receive(&mut l, "CAP me ACK :echo-message")
                .unwrap()
                .is_empty()
        );
        assert!(l.enabled.contains("echo-message"));
        receive(&mut l, "CAP me DEL :echo-message").unwrap();
        assert!(!l.enabled.contains("echo-message"));
    }
    #[test]
    fn exact_sasl_chunk_has_terminator_and_no_downgrade() {
        let chunks = Mechanism::Plain("a".into(), "x".repeat(297)).response();
        assert_eq!(chunks[0].len(), 413);
        assert_eq!(chunks[1], "AUTHENTICATE +");
        for msg in [
            "CAP * LS :other",
            "CAP * LS :sasl=EXTERNAL",
            ":s 001 a :hello",
            ":s 904 a :fail",
            "CAP * NAK :sasl",
        ] {
            let mut l = Login {
                auth: Auth::Waiting(Mechanism::Plain("a".into(), "b".into())),
                ..Login::default()
            };
            assert!(receive(&mut l, msg).is_err());
        }
    }

    #[test]
    fn external_requires_identity_files_and_never_downgrades() {
        assert!(Options::try_parse_from(["rustik", "host", "n", "--sasl-external"]).is_err());
        let args = [
            "rustik",
            "host",
            "n",
            "--sasl-external",
            "--client-cert",
            "c.pem",
            "--client-key",
            "k.pem",
        ];
        assert!(Options::try_parse_from(args.into_iter().chain(["--sasl", "a"])).is_err());
        let mut login = Options::parse_from(args).registration().unwrap().0;
        assert!(receive(&mut login, "CAP * LS :sasl=PLAIN").is_err());
        assert_eq!(
            receive(&mut login, "CAP * LS :sasl=EXTERNAL,PLAIN").unwrap(),
            ["CAP REQ :sasl"]
        );
        assert_eq!(
            receive(&mut login, "CAP * ACK :sasl").unwrap(),
            ["AUTHENTICATE EXTERNAL"]
        );
        assert_eq!(
            receive(&mut login, "AUTHENTICATE +").unwrap(),
            ["AUTHENTICATE +"]
        );
        assert!(receive(&mut login, ":s 904 n :rejected").is_err());
        assert_eq!(
            Mechanism::External("Ada".into()).response(),
            ["AUTHENTICATE QWRh"]
        );
    }
}
