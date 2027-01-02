use crate::config::{Authentication, Config};
#[cfg(target_os = "linux")]
use crate::linux::Password;
use crate::wire::{Message, validate};
use anyhow::{Context, Result, bail, ensure};
use base64::{Engine, engine::general_purpose::STANDARD};
use std::collections::{BTreeMap, BTreeSet};
#[cfg(not(target_os = "linux"))]
use std::env;
#[cfg(not(target_os = "linux"))]
type Password = Zeroizing<String>;
use zeroize::Zeroizing;

fn server_pass(secret: &str) -> Result<String> {
    ensure!(!secret.is_empty(), "Empty server password");
    // PASS cannot be split. Reserve six of the 510 body bytes for "PASS :".
    ensure!(
        secret.len() <= 504,
        "Server password exceeds 504 UTF-8 bytes"
    );
    ensure!(
        !secret.contains(['\r', '\n', '\0']),
        "Invalid server password"
    );
    Ok(format!("PASS :{secret}"))
}

pub(crate) fn validate_nick(nick: &str) -> Result<()> {
    crate::features::Features::default().check_nick(nick)?;
    ensure!(!nick.contains(char::is_control), "Invalid nickname");
    validate(&format!("NICK {nick}"))
}

pub(crate) fn validate_user(user: &str) -> Result<()> {
    ensure!(
        !user.is_empty()
            && !user.starts_with(':')
            && !user.contains([' ', '@', '!', '*', '?', ','])
            && !user.contains(char::is_control),
        "Invalid username"
    );
    validate(&format!("USER {user} 0 * :rustik"))
}

impl Config {
    pub fn validate_registration(&self) -> Result<()> {
        ensure!(
            self.tls || (!self.use_server_password && matches!(self.auth, Authentication::None)),
            "Credentials require TLS"
        );
        validate_nick(&self.nick)?;
        if let Some(alt) = &self.alt_nick {
            validate_nick(alt).context("Invalid AltNick")?;
            ensure!(
                !crate::features::Features::default().same(&self.nick, alt),
                "AltNick must differ from Nick"
            );
        }
        validate_user(&self.user)?;
        for channel in &self.join {
            ensure!(
                !channel.is_empty() && !channel.contains(' '),
                "Invalid channel"
            );
            for name in channel.split(',') {
                ensure!(
                    !name.is_empty() && !name.starts_with(':'),
                    "Invalid channel"
                );
                validate(&format!("JOIN {name}"))?;
            }
        }
        validate(&format!("USER {} 0 * :{}", self.user, self.real_name))
    }

    pub fn registration(&self) -> Result<(Login, Zeroizing<Vec<String>>)> {
        self.validate_registration()?;
        let mut lines = Zeroizing::new(vec!["CAP LS 302".to_string()]);
        if self.use_server_password {
            #[cfg(target_os = "linux")]
            let secret = self
                .linux
                .server
                .as_ref()
                .context("Missing server password")?;
            #[cfg(not(target_os = "linux"))]
            let secret = Zeroizing::new(
                env::var("RUSTIK_SERVER_PASSWORD").context("Set RUSTIK_SERVER_PASSWORD")?,
            );
            lines.push(server_pass(secret.as_str())?);
        }
        lines.push(format!("NICK {}", self.nick));
        lines.push(format!("USER {} 0 * :{}", self.user, self.real_name));
        for line in lines.iter() {
            validate(line)?;
        }
        let mut login = Login {
            alt_nick: self.alt_nick.clone(),
            ..Login::default()
        };
        if let Authentication::Plain(account) = &self.auth {
            #[cfg(target_os = "linux")]
            let secret = self.linux.sasl.clone().context("Missing SASL password")?;
            #[cfg(not(target_os = "linux"))]
            let secret = Zeroizing::new(
                env::var("RUSTIK_SASL_PASSWORD").context("Set RUSTIK_SASL_PASSWORD")?,
            );
            ensure!(
                !account.is_empty()
                    && !secret.as_str().is_empty()
                    && !secret.as_str().contains('\0'),
                "Empty SASL credentials"
            );
            login.auth = Auth::Waiting(Mechanism::Plain(account.clone(), secret));
        } else if let Authentication::External {
            authzid: identity, ..
        } = &self.auth
        {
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
    SentPlain,
    SentExternal,
}

enum Mechanism {
    Plain(String, Password),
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
        let payload = Zeroizing::new(match self {
            Self::Plain(user, password) => format!("\0{user}\0{}", password.as_str()),
            Self::External(identity) => identity,
        });
        authenticate(&payload)
    }
}

#[derive(Default)]
pub struct Login {
    pub ready: bool,
    pub(crate) alt_nick: Option<String>,
    ended: bool,
    auth: Auth,
    pub(crate) external_failure: Option<String>,
    sasl_succeeded: bool,
    offered: BTreeMap<String, String>,
    ls_continues: bool,
    list: Option<BTreeSet<String>>,
    pub account: Option<String>,
    pub account_reported: bool,
    pub enabled: BTreeSet<String>,
}

fn authenticate(payload: &str) -> Vec<String> {
    let data = Zeroizing::new(STANDARD.encode(payload));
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
    pub fn set_account(&mut self, name: &str) {
        self.account = (!name.is_empty() && name != "*").then(|| name.into());
        self.account_reported = true;
    }

    pub fn sasl_pending(&self) -> bool {
        !matches!(self.auth, Auth::Off)
    }

    pub fn sasl_state(&self) -> Option<&'static str> {
        match self.auth {
            Auth::Waiting(_) => Some("Negotiating"),
            Auth::Challenge(_) | Auth::SentPlain | Auth::SentExternal => Some("Authenticating"),
            Auth::Off if self.sasl_succeeded => Some("Succeeded"),
            Auth::Off => None,
        }
    }

    pub fn offers_external(&self) -> bool {
        self.ready
            && !self.ls_continues
            && self
                .offered
                .get("sasl")
                .is_some_and(|list| list.split(',').any(|s| s.eq_ignore_ascii_case("EXTERNAL")))
    }

    // A failed EXTERNAL attempt leaves the registration open. Never try a
    // different mechanism or retain a PLAIN password after sending it.
    fn fail_sasl(&mut self, reason: impl Into<String>) -> Result<()> {
        match self.auth {
            Auth::Off => {}
            Auth::Waiting(Mechanism::External(_))
            | Auth::Challenge(Mechanism::External(_))
            | Auth::SentExternal => {
                self.auth = Auth::Off;
                self.external_failure = Some(reason.into());
            }
            _ => bail!("{}", reason.into()),
        }
        Ok(())
    }

    fn finish(&mut self) -> Vec<String> {
        if self.ready || self.ended {
            return vec![];
        }
        self.ended = true;
        vec!["CAP END".into()]
    }

    pub fn receive(&mut self, m: &Message<'_>) -> Result<Vec<String>> {
        match m.command.as_str() {
            "PING" if !m.params.is_empty() => {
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
            "900" if !m.arg(2).is_empty() => self.set_account(m.arg(2)),
            "901" => self.set_account("*"),
            "001" => {
                self.fail_sasl("Server registered without completing SASL")?;
                self.ready = true;
            }
            "421" if m.arg(1).eq_ignore_ascii_case("CAP") => {
                self.fail_sasl("Server lacks CAP support")?;
                self.ended = true;
            }
            "421" if m.arg(1).eq_ignore_ascii_case("AUTHENTICATE") && self.sasl_pending() => {
                self.fail_sasl("Server lacks AUTHENTICATE support")?;
                return Ok(self.finish());
            }
            "CAP" => return self.cap(m),
            "AUTHENTICATE" if matches!(self.auth, Auth::Challenge(..)) => {
                if m.arg(0) != "+" {
                    self.fail_sasl("Unexpected SASL challenge")?;
                    let mut lines = vec!["AUTHENTICATE *".into()];
                    lines.extend(self.finish());
                    return Ok(lines);
                }
                if let Auth::Challenge(mechanism) = std::mem::take(&mut self.auth) {
                    self.auth = match mechanism {
                        Mechanism::External(_) => Auth::SentExternal,
                        Mechanism::Plain(..) => Auth::SentPlain,
                    };
                    return Ok(mechanism.response());
                }
            }
            "903" if matches!(self.auth, Auth::SentPlain | Auth::SentExternal) => {
                self.auth = Auth::Off;
                self.sasl_succeeded = true;
                return Ok(self.finish());
            }
            "902" | "904" | "905" | "906" | "907" if !matches!(self.auth, Auth::Off) => {
                self.fail_sasl(format!("SASL failed ({})", m.command))?;
                return Ok(self.finish());
            }
            _ => {}
        }
        Ok(vec![])
    }

    fn cap(&mut self, m: &Message<'_>) -> Result<Vec<String>> {
        if m.params.len() < 3 {
            return Ok(vec![]);
        }
        let caps = m
            .params
            .last()
            .copied()
            .unwrap_or_default()
            .split_ascii_whitespace();
        let op = m.arg(1).to_ascii_uppercase();
        match op.as_str() {
            "LIST" => {
                // A fragmented LIST replaces the enabled set atomically.
                let listed = self.list.get_or_insert_with(BTreeSet::new);
                for cap in caps {
                    let name = cap.split('=').next().unwrap_or_default();
                    ensure!(
                        listed.len() < 512 || listed.contains(name),
                        "Too many listed capabilities"
                    );
                    listed.insert(name.into());
                }
                if m.arg(2) != "*" {
                    self.enabled = self.list.take().unwrap_or_default();
                }
            }
            "LS" | "NEW" => {
                if op == "LS" {
                    if !self.ls_continues {
                        self.offered.clear();
                    }
                    self.ls_continues = m.arg(2) == "*";
                }
                let mut announced = BTreeSet::new();
                for cap in caps {
                    let (key, val) = cap.split_once('=').unwrap_or((cap, ""));
                    ensure!(
                        self.offered.len() < 512 || self.offered.contains_key(key),
                        "Too many advertised capabilities"
                    );
                    self.offered.insert(key.into(), val.into());
                    announced.insert(key);
                }
                if self.ls_continues {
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
                .filter(|c| {
                    (op == "LS" || announced.contains(*c))
                        && self.offered.contains_key(*c)
                        && !self.enabled.contains(*c)
                })
                .collect();
                if op == "LS"
                    && let Auth::Waiting(mechanism) = &self.auth
                {
                    if self.offered.get("sasl").is_some_and(|mechanisms| {
                        mechanisms.is_empty()
                            || mechanisms
                                .split(',')
                                .any(|s| s.eq_ignore_ascii_case(mechanism.name()))
                    }) {
                        wanted.push("sasl");
                    } else {
                        self.fail_sasl(format!("SASL {} unavailable", mechanism.name()))?;
                    }
                }
                if !wanted.is_empty() {
                    return Ok(vec![format!("CAP REQ :{}", wanted.join(" "))]);
                }
                if op == "LS" {
                    return Ok(self.finish());
                }
            }
            "ACK" | "DEL" => {
                let pending = self.sasl_pending();
                for cap in caps {
                    let name = cap
                        .trim_start_matches('-')
                        .split('=')
                        .next()
                        .unwrap_or_default();
                    if name == "sasl" && (op == "DEL" || cap.starts_with('-')) {
                        self.fail_sasl("Server withdrew SASL")?;
                    }
                    if op == "DEL" {
                        self.offered.remove(name);
                        self.enabled.remove(name);
                    } else if cap.starts_with('-') {
                        self.enabled.remove(name);
                    } else {
                        ensure!(
                            self.enabled.len() < 512 || self.enabled.contains(name),
                            "Too many enabled capabilities"
                        );
                        self.enabled.insert(name.to_string());
                    }
                }
                if pending && !self.sasl_pending() {
                    return Ok(self.finish());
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
                self.fail_sasl("SASL negotiation rejected")?;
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

    #[test]
    fn pass_fits_one_irc_line() -> Result<()> {
        for password in ["a".repeat(504), "é".repeat(252)] {
            let line = server_pass(&password)?;
            assert_eq!(line.len(), 510);
            validate(&line)?;
            let err = server_pass(&format!("{password}x")).unwrap_err();
            assert!(err.to_string().contains("504"));
            assert!(!err.to_string().contains(&password));
        }
        for invalid in ["", "one\rtwo", "one\ntwo", "one\0two"] {
            assert!(server_pass(invalid).is_err());
        }
        Ok(())
    }

    fn test_password(value: &str) -> Password {
        #[cfg(target_os = "linux")]
        return Password::new(value, false).unwrap();
        #[cfg(not(target_os = "linux"))]
        Zeroizing::new(value.into())
    }
    fn receive(login: &mut Login, line: &str) -> Result<Vec<String>> {
        login.receive(&Message::parse(line).unwrap())
    }
    #[test]
    fn external_requires_a_complete_explicit_advertisement_and_welcome() -> Result<()> {
        let mut login = Login::default();
        receive(&mut login, "CAP * LS * :sasl=PLAIN,EXTERNAL")?;
        assert!(!login.offers_external());
        receive(&mut login, "CAP * LS :server-time")?;
        assert!(!login.offers_external());
        receive(&mut login, ":s 001 n :hello")?;
        assert!(login.offers_external());
        receive(&mut login, "CAP n DEL :sasl")?;
        assert!(!login.offers_external());
        for cap in ["sasl", "sasl=PLAIN,EXTERNAL-PLUS", "sasl=PLAIN"] {
            receive(&mut login, &format!("CAP n NEW :{cap}"))?;
            assert!(!login.offers_external());
        }
        receive(&mut login, "CAP n NEW :sasl=external,PLAIN")?;
        assert!(login.offers_external());
        receive(&mut login, "CAP n LS * :sasl=EXTERNAL")?;
        assert!(!login.offers_external());
        receive(&mut login, "CAP n LS :other")?;
        assert!(login.offers_external());
        Ok(())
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
            auth: Auth::Waiting(Mechanism::Plain("me".into(), test_password("secret"))),
            ..Default::default()
        };
        assert_eq!(l.sasl_state(), Some("Negotiating"));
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
        assert_eq!(l.sasl_state(), Some("Authenticating"));
        assert_eq!(receive(&mut l, ":s 903 me :ok").unwrap(), ["CAP END"]);
        assert_eq!(l.sasl_state(), Some("Succeeded"));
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
        let chunks = Mechanism::Plain("a".into(), test_password(&"x".repeat(297))).response();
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
                auth: Auth::Waiting(Mechanism::Plain("a".into(), test_password("b"))),
                ..Login::default()
            };
            assert!(receive(&mut l, msg).is_err());
        }
    }

    #[test]
    fn external_failure_finishes_once_and_allows_welcome() {
        let mut login = crate::config::test_profile(r#"{"Server":"host","Nick":"n","Sasl":"EXTERNAL","ClientCertThumbprint":"abababababababababababababababababababababababababababababababab"}"#).registration().unwrap().0;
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
        assert_eq!(
            receive(&mut login, ":s 904 n :rejected").unwrap(),
            ["CAP END"]
        );
        assert!(login.external_failure.take().is_some());
        assert!(receive(&mut login, ":s 903 n :late").unwrap().is_empty());
        assert!(receive(&mut login, ":s 904 n :late").unwrap().is_empty());
        receive(&mut login, ":s 001 n :welcome").unwrap();
        assert!(login.ready && login.external_failure.is_none());
        assert_eq!(login.sasl_state(), None);
        assert_eq!(
            Mechanism::External("Ada".into()).response(),
            ["AUTHENTICATE QWRh"]
        );
    }

    #[test]
    fn external_unavailable_or_aborted_preserves_other_capabilities() {
        let external = || Login {
            auth: Auth::Waiting(Mechanism::External(String::new())),
            ..Login::default()
        };
        let mut login = external();
        assert_eq!(
            receive(&mut login, "CAP * LS :sasl=PLAIN multi-prefix").unwrap(),
            ["CAP REQ :multi-prefix"]
        );
        assert_eq!(
            receive(&mut login, "CAP * ACK :multi-prefix").unwrap(),
            ["CAP END"]
        );
        assert!(login.enabled.contains("multi-prefix") && login.external_failure.is_some());
        for line in [
            "CAP * LS :other",
            "CAP * NAK :sasl",
            "CAP * ACK :-sasl",
            "CAP * DEL :sasl",
        ] {
            let mut login = external();
            assert_eq!(receive(&mut login, line).unwrap(), ["CAP END"]);
            assert!(login.external_failure.is_some() && !login.sasl_pending());
        }
        for line in [":s 421 n CAP :unknown", ":s 001 n :welcome"] {
            let mut login = external();
            assert!(receive(&mut login, line).unwrap().is_empty());
            assert!(login.external_failure.is_some() && !login.sasl_pending());
        }
        let mut login = external();
        receive(&mut login, "CAP * ACK :sasl").unwrap();
        assert_eq!(
            receive(&mut login, "AUTHENTICATE bad").unwrap(),
            ["AUTHENTICATE *", "CAP END"]
        );
        assert!(receive(&mut login, ":s 906 n :aborted").unwrap().is_empty());
    }
}
