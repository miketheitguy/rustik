//! Service shortcuts are local. Only the saved profile and server directory
//! select destinations, never a remote server's ISUPPORT NETWORK value.
use crate::{
    config::Config,
    features::Features,
    servers::{Directory, Endpoint, valid_name},
    wire::Message,
};
use anyhow::{Context, Result, ensure};
use std::{collections::BTreeMap, sync::Arc};

const SERVICES: [(&str, &str); 6] = [
    ("ns", "NickServ"),
    ("cs", "ChanServ"),
    ("ms", "MemoServ"),
    ("os", "OperServ"),
    ("hs", "HostServ"),
    ("bs", "BotServ"),
];

pub fn index(command: &str) -> Option<usize> {
    SERVICES.iter().position(|(short, long)| {
        command.eq_ignore_ascii_case(short) || command.eq_ignore_ascii_case(long)
    })
}

pub type Rules = BTreeMap<String, BTreeMap<String, Option<String>>>;
type Mappings = BTreeMap<usize, Option<String>>;

#[derive(Clone, Default)]
pub struct Overrides(Arc<BTreeMap<String, Mappings>>);

fn endpoint(host: &str, port: u16, tls: bool) -> String {
    let scheme = if tls { "ircs" } else { "irc" };
    let host = host.to_ascii_lowercase();
    if host.contains(':') {
        format!("{scheme}://[{host}]:{port}")
    } else {
        format!("{scheme}://{host}:{port}")
    }
}

fn nickname(target: &str) -> &str {
    target.split_once('@').map_or(target, |(nick, _)| nick)
}

pub fn is_saslserv(target: &str) -> bool {
    nickname(target).eq_ignore_ascii_case("SaslServ")
}

fn validate_target(target: &str) -> Result<()> {
    let nick = nickname(target);
    ensure!(
        target.len() <= 255
            && !nick.is_empty()
            && !nick.starts_with(['-', '+', '&', '~', '%', '#', '!'])
            && nick
                .chars()
                .all(|c| c.is_alphanumeric() || "-_[]\\`^{}|~".contains(c)),
        "Use one service nickname or nick@server"
    );
    if let Some((_, host)) = target.split_once('@') {
        tokio_rustls::rustls::pki_types::ServerName::try_from(host)
            .context("Invalid service hostname")?;
    }
    Ok(())
}

impl Overrides {
    pub fn new(rules: Rules) -> Result<Self> {
        let mut scopes = BTreeMap::new();
        for (scope, entries) in rules {
            let key = if scope.contains("://") {
                let e = Endpoint::parse(&scope)?;
                ensure!(
                    e.channel.is_none(),
                    "ServiceAliases URLs cannot include a channel"
                );
                endpoint(&e.host, e.port, e.tls)
            } else {
                valid_name(&scope)?;
                scope.to_lowercase()
            };
            let mut mappings = Mappings::new();
            for (alias, target) in entries {
                let service = index(&alias).context("Unknown service alias. Use /services")?;
                if let Some(target) = &target {
                    validate_target(target)?;
                }
                ensure!(
                    mappings.insert(service, target).is_none(),
                    "Duplicate service alias"
                );
            }
            ensure!(
                scopes.insert(key, mappings).is_none(),
                "Duplicate service scope"
            );
        }
        Ok(Self(Arc::new(scopes)))
    }

    pub fn resolve(&self, config: &Config) -> Routes {
        let mut routes = Routes {
            tls: config.tls,
            ..Default::default()
        };
        if self.0.is_empty() {
            return routes;
        }
        let network = config.network.clone().or_else(|| {
            let directory = Directory::open().ok()?;
            directory
                .network_for(&config.server, config.port, config.tls)
                .map(str::to_owned)
        });
        if let Some(name) = network
            && let Some(map) = self.0.get(&name.to_lowercase())
        {
            routes.targets.extend(map.clone());
        }
        let url = endpoint(&config.server, config.port, config.tls);
        if let Some(map) = self.0.get(&url) {
            routes.targets.extend(map.clone());
        }
        routes
    }
}

pub struct Routes {
    targets: Mappings,
    tls: bool,
}

impl Default for Routes {
    fn default() -> Self {
        Self {
            targets: Mappings::new(),
            tls: true,
        }
    }
}

impl Routes {
    pub fn check_credentials(&self, target: &str) -> Result<()> {
        ensure!(self.tls, "Service credentials require TLS");
        ensure!(
            !target.contains(','),
            "Send service credentials to one target only"
        );
        Ok(())
    }

    pub fn check_raw(&self, features: &Features, message: &Message<'_>) -> Result<()> {
        if index(&message.command).is_some() {
            let args = zeroize::Zeroizing::new(message.params.join(" "));
            ensure!(
                self.tls || !sensitive(&args),
                "Service credentials require TLS"
            );
        } else if matches!(message.command.as_str(), "PRIVMSG" | "NOTICE" | "SQUERY")
            && self.matches(features, message.arg(0))
            && sensitive(message.arg(1))
        {
            self.check_credentials(message.arg(0))?;
        }
        Ok(())
    }

    pub fn target(&self, service: usize) -> Option<&str> {
        match self.targets.get(&service) {
            Some(target) => target.as_deref(),
            None => Some(SERVICES[service].1),
        }
    }

    pub fn list(&self) -> Vec<String> {
        SERVICES
            .iter()
            .enumerate()
            .map(|(i, (short, long))| {
                let target = self.target(i).unwrap_or("disabled");
                format!("/{short} · /{long} → {target}")
            })
            .collect()
    }

    // A network may echo nick@server as just nick. Protect the usual service
    // nicknames even when their shortcuts have been disabled or redirected.
    pub fn matches(&self, features: &Features, targets: &str) -> bool {
        targets.split(',').any(|target| {
            let nick = nickname(target);
            is_saslserv(target)
                || SERVICES
                    .iter()
                    .any(|(_, name)| name.eq_ignore_ascii_case(nick))
                || self
                    .targets
                    .values()
                    .flatten()
                    .any(|name| features.same(nickname(name), nick))
        })
    }
}

pub const REDACTED: &str = "[service credentials hidden]";

/// Mask the entire argument list. Services differ on whether a username,
/// password, channel, confirmation token or email address comes first.
pub fn sensitive(body: &str) -> bool {
    let body = body.strip_prefix("\x01ACTION ").unwrap_or(body);
    let mut words = body.trim_start_matches([' ', ':']).split_whitespace();
    let verb = words.next().unwrap_or_default();
    match verb.to_ascii_uppercase().as_str() {
        "IDENTIFY" | "ID" | "LOGIN" | "AUTH" | "AUTHENTICATE" | "REGISTER" | "REG" | "GROUP"
        | "GHOST" | "RECOVER" | "REGAIN" | "RELEASE" | "UNLOCK" | "PASSWORD" | "PASSWD"
        | "SETPASS" | "RESETPASS" | "SENDPASS" | "VERIFY" | "CONFIRM" | "DROP" | "PASS"
        | "CHALLENGE" | "OTP" => true,
        "SET" | "SASET" => words.take(2).any(|word| {
            matches!(
                word.to_ascii_uppercase().as_str(),
                "PASSWORD" | "PASS" | "PASSWD" | "EMAIL"
            )
        }),
        _ => false,
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::{chat::Chat, commands::Action, config::test_profile, login::Login};

    fn chat() -> Chat {
        let mut c = Chat::new("Tester", Login::default());
        c.login.ready = true;
        c
    }

    #[test]
    fn service_commands_send_one_private_message() -> Result<()> {
        let mut c = chat();
        for (short, long) in SERVICES {
            for command in [short.to_uppercase(), long.to_lowercase()] {
                let line = format!("/{command} HELP  café 🌐");
                assert_eq!(
                    c.dispatch(&line)?,
                    Action::Send(vec![format!("PRIVMSG {long} :HELP  café 🌐")])
                );
                assert!(!c.sensitive_input(&line));
                assert!(
                    c.dispatch(&format!("/alias {command} /msg impostor $*"))
                        .is_err()
                );
            }
        }
        assert_eq!(c.input("/ns")?, ["PRIVMSG NickServ :HELP"]);
        assert_eq!(c.input("/raw NS HELP")?, ["NS HELP"]);
        assert!(c.input("/services")?.is_empty());
        assert!(
            c.current()
                .log
                .iter()
                .any(|row| row.body.contains("/ns · /NickServ → NickServ"))
        );
        c.login.ready = false;
        assert!(c.input("/NS HELP").is_err());
        Ok(())
    }

    #[test]
    fn service_scope_and_echo_redaction() -> Result<()> {
        let mut config = test_profile(
            r#"{"Server":"irc.example","Nick":"Tester",
            "ServiceAliases":{"Lab":{"NS":"Auth","cs":null},
            "ircs://IRC.example":{"nickserv":"Account@services.example"}}}"#,
        );
        config.network = Some("lab".into());
        let mut c = chat();
        c.services = config.service_aliases.resolve(&config);
        c.features.update(&["NETWORK=Impostor"]);
        assert_eq!(
            c.input("/NS help")?,
            ["PRIVMSG Account@services.example :help"]
        );
        assert!(c.input("/cs help").is_err());
        c.login.enabled.insert("echo-message".into());
        let input = "/nickserv IDENTIFY Tester unique-secret";
        assert!(c.sensitive_input(input));
        assert_eq!(
            c.input(input)?,
            ["PRIVMSG Account@services.example :IDENTIFY Tester unique-secret"]
        );
        c.receive(
            &Message::parse(":Tester!u@h PRIVMSG account :IDENTIFY Tester unique-secret").unwrap(),
        )?;
        assert_eq!(
            c.buffers[c.index("Account").unwrap()]
                .log
                .back()
                .unwrap()
                .body,
            REDACTED
        );
        c.receive(&Message::parse(":Account!u@h NOTICE Tester :Login successful").unwrap())?;
        assert_eq!(
            c.buffers[c.index("Account").unwrap()]
                .log
                .back()
                .unwrap()
                .body,
            "Login successful"
        );
        config.port = 7000;
        c.services = config.service_aliases.resolve(&config);
        assert_eq!(c.input("/ns HELP")?, ["PRIVMSG Auth :HELP"]);
        config.network = Some("Other".into());
        c.services = config.service_aliases.resolve(&config);
        c.features.update(&["NETWORK=Lab"]);
        assert_eq!(c.input("/ns HELP")?, ["PRIVMSG NickServ :HELP"]);
        Ok(())
    }

    #[test]
    fn secrets_are_single_target_tls_only_and_never_logged() -> Result<()> {
        let mut c = chat();
        c.dispatch("/alias account /ns $*")?;
        c.dispatch("/query nickserv")?;
        for line in [
            "/ns id unique-secret",
            "/NickServ IDENTIFY user unique-secret",
            "/msg NickServ REGISTER unique-secret a@b.test",
            "GHOST tester unique-secret",
            "/cs SET #club PASSWORD unique-secret",
            "/notice NickServ :REGAIN tester unique-secret",
            "/account SET PASSWORD unique-secret",
            "/raw NS SET PASSWORD unique-secret",
            "/quote PRIVMSG NickServ :IDENTIFY unique-secret",
        ] {
            assert!(c.sensitive_input(line));
            let Action::Send(lines) = c.dispatch(line)? else {
                panic!()
            };
            assert_eq!(lines.len(), 1);
            assert!(lines[0].contains("unique-secret"));
            c.services.tls = false;
            assert!(c.dispatch(line).unwrap_err().to_string().contains("TLS"));
            c.services.tls = true;
        }
        assert!(c.dispatch("/alias bad /ns identify unique-secret").is_err());
        assert!(c.dispatch("/msg NickServ,Other ID unique-secret").is_err());
        assert!(
            c.dispatch(&format!("/ns REGISTER {}", "界".repeat(180)))
                .is_err()
        );
        assert!(
            c.buffers
                .iter()
                .flat_map(|b| &b.log)
                .all(|row| !row.body.contains("unique-secret"))
        );
        c.services.tls = false;
        assert_eq!(c.input("/cs HELP")?, ["PRIVMSG ChanServ :HELP"]);
        assert!(!c.sensitive_input("/msg Ada register for class"));
        Ok(())
    }

    #[test]
    fn reject_ambiguous_or_unsafe_service_overrides() {
        for rule in [
            r##"{"Lab":{"ns":"#room"}}"##,
            r#"{"Lab":{"ns":"A,B"}}"#,
            r#"{"Lab":{"ns":"A B"}}"#,
            r#"{"Lab":{"ns":"A@bad@host"}}"#,
            r#"{"Lab":{"ns":"A","NickServ":"B"}}"#,
            r#"{"Lab":{"quit":"NickServ"}}"#,
            r#"{"ircs://test/channel":{"ns":"A"}}"#,
            r#"{"Lab":{},"lab":{}}"#,
        ] {
            assert!(Overrides::new(serde_json::from_str(rule).unwrap()).is_err());
        }
    }
}
