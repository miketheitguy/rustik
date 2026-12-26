mod aliases;
mod moderation;

use crate::{
    chat::Chat,
    wire::{Message, chat_lines, validate},
};
use anyhow::{Context, Result, ensure};

const HELP: &str = "Join with /join #room   ·   Chat with /msg nick text or /query nick
/me action   /rgb RRGGBB text   /notice target text   /part [#room] [reason]   /quit [reason]
/topic [#room] [text]   /mode #room +o nick   /kick #room nick [reason]
/whois nick   /names   /list   /away [reason]   /nick newname
/go name or number   /close   /find mask   /features   /raw COMMAND args   //literal slash
/connect [network | URL | host [port]]   /disconnect [reason]   /reconnect   /clear [-all]
/servers [filter]   /servers show name   /servers add name URL   /servers remove name
/ignore [nick or mask]   /unignore mask   /alias [name /command $1 $*]   /unalias name
/op /deop /voice /devoice [#room] nick...   /ban /unban [#room] [nick or mask...]
Use /raw HELP for server help or /raw CONNECT for the operator command.
Tab switches buffers   Shift+Tab goes back   PgUp/PgDn scroll   Ctrl+C quits";

#[derive(Debug, PartialEq, Eq)]
pub enum Action {
    Servers(String),
    Connect(Option<(String, Option<u16>)>),
    Disconnect(String),
    Reconnect,
    Send(Vec<String>),
    Quit(String),
}

fn split(s: &str) -> (&str, &str) {
    let (first, rest) = s.split_once(' ').unwrap_or((s, ""));
    (first, rest.trim_start_matches(' '))
}

fn trailing(cmd: &str, args: &str, middle: usize) -> String {
    let mut line = cmd.to_owned();
    let mut rest = args;
    for _ in 0..middle {
        if rest.is_empty() {
            return line;
        }
        let (word, tail) = split(rest);
        line.push(' ');
        line.push_str(word);
        rest = tail;
    }
    if !rest.is_empty() {
        line.push_str(" :");
        line.push_str(rest.strip_prefix(':').unwrap_or(rest));
    }
    line
}

impl Chat {
    pub fn dispatch(&mut self, line: &str) -> Result<Action> {
        ensure!(
            !line.contains(['\r', '\n', '\0']),
            "Only one IRC line is allowed"
        );
        let line = self.expand(line)?;
        if let Some(command) = line.strip_prefix('/') {
            let (name, args) = split(command);
            match name.to_ascii_uppercase().as_str() {
                "SERVERS" => return Ok(Action::Servers(args.into())),
                "CONNECT" if args.is_empty() => return Ok(Action::Connect(None)),
                "CONNECT" => {
                    let (host, port) = split(args);
                    ensure!(
                        !host.contains(char::is_whitespace),
                        "Use /connect host [port]"
                    );
                    let port = if port.is_empty() {
                        None
                    } else {
                        Some(
                            port.parse::<u16>()
                                .ok()
                                .filter(|&n| n > 0)
                                .context("Use a port from 1 to 65535")?,
                        )
                    };
                    return Ok(Action::Connect(Some((host.into(), port))));
                }
                "RECONNECT" => {
                    ensure!(args.is_empty(), "Use /reconnect without arguments");
                    return Ok(Action::Reconnect);
                }
                "DISCONNECT" => {
                    let quit = trailing("QUIT", args, 0);
                    validate(&quit)?;
                    return Ok(Action::Disconnect(quit));
                }
                _ => {}
            }
        }
        let mut lines = self.input(&line)?;
        if lines.len() == 1 && Message::parse(&lines[0]).is_some_and(|m| m.command == "QUIT") {
            return Ok(Action::Quit(lines.remove(0)));
        }
        Ok(Action::Send(lines))
    }

    fn ignore(&mut self, mask: &str, remove: bool) -> Result<()> {
        ensure!(!mask.contains(' '), "Use one nickname or hostmask");
        let pos = self
            .ignores
            .iter()
            .position(|m| self.features.same(m, mask));
        if remove {
            ensure!(!mask.is_empty(), "Use /unignore mask");
            self.ignores.remove(pos.context("Unknown ignore mask")?);
            self.info(format!("Removed ignore for {mask}"));
        } else if mask.is_empty() {
            if self.ignores.is_empty() {
                self.info("No ignores. Use /ignore nick or /ignore *!*@host");
            }
            for entry in self.ignores.clone() {
                self.info(format!("Ignoring {entry}"));
            }
        } else {
            if pos.is_none() {
                self.ignores.push(mask.into());
            }
            self.info(format!("Ignoring {mask}"));
        }
        Ok(())
    }

    fn say(&mut self, cmd: &str, target: &str, text: &str, action: bool) -> Result<Vec<String>> {
        ensure!(
            !target.is_empty() && !text.is_empty(),
            "Specify a target and message"
        );
        let limit = self.features.target_limit(cmd);
        ensure!(limit > 0, "Server disabled {cmd}");
        let targets = target.split(',').collect::<Vec<_>>();
        ensure!(
            targets.iter().all(|n| !n.is_empty() && !n.starts_with(':')),
            "Invalid target list"
        );
        let mut lines = vec![];
        for group in targets.chunks(limit) {
            lines.extend(chat_lines(cmd, &group.join(","), text, action)?);
        }
        for line in &lines {
            validate(line)?;
        }
        if !self.login.enabled.contains("echo-message") {
            for line in &lines {
                let sent = Message::parse(line).context("Missing message text")?;
                let body = sent.arg(1);
                for name in sent.arg(0).split(',') {
                    let i = self.open(self.features.target(name));
                    let (sender, text) = if action {
                        (
                            "*".into(),
                            format!(
                                "{} {}",
                                self.nick,
                                body.trim_start_matches("\x01ACTION ")
                                    .trim_end_matches('\x01')
                            ),
                        )
                    } else if cmd == "NOTICE" {
                        (format!("-{}-", self.nick), body.into())
                    } else {
                        (self.nick.clone(), body.into())
                    };
                    self.buffers[i].push(&sender, text, None);
                }
            }
        }
        Ok(lines)
    }

    pub(crate) fn input(&mut self, line: &str) -> Result<Vec<String>> {
        ensure!(
            !line.contains(['\r', '\n', '\0']),
            "Only one IRC line is allowed"
        );
        let current = self.current().name.clone();
        let (cmd, args) = if line.starts_with("//") {
            ("SAY", &line[1..])
        } else if let Some(s) = line.strip_prefix('/') {
            split(s)
        } else {
            ("SAY", line)
        };
        let cmd = cmd.to_ascii_uppercase();
        let (first, rest) = split(args);
        let output = match cmd.as_str() {
            "ALIAS" | "UNALIAS" => {
                self.alias(args, cmd == "UNALIAS")?;
                return Ok(vec![]);
            }
            "IGNORE" | "UNIGNORE" => {
                self.ignore(args, cmd == "UNIGNORE")?;
                return Ok(vec![]);
            }
            "CLEAR" => {
                if args.eq_ignore_ascii_case("-all") {
                    for b in &mut self.buffers {
                        b.clear_history();
                    }
                } else {
                    ensure!(args.is_empty(), "Use /clear or /clear -all");
                    self.current_mut().clear_history();
                }
                return Ok(vec![]);
            }
            "OP" | "DEOP" | "VOICE" | "DEVOICE" | "BAN" | "UNBAN" => {
                return self.moderate(&cmd, args);
            }
            "HELP" if args.is_empty() => {
                for line in HELP.lines() {
                    self.info(line);
                }
                return Ok(vec![]);
            }
            "FEATURES" => {
                self.info(format!(
                    "Capabilities  {}",
                    self.login
                        .enabled
                        .iter()
                        .cloned()
                        .collect::<Vec<_>>()
                        .join(" ")
                ));
                for (key, val) in self.features.tokens.clone() {
                    self.info(format!("{key}={val}"));
                }
                return Ok(vec![]);
            }
            "FIND" => {
                let names = self
                    .current()
                    .users
                    .iter()
                    .filter(|(n, _)| self.features.matches(args, n))
                    .map(|(n, p)| format!("{p}{n}"))
                    .collect::<Vec<_>>();
                self.info(format!("{} matches  {}", names.len(), names.join(" ")));
                return Ok(vec![]);
            }
            "GO" => {
                let i = self
                    .index(args)
                    .or_else(|| args.parse().ok())
                    .filter(|&i| i < self.buffers.len())
                    .context("Unknown buffer")?;
                self.select(i);
                return Ok(vec![]);
            }
            "QUERY" => {
                ensure!(!first.is_empty(), "Use /query nick");
                let i = self.open(first);
                self.select(i);
                return Ok(vec![]);
            }
            "CLOSE" => {
                ensure!(
                    self.active != 0 && !self.current().joined,
                    "Part the channel first or select a query"
                );
                self.buffers.remove(self.active);
                self.select(self.active - 1);
                return Ok(vec![]);
            }
            "RAW" | "QUOTE" => args.to_string(),
            "SAY" | "ME" | "MSG" | "NOTICE" | "PRIVMSG" | "RGB" => {
                ensure!(self.login.ready, "Waiting for registration");
                if matches!(cmd.as_str(), "SAY" | "ME" | "RGB") {
                    ensure!(!current.is_empty(), "Use /join #room or /query nick first");
                    ensure!(
                        !self.features.channel(&current) || self.current().joined,
                        "Join the channel first"
                    );
                    if cmd == "RGB" {
                        let rgb = first.trim_start_matches('#');
                        ensure!(
                            rgb.len() == 6
                                && rgb.bytes().all(|b| b.is_ascii_hexdigit())
                                && !rest.is_empty(),
                            "Use /rgb RRGGBB text"
                        );
                        let body = format!("\x04{rgb}{rest}\x0f");
                        ensure!(
                            body.len() + current.len() + 10 <= 510,
                            "Shorten the colored message"
                        );
                        return self.say("PRIVMSG", &current, &body, false);
                    }
                    return self.say("PRIVMSG", &current, args, cmd == "ME");
                }
                let text = if cmd == "MSG" {
                    rest
                } else {
                    rest.strip_prefix(':').unwrap_or(rest)
                };
                return self.say(
                    if cmd == "NOTICE" { "NOTICE" } else { "PRIVMSG" },
                    first,
                    text,
                    false,
                );
            }
            "TOPIC" | "PART"
                if self.features.channel(&current) && !self.features.channel(first) =>
            {
                trailing(&cmd, &format!("{current} {args}"), 1)
            }
            "TOPIC" | "PART" | "KILL" | "SQUIT" | "SQUERY" => trailing(&cmd, args, 1),
            "KICK" => trailing(&cmd, args, 2),
            "QUIT" | "AWAY" | "WALLOPS" | "PASS" => trailing(&cmd, args, 0),
            _ if args.is_empty() => cmd,
            _ => format!("{cmd} {args}"),
        };
        validate(&output)?;
        let message = Message::parse(&output).context("Invalid command")?;
        match message.command.as_str() {
            "LIST" => self.features.check_list(&message.params)?,
            "PONG" => ensure!(message.params.len() == 1, "PONG takes one token"),
            "AUTHENTICATE" => ensure!(self.login.enabled.contains("sasl"), "Negotiate SASL first"),
            _ => {}
        }
        ensure!(
            self.login.ready
                || matches!(
                    message.command.as_str(),
                    "NICK" | "QUIT" | "PONG" | "CAP" | "AUTHENTICATE" | "PASS" | "USER"
                ),
            "Waiting for registration"
        );
        Ok(vec![output])
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::login::Login;
    fn chat() -> Chat {
        let mut c = Chat::new("me", Login::default());
        c.login.ready = true;
        c
    }

    #[test]
    fn connection_commands_stay_local() {
        let mut c = chat();
        assert_eq!(c.dispatch("/connect").unwrap(), Action::Connect(None));
        assert_eq!(
            c.dispatch("/connect irc.test 1234").unwrap(),
            Action::Connect(Some(("irc.test".into(), Some(1234))))
        );
        assert_eq!(
            c.dispatch("/disconnect back later").unwrap(),
            Action::Disconnect("QUIT :back later".into())
        );
        assert_eq!(c.dispatch("/reconnect").unwrap(), Action::Reconnect);
        assert_eq!(
            c.dispatch("/raw CONNECT host 123").unwrap(),
            Action::Send(vec!["CONNECT host 123".into()])
        );
        assert_eq!(
            c.dispatch("/raw QUIT :bye").unwrap(),
            Action::Quit("QUIT :bye".into())
        );
        for cmd in [
            "/connect host 0",
            "/connect host xyz",
            "/connect h 123 extra",
            "/reconnect extra",
            "/disconnect a\nQUIT",
        ] {
            assert!(c.dispatch(cmd).is_err(), "{cmd}");
        }
    }

    #[test]
    fn aliases_expand_one_command_safely() {
        let mut c = chat();
        c.dispatch("/alias greet /msg $1 hello $2").unwrap();
        assert_eq!(
            c.dispatch("/GREET Sam 🌍").unwrap(),
            Action::Send(vec!["PRIVMSG Sam :hello 🌍".into()])
        );
        assert!(c.dispatch("/greet Sam").is_err());
        c.dispatch("/alias tell /msg Sam $*").unwrap();
        assert_eq!(
            c.dispatch("/tell hello  there").unwrap(),
            Action::Send(vec!["PRIVMSG Sam :hello  there".into()])
        );
        c.dispatch("/alias dm msg").unwrap();
        assert_eq!(
            c.dispatch("/dm Sam hey").unwrap(),
            Action::Send(vec!["PRIVMSG Sam :hey".into()])
        );
        assert!(c.dispatch("/alias quit /msg Sam").is_err());
        assert!(c.dispatch("/tell a\r\nQUIT").is_err());
        c.dispatch("/alias a /b").unwrap();
        c.dispatch("/alias b /a").unwrap();
        assert!(c.dispatch("/a").is_err());
        c.dispatch("/unalias tell").unwrap();
        assert!(!c.aliases.contains_key("TELL"));
    }

    #[test]
    fn ignore_filters_messages_before_creating_buffers() {
        let mut c = chat();
        c.dispatch("/ignore [Sam]").unwrap();
        c.dispatch("/ignore *!*@*.test").unwrap();
        for msg in [
            ":{sam}!a@b PRIVMSG me :hi",
            ":joe!u@bad.test NOTICE me :no",
            ":joe!u@bad.test TAGMSG #dev",
            ":joe!u@bad.test INVITE me #test",
        ] {
            assert!(c.receive(&Message::parse(msg).unwrap()).unwrap().is_empty());
        }
        assert_eq!(c.buffers.len(), 1);
        c.dispatch("/unignore {SAM}").unwrap();
        c.receive(&Message::parse(":[Sam]!a@b PRIVMSG me :hello").unwrap())
            .unwrap();
        assert_eq!(c.buffers[1].unread, 1);
        c.dispatch("/clear").unwrap();
        assert!(c.current().log.is_empty());
        assert_eq!(c.buffers[1].unread, 1);
        c.dispatch("/clear -all").unwrap();
        assert!(
            c.buffers
                .iter()
                .all(|b| b.log.is_empty() && b.unread == 0 && b.scroll == 0)
        );
    }

    #[test]
    fn moderation_uses_explicit_or_current_channel_and_negotiated_batches() {
        let mut c = chat();
        assert!(c.input("/op Sam").is_err());
        c.receive(&Message::parse(":me JOIN #lab").unwrap())
            .unwrap();
        c.features.update(&["MODES=2"]);
        assert_eq!(
            c.input("/op A B C").unwrap(),
            ["MODE #lab +oo A B", "MODE #lab +o C"]
        );
        assert_eq!(c.input("/deop #other Sam").unwrap(), ["MODE #other -o Sam"]);
        assert_eq!(c.input("/voice Sam").unwrap(), ["MODE #lab +v Sam"]);
        assert_eq!(c.input("/devoice Sam").unwrap(), ["MODE #lab -v Sam"]);
        assert_eq!(
            c.input("/ban *!*@bad.test").unwrap(),
            ["MODE #lab +b *!*@bad.test"]
        );
        assert_eq!(
            c.input("/unban #lab Sam").unwrap(),
            ["MODE #lab -b Sam!*@*"]
        );
        assert_eq!(c.input("/ban").unwrap(), ["MODE #lab +b"]);
        assert!(c.input("/voice").is_err());
        assert!(c.input("/ban :bad").is_err());
        assert!(c.input("/op #lab Sam\nQUIT").is_err());
    }
    #[test]
    fn command_coverage() {
        let mut c = chat();
        c.login.enabled.insert("sasl".into());
        for raw in [
            "CAP LS 302",
            "AUTHENTICATE PLAIN",
            "PASS :pass",
            "NICK n",
            "USER n 0 * :n",
            "PING token",
            "PONG :token",
            "OPER n pass",
            "QUIT :bye",
            "JOIN #a,#b",
            "PART #a",
            "TOPIC #a",
            "NAMES #a",
            "LIST #a",
            "INVITE a #b",
            "KICK #a b :reason",
            "MOTD",
            "VERSION",
            "ADMIN",
            "CONNECT srv 6667",
            "LUSERS",
            "TIME",
            "STATS u",
            "INFO",
            "MODE #a +o n",
            "PRIVMSG n :hi",
            "NOTICE n :hi",
            "WHO #a",
            "WHOIS n",
            "WHOWAS n",
            "KILL n :reason",
            "REHASH",
            "RESTART",
            "SQUIT srv :bye",
            "AWAY :out",
            "LINKS",
            "USERHOST a b",
            "WALLOPS :test",
            "ISON a b",
            "SERVICE s * * 0 0 :test",
            "SERVLIST",
            "SQUERY s :hi",
            "TRACE",
            "USERS",
            "SUMMON n",
            "DIE",
            "ERROR :closing",
        ] {
            assert_eq!(c.input(&format!("/raw {raw}")).unwrap(), [raw]);
        }
        assert_eq!(c.input("/help command").unwrap(), ["HELP command"]);
    }

    #[test]
    fn honor_negotiated_features() {
        let mut c = chat();
        assert!(c.input("/list >3").is_err());
        assert!(c.input("/raw PONG srv token").is_err());
        assert!(c.input("/authenticate PLAIN").is_err());
        c.features
            .update(&["ELIST=ctU", "TARGMAX=privmsg:2,NOTICE:"]);
        assert!(c.input("/list #a >3,C<30").is_ok());
        assert!(c.input("/list !*bad*").is_err());
        assert_eq!(
            c.input("/msg a,b,c hi").unwrap(),
            ["PRIVMSG a,b :hi", "PRIVMSG c :hi"]
        );
        assert_eq!(c.input("/notice a,b,c :hi").unwrap(), ["NOTICE a,b,c :hi"]);
        c.features.update(&["-ELIST"]);
        assert!(c.input("/list t>2").is_err());
    }

    #[test]
    fn compose_and_escape() {
        let mut c = chat();
        c.input("/query Sam").unwrap();
        assert_eq!(
            c.input("/rgb 09aaff hello").unwrap(),
            ["PRIVMSG Sam :\x0409aaffhello\x0f"]
        );
        assert_eq!(c.input("//hello").unwrap(), ["PRIVMSG Sam :/hello"]);
        assert_eq!(
            c.input("/me waves").unwrap(),
            ["PRIVMSG Sam :\x01ACTION waves\x01"]
        );
        assert_eq!(c.input("/msg Sam :hi").unwrap(), ["PRIVMSG Sam ::hi"]);
        assert_eq!(
            c.input("/kick #dev nick no spam").unwrap(),
            ["KICK #dev nick :no spam"]
        );
        assert_eq!(c.input("/topic #dev :").unwrap(), ["TOPIC #dev :"]);
        assert!(c.input("/msg n hello\r\nOPER n x").is_err());
        assert!(c.input("/raw :fake PRIVMSG n :hi").is_err());
    }
}
