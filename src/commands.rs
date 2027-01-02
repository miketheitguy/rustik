mod aliases;
mod moderation;

use crate::{
    chat::Chat,
    services,
    wire::{Message, chat_lines, validate},
};
use anyhow::{Context, Result, ensure};

// Keep each example on its own scrollback row, even with a 24-cell message area.
const HELP: &str = "\x02Connections\x02
/connect
/connect network
/connect URL
/connect host [port]
/connectcert ircs://host
/disconnect [reason]
/reconnect
/connections
/switch number
/dropserver  (offline)
/status  (SASL and MOTD)
/features
/quit [reason]
\x02Server list\x02
/networks  (F4)
/servers [filter]
/servers show name
/servers add name URL
/servers remove name
\x02People and channels\x02
/names
/list
/whois nick
/away [reason]
/nick newname
\x02Buffers\x02
/go name
/go number
/close
/find mask
/clear [-all]
\x02Ignores and aliases\x02
/ignore [nick or mask]
/unignore mask
/alias [name]
/alias name /cmd $1 $*
/unalias name
\x02Network services\x02
/services
/ns HELP   /nickserv
/cs HELP   /chanserv
/ms HELP   /memoserv
/os HELP   /operserv
/hs HELP   /hostserv
/bs HELP   /botserv
\x02Channel moderation\x02
/mode #room +o nick
/kick #room nick [why]
/op [#room] nick...
/deop [#room] nick...
/voice [#room] nick...
/devoice [#room] nick...
/ban [#room] [mask...]
/unban [#room] mask...
/except [#room] [masks]
/unexcept [#room] masks
/invex [#room] [masks]
/uninvex [#room] masks
/masks [#room]
/creator [!room]
\x02Saved profile\x02
/config [setting]
/set setting value
/unset setting
/cert  (certificates)
/cert setup
/cert later
/cert use
/cert assign network 1
/cert assignments
/cert unassign network
\x02Themes\x02
/theme [name]
/theme path
/theme reload
/theme validate name
/theme export name [new]
\x02Server commands\x02
/help topic
/raw HELP
/raw CONNECT hub 6697
/raw COMMAND args
\x02Chat\x02
/join #room
/part [#room] [reason]
/topic [#room] [text]
/msg nick text
/query nick
/me action
/ctcp nick command
/ctcpreply nick command
/rgb RRGGBB text
/notice target text
//literal slash
\x02Controls\x02
Wheel/drag Scroll pane
Tab        Next buffer
Shift+Tab  Prev buffer
↑/↓        Input history
Ctrl+↑/↓   Scroll nicks
F2         Server status
F3         Select text
Shift+drag Highlight
Ctrl+Shift+C Copy
Ctrl+Shift+V Paste
Esc        Draft or back
Ctrl+Q     Quit
PgUp/PgDn  More commands";

#[derive(Debug, PartialEq, Eq)]
pub enum Action {
    Settings(String, String),
    Networks,
    Servers(String),
    Theme(String),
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
    // History retains the typed spelling only. Inspect the effective command
    // even on failure, before dispatch can change the active conversation.
    pub(crate) fn recallable(&self, line: &str) -> bool {
        if !line.starts_with('/') {
            return !self.sensitive_input(line);
        }
        let Ok(expanded) = self.expand(line) else {
            return false;
        };
        let expanded = zeroize::Zeroizing::new(expanded);
        if self.sensitive_input(&expanded) {
            return false;
        }
        let Some(command) = expanded.strip_prefix('/') else {
            return true;
        };
        let (name, args) = split(command);
        let (first, rest) = split(args);
        match name.to_ascii_uppercase().as_str() {
            "CLEAR" | "RAW" | "QUOTE" | "ALIAS" | "SET" | "PASS" | "OPER" | "AUTHENTICATE"
            | "SASL" | "WEBIRC" => false,
            "JOIN" | "CONFIG" | "MODE" => rest.is_empty(),
            "CONNECT" | "CONNECTCERT" | "SERVERS" => !args.contains('@'),
            "CTCP" | "CTCPREPLY" if self.services.matches(&self.features, first) => false,
            _ => !services::sensitive(command),
        }
    }

    // Inspect the expanded command for aliases but never render the expansion.
    // Raw input, direct messages and text in an open query follow the same
    // service rules as /ns and the other shortcuts.
    pub(crate) fn sensitive_input(&self, line: &str) -> bool {
        let Some(command) = line.strip_prefix('/') else {
            return self.services.matches(&self.features, &self.current().name)
                && services::sensitive(line);
        };
        let (name, args) = split(command);
        let name = name.to_ascii_uppercase();
        if self.aliases.contains_key(&name) {
            return self
                .expand(line)
                .is_ok_and(|expanded| self.sensitive_input(&zeroize::Zeroizing::new(expanded)));
        }
        if name == "SAY" || name == "ME" || name == "RGB" {
            let args = if name == "RGB" { split(args).1 } else { args };
            return self.services.matches(&self.features, &self.current().name)
                && services::sensitive(args);
        }
        if name == "ALIAS" {
            return self.sensitive_command(split(args).1.trim_start_matches('/'));
        }
        self.sensitive_command(command)
    }

    fn sensitive_command(&self, command: &str) -> bool {
        let (name, args) = split(command);
        let (name, args) = if name.eq_ignore_ascii_case("RAW") || name.eq_ignore_ascii_case("QUOTE")
        {
            split(if args.starts_with('@') {
                split(args).1
            } else {
                args
            })
        } else {
            (name, args)
        };
        let (target, body) = split(args);
        match name.to_ascii_uppercase().as_str() {
            "MSG" | "PRIVMSG" | "NOTICE" | "SQUERY" => {
                self.services.matches(&self.features, target) && services::sensitive(body)
            }
            "JOIN" => !body.is_empty(),
            "MODE" => {
                let (flags, values) = split(body);
                flags.contains('k') && !values.is_empty()
            }
            "PASS" | "OPER" | "AUTHENTICATE" => !args.is_empty(),
            _ => services::index(name).is_some() && services::sensitive(args),
        }
    }

    #[cfg(test)]
    pub fn dispatch(&mut self, line: &str) -> Result<Action> {
        self.dispatch_expanded(&zeroize::Zeroizing::new(self.expand(line)?))
    }
    pub fn dispatch_expanded(&mut self, line: &str) -> Result<Action> {
        ensure!(
            !line.contains(['\r', '\n', '\0']),
            "Only one IRC line is allowed"
        );
        if let Some(command) = line.strip_prefix('/') {
            let (name, args) = split(command);
            match name.to_ascii_uppercase().as_str() {
                op @ ("SET" | "UNSET" | "CONFIG" | "CERT") => {
                    return Ok(Action::Settings(op.into(), args.into()));
                }
                "THEME" => return Ok(Action::Theme(args.into())),
                "NETWORKS" => return Ok(Action::Networks),
                "SERVERS" => return Ok(Action::Servers(args.into())),
                "SWITCH" | "CONNECTIONS" | "DROPSERVER" => anyhow::bail!("Local session command"),
                "CONNECTCERT" => anyhow::bail!("Type /connectcert directly to share an identity"),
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
        let mut lines = self.input(line)?;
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
            !target.is_empty() && (action || !text.is_empty()),
            "Specify a target and message"
        );
        ensure!(
            !action || !text.contains('\x01'),
            "Action contains a CTCP delimiter"
        );
        let service = self.services.matches(&self.features, target);
        let secret = service && services::sensitive(text);
        if secret {
            self.services.check_credentials(target)?;
        }
        // Splitting a service request can turn the tail of a password into
        // a second, unrecognizable command and leak it into scrollback.
        if service {
            ensure!(
                cmd.len() + target.len() + text.len() + 3 + if action { 9 } else { 0 } <= 510,
                "Service commands must fit one IRC message"
            );
        }
        let limit = self.features.target_limit(cmd);
        ensure!(limit > 0, "Server disabled {cmd}");
        let targets = target.split(',').collect::<Vec<_>>();
        for name in &targets {
            self.features.check_target(name)?;
        }
        let mut lines = vec![];
        for group in targets.chunks(limit) {
            lines.extend(chat_lines(cmd, &group.join(","), text, action)?);
        }
        for line in &lines {
            validate(line)?;
        }
        if !self.login.enabled.contains("echo-message") {
            let mut new: Vec<&str> = Vec::new();
            for target in targets {
                let name = self.features.target(target);
                if !services::is_saslserv(name)
                    && self.index(name).is_none()
                    && !new.iter().any(|n| self.features.same(n, name))
                {
                    ensure!(
                        self.buffers.len() + new.len() < crate::chat::MAX_BUFFERS,
                        "Buffer limit reached. Close unused buffers with /close"
                    );
                    new.push(name);
                }
            }
        }
        Ok(lines)
    }

    // Called synchronously after the whole validated batch enters the output
    // queue. Nothing can close, rename or claim a preflighted buffer between.
    pub(crate) fn admitted(&mut self, command: &str, data: &str) {
        let op = split(command).0;
        let echo = !self.login.enabled.contains("echo-message")
            && !["/RAW", "/QUOTE", "/CTCPREPLY"]
                .iter()
                .any(|s| op.eq_ignore_ascii_case(s));
        let now = std::time::Instant::now();
        for line in data.lines() {
            let Some(sent) = Message::parse(line) else {
                continue;
            };
            self.track_query(&sent, now);
            if !echo || !matches!(sent.command.as_str(), "PRIVMSG" | "NOTICE") {
                continue;
            }
            let text = sent.arg(1);
            let action = text.starts_with("\x01ACTION ");
            if op.eq_ignore_ascii_case("/CTCP") && !action {
                continue;
            }
            let body = if self.services.matches(&self.features, sent.arg(0))
                && services::sensitive(text)
            {
                services::REDACTED
            } else {
                text
            };
            for target in sent.arg(0).split(',') {
                let Ok(i) = self.open(self.features.target(target)) else {
                    continue;
                };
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
                } else if sent.command == "NOTICE" {
                    (format!("-{}-", self.nick), body.into())
                } else {
                    (self.nick.clone(), body.into())
                };
                self.buffers[i].push(&sender, text, None);
            }
        }
    }

    fn check_join(&self, channels: &str) -> Result<()> {
        let mut added: Vec<&str> = Vec::new();
        for channel in channels.split(',') {
            ensure!(
                !channel.is_empty()
                    && channel != "0"
                    && !channel.starts_with(':')
                    && !channel.contains([' ', '\x07']),
                "Invalid channel"
            );
            self.features.check_length("CHANNELLEN", channel)?;
            if self.index(channel).is_some_and(|i| self.buffers[i].joined)
                || added.iter().any(|other| self.features.same(other, channel))
            {
                continue;
            }
            added.push(channel);
            let Some(prefix) = channel.chars().next() else {
                continue;
            };
            for item in self.features.get("CHANLIMIT", "").split(',') {
                if let Some((types, limit)) = item.split_once(':')
                    && types.contains(prefix)
                    && let Ok(max) = limit.parse::<usize>()
                {
                    let existing = self
                        .buffers
                        .iter()
                        .filter(|b| b.joined && b.name.starts_with(prefix))
                        .count();
                    let requested = added.iter().filter(|name| name.starts_with(prefix)).count();
                    ensure!(
                        existing + requested <= max,
                        "CHANLIMIT allows {max} channels of type {prefix}"
                    );
                }
            }
        }
        Ok(())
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
        if let Some(service) = services::index(&cmd) {
            ensure!(self.login.ready, "Waiting for registration");
            let target = self
                .services
                .target(service)
                .context("Service shortcut disabled. Use /services")?
                .to_owned();
            ensure!(
                !self.features.channel(&target),
                "Service target is a channel"
            );
            return self.say(
                "PRIVMSG",
                &target,
                if args.is_empty() { "HELP" } else { args },
                false,
            );
        }
        let output = match cmd.as_str() {
            "SERVICES" => {
                ensure!(args.is_empty(), "Use /services or /config ServiceAliases");
                for row in self.services.list() {
                    self.info(row);
                }
                self.info("Edit with /set ServiceAliases · use SASL for automatic login");
                return Ok(vec![]);
            }
            "STATUS" => {
                ensure!(args.is_empty(), "Use /status without arguments");
                self.status.open = true;
                return Ok(vec![]);
            }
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
            "OP" | "DEOP" | "VOICE" | "DEVOICE" | "BAN" | "UNBAN" | "EXCEPT" | "UNEXCEPT"
            | "INVEX" | "UNINVEX" => {
                return self.moderate(&cmd, args);
            }
            "MASKS" => {
                let i = if first.is_empty() {
                    self.active
                } else {
                    self.index(first).context("Unknown channel")?
                };
                for row in self.buffers[i].masks.lines() {
                    self.info(row);
                }
                return Ok(vec![]);
            }
            "CREATOR" => {
                let room = if first.is_empty() {
                    current.as_str()
                } else {
                    first
                };
                ensure!(
                    room.starts_with('!') && !room.contains(',') && rest.is_empty(),
                    "Specify one safe channel"
                );
                format!("MODE {room} O")
            }
            "HELP" if args.is_empty() => {
                for line in HELP.lines() {
                    self.info(line);
                }
                return Ok(vec![]);
            }
            "FEATURES" => {
                if let Some(account) = &self.login.account {
                    self.info(format!("Account  {account}"));
                }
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
                let mut names = String::new();
                let mut count = 0;
                let mut shown = 0;
                for (name, prefix) in &self.current().users {
                    if !self.features.matches(args, name) {
                        continue;
                    }
                    count += 1;
                    if shown < 100 && names.len() + name.len() + prefix.len() < 8192 {
                        names.push(' ');
                        names.push_str(prefix);
                        names.push_str(name);
                        shown += 1;
                    }
                }
                if count > shown {
                    names.push_str(&format!(" … showing {shown} · narrow the pattern"));
                }
                self.info(format!("{count} matches {names}"));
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
                let i = self.open(first)?;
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
            "CTCP" | "CTCPREPLY" => {
                if args.is_empty() {
                    self.info(
                        "/ctcp nick PING [token] · VERSION · TIME · CLIENTINFO · FINGER · USERINFO",
                    );
                    self.info("/ctcp #room ACTION text · /ctcpreply nick command [text]");
                    return Ok(vec![]);
                }
                ensure!(self.login.ready, "Waiting for registration");
                let (verb, params) = rest.split_once(' ').unwrap_or((rest, ""));
                ensure!(
                    !first.contains(',')
                        && !rest.contains('\x01')
                        && !first.chars().any(char::is_control),
                    "Use one CTCP target and one message"
                );
                if cmd == "CTCP" && verb.eq_ignore_ascii_case("ACTION") {
                    return self.say("PRIVMSG", first, params, true);
                }
                return self.send_ctcp(first, verb, params, cmd == "CTCPREPLY");
            }
            "SAY" | "ME" | "MSG" | "NOTICE" | "PRIVMSG" | "RGB" => {
                ensure!(self.login.ready, "Waiting for registration");
                if matches!(cmd.as_str(), "SAY" | "ME" | "RGB") {
                    ensure!(!current.is_empty(), "Use /join #room or /query nick first");
                    ensure!(
                        !self.features.channel(&current) || self.current().joined,
                        "Join the channel first"
                    );
                    if cmd == "RGB" {
                        ensure!(
                            !self.services.matches(&self.features, &current),
                            "Send service commands without color formatting"
                        );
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
            "USER" => trailing(&cmd, args, 3),
            "SERVICE" => trailing(&cmd, args, 5),
            "OPER" if rest.contains(' ') => trailing(&cmd, args, 1),
            "PING" | "HELP" if args.contains(' ') => trailing(&cmd, args, 0),
            "CAP" if first.eq_ignore_ascii_case("REQ") => trailing(&cmd, args, 1),
            "USERHOST" | "ISON" => {
                ensure!(self.login.ready, "Waiting for registration");
                ensure!(!args.is_empty(), "Specify at least one nickname");
                let mut lines = Vec::new();
                let words: Vec<_> = args.split(' ').filter(|s| !s.is_empty()).collect();
                for chunk in words.chunks(if cmd == "USERHOST" { 5 } else { 15 }) {
                    ensure!(
                        chunk.iter().all(|n| !n.starts_with(':')),
                        "Invalid nickname"
                    );
                    let line = format!("{cmd} {}", chunk.join(" "));
                    validate(&line)?;
                    lines.push(line);
                }
                return Ok(lines);
            }
            "QUIT" | "AWAY" | "WALLOPS" | "PASS" => trailing(&cmd, args, 0),
            _ if args.is_empty() => cmd.clone(),
            _ => format!("{cmd} {args}"),
        };
        validate(&output)?;
        let message = Message::parse(&output).context("Invalid command")?;
        self.services.check_raw(&self.features, &message)?;
        if output.starts_with('@') || message.command == "TAGMSG" {
            ensure!(
                self.login.enabled.contains("message-tags"),
                "Negotiate message-tags first"
            );
            ensure!(!message.tags.is_empty(), "TAGMSG requires tags");
        }
        ensure!(
            message.params.len() <= 15,
            "Use at most 15 outgoing parameters"
        );
        check_parameters(&message)?;
        match message.command.as_str() {
            "NICK" => {
                self.features.check_nick(message.arg(0))?;
            }
            "JOIN" if message.arg(0) != "0" => self.check_join(message.arg(0))?,
            "USER" => {
                let user = message.arg(0);
                ensure!(!user.is_empty(), "USER requires a username");
                if let Ok(max) = self.features.get("USERLEN", "").parse::<usize>()
                    && max > 0
                    && let Some((at, _)) = user.char_indices().nth(max)
                {
                    let tags = if output.starts_with('@') {
                        output.split_once(' ').map_or("", |(tags, _)| tags)
                    } else {
                        ""
                    };
                    let head = if tags.is_empty() {
                        "USER".to_owned()
                    } else {
                        format!("{tags} USER")
                    };
                    let line = format!(
                        "{head} {} {} {} :{}",
                        &user[..at],
                        message.arg(1),
                        message.arg(2),
                        message.arg(3)
                    );
                    validate(&line)?;
                    return Ok(vec![line]);
                }
            }
            "AWAY" => self.features.check_length("AWAYLEN", message.arg(0))?,
            "KICK" => self.features.check_length("KICKLEN", message.arg(2))?,
            "TOPIC" => self.features.check_length("TOPICLEN", message.arg(1))?,
            "LIST" => {
                self.features.check_list(&message.params)?;
                if message.params.is_empty() && !self.features.tokens.contains_key("SAFELIST") {
                    self.info("Large LIST replies may cause disconnection on this server");
                }
            }
            "SILENCE" => {
                let limit = self
                    .features
                    .get("SILENCE", "")
                    .parse::<usize>()
                    .unwrap_or_default();
                ensure!(
                    limit > 0,
                    "Server did not advertise SILENCE support. Use /ignore locally"
                );
                let added = message
                    .params
                    .iter()
                    .filter(|mask| !mask.starts_with('-'))
                    .count();
                ensure!(added <= limit, "SILENCE permits at most {limit} entries");
            }
            "MODE" => {
                self.features.check_modes(&message.params)?;
                self.features.check_mode_args(&message.params)?;
            }
            "PRIVMSG" | "NOTICE" | "TAGMSG" => {
                for name in message.arg(0).split(',') {
                    self.features.check_target(name)?;
                }
            }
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
        let command = message.command.as_str();
        let index = match command {
            "JOIN" | "PART" | "NAMES" | "PRIVMSG" | "NOTICE" | "TAGMSG" | "WHOWAS" | "ACCEPT" => {
                Some(0)
            }
            "LIST"
                if self.features.channel(message.arg(0))
                    && !message.arg(0).contains(['*', '?']) =>
            {
                Some(0)
            }
            "KICK" => Some(1),
            "WHOIS" => Some(usize::from(message.params.len() > 1)),
            "MONITOR" if matches!(message.arg(0), "+" | "-") => Some(1),
            _ => None,
        };
        if let Some(index) = index {
            let limit = self.features.target_limit(command);
            if message.arg(index).split(',').count() > limit {
                if matches!(cmd.as_str(), "JOIN" | "PART") {
                    return split_channels(&message, limit);
                }
                anyhow::bail!("Server allows {limit} targets per {command} command");
            }
        }
        Ok(vec![output])
    }
}

// Modern syntax for client commands plus the additional client commands
// defined in RFC 2812. Preserve extension commands and their arguments.
fn check_parameters(m: &Message<'_>) -> Result<()> {
    let cmd = m.command.as_str();
    let (min, max) = match cmd {
        "NICK" | "PASS" | "PING" | "PONG" | "ERROR" | "WALLOPS" | "TAGMSG" | "AUTHENTICATE" => {
            (1, 1)
        }
        "PRIVMSG" | "NOTICE" | "KILL" | "OPER" | "SQUIT" | "SQUERY" => (2, 2),
        "USER" => (4, 4),
        "SERVICE" => (6, 6),
        "CAP" | "JOIN" | "PART" | "TOPIC" | "WHOIS" => (1, 2),
        "KICK" => (2, 3),
        "CONNECT" | "WHOWAS" | "SUMMON" => (1, 3),
        "MOTD" | "VERSION" | "QUIT" | "TIME" | "HELP" | "AWAY" | "ADMIN" | "INFO" | "USERS" => {
            (0, 1)
        }
        "REHASH" | "RESTART" | "DIE" => (0, 0),
        "INVITE" | "NAMES" | "LIST" | "LUSERS" | "LINKS" | "STATS" | "TRACE" | "SERVLIST" => (0, 2),
        "MODE" | "ISON" => (1, 15),
        "USERHOST" => (1, 5),
        _ => return Ok(()),
    };
    ensure!(
        (min..=max).contains(&m.params.len()),
        "Wrong parameter count for {cmd}"
    );
    ensure!(
        m.params.iter().take(min).all(|p| !p.is_empty()),
        "Empty required parameter for {cmd}"
    );
    match cmd {
        "JOIN" if m.params.len() == 2 => ensure!(
            m.arg(0) != "0" && m.arg(1).split(',').count() <= m.arg(0).split(',').count(),
            "Invalid JOIN keys"
        ),
        "INVITE" => ensure!(
            m.params.len() != 1,
            "INVITE requires a nickname and channel"
        ),
        "AUTHENTICATE" => ensure!(
            m.arg(0).len() <= 400 && m.arg(0).is_ascii() && !m.arg(0).contains(' '),
            "Invalid AUTHENTICATE chunk"
        ),
        _ => {}
    }
    Ok(())
}

// JOIN keys are positional. Keep empty slots when batching and never repeat
// a key across groups. PART has a single reason shared by every channel.
fn split_channels(message: &Message<'_>, limit: usize) -> Result<Vec<String>> {
    ensure!(
        limit > 0 && message.params.len() <= 2,
        "Invalid channel list"
    );
    let channels = message.arg(0).split(',').collect::<Vec<_>>();
    ensure!(
        channels
            .iter()
            .all(|c| !c.is_empty() && !c.starts_with(':') && !c.contains(' ')),
        "Invalid channel name"
    );
    let joining = message.command == "JOIN";
    let keys = message.arg(1).split(',').collect::<Vec<_>>();
    ensure!(
        !joining || (keys.len() <= channels.len() && !channels.contains(&"0")),
        "Invalid JOIN list"
    );
    let mut lines = vec![];
    for (i, group) in channels.chunks(limit).enumerate() {
        let mut line = format!("{} {}", message.command, group.join(","));
        if joining {
            let start = i * limit;
            if start < keys.len() {
                let key = keys[start..keys.len().min(start + group.len())].join(",");
                if !key.is_empty() {
                    line.push(' ');
                    if key.starts_with(':') || key.contains(' ') {
                        line.push(':');
                    }
                    line.push_str(&key);
                }
            }
        } else if let Some(reason) = message.params.get(1) {
            line.push_str(" :");
            line.push_str(reason);
        }
        validate(&line)?;
        lines.push(line);
    }
    Ok(lines)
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
    fn channel_keys_are_never_aliases_or_visible_drafts() {
        let mut c = chat();
        for line in [
            "/join #room key",
            "/mode #room +ok nick key",
            "/raw JOIN #room key",
            "/quote @label=x MODE #room -k key",
        ] {
            assert!(c.sensitive_input(line));
            assert!(!c.recallable(line));
            assert!(c.dispatch(&format!("/alias private {line}")).is_err());
        }
        assert!(c.aliases.is_empty());
        c.receive(&Message::parse(":me JOIN #room").unwrap())
            .unwrap();
        c.receive(&Message::parse(":op MODE #room +ok me secret-key").unwrap())
            .unwrap();
        assert!(!c.current().log.back().unwrap().body.contains("secret-key"));
        assert_eq!(c.current().modes[&'k'], "");
    }

    #[test]
    fn profile_edits_are_local_and_reserved() {
        let mut c = chat();
        for op in ["set", "config", "unset", "cert"] {
            for ready in [true, false] {
                c.login.ready = ready;
                assert_eq!(
                    c.dispatch(&format!("/{op} Nick")).unwrap(),
                    Action::Settings(op.to_ascii_uppercase(), "Nick".into())
                );
                assert!(c.dispatch(&format!("/alias {op} /msg x $*")).is_err());
            }
        }
        assert!(c.dispatch("/set Nick alice\r\nOPER").is_err());
    }

    #[test]
    fn theme_commands_are_local_even_offline() {
        let mut c = Chat::new("me", Login::default());
        for args in [
            "",
            "dusk",
            "reload",
            "path",
            "validate Harbor",
            "export Paper Test",
        ] {
            assert_eq!(
                c.dispatch(&format!("/theme {args}")).unwrap(),
                Action::Theme(args.into())
            );
        }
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
        assert!(c.dispatch("/raw CONNECT").is_err());
        let example = "/raw CONNECT hub 6697";
        assert!(HELP.contains(example));
        assert_eq!(
            c.dispatch(example).unwrap(),
            Action::Send(vec!["CONNECT hub 6697".into()])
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
        let mut exercised = std::collections::BTreeSet::new();
        for raw in [
            "HELP topic",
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
            exercised.insert(split(raw).0.to_owned());
        }
        let mut expected = crate::conformance::inventory("commands");
        assert!(expected.remove("SERVER"));
        assert_eq!(exercised, expected);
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
