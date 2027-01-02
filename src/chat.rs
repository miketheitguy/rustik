mod ctcp;
mod recall;
mod status;
use crate::{features::Features, login::Login, wire::Message};
use anyhow::{Result, ensure};
use std::{
    collections::{BTreeMap, VecDeque},
    sync::OnceLock,
    time::{SystemTime, UNIX_EPOCH},
};

pub struct Entry {
    pub time: String,
    pub sender: String,
    pub body: String,
}

// NAMES may be split across many replies. Replay intervening events on
// the snapshot, including changes to users mentioned only in late chunks.
enum Change {
    Join(String),
    Leave(String),
    Rename(String, String),
    Prefix(String, char, bool),
}

struct Names {
    deadline: std::time::Instant,
    rows: BTreeMap<String, String>,
    changes: Vec<Change>,
}

impl Default for Names {
    fn default() -> Self {
        Self {
            deadline: std::time::Instant::now() + std::time::Duration::from_secs(30),
            rows: Default::default(),
            changes: Vec::new(),
        }
    }
}

pub struct Buffer {
    pub(crate) id: std::sync::Arc<()>,
    pub name: String,
    pub topic: String,
    pub creator: Option<String>,
    pub masks: crate::masks::Masks,
    pub rejoin: bool,
    pub joined: bool,
    pub users: BTreeMap<String, String>,
    nick_order: OnceLock<Vec<String>>,
    pub modes: BTreeMap<char, String>,
    pub log: VecDeque<Entry>,
    pub unread: usize,
    /// Whole messages and additional wrapped rows below the viewport.
    pub scroll: usize,
    pub clipped_rows: usize,
    pub nick_scroll: usize,
    pub draft: String,
    recall: recall::Recall,
    join_names: bool,
    pending: Option<Names>,
    log_bytes: usize,
}

impl Buffer {
    // Redrawing chat and editing a draft must not re-sort large channels.
    pub fn nicklist(&self, features: &Features) -> &[String] {
        self.nick_order.get_or_init(|| {
            let mut names: Vec<_> = self.users.keys().cloned().collect();
            names.sort_by_cached_key(|name| features.nick_sort_key(name, &self.users[name]));
            names
        })
    }

    pub(crate) fn expire_names(&mut self, now: std::time::Instant) -> bool {
        if self.pending.as_ref().is_some_and(|n| n.deadline <= now) {
            self.pending = None;
            self.join_names = false;
            self.push(
                "warning",
                "NAMES timed out · use /names to refresh".into(),
                None,
            );
            return true;
        }
        false
    }

    pub fn clear_history(&mut self) {
        self.clear_recall();
        self.log.clear();
        self.log_bytes = 0;
        self.scroll = 0;
        self.clipped_rows = 0;
        self.unread = 0;
    }

    fn leave(&mut self) {
        self.rejoin = false;
        self.joined = false;
        self.users.clear();
        self.nick_order.take();
        self.nick_scroll = 0;
        self.join_names = false;
        self.modes.clear();
        self.topic.clear();
        self.creator = None;
        self.masks = Default::default();
        self.pending = None;
    }

    fn new(name: &str) -> Self {
        Self {
            id: std::sync::Arc::new(()),
            name: name.into(),
            topic: String::new(),
            creator: None,
            masks: Default::default(),
            rejoin: false,
            joined: false,
            users: BTreeMap::new(),
            nick_order: OnceLock::new(),
            modes: BTreeMap::new(),
            log: VecDeque::new(),
            unread: 0,
            scroll: 0,
            clipped_rows: 0,
            nick_scroll: 0,
            draft: String::new(),
            recall: Default::default(),
            join_names: false,
            pending: None,
            log_bytes: 0,
        }
    }

    fn change(&mut self, f: &Features, change: Change) -> Result<bool> {
        let applied = self.apply(f, &change);
        if let Some(pending) = &mut self.pending {
            if pending.changes.len() >= 4096 {
                self.pending = None;
                self.join_names = false;
                self.push(
                    "warning",
                    "NAMES update limit reached · refresh with /names".into(),
                    None,
                );
            } else {
                pending.changes.push(change);
            }
        }
        Ok(applied)
    }

    fn apply(&mut self, f: &Features, change: &Change) -> bool {
        let nick = match change {
            Change::Join(nick) => {
                self.nick_order.take();
                self.users.entry(nick.clone()).or_default();
                return true;
            }
            Change::Leave(n) | Change::Rename(n, _) | Change::Prefix(n, ..) => n,
        };
        let key = if self.users.contains_key(nick) {
            nick.clone()
        } else if let Some(found) = self.users.keys().find(|n| f.same(n, nick)) {
            found.clone()
        } else {
            return false;
        };
        self.nick_order.take();
        if let Change::Prefix(_, symbol, plus) = change {
            if let Some(symbols) = self.users.get_mut(&key) {
                symbols.retain(|c| c != *symbol);
                if *plus {
                    symbols.push(*symbol);
                    f.order_prefixes(symbols);
                }
            }
        } else if let Some(symbols) = self.users.remove(&key)
            && let Change::Rename(_, to) = change
        {
            self.users.insert(to.clone(), symbols);
        }
        true
    }

    pub(super) fn push(&mut self, sender: &str, body: String, time: Option<&str>) {
        if sender.len().saturating_add(body.len()) > 256 * 1024 {
            self.push("warning", "Message too large for scrollback".into(), None);
            return;
        }
        let now = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .unwrap_or_default()
            .as_secs();
        let time = time
            .and_then(|t| t.get(11..16))
            .map(str::to_string)
            .unwrap_or_else(|| format!("{:02}:{:02}", now / 3600 % 24, now / 60 % 60));
        let size = sender.len() + body.len();
        while self.log.len() >= 1000 || self.log_bytes + size > 256 * 1024 {
            let Some(old) = self.log.pop_front() else {
                break;
            };
            self.log_bytes -= old.sender.len() + old.body.len();
        }
        self.log_bytes += size;
        self.log.push_back(Entry {
            time,
            sender: sender.into(),
            body,
        });
        if self.scroll > 0 || self.clipped_rows > 0 {
            self.scroll += 1;
            if self.scroll >= self.log.len() {
                self.scroll = self.log.len() - 1;
                self.clipped_rows = 0;
            }
        }
    }

    fn mode(&mut self, f: &Features, flags: &str, args: &[&str]) -> Result<()> {
        for (mode, plus, value) in f.channel_changes(flags, args, self.name.starts_with('!')) {
            if self.name.starts_with('!') && mode == 'O' {
                self.creator = (plus && !value.is_empty()).then(|| value.into());
            } else if let Some(symbol) = f.symbol(mode) {
                self.change(f, Change::Prefix(value.into(), symbol, plus))?;
            } else if f.list_mode(mode) {
                self.masks.change(mode, value, plus);
            } else {
                if plus {
                    self.modes.insert(
                        mode,
                        if mode == 'k' {
                            String::new()
                        } else {
                            value.into()
                        },
                    );
                } else {
                    self.modes.remove(&mode);
                }
            }
        }
        Ok(())
    }
}

pub(crate) const MAX_BUFFERS: usize = 256;
pub struct Chat {
    pub services: crate::services::Routes,
    pub status: status::ServerStatus,
    pub nick: String,
    pub login: Login,
    pub features: Features,
    pub buffers: Vec<Buffer>,
    pub active: usize,
    pub user_modes: String,
    pub away: bool,
    pub aliases: BTreeMap<String, String>,
    pub ignores: Vec<String>,
    ctcp: ctcp::State,
    pub(crate) replies: crate::replies::Replies,
}

impl Chat {
    pub fn new(nick: &str, login: Login) -> Self {
        Self {
            services: Default::default(),
            status: Default::default(),
            nick: nick.into(),
            login,
            features: Features::default(),
            buffers: vec![Buffer::new("")],
            active: 0,
            user_modes: String::new(),
            away: false,
            aliases: BTreeMap::new(),
            ignores: Vec::new(),
            ctcp: Default::default(),
            replies: Default::default(),
        }
    }
    pub fn rejoin_targets(&self) -> Vec<String> {
        self.buffers
            .iter()
            .filter(|b| {
                b.rejoin
                    && !b.name.contains([' ', ',', '\x07'])
                    && crate::wire::validate(&format!("JOIN {}", b.name)).is_ok()
            })
            .map(|b| b.name.clone())
            .collect()
    }

    pub fn reset_connection(&mut self) {
        self.status.disconnected();
        self.ctcp = Default::default();
        self.login = Login::default();
        self.replies = Default::default();
        self.features = Features::default();
        self.user_modes.clear();
        self.away = false;
        for b in &mut self.buffers {
            let rejoin = b.rejoin;
            b.leave();
            b.rejoin = rejoin;
        }
    }

    fn ignored(&self, m: &Message<'_>) -> bool {
        !m.source.is_empty()
            && !self.features.same(m.nick(), &self.nick)
            && self.ignores.iter().any(|mask| {
                let sender = if mask.contains(['!', '@']) {
                    m.source
                } else {
                    m.nick()
                };
                self.features.matches(mask, sender)
            })
    }
    pub fn current(&self) -> &Buffer {
        &self.buffers[self.active]
    }
    pub fn current_mut(&mut self) -> &mut Buffer {
        &mut self.buffers[self.active]
    }

    pub fn select(&mut self, i: usize) {
        self.active = i;
        self.current_mut().unread = 0;
    }

    pub fn index(&self, target: &str) -> Option<usize> {
        self.buffers
            .iter()
            .position(|b| self.features.same(&b.name, target))
    }

    pub fn open(&mut self, target: &str) -> Result<usize> {
        // Direct replies, local echoes and /query all use the status window.
        if crate::services::is_saslserv(target) {
            return Ok(0);
        }
        if let Some(i) = self.index(target) {
            return Ok(i);
        }
        ensure!(
            self.buffers.len() < MAX_BUFFERS,
            "Buffer limit reached. Close unused buffers with /close"
        );
        self.buffers.push(Buffer::new(target));
        Ok(self.buffers.len() - 1)
    }

    pub fn info(&mut self, text: impl Into<String>) {
        self.current_mut().push("·", text.into(), None);
    }

    pub fn log(&mut self, i: usize, sender: &str, body: String, time: Option<&str>) {
        if i != self.active {
            self.buffers[i].unread = self.buffers[i].unread.saturating_add(1);
        }
        self.buffers[i].push(sender, body, time);
    }

    fn presence(&mut self, m: &Message<'_>) -> Result<()> {
        let nick = m.nick();
        let new_name = m.arg(0);
        let renamed = m.command == "NICK" && !new_name.is_empty();
        if renamed && self.features.same(nick, &self.nick) {
            self.nick = new_name.into();
        }
        let text = if renamed {
            format!("{nick} is now {new_name}")
        } else {
            format!("{nick} quit  {new_name}")
        };
        let collision = self.index(new_name).is_some();
        for b in &mut self.buffers {
            if b.creator
                .as_ref()
                .is_some_and(|n| self.features.same(n, nick))
            {
                b.creator = renamed.then(|| new_name.into());
            }
            let member = b.change(
                &self.features,
                if renamed {
                    Change::Rename(nick.into(), new_name.into())
                } else {
                    Change::Leave(nick.into())
                },
            )?;
            let query = !nick.is_empty() && self.features.same(&b.name, nick);
            if member || query {
                b.push("·", text.clone(), None);
            }
            if renamed && query && (!collision || self.features.same(nick, new_name)) {
                b.name = new_name.into();
            }
        }
        Ok(())
    }

    fn incoming(&mut self, m: &Message<'_>, time: Option<&str>) -> Result<Option<String>> {
        let target = self.features.target(m.arg(0));
        let nick = m.nick();
        let body = if self.services.matches(&self.features, target)
            && crate::services::sensitive(m.arg(1))
        {
            crate::services::REDACTED
        } else {
            m.arg(1)
        };
        let action = match ctcp::parse(body) {
            Some(frame)
                if m.command == "PRIVMSG" && frame.command.eq_ignore_ascii_case("ACTION") =>
            {
                Some(frame.params)
            }
            Some(frame) => return Ok(self.receive_ctcp(m, frame, time)),
            None => None,
        };
        let name = if self.features.same(target, &self.nick) {
            if m.source.contains('!') || (m.command == "PRIVMSG" && !nick.contains('.')) {
                nick
            } else {
                ""
            }
        } else if self.features.channel(target) || self.features.same(nick, &self.nick) {
            target
        } else {
            ""
        };
        let Ok(i) = self.open(name) else {
            self.log(
                0,
                "warning",
                "Buffer limit reached · message omitted · use /close".into(),
                None,
            );
            return Ok(None);
        };
        let (sender, text) = if let Some(action) = action {
            (
                "*".into(),
                if action.is_empty() {
                    nick.to_owned()
                } else {
                    format!("{nick} {action}")
                },
            )
        } else if m.command == "NOTICE" {
            (format!("-{nick}-"), body.into())
        } else {
            (nick.to_owned(), body.into())
        };
        // Service text is informational. Only IRC numerics establish SASL state.
        if i == 0 && nick.eq_ignore_ascii_case("SaslServ") && !self.features.same(nick, &self.nick)
        {
            self.status.record_saslserv(&text);
        }
        self.log(i, &sender, text, time);
        Ok(None)
    }

    pub fn receive(&mut self, m: &Message<'_>) -> Result<Vec<String>> {
        if matches!(
            m.command.as_str(),
            "JOIN" | "PART" | "KICK" | "QUIT" | "NICK" | "MODE" | "324"
        ) {
            let queued: usize = self
                .buffers
                .iter()
                .filter_map(|b| b.pending.as_ref())
                .map(|p| p.changes.len())
                .sum();
            if queued >= 16384 {
                for b in &mut self.buffers {
                    if b.pending.take().is_some() {
                        b.join_names = false;
                    }
                }
                self.log(
                    0,
                    "warning",
                    "NAMES limit reached · refresh with /names".into(),
                    None,
                );
            }
        }
        if matches!(m.command.as_str(), "353" | "JOIN") {
            let users: usize = self
                .buffers
                .iter()
                .map(|b| {
                    b.users
                        .len()
                        .max(b.pending.as_ref().map_or(0, |p| p.rows.len()))
                })
                .sum();
            ensure!(users < 131072, "Connection roster limit reached");
        }
        let mut out = self.login.receive(m).inspect_err(|_| {
            self.status.sasl_failed |= self.login.sasl_pending();
        })?;
        self.status.observe(m);
        if let Some(reason) = self.login.external_failure.take() {
            self.status.sasl_failed = true;
            let mut notice = "SASL EXTERNAL failed · continuing registration · ".to_owned();
            let numeric = matches!(m.command.as_str(), "902" | "904" | "905" | "906" | "907");
            if numeric {
                notice.push_str(&crate::replies::display(m));
            } else {
                notice.push_str(&reason);
            }
            self.log(self.active, "warning", notice, None);
            if numeric {
                return Ok(out);
            }
        }
        let nick = m.nick();
        let first = m.arg(0);
        let second = m.arg(1);
        // Retry only the pending registration nickname, once per connection.
        // A later /nick failure must never trigger an automatic change.
        if !self.login.ready
            && matches!(m.command.as_str(), "432" | "433" | "436" | "437")
            && self.features.same(second, &self.nick)
            && let Some(alt) = self.login.alt_nick.take()
            && !self.features.same(&alt, &self.nick)
            && self.features.check_nick(&alt).is_ok()
        {
            out.push(format!("NICK {alt}"));
            self.nick = alt;
        }
        let time = m.tags.get("time").map(String::as_str);
        // A manual /names can already be queued when the JOIN snapshot
        // finishes. Its request must survive the automatic end marker.
        let join_end = m.command == "366"
            && self
                .index(second)
                .is_some_and(|i| std::mem::take(&mut self.buffers[i].join_names));
        let destination = if join_end {
            None
        } else {
            self.reply_destination(m)
        };
        match m.command.as_str() {
            "PRIVMSG" | "NOTICE" | "INVITE" if self.ignored(m) => return Ok(out),
            "PING" | "AUTHENTICATE" | "PASS" | "OPER" | "TAGMSG" => return Ok(out),
            "PONG" if destination.is_none() => return Ok(out),
            "ACCOUNT" | "AWAY" | "CHGHOST" | "SETNAME" if !nick.is_empty() => {
                if self.features.same(nick, &self.nick) {
                    match m.command.as_str() {
                        "ACCOUNT" => self.login.set_account(first),
                        "AWAY" => self.away = !first.is_empty(),
                        _ => {}
                    }
                }
                if self.ignored(m) {
                    return Ok(out);
                }
                let body = match m.command.as_str() {
                    "ACCOUNT" if first == "*" => format!("{nick} logged out"),
                    "ACCOUNT" => format!("{nick} logged in as {first}"),
                    "AWAY" if first.is_empty() => format!("{nick} is back"),
                    "AWAY" => format!("{nick} is away  {first}"),
                    "CHGHOST" => format!("{nick} is now {first}@{second}"),
                    _ => format!("{nick} changed real name to {first}"),
                };
                let mut shown = false;
                for b in &mut self.buffers {
                    if self.features.same(&b.name, nick)
                        || b.users.contains_key(nick)
                        || b.users.keys().any(|n| self.features.same(n, nick))
                    {
                        b.push("·", body.clone(), time);
                        shown = true;
                    }
                }
                if !shown {
                    self.log(0, "server", body, time);
                }
                return Ok(out);
            }
            "001" if !first.is_empty() => self.nick = first.into(),
            "005" if m.params.len() >= 3 => {
                self.features.update(&m.params[1..m.params.len() - 1]);
                for b in &mut self.buffers {
                    b.nick_order.take();
                }
            }
            "305" => self.away = false,
            "381" if !self.user_modes.contains('o') => self.user_modes.push('o'),
            "442" if let Some(i) = self.index(second).filter(|&i| i != 0) => {
                self.buffers[i].leave()
            }
            "306" => self.away = true,
            "PRIVMSG" | "NOTICE" => {
                out.extend(self.incoming(m, time)?);
                return Ok(out);
            }
            "NICK" | "QUIT" => {
                self.presence(m)?;
                return Ok(out);
            }
            "JOIN" | "PART" | "KICK" if !first.is_empty() => {
                let joining = m.command == "JOIN";
                let who = if m.command == "KICK" { second } else { nick };
                let own = self.features.same(&self.nick, who);
                for target in first.split(',') {
                    let Ok(i) = self.open(target) else {
                        self.log(
                            0,
                            "warning",
                            format!("Buffer limit reached · cannot track {target} · use /close"),
                            None,
                        );
                        continue;
                    };
                    if joining && own {
                        self.select(i);
                    }
                    let b = &mut self.buffers[i];
                    if joining {
                        b.change(&self.features, Change::Join(who.into()))?;
                        if own {
                            b.rejoin |=
                                self.features.channel(target) || target.starts_with(['!', '+']);
                            b.joined = true;
                            b.join_names = true;
                            if target.starts_with('!')
                                && !target.contains(' ')
                                && target.len() <= 503
                            {
                                out.push(format!("MODE {target} O"));
                            }
                            // RFC 2811 anonymous channels can hide their
                            // members. Query flags to warn on entry.
                            if target.starts_with(['&', '!'])
                                && self.features.symbol('a').is_none()
                                && !target.contains(' ')
                                && target.len() <= 505
                            {
                                out.push(format!("MODE {target}"));
                            }
                        }
                    } else {
                        if b.creator
                            .as_ref()
                            .is_some_and(|n| self.features.same(n, who))
                        {
                            b.creator = None;
                        }
                        b.change(&self.features, Change::Leave(who.into()))?;
                        if own {
                            b.leave();
                        }
                    }
                    let body = if joining {
                        format!("{nick} has joined {target}")
                    } else {
                        format!("{nick} {} {}", m.command, m.params.join(" "))
                    };
                    self.log(i, "·", body, time);
                }
                return Ok(out);
            }
            "353" if m.params.len() >= 3 => {
                let offset = if matches!(second, "=" | "*" | "@") {
                    2
                } else {
                    1
                };
                // A network-wide NAMES must not create one tab per channel.
                let Some(i) = self
                    .index(m.arg(offset))
                    .filter(|&i| i != 0 && self.buffers[i].joined)
                else {
                    self.log(destination.unwrap_or(0), "names", m.to_string(), time);
                    return Ok(out);
                };
                let b = &mut self.buffers[i];
                b.nick_order.take();
                let pending = b.pending.get_or_insert_with(Names::default);
                for name in m.arg(offset + 1).split_ascii_whitespace() {
                    let (symbols, user) = self.features.user(name);
                    if user.is_empty() {
                        continue;
                    }
                    pending.rows.insert(user.into(), symbols.into());
                    // Show new names immediately but build the authoritative
                    // snapshot independently of live joins and renames.
                    b.users.entry(user.into()).or_insert_with(|| symbols.into());
                }
                return Ok(out);
            }
            "366"
                if let Some(i) = self.index(second)
                    && let Some(snapshot) = self.buffers[i].pending.take() =>
            {
                self.buffers[i].nick_order.take();
                self.buffers[i].users = snapshot.rows;
                for change in snapshot.changes {
                    self.buffers[i].apply(&self.features, &change);
                }
                let Some(requester) = destination else {
                    return Ok(out);
                };
                let names = self.buffers[i]
                    .users
                    .iter()
                    .map(|(n, p)| format!("{p}{n}"))
                    .collect::<Vec<_>>();
                for chunk in names.chunks(24) {
                    self.log(requester, "names", chunk.join(" "), time);
                }
                return Ok(out);
            }
            "366" if join_end => return Ok(out),
            "325" | "329" | "333" | "346" | "347" | "348" | "349" | "367" | "368"
                if self.features.channel(second)
                    || self.index(second).is_some_and(|i| i != 0)
                    || destination.is_some() =>
            {
                if let Some(i) = self.index(second).filter(|&i| i != 0) {
                    let b = &mut self.buffers[i];
                    if m.command == "325" && second.starts_with('!') && !m.arg(2).is_empty() {
                        b.creator = Some(m.arg(2).into());
                    }
                    b.masks.receive(&self.features, m);
                }
                if let Some(requester) = destination {
                    let label = match m.command.as_str() {
                        "325" => "Creator",
                        "346" => "Invite exception",
                        "347" => "End of invite exceptions",
                        "348" => "Ban exception",
                        "349" => "End of ban exceptions",
                        "367" => "Ban",
                        "368" => "End of bans",
                        _ => return Ok(out),
                    };
                    let value = if matches!(m.command.as_str(), "325" | "346" | "348" | "367") {
                        m.arg(2)
                    } else {
                        ""
                    };
                    self.log(
                        requester,
                        "·",
                        format!("{second}  {label} {value}").trim_end().into(),
                        time,
                    );
                }
                return Ok(out);
            }
            "TOPIC" | "332" | "331"
                if m.command == "TOPIC"
                    || self.features.channel(second)
                    || self.index(second).is_some_and(|i| i != 0)
                    || destination.is_some() =>
            {
                let (target, topic) = if m.command == "TOPIC" {
                    (first, second)
                } else if m.command == "331" {
                    (second, "")
                } else {
                    (second, m.arg(2))
                };
                let channel = self
                    .index(target)
                    .filter(|&i| i != 0 && self.buffers[i].joined);
                if let Some(i) = channel {
                    self.buffers[i].topic = topic.into();
                }
                if let Some(requester) = destination
                    && Some(requester) != channel
                {
                    let text = if topic.is_empty() {
                        "No topic set"
                    } else {
                        topic
                    };
                    self.log(requester, "·", format!("{target}  {text}"), time);
                }
                return Ok(out);
            }
            "MODE" | "324" | "221" => {
                let start = usize::from(m.command == "324");
                let target = m.arg(start);
                let flags = m.arg(start + 1);
                if self.features.same(target, &self.nick) {
                    if m.command == "221" {
                        self.user_modes.clear();
                    }
                    let mut plus = true;
                    for c in flags.chars() {
                        if matches!(c, '+' | '-') {
                            plus = c == '+';
                            continue;
                        }
                        self.user_modes.retain(|x| x != c);
                        if plus {
                            self.user_modes.push(c);
                        }
                    }
                } else if let Some(i) = self.index(target).filter(|&i| i != 0) {
                    let anonymous = self.buffers[i].modes.contains_key(&'a');
                    if start == 1 {
                        self.buffers[i].modes.clear();
                    }
                    self.buffers[i].mode(
                        &self.features,
                        flags,
                        m.params.get(start + 2..).unwrap_or_default(),
                    )?;
                    if start == 0 {
                        let detail = if flags.contains('k') {
                            format!("{nick} {target} {flags} [parameters hidden]")
                        } else {
                            format!("{nick} {}", m.params.join(" "))
                        };
                        self.log(i, "mode", detail, time);
                    } else if let Some(requester) = destination {
                        self.log(requester, "·", format!("{target}  Modes {flags}"), time);
                    }
                    if !anonymous
                        && target.starts_with(['&', '!'])
                        && self.buffers[i].joined
                        && self.buffers[i].modes.contains_key(&'a')
                        && self.features.symbol('a').is_none()
                    {
                        self.log(i,"warning","Weak anonymity (+a). Servers can identify you. Do not share sensitive information.".into(),time);
                    }
                    return Ok(out);
                }
            }
            _ => {}
        }
        // Keep every numeric and extension visible, even if the client has no specialised view.
        let i = destination.unwrap_or(
            if m.command.starts_with(['4', '5']) || m.command == "INVITE" {
                self.active
            } else {
                0
            },
        );
        let body = crate::replies::display(m);
        let sender = if m.command.starts_with(['4', '5'])
            || matches!(
                m.command.as_str(),
                "691" | "696" | "723" | "902" | "904" | "905" | "906" | "907"
            ) {
            "error"
        } else {
            "server"
        };
        self.log(i, sender, body, time);
        Ok(out)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    fn feed(chat: &mut Chat, s: &str) {
        chat.receive(&Message::parse(s).unwrap()).unwrap();
    }

    #[test]
    fn join_messages_show_only_the_nickname_and_each_channel() {
        let mut c = Chat::new("Me", Login::default());
        feed(&mut c, ":Me!user@host JOIN :#Café");
        assert_eq!(c.current().log.back().unwrap().body, "Me has joined #Café");
        feed(&mut c, ":Me JOIN #dev");
        feed(&mut c, ":Éva!user@host JOIN #Café,#dev account :Real Name");
        for channel in ["#Café", "#dev"] {
            let b = &c.buffers[c.index(channel).unwrap()];
            assert_eq!(b.log.len(), 2);
            assert_eq!(
                b.log.back().unwrap().body,
                format!("Éva has joined {channel}")
            );
            assert!(b.users.contains_key("Éva"));
        }
    }

    #[test]
    fn channel_metadata_updates_state_without_chat_or_unread_entries() {
        let mut c = Chat::new("me", Login::default());
        feed(&mut c, ":me JOIN #room");
        c.current_mut().clear_history();
        c.select(0);
        for line in [
            ":s 332 me #room :First topic",
            ":s 333 me #room Ada 1700000000",
            ":s 329 me #room 1700000000",
            ":s 367 me #room *!*@blocked op 1700000000",
            ":s 368 me #room :end bans",
            ":Ada TOPIC #room :New topic",
        ] {
            feed(&mut c, line);
        }
        assert_eq!(c.buffers[1].topic, "New topic");
        assert_eq!(c.buffers[1].masks.lines(), ["+b *!*@blocked"]);
        feed(&mut c, ":s 331 me #room :no topic");
        assert!(c.buffers[1].topic.is_empty());
        assert!(c.buffers.iter().all(|b| b.log.is_empty() && b.unread == 0));
        c.track_query(
            &Message::parse("MODE #room +b").unwrap(),
            std::time::Instant::now(),
        );
        feed(&mut c, ":s 367 me #room *!*@blocked op 1700000000");
        assert!(c.current().log.back().unwrap().body.contains("*!*@blocked"));
        assert!(c.buffers[1].log.is_empty());
    }
    #[test]
    fn keepalives_are_quiet_and_manual_pings_return_to_the_requester() {
        let mut c = Chat::new("me", Login::default());
        feed(&mut c, ":me JOIN #room");
        assert_eq!(
            c.receive(&Message::parse("PING :token").unwrap()).unwrap(),
            ["PONG :token"]
        );
        c.track_query(
            &Message::parse("PING :my token").unwrap(),
            std::time::Instant::now(),
        );
        feed(&mut c, ":s PONG s :rustik-60");
        assert!(c.buffers[0].log.is_empty());
        assert_eq!(c.buffers[0].unread, 0);
        assert_eq!(c.current().log.len(), 1);
        feed(&mut c, ":s PONG s :my token");
        assert!(c.current().log.back().unwrap().body.contains("my token"));
        feed(&mut c, ":s PONG s :my token");
        assert_eq!(c.current().log.len(), 2);
        assert!(c.buffers[0].log.is_empty());
    }

    #[test]
    fn join_names_are_quiet_but_explicit_names_still_print() {
        let mut c = Chat::new("me", Login::default());
        feed(&mut c, ":me JOIN #room");
        feed(&mut c, ":s 353 me = #room :me @Ada");
        c.select(0);
        c.track_query(
            &Message::parse("NAMES #room").unwrap(),
            std::time::Instant::now(),
        );
        feed(&mut c, ":s 353 me = #room :+Bob");
        feed(&mut c, ":s 366 me #room :end");
        assert_eq!(c.buffers[1].users.len(), 3);
        assert_eq!(c.buffers[1].log.len(), 1);
        assert_eq!(c.buffers[1].unread, 0);
        assert!(c.current().log.is_empty());
        feed(&mut c, ":s 353 me = #room :me @Ada +Bob");
        feed(&mut c, ":s 366 me #room :end");
        assert_eq!(c.current().log.back().unwrap().sender, "names");
        assert!(c.current().log.back().unwrap().body.contains("@Ada"));
        feed(&mut c, ":me PART #room");
        feed(&mut c, ":me JOIN #room");
        feed(&mut c, ":s 366 me #room :end");
        assert!(c.buffers[1].log.iter().all(|e| e.sender != "names"));
        assert_eq!(c.buffers[0].log.len(), 1);
    }
    #[test]
    fn alternate_nick_is_only_used_for_the_pending_registration() -> Result<()> {
        let config = crate::config::test_profile(
            r#"{"Server":"localhost","Nick":"Tester","AltNick":"Reserve"}"#,
        );
        let receive = |chat: &mut Chat, line: &str| chat.receive(&Message::parse(line).unwrap());
        for code in ["432", "433", "436", "437"] {
            let (login, lines) = config.registration()?;
            assert_eq!(lines[1], "NICK Tester");
            let mut chat = Chat::new(&config.nick, login);
            assert!(receive(&mut chat, ":s 433 * Other :taken")?.is_empty());
            assert!(receive(&mut chat, ":s 437 * #chat :unavailable")?.is_empty());
            assert_eq!(
                receive(&mut chat, &format!(":s {code} * TESTER :unavailable"))?,
                ["NICK Reserve"]
            );
            assert_eq!(chat.nick, "Reserve");
            assert!(receive(&mut chat, ":s 433 * Reserve :taken")?.is_empty());
            assert!(!chat.login.ready);
        }
        let mut chat = Chat::new(&config.nick, config.registration()?.0);
        receive(&mut chat, ":s 001 Tester :hello")?;
        assert!(receive(&mut chat, ":s 433 Tester Tester :taken")?.is_empty());
        assert_eq!(chat.nick, "Tester");
        Ok(())
    }

    #[test]
    fn all_numerics_tolerate_missing_and_extra_fields() {
        for n in 0..1000 {
            for count in 0..=18 {
                let line = format!(":s {n:03}{}", " p".repeat(count));
                let mut c = Chat::new("me", Login::default());
                feed(&mut c, &line);
                assert!(
                    c.buffers
                        .iter()
                        .any(|b| !b.log.is_empty() || !b.users.is_empty()),
                    "{line}"
                );
            }
        }
    }

    #[test]
    fn legacy_channels_and_interleaved_replies() {
        let mut c = Chat::new("me", Login::default());
        for name in ["#a", "&b", "+c", "!ABCDEsafe"] {
            feed(&mut c, &format!(":me JOIN :{name}"));
            feed(&mut c, &format!(":s 353 me {name} :me @alice"));
            feed(&mut c, &format!(":s 366 me {name} :done"));
            assert_eq!(c.current().users["alice"], "@");
            assert!(c.input("hello").is_err());
        }
        feed(&mut c, ":s 001 me :welcome");
        feed(&mut c, ":s 319 me alice :#a +&b ");
        feed(&mut c, ":alice PRIVMSG #a :hi");
        feed(&mut c, ":s 319 me alice :!ABCDEsafe ");
        assert!(c.buffers[0].log.back().unwrap().body.ends_with("safe"));
        assert_eq!(c.buffers[1].log.back().unwrap().body, "hi");
        assert_eq!(c.input("hello").unwrap(), ["PRIVMSG !ABCDEsafe :hello"]);
    }
    #[test]
    fn roster_modes_and_renames() {
        let mut c = Chat::new("nick", Login::default());
        feed(&mut c, ":s 001 Nick :welcome");
        feed(
            &mut c,
            ":s 005 Nick PREFIX=(qaohv)~&@%+ STATUSMSG=@ :supported",
        );
        feed(&mut c, ":Nick!a@b JOIN #Test");
        feed(&mut c, ":s 353 Nick = #test :Nick @+Alice!a@b %Bob");
        feed(&mut c, ":s 366 Nick #test :end");
        feed(&mut c, ":op MODE #test +k-o+v key alice Bob");
        feed(&mut c, ":Alice NICK :Al");
        feed(&mut c, ":Bob QUIT :gone");
        feed(&mut c, ":s 332 Nick #test :Test topic");
        feed(
            &mut c,
            "@time=2025-06-02T01:02:03.000Z :Al PRIVMSG @#test :hi",
        );
        let room = c.current();
        assert_eq!(room.users["Al"], "+");
        assert_eq!(room.users.len(), 2);
        assert_eq!(room.topic, "Test topic");
        assert_eq!(room.log.back().unwrap().time, "01:02");
        assert_eq!(room.log.back().unwrap().body, "hi");
        feed(&mut c, ":op KICK #test nIck :bye");
        assert!(!c.current().joined);
    }
    #[test]
    fn saslserv_direct_messages_and_echoes_use_status_without_changing_focus() {
        let mut c = Chat::new("me", Login::default());
        feed(&mut c, ":s 001 me :welcome");
        feed(&mut c, ":me JOIN #room");
        feed(
            &mut c,
            "@time=2025-06-02T01:02:03Z :SaslServ!svc@host NOTICE me :Logged in",
        );
        let notice = c.buffers[0].log.back().unwrap();
        assert_eq!(notice.sender, "-SaslServ-");
        assert_eq!(notice.body, "Logged in");
        assert_eq!(notice.time, "01:02");
        feed(&mut c, ":sAsLsErV!svc@host PRIVMSG me :Welcome");
        assert_eq!(c.buffers[0].log.back().unwrap().body, "Welcome");
        let lines = c.input("/msg SaslServ HELP").unwrap();
        c.admitted("/msg SaslServ HELP", &crate::encode(lines).unwrap());
        assert_eq!(c.buffers[0].log.back().unwrap().body, "HELP");
        feed(
            &mut c,
            ":me!u@h PRIVMSG SaslServ@services.example :IDENTIFY secret",
        );
        assert_eq!(
            c.buffers[0].log.back().unwrap().body,
            crate::services::REDACTED
        );
        assert_eq!(c.buffers.len(), 2);
        assert_eq!(c.current().name, "#room");
        feed(
            &mut c,
            ":SaslServ!svc@host NOTICE #room :Channel announcement",
        );
        assert_eq!(c.current().log.back().unwrap().body, "Channel announcement");
        assert_eq!(c.status.saslserv, ["Logged in", "Welcome"]);
        feed(&mut c, ":SaslServ2!u@h PRIVMSG me :hi");
        assert_eq!(c.buffers[2].name, "SaslServ2");
    }

    #[test]
    fn private_messages_do_not_steal_focus_or_answer_notices() {
        let mut c = Chat::new("me", Login::default());
        feed(&mut c, ":Sam!a@h PRIVMSG me :hello");
        assert_eq!(c.active, 0);
        assert_eq!(c.buffers[1].unread, 1);
        feed(&mut c, ":Sam NICK :Sue");
        assert_eq!(c.buffers[1].name, "Sue");
        let notice = Message::parse(":Sue NOTICE me :\x01PING 42\x01").unwrap();
        assert!(c.receive(&notice).unwrap().is_empty());
        feed(&mut c, ":s 999 me :future numeric");
        assert!(
            c.current()
                .log
                .back()
                .unwrap()
                .body
                .contains("future numeric")
        );
    }
}
