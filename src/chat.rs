mod status;
use crate::{features::Features, login::Login, wire::Message};
use anyhow::{Result, ensure};
use std::{
    collections::{BTreeMap, VecDeque},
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

#[derive(Default)]
struct Names {
    rows: BTreeMap<String, String>,
    changes: Vec<Change>,
}

pub struct Buffer {
    pub name: String,
    pub topic: String,
    pub creator: Option<String>,
    pub masks: crate::masks::Masks,
    pub joined: bool,
    pub users: BTreeMap<String, String>,
    pub modes: BTreeMap<char, String>,
    pub log: VecDeque<Entry>,
    pub unread: usize,
    pub scroll: usize,
    pub draft: String,
    pending: Option<Names>,
    log_bytes: usize,
}

impl Buffer {
    pub fn clear_history(&mut self) {
        self.log.clear();
        self.log_bytes = 0;
        self.scroll = 0;
        self.unread = 0;
    }

    fn leave(&mut self) {
        self.joined = false;
        self.users.clear();
        self.modes.clear();
        self.topic.clear();
        self.creator = None;
        self.masks = Default::default();
        self.pending = None;
    }

    fn new(name: &str) -> Self {
        Self {
            name: name.into(),
            topic: String::new(),
            creator: None,
            masks: Default::default(),
            joined: false,
            users: BTreeMap::new(),
            modes: BTreeMap::new(),
            log: VecDeque::new(),
            unread: 0,
            scroll: 0,
            draft: String::new(),
            pending: None,
            log_bytes: 0,
        }
    }

    fn change(&mut self, f: &Features, change: Change) -> Result<bool> {
        let applied = self.apply(f, &change);
        if let Some(pending) = &mut self.pending {
            ensure!(
                pending.changes.len() < 4096,
                "Too many changes during NAMES"
            );
            pending.changes.push(change);
        }
        Ok(applied)
    }

    fn apply(&mut self, f: &Features, change: &Change) -> bool {
        let nick = match change {
            Change::Join(nick) => {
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
        if self.scroll > 0 {
            self.scroll = self.scroll.saturating_add(1).min(self.log.len() - 1);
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
                    self.modes.insert(mode, value.into());
                } else {
                    self.modes.remove(&mode);
                }
            }
        }
        Ok(())
    }
}

pub struct Chat {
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
    pub(crate) replies: crate::replies::Replies,
}

impl Chat {
    pub fn new(nick: &str, login: Login) -> Self {
        Self {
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
            replies: Default::default(),
        }
    }
    pub fn reset_connection(&mut self) {
        self.status.disconnected();
        self.login = Login::default();
        self.replies = Default::default();
        self.features = Features::default();
        self.user_modes.clear();
        self.away = false;
        for b in &mut self.buffers {
            b.leave();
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
        if let Some(i) = self.index(target) {
            return Ok(i);
        }
        ensure!(
            self.buffers.len() < 256,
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

    fn incoming(&mut self, m: &Message<'_>, time: Option<&str>) -> Result<()> {
        let target = self.features.target(m.arg(0));
        let nick = m.nick();
        let body = m.arg(1);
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
        let i = self.open(name)?;
        let (sender, text) = if let Some(action) = body.strip_prefix("\x01ACTION ") {
            (
                "*".into(),
                format!("{nick} {}", action.trim_end_matches('\x01')),
            )
        } else if m.command == "NOTICE" {
            (format!("-{nick}-"), body.into())
        } else {
            (nick.to_owned(), body.into())
        };
        self.log(i, &sender, text, time);
        Ok(())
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
            ensure!(queued < 16384, "Connection NAMES update limit reached");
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
            self.status.sasl_failed = self.login.sasl_pending();
        })?;
        self.status.observe(m);
        let destination = self.reply_destination(m);
        let nick = m.nick();
        let first = m.arg(0);
        let second = m.arg(1);
        let time = m.tags.get("time").map(String::as_str);
        match m.command.as_str() {
            "PRIVMSG" | "NOTICE" | "INVITE" if self.ignored(m) => return Ok(out),
            "PING" | "AUTHENTICATE" | "PASS" | "OPER" | "TAGMSG" => return Ok(out),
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
            "005" if m.params.len() >= 3 => self.features.update(&m.params[1..m.params.len() - 1]),
            "305" => self.away = false,
            "381" if !self.user_modes.contains('o') => self.user_modes.push('o'),
            "442" if let Some(i) = self.index(second).filter(|&i| i != 0) => {
                self.buffers[i].leave()
            }
            "306" => self.away = true,
            "PRIVMSG" | "NOTICE" => {
                self.incoming(m, time)?;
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
                    let i = self.open(target)?;
                    if joining && own {
                        self.select(i);
                    }
                    let b = &mut self.buffers[i];
                    if joining {
                        b.change(&self.features, Change::Join(who.into()))?;
                        if own {
                            b.joined = true;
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
                    self.log(
                        i,
                        "·",
                        format!("{nick} {} {}", m.command, m.params.join(" ")),
                        time,
                    );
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
                self.buffers[i].users = snapshot.rows;
                for change in snapshot.changes {
                    self.buffers[i].apply(&self.features, &change);
                }
                let names = self.buffers[i]
                    .users
                    .iter()
                    .map(|(n, p)| format!("{p}{n}"))
                    .collect::<Vec<_>>();
                for chunk in names.chunks(24) {
                    self.log(i, "names", chunk.join(" "), time);
                }
                return Ok(out);
            }
            "325" | "329" | "333" | "346" | "347" | "348" | "349" | "367" | "368"
                if let Some(i) = self.index(second).filter(|&i| i != 0) =>
            {
                let b = &mut self.buffers[i];
                if m.command == "325" && second.starts_with('!') && !m.arg(2).is_empty() {
                    b.creator = Some(m.arg(2).into());
                }
                b.masks.receive(&self.features, m);
                self.log(i, "channel", m.to_string(), time);
                return Ok(out);
            }
            "TOPIC" | "332" | "331" => {
                let (target, topic) = if m.command == "TOPIC" {
                    (first, second)
                } else if m.command == "331" {
                    (second, "")
                } else {
                    (second, m.arg(2))
                };
                let Some(i) = self.index(target).filter(|&i| i != 0) else {
                    self.log(destination.unwrap_or(0), "topic", m.to_string(), time);
                    return Ok(out);
                };
                self.buffers[i].topic = topic.into();
                self.log(i, "topic", topic.into(), time);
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
                } else if let Some(i) = self.index(target) {
                    let anonymous = self.buffers[i].modes.contains_key(&'a');
                    if start == 1 {
                        self.buffers[i].modes.clear();
                    }
                    self.buffers[i].mode(
                        &self.features,
                        flags,
                        m.params.get(start + 2..).unwrap_or_default(),
                    )?;
                    self.log(i, "mode", format!("{nick} {}", m.params.join(" ")), time);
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
