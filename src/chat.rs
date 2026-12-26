use crate::{features::Features, login::Login, wire::Message};
use anyhow::Result;
use std::{
    collections::{BTreeMap, VecDeque},
    time::{SystemTime, UNIX_EPOCH},
};

pub struct Entry {
    pub time: String,
    pub sender: String,
    pub body: String,
}

pub struct Buffer {
    pub name: String,
    pub topic: String,
    pub joined: bool,
    pub users: BTreeMap<String, String>,
    pub modes: BTreeMap<char, String>,
    pub log: VecDeque<Entry>,
    pub unread: usize,
    pub scroll: usize,
    pub draft: String,
    names_in_progress: bool,
}

impl Buffer {
    pub fn clear_history(&mut self) {
        self.log.clear();
        self.scroll = 0;
        self.unread = 0;
    }

    fn leave(&mut self) {
        self.joined = false;
        self.users.clear();
        self.modes.clear();
        self.topic.clear();
        self.names_in_progress = false;
    }

    fn new(name: &str) -> Self {
        Self {
            name: name.into(),
            topic: String::new(),
            joined: false,
            users: BTreeMap::new(),
            modes: BTreeMap::new(),
            log: VecDeque::new(),
            unread: 0,
            scroll: 0,
            draft: String::new(),
            names_in_progress: false,
        }
    }

    fn remove(&mut self, f: &Features, nick: &str) -> Option<String> {
        let key = self.users.keys().find(|n| f.same(n, nick))?.clone();
        self.users.remove(&key)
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
        if self.log.len() >= 1000 {
            self.log.pop_front();
        }
        self.log.push_back(Entry {
            time,
            sender: sender.into(),
            body,
        });
        if self.scroll > 0 {
            self.scroll = (self.scroll + 1).min(self.log.len() - 1);
        }
    }

    fn mode(&mut self, f: &Features, flags: &str, args: &[&str]) {
        for (mode, plus, value) in f.changes(flags, args) {
            if let Some(symbol) = f.symbol(mode) {
                if let Some((_, symbols)) = self.users.iter_mut().find(|(n, _)| f.same(n, value)) {
                    symbols.retain(|c| c != symbol);
                    if plus {
                        symbols.push(symbol);
                    }
                }
            } else if !f
                .get("CHANMODES", "beI,k,l,imnpst")
                .split(',')
                .next()
                .unwrap_or_default()
                .contains(mode)
            {
                if plus {
                    self.modes.insert(mode, value.into());
                } else {
                    self.modes.remove(&mode);
                }
            }
        }
    }
}

pub struct Chat {
    pub nick: String,
    pub login: Login,
    pub features: Features,
    pub buffers: Vec<Buffer>,
    pub active: usize,
    pub user_modes: String,
    pub away: bool,
    pub aliases: BTreeMap<String, String>,
    pub ignores: Vec<String>,
}

impl Chat {
    pub fn new(nick: &str, login: Login) -> Self {
        Self {
            nick: nick.into(),
            login,
            features: Features::default(),
            buffers: vec![Buffer::new("")],
            active: 0,
            user_modes: String::new(),
            away: false,
            aliases: BTreeMap::new(),
            ignores: Vec::new(),
        }
    }
    pub fn reset_connection(&mut self) {
        self.login = Login::default();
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

    pub fn open(&mut self, target: &str) -> usize {
        if let Some(i) = self.index(target) {
            return i;
        }
        self.buffers.push(Buffer::new(target));
        self.buffers.len() - 1
    }

    pub fn info(&mut self, text: impl Into<String>) {
        self.current_mut().push("·", text.into(), None);
    }

    pub fn log(&mut self, i: usize, sender: &str, body: String, time: Option<&str>) {
        if i != self.active {
            self.buffers[i].unread += 1;
        }
        self.buffers[i].push(sender, body, time);
    }

    fn presence(&mut self, m: &Message<'_>) {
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
            let modes = b.remove(&self.features, nick);
            let query = !nick.is_empty() && self.features.same(&b.name, nick);
            if modes.is_some() || query {
                b.push("·", text.clone(), None);
            }
            if renamed {
                if query && !collision {
                    b.name = new_name.into();
                }
                if let Some(symbols) = modes {
                    b.users.insert(new_name.into(), symbols);
                }
            }
        }
    }

    fn incoming(&mut self, m: &Message<'_>, time: Option<&str>) {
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
        let i = self.open(name);
        let (sender, text) = if let Some(action) = body.strip_prefix("\x01ACTION ") {
            (
                "*".into(),
                format!("{nick} {}", action.trim_end_matches('\x01')),
            )
        } else if m.command == "NOTICE" {
            (format!("-{nick}-"), body.into())
        } else if m.command == "TAGMSG" {
            (nick.into(), format!("{:?}", m.tags))
        } else {
            (nick.to_owned(), body.into())
        };
        self.log(i, &sender, text, time);
    }

    pub fn receive(&mut self, m: &Message<'_>) -> Result<Vec<String>> {
        let out = self.login.receive(m)?;
        let nick = m.nick();
        let first = m.arg(0);
        let second = m.arg(1);
        let time = m.tags.get("time").map(String::as_str);
        match m.command.as_str() {
            "PRIVMSG" | "NOTICE" | "TAGMSG" | "INVITE" if self.ignored(m) => return Ok(out),
            "PING" | "AUTHENTICATE" => return Ok(out),
            "001" if !first.is_empty() => self.nick = first.into(),
            "005" if m.params.len() > 1 => self.features.update(&m.params[1..]),
            "305" => self.away = false,
            "306" => self.away = true,
            "PRIVMSG" | "NOTICE" | "TAGMSG" => {
                self.incoming(m, time);
                return Ok(out);
            }
            "NICK" | "QUIT" => {
                self.presence(m);
                return Ok(out);
            }
            "JOIN" | "PART" | "KICK" if !first.is_empty() => {
                let joining = m.command == "JOIN";
                let who = if m.command == "KICK" { second } else { nick };
                let own = self.features.same(&self.nick, who);
                for target in first.split(',') {
                    let i = self.open(target);
                    if joining && own {
                        self.select(i);
                    }
                    let b = &mut self.buffers[i];
                    if joining {
                        b.users.entry(who.into()).or_default();
                        if own {
                            b.joined = true;
                        }
                    } else {
                        b.remove(&self.features, who);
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
                let i = self.open(m.arg(offset));
                let b = &mut self.buffers[i];
                if !b.names_in_progress {
                    b.users.clear();
                    b.names_in_progress = true;
                }
                for name in m.arg(offset + 1).split_ascii_whitespace() {
                    let (symbols, user) = self.features.user(name);
                    b.users.insert(user.into(), symbols.into());
                }
                return Ok(out);
            }
            "366"
                if let Some(i) = self.index(second)
                    && self.buffers[i].names_in_progress =>
            {
                self.buffers[i].names_in_progress = false;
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
            "TOPIC" | "332" | "331" => {
                let (target, topic) = if m.command == "TOPIC" {
                    (first, second)
                } else if m.command == "331" {
                    (second, "")
                } else {
                    (second, m.arg(2))
                };
                let i = self.open(target);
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
                    if start == 1 {
                        self.buffers[i].modes.clear();
                    }
                    self.buffers[i].mode(
                        &self.features,
                        flags,
                        m.params.get(start + 2..).unwrap_or_default(),
                    );
                    self.log(i, "mode", format!("{nick} {}", m.params.join(" ")), time);
                    return Ok(out);
                }
            }
            _ => {}
        }
        // Keep every numeric and extension visible, even if the client has no specialised view.
        let i = if m.command.starts_with(['4', '5']) || m.command == "INVITE" {
            self.active
        } else {
            0
        };
        let rendered = m.to_string();
        let body = if m.command == "319" {
            rendered.trim_end_matches(' ').to_owned()
        } else {
            rendered
        };
        let sender = if m.command.starts_with(['4', '5']) {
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
            for line in [
                format!(":s {n:03}"),
                format!(":s {n:03} me a b c d e f g h i j k l m n o :extra"),
            ] {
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
