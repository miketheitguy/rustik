//! Stream query results back to the conversation that requested them.
//! Never wait for a start numeric or collect an unbounded LIST in memory.
use crate::{chat::Chat, features::Features, wire::Message};
use std::time::{Duration, Instant};

#[derive(Default)]
pub struct Replies(Vec<Request>);

// (command, streaming replies, end markers). There is no reliable
// terminator for every variant of LUSERS. Stale requests expire.
type Spec = (&'static str, &'static [u16], &'static [u16]);
const QUERIES: &[Spec] = &[
    (
        "WHOIS",
        &[
            276, 301, 307, 311, 312, 313, 316, 317, 319, 320, 330, 338, 378, 379, 671,
        ],
        &[318],
    ),
    ("WHOWAS", &[314, 312], &[369]),
    ("WHO", &[352, 354], &[315]),
    ("NAMES", &[353], &[366]),
    ("TOPIC", &[], &[331, 332]),
    ("PING", &[], &[]),
    ("LIST", &[321, 322], &[323]),
    ("MOTD", &[375, 372], &[376, 422]),
    (
        "HELP",
        &[704, 705, 290, 291, 292, 293, 294],
        &[706, 524, 295],
    ),
    ("LINKS", &[364], &[365]),
    ("INFO", &[371, 373], &[374]),
    (
        "STATS",
        &[
            211, 212, 213, 214, 215, 216, 217, 218, 240, 241, 242, 243, 244, 246, 247, 249, 250,
        ],
        &[219],
    ),
    ("ADMIN", &[256, 257, 258], &[259, 423]),
    (
        "TRACE",
        &[200, 201, 202, 203, 204, 205, 206, 207, 208, 209, 210, 261],
        &[262],
    ),
    ("SERVLIST", &[234], &[235]),
    ("USERS", &[392, 393], &[394, 395, 446]),
    ("USERHOST", &[], &[302]),
    ("ISON", &[], &[303]),
    ("INVITE", &[336], &[337, 341]),
    ("SUMMON", &[], &[342, 444, 445]),
    ("TIME", &[], &[391]),
    ("VERSION", &[], &[351]),
    ("LUSERS", &[251, 252, 253, 254, 255, 265], &[266]),
];

struct Request {
    spec: &'static Spec,
    target: String,
    destination: std::sync::Arc<()>,
    deadline: Instant,
}

impl Request {
    fn matches(&self, f: &Features, m: &Message<'_>, n: u16) -> Option<bool> {
        let (cmd, rows, ends) = *self.spec;
        let subject = m.arg(1);
        if matches!(n, 421 | 461 | 263) && cmd.eq_ignore_ascii_case(subject) {
            return Some(true);
        }
        let end = ends.contains(&n);
        let error = matches!(n, 401 | 406 | 402 | 403);
        if !(end || error || rows.contains(&n)) {
            return None;
        }
        let member =
            |s: &str| f.same(&self.target, s) || self.target.split(',').any(|nick| f.same(nick, s));
        if error {
            return member(subject).then_some(!matches!(cmd, "WHOIS" | "WHOWAS"));
        }
        let matched = match cmd {
            "WHOIS" | "WHOWAS" | "TOPIC" | "MODE" => member(subject),
            "WHO" if n == 352 && f.channel(&self.target) => member(subject),
            "INVITE" if n == 341 => member(subject),
            "WHO" if n == 315 => {
                self.target.is_empty() || member(subject) || (self.target == "0" && subject == "*")
            }
            "NAMES" if !self.target.is_empty() => {
                member(if n == 353 && matches!(subject, "*" | "=" | "@") {
                    m.arg(2)
                } else {
                    subject
                })
            }
            "HELP" if n >= 704 && !self.target.is_empty() => member(subject),
            _ => true,
        };
        matched.then_some(end)
    }
}

impl Chat {
    pub fn track_query(&mut self, m: &Message<'_>, now: Instant) {
        let cmd = m.command.as_str();
        if cmd == "TOPIC" && m.params.len() != 1 {
            return;
        }
        if cmd == "MODE" {
            let target = m.arg(0);
            if m.params.len() == 1 && self.features.channel(target) {
                self.remember_query(&("MODE", &[], &[324]), target, now);
            }
            if m.params.len() == 2 && m.arg(1) == "O" && target.starts_with('!') {
                self.remember_query(&("MODE", &[], &[325]), target, now);
            }
            for (mode, _, value) in self
                .features
                .changes(m.arg(1), m.params.get(2..).unwrap_or_default())
            {
                if self.features.list_mode(mode) && value.is_empty() {
                    if let Some(i) = self.index(target).filter(|&i| i != 0) {
                        self.buffers[i].masks.begin(mode);
                    }
                    let spec: &'static Spec = match mode {
                        'b' => &("MODE", &[367], &[368]),
                        x if x == self.features.exception(true) => &("MODE", &[346], &[347]),
                        x if x == self.features.exception(false) => &("MODE", &[348], &[349]),
                        _ => continue,
                    };
                    self.remember_query(spec, target, now);
                }
            }
            return;
        }
        let Some(spec) = QUERIES.iter().find(|s| s.0 == cmd) else {
            return;
        };
        let target = if cmd == "WHOIS" && m.params.len() > 1 {
            m.arg(1)
        } else {
            m.arg(0)
        };
        self.remember_query(spec, target, now);
    }

    fn remember_query(&mut self, spec: &'static Spec, target: &str, now: Instant) {
        let destination = self.current().id.clone();
        // Without labeled responses, matching requests complete in FIFO order.
        if self.replies.0.len() >= 64 {
            self.replies.0.remove(0);
        }
        self.replies.0.push(Request {
            spec,
            target: target.into(),
            destination,
            deadline: now + Duration::from_secs(30),
        });
    }

    fn resolve_request(&self, id: &std::sync::Arc<()>) -> usize {
        self.buffers
            .iter()
            .position(|b| std::sync::Arc::ptr_eq(&b.id, id))
            .unwrap_or(0)
    }

    pub fn expire_queries(&mut self, now: Instant) -> bool {
        let mut changed = false;
        for b in &mut self.buffers {
            changed |= b.expire_names(now);
        }
        while self.replies.0.first().is_some_and(|q| q.deadline <= now) {
            let q = self.replies.0.remove(0);
            if q.spec.0 == "WHOIS" {
                let i = self.resolve_request(&q.destination);
                self.log(i, "error", format!("WHOIS {} timed out", q.target), None);
                changed = true;
            }
        }
        changed
    }

    pub fn reply_destination(&mut self, m: &Message<'_>) -> Option<usize> {
        if m.command == "PONG" {
            // Only interactive commands enter the query queue. Keepalive
            // probes go directly to the socket and have no matching request.
            let token = *m.params.last()?;
            let pos = self
                .replies
                .0
                .iter()
                .position(|q| q.spec.0 == "PING" && q.target == token)?;
            let request = self.replies.0.remove(pos);
            return Some(self.resolve_request(&request.destination));
        }
        let numeric = m.command.parse::<u16>().ok()?;
        let (pos, done) = self.replies.0.iter().enumerate().find_map(|(pos, q)| {
            q.matches(&self.features, m, numeric)
                .map(|done| (pos, done))
        })?;
        let i = self.resolve_request(&self.replies.0[pos].destination);
        if done {
            let q = &mut self.replies.0[pos];
            // Servers can send one terminator for each nickname, or one
            // for the original comma-separated WHOIS list.
            if matches!(m.command.as_str(), "318" | "369" | "366")
                && q.target.contains(',')
                && !self.features.same(&q.target, m.arg(1))
            {
                q.target = q
                    .target
                    .split(',')
                    .filter(|n| !self.features.same(n, m.arg(1)))
                    .collect::<Vec<_>>()
                    .join(",");
                if !q.target.is_empty() {
                    return Some(i);
                }
            }
            self.replies.0.remove(pos);
        }
        Some(i)
    }
}

// Human-readable fields are opaque, especially server time, MOTD and help.
// The general renderer preserves unfamiliar replies and extension fields.
pub fn display(m: &Message<'_>) -> String {
    match m.command.as_str() {
        "313" | "375" | "372" | "465" | "704" | "705" | "706" | "391" if m.params.len() >= 2 => {
            m.params.last().copied().unwrap_or_default().to_string()
        }
        "352" if m.params.len() == 8 => {
            let real = m.arg(7).split_once(' ').map_or(m.arg(7), |(_, real)| real);
            format!(
                "WHO {} {}!{}@{} {} {}  {real}",
                m.arg(1),
                m.arg(5),
                m.arg(2),
                m.arg(3),
                m.arg(4),
                m.arg(6)
            )
        }
        "319" if m.params.len() >= 3 => format!("{}  {}", m.arg(1), m.arg(2).trim_end_matches(' ')),
        "322" if m.params.len() >= 4 => format!("{}  {} users  {}", m.arg(1), m.arg(2), m.arg(3)),
        _ => m.to_string(),
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::login::Login;

    #[test]
    fn every_reply_family_streams_and_terminates() {
        for &(command, rows, ends) in QUERIES {
            for end in ends {
                let mut c = Chat::new("me", Login::default());
                let i = c.open("#origin").unwrap();
                c.select(i);
                c.track_query(
                    &Message::parse(&format!("{command} foo")).unwrap(),
                    Instant::now(),
                );
                c.select(0);
                for n in rows.iter().chain([end]) {
                    let line = format!(":s {n:03} me foo :payload");
                    let m = Message::parse(&line).unwrap();
                    assert_eq!(c.reply_destination(&m), Some(i), "{command} {line}");
                    assert_eq!(c.replies.0.is_empty(), n == end);
                }
            }
        }
    }

    #[test]
    fn cancellation_and_unknown_extensions() {
        let mut c = Chat::new("me", Login::default());
        c.track_query(&Message::parse("WHOIS foo").unwrap(), Instant::now());
        c.receive(&Message::parse(":s 799 me foo :extension data").unwrap())
            .unwrap();
        assert!(
            c.buffers[0]
                .log
                .back()
                .unwrap()
                .body
                .contains("extension data")
        );
        c.receive(&Message::parse(":s 421 me WHOIS :unavailable").unwrap())
            .unwrap();
        assert!(c.replies.0.is_empty());
        c.track_query(&Message::parse("WHOIS foo").unwrap(), Instant::now());
        c.reset_connection();
        assert!(c.replies.0.is_empty());
    }
}
