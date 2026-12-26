//! Framing is byte-oriented. Decode only after a complete message arrives.
use anyhow::{Context, Result, ensure};
use std::collections::BTreeMap;
use unicode_segmentation::UnicodeSegmentation;

#[derive(Default)]
pub struct Framer {
    data: Vec<u8>,
    dropping: bool,
}

impl Framer {
    pub fn push(&mut self, byte: u8) -> Option<Result<String, std::string::FromUtf8Error>> {
        if byte == b'\n' {
            self.dropping = false;
            if self.data.last() == Some(&b'\r') {
                self.data.pop();
            }
            // Count the initial @ and separating space in the tag allowance.
            let tags = if self.data.first() == Some(&b'@') {
                self.data
                    .iter()
                    .position(|&b| b == b' ')
                    .map_or(0, |i| i + 1)
            } else {
                0
            };
            if tags > 8191 || self.data.len() - tags > 510 {
                self.data.clear();
                return None;
            }
            if self.data.is_empty() {
                return None;
            }
            return Some(String::from_utf8(std::mem::take(&mut self.data)));
        }
        if self.data.len() >= 8191 + 511 || byte == 0 {
            self.dropping = true;
            self.data.clear();
        }
        if !self.dropping {
            self.data.push(byte);
        }
        None
    }
}

#[derive(Debug)]
pub struct Message<'a> {
    pub tags: BTreeMap<&'a str, String>,
    pub source: &'a str,
    pub command: String,
    pub params: Vec<&'a str>,
}

fn unescape(value: &str) -> String {
    let mut chars = value.chars();
    let mut out = String::new();
    while let Some(c) = chars.next() {
        if c == '\\' {
            let Some(next) = chars.next() else { break };
            out.push(match next {
                ':' => ';',
                's' => ' ',
                'r' => '\r',
                'n' => '\n',
                other => other,
            });
        } else {
            out.push(c);
        }
    }
    out
}

fn word(line: &str) -> (&str, &str) {
    let (first, rest) = line.split_once(' ').unwrap_or((line, ""));
    (first, rest.trim_start_matches(' '))
}

pub fn userhost(source: &str) -> (&str, &str, &str) {
    let (identity, host) = source.split_once('@').unwrap_or((source, ""));
    let (nick, user) = identity.split_once('!').unwrap_or((identity, ""));
    (nick, user, host)
}

impl std::fmt::Display for Message<'_> {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        for (i, (key, value)) in self.tags.iter().enumerate() {
            write!(f, "{}{key}", if i == 0 { '@' } else { ';' })?;
            if !value.is_empty() {
                f.write_str("=")?;
                for c in value.chars() {
                    match c {
                        ' ' => f.write_str("\\s")?,
                        ';' => f.write_str("\\:")?,
                        '\\' => f.write_str("\\\\")?,
                        '\r' => f.write_str("\\r")?,
                        '\n' => f.write_str("\\n")?,
                        _ => write!(f, "{c}")?,
                    }
                }
            }
        }
        if !self.tags.is_empty() {
            f.write_str(" ")?;
        }
        if !self.source.is_empty() {
            write!(f, ":{} ", self.source)?;
        }
        f.write_str(&self.command)?;
        for p in &self.params {
            f.write_str(if p.is_empty() || p.starts_with(':') || p.contains(' ') {
                " :"
            } else {
                " "
            })?;
            f.write_str(p)?;
        }
        Ok(())
    }
}

impl<'a> Message<'a> {
    pub fn parse(line: &'a str) -> Option<Self> {
        if line.contains(['\r', '\n', '\0']) {
            return None;
        }
        let mut rest = line.trim_start_matches(' ');
        let mut tags = BTreeMap::new();
        if let Some(tagged) = rest.strip_prefix('@') {
            let (fields, body) = word(tagged);
            for field in fields.split(';') {
                let (key, value) = field.split_once('=').unwrap_or((field, ""));
                if !key.is_empty() {
                    tags.insert(key, unescape(value));
                }
            }
            rest = body;
        }
        let mut source = "";
        if let Some(prefixed) = rest.strip_prefix(':') {
            (source, rest) = word(prefixed);
        }
        let (command, mut rest) = word(rest);
        if command.is_empty()
            || !(command.bytes().all(|b| b.is_ascii_alphabetic())
                || (command.len() == 3 && command.bytes().all(|b| b.is_ascii_digit())))
        {
            return None;
        }
        let mut params = Vec::new();
        while !rest.is_empty() {
            if let Some(last) = rest.strip_prefix(':') {
                params.push(last);
                break;
            }
            let (param, tail) = word(rest);
            params.push(param);
            rest = tail;
        }
        Some(Self {
            tags,
            source,
            command: command.to_ascii_uppercase(),
            params,
        })
    }

    pub fn nick(&self) -> &'a str {
        userhost(self.source).0
    }

    pub fn arg(&self, index: usize) -> &'a str {
        self.params.get(index).copied().unwrap_or_default()
    }
}

/// Validate every outgoing line, including manually entered protocol commands.
pub fn validate(line: &str) -> Result<()> {
    ensure!(
        !line.starts_with(' ') && !line.contains(['\r', '\n', '\0']),
        "Invalid IRC line"
    );
    let body = if line.starts_with('@') {
        let (tags, rest) = line.split_once(' ').context("Missing tagged command")?;
        ensure!(tags.len() < 4096 && tags.len() > 1, "Invalid tag length");
        let mut keys = std::collections::BTreeSet::new();
        for tag in tags[1..].split(';') {
            let key = tag.split_once('=').map_or(tag, |(key, _)| key);
            let bare = key.strip_prefix('+').unwrap_or(key);
            let (vendor, name) = bare
                .split_once('/')
                .map_or((None, bare), |(v, n)| (Some(v), n));
            ensure!(
                vendor.is_none_or(|v| !v.is_empty()
                    && v.bytes()
                        .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'-' | b'.')))
                    && !name.is_empty()
                    && name.bytes().all(|b| b.is_ascii_alphanumeric() || b == b'-')
                    && keys.insert(key),
                "Invalid or duplicate outgoing tag key"
            );
        }
        rest
    } else {
        line
    };
    ensure!(
        body.len() <= 510,
        "Message exceeds 512 bytes including CRLF"
    );
    let (cmd, _) = word(body);
    ensure!(
        !cmd.is_empty() && cmd.bytes().all(|b| b.is_ascii_alphabetic()),
        "Expected an IRC command"
    );
    Ok(())
}

pub fn chat_lines(cmd: &str, target: &str, text: &str, action: bool) -> Result<Vec<String>> {
    ensure!(
        !target.is_empty() && !target.contains(' ') && !target.starts_with(':'),
        "Invalid target"
    );
    let (start, end) = if action {
        ("\x01ACTION ", "\x01")
    } else {
        ("", "")
    };
    let head = format!("{cmd} {target} :{start}");
    let max = 510usize
        .checked_sub(head.len() + end.len())
        .context("Target too long")?;
    let mut parts = Vec::new();
    let mut part = String::new();
    for g in text.graphemes(true) {
        ensure!(g.len() <= max, "Character too large for an IRC message");
        if part.len() + g.len() > max {
            parts.push(format!("{head}{part}{end}"));
            part.clear();
        }
        part.push_str(g);
    }
    parts.push(format!("{head}{part}{end}"));
    Ok(parts)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn stream_recovers_from_fragmentation_empty_and_oversize_lines() {
        let mut f = Framer::default();
        for b in vec![b'a'; 10000] {
            assert!(f.push(b).is_none());
        }
        let messages: Vec<_> = b"\r\n\nPING :\xc3\xa9\r\nNOTICE a :\xff\nPING :ok\r\n"
            .iter()
            .filter_map(|&b| f.push(b))
            .collect();
        assert_eq!(messages.len(), 3);
        assert_eq!(messages[0].as_deref().unwrap(), "PING :é");
        assert!(messages[1].is_err());
        assert_eq!(messages[2].as_deref().unwrap(), "PING :ok");
    }

    #[test]
    fn utf8_only_before_and_after_registration() {
        for invalid in [
            &b"\xe9"[..],
            b"\xc0\x80",
            b"\xed\xa0\x80",
            b"\xf0\x9f\x8c",
            b"\xf4\x90\x80\x80",
        ] {
            let mut f = Framer::default();
            for byte in b":s NOTICE me :".iter().chain(invalid) {
                assert!(f.push(*byte).is_none());
            }
            assert!(f.push(b'\n').unwrap().is_err());
            let valid = ":s NOTICE me :日本語 العربية e\u{301} 🌍";
            for byte in valid.bytes() {
                assert!(f.push(byte).is_none());
            }
            assert_eq!(f.push(b'\n').unwrap().unwrap(), valid);
        }
    }

    #[test]
    fn tags_prefix_and_unlimited_params() {
        let m =
            Message::parse(r"@a=x;a=b\:\s\\\r\n\q\;flag :Ni!u@host  pRiVmSg  #a :Hello  world ")
                .unwrap();
        assert_eq!(m.nick(), "Ni");
        assert_eq!(m.tags["a"], "b; \\\r\nq");
        assert_eq!(m.tags["flag"], "");
        assert_eq!(m.command, "PRIVMSG");
        assert_eq!(m.params, ["#a", "Hello  world "]);
        assert_eq!(
            Message::parse("X 1 2 3 4 5 6 7 8 9 10 11 12 13 14 15 :")
                .unwrap()
                .params
                .len(),
            16
        );
    }

    #[test]
    fn separate_tag_and_body_budgets() {
        let body = format!("PRIVMSG n :{}", "a".repeat(499));
        assert!(validate(&format!("@{} {body}", "x".repeat(4094))).is_ok());
        for bad in [
            "PING\nOPER",
            "X\r",
            "FOO \0",
            ":fake NICK a",
            "001 x",
            "PRIVMSG2 x",
            &format!("{body}b"),
            &format!("@{} PING", "a".repeat(4095)),
        ] {
            assert!(validate(bad).is_err());
        }
    }

    #[test]
    fn split_keeps_graphemes_and_action_delimiters() {
        let text = "👩‍💻é".repeat(99);
        let parts = chat_lines("PRIVMSG", "#c", &text, true).unwrap();
        assert!(parts.len() > 1);
        for line in &parts {
            assert!(line.ends_with('\x01'));
            validate(line).unwrap();
        }
        assert_eq!(
            parts
                .iter()
                .map(|s| s
                    .strip_prefix("PRIVMSG #c :\x01ACTION ")
                    .unwrap()
                    .trim_end_matches('\x01'))
                .collect::<String>(),
            text
        );
    }
}
