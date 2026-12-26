use anyhow::{Result, ensure};
use std::collections::BTreeMap;

#[derive(Default)]
pub struct Features {
    pub tokens: BTreeMap<String, String>,
}

fn decode(s: &str) -> Option<String> {
    let mut out = Vec::new();
    let mut s = s.as_bytes();
    while let Some((&b, rest)) = s.split_first() {
        if s.starts_with(b"\\x")
            && let Some(pair) = s.get(2..4)
            && let Ok(hex) = std::str::from_utf8(pair)
            && let Ok(value) = u8::from_str_radix(hex, 16)
        {
            out.push(value);
            s = &s[4..];
        } else {
            out.push(b);
            s = rest;
        }
    }
    String::from_utf8(out).ok()
}

impl Features {
    pub fn check_list(&self, params: &[&str]) -> Result<()> {
        ensure!(params.len() <= 2, "Use LIST [channels] [conditions]");
        let advertised = self.get("ELIST", "").to_ascii_uppercase();
        for (position, param) in params.iter().enumerate() {
            for item in param.split(',') {
                ensure!(
                    !item.is_empty() && !item.contains(' '),
                    "Invalid LIST argument"
                );
                // The second argument is always conditions. In the first,
                // an advertised ! channel can instead denote a literal name.
                let literal = position == 0 && self.channel(item) && !item.contains(['*', '?']);
                let flag = match item.as_bytes() {
                    [b'c' | b'C', b'<' | b'>', ..] => 'C',
                    [b't' | b'T', b'<' | b'>', ..] => 'T',
                    [b'<' | b'>', ..] => 'U',
                    [b'!', ..] if !literal || self.channel(&item[1..]) => 'N',
                    _ if literal => continue,
                    _ => 'M',
                };
                ensure!(
                    advertised.contains(flag),
                    "Server did not advertise ELIST {flag}"
                );
            }
        }
        Ok(())
    }

    pub fn update(&mut self, params: &[&str]) {
        for &param in params {
            if param.contains(' ') {
                continue;
            }
            if let Some(key) = param.strip_prefix('-') {
                self.tokens.remove(key);
                continue;
            }
            let (key, value) = param.split_once('=').unwrap_or((param, ""));
            if (1..=20).contains(&key.len())
                && key.bytes().all(|b| {
                    b.is_ascii_uppercase() || b.is_ascii_digit() || matches!(b, b'.' | b'/')
                })
                && (self.tokens.len() < 1024 || self.tokens.contains_key(key))
                && let Some(decoded) = decode(value)
            {
                self.tokens.insert(key.into(), decoded);
            }
        }
    }

    pub fn get<'a>(&'a self, key: &str, default: &'a str) -> &'a str {
        self.tokens.get(key).map_or(default, String::as_str)
    }

    fn fold(&self) -> impl Fn(char) -> char + '_ {
        let mapping = self.get("CASEMAPPING", "rfc1459");
        move |c: char| match c {
            '[' if mapping != "ascii" => '{',
            ']' if mapping != "ascii" => '}',
            '\\' if mapping != "ascii" => '|',
            '^' if mapping == "rfc1459" => '~',
            c => c.to_ascii_lowercase(),
        }
    }

    pub fn same(&self, a: &str, b: &str) -> bool {
        let fold = self.fold();
        a.chars().map(&fold).eq(b.chars().map(&fold))
    }

    // Track the input positions reachable after each wildcard. No recursive backtracking.
    pub fn matches(&self, mask: &str, name: &str) -> bool {
        let fold = self.fold();
        let text: Vec<_> = name.chars().map(&fold).collect();
        let mut reachable = vec![false; text.len() + 1];
        reachable[0] = true;
        let mut chars = mask.chars().peekable();
        while let Some(mut c) = chars.next() {
            if c == '*' {
                for i in 1..=text.len() {
                    reachable[i] |= reachable[i - 1];
                }
                continue;
            }
            let any = c == '?';
            if c == '\\'
                && let Some(quoted) = chars.next_if(|s| matches!(s, '*' | '?' | '\\'))
            {
                c = quoted;
            }
            for i in (1..=text.len()).rev() {
                reachable[i] = reachable[i - 1] && (any || fold(c) == text[i - 1]);
            }
            reachable[0] = false;
        }
        reachable[text.len()]
    }

    pub fn target_limit(&self, cmd: &str) -> usize {
        let limit = |s: &str| {
            if s.is_empty() {
                usize::MAX
            } else {
                s.parse().unwrap_or(1)
            }
        };
        if let Some(list) = self.tokens.get("TARGMAX") {
            for pair in list.split(',') {
                if let Some((name, n)) = pair.split_once(':')
                    && name.eq_ignore_ascii_case(cmd)
                {
                    return limit(n);
                }
            }
        } else if matches!(cmd, "PRIVMSG" | "NOTICE") {
            return limit(self.get("MAXTARGETS", "1"));
        }
        match cmd {
            "JOIN" | "PART" => usize::MAX,
            _ => 1,
        }
    }

    pub fn channel(&self, name: &str) -> bool {
        name.starts_with(|c: char| self.get("CHANTYPES", "#&").contains(c))
    }

    // A status symbol may itself be a channel type. Keep the longest
    // advertised prefix sequence that still leaves a valid channel.
    pub fn target<'a>(&self, name: &'a str) -> &'a str {
        let mut rest = name;
        let mut channel = name;
        for c in name.chars() {
            if !self.get("STATUSMSG", "").contains(c) {
                break;
            }
            rest = &rest[c.len_utf8()..];
            if self.channel(rest) {
                channel = rest;
            }
        }
        channel
    }

    pub fn check_length(&self, token: &str, value: &str) -> Result<()> {
        if let Ok(max) = self.get(token, "").parse::<usize>()
            && max > 0
        {
            ensure!(
                value.chars().count() <= max,
                "{token} permits at most {max} characters"
            );
        }
        Ok(())
    }

    pub fn check_nick(&self, nick: &str) -> Result<()> {
        ensure!(
            !nick.is_empty()
                && !nick.contains([' ', ',', '*', '?', '!', '@', '\0', '\r', '\n'])
                && !nick.starts_with(['$', ':'])
                && !self.channel(nick)
                && !nick.starts_with(|c: char| self.prefix().1.contains(c)),
            "Invalid nickname"
        );
        self.check_length("NICKLEN", nick)
    }

    pub fn check_target(&self, name: &str) -> Result<()> {
        ensure!(
            !name.is_empty() && !name.starts_with(':') && !name.contains(' '),
            "Invalid message target"
        );
        let status = self.get("STATUSMSG", "");
        let symbols = self.prefix().1;
        let mut rest = name;
        for c in name.chars() {
            if self.channel(rest) && !status.contains(c) {
                break;
            }
            if !(status.contains(c) || symbols.contains(c) || "@+%~&".contains(c)) {
                break;
            }
            rest = &rest[c.len_utf8()..];
            if self.channel(rest) {
                let prefixes = &name[..name.len() - rest.len()];
                ensure!(
                    prefixes.chars().all(|p| status.contains(p)),
                    "Server did not advertise STATUSMSG {prefixes}"
                );
                break;
            }
        }
        Ok(())
    }

    pub fn mode_limit(&self) -> usize {
        match self.get("MODES", "3") {
            "" => usize::MAX,
            value => value.parse().unwrap_or(3),
        }
    }

    fn mode_group(&self, mode: char) -> Option<usize> {
        for (key, default) in [("EXCEPTS", 'e'), ("INVEX", 'I')] {
            if let Some(value) = self.tokens.get(key)
                && value.chars().next().unwrap_or(default) == mode
            {
                return Some(0);
            }
        }
        self.get("CHANMODES", "beI,k,l,imnpst")
            .split(',')
            .position(|g| g.contains(mode))
    }
    pub fn list_mode(&self, mode: char) -> bool {
        self.mode_group(mode) == Some(0)
    }

    pub fn check_modes(&self, params: &[&str]) -> Result<()> {
        let [target, flags, args @ ..] = params else {
            return Ok(());
        };
        if target.starts_with('!') && flags.contains('O') {
            ensure!(
                *flags == "O" && args.is_empty(),
                "Only the server may set safe-channel creator status"
            );
        }
        if !self.channel(target) && !target.starts_with('!') {
            return Ok(());
        }
        let count = flags
            .chars()
            .filter(|&mode| {
                self.symbol(mode).is_some() || matches!(self.mode_group(mode), Some(0..=2))
            })
            .count();
        let limit = self.mode_limit();
        ensure!(
            count <= limit,
            "Server allows {limit} variable modes per MODE command"
        );
        Ok(())
    }

    fn prefix(&self) -> (&str, &str) {
        self.get("PREFIX", "(ov)@+")
            .trim_start_matches('(')
            .split_once(')')
            .unwrap_or(("", ""))
    }

    pub fn symbol(&self, mode: char) -> Option<char> {
        let (modes, symbols) = self.prefix();
        modes
            .chars()
            .zip(symbols.chars())
            .find(|&(m, _)| m == mode)
            .map(|(_, s)| s)
    }

    pub fn user<'a>(&self, name: &'a str) -> (&'a str, &'a str) {
        let bare = name.trim_start_matches(|c: char| self.prefix().1.contains(c));
        (
            &name[..name.len() - bare.len()],
            crate::wire::userhost(bare).0,
        )
    }

    pub fn changes<'a>(&self, flags: &str, args: &[&'a str]) -> Vec<(char, bool, &'a str)> {
        let mut plus = true;
        let mut params = args.iter();
        let mut changes = vec![];
        for mode in flags.chars() {
            if matches!(mode, '+' | '-') {
                plus = mode == '+';
                continue;
            }
            let kind = self.mode_group(mode);
            let takes_arg = self.symbol(mode).is_some()
                || matches!(kind, Some(0 | 1))
                || (plus && kind == Some(2));
            let value = if takes_arg {
                params.next().copied().unwrap_or_default()
            } else {
                ""
            };
            changes.push((mode, plus, value));
        }
        changes
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn changing_features_and_defaults() {
        let mut f = Features::default();
        f.update(&[r"NETWORK=caf\xc3\xa9", "UTF8ONLY"]);
        assert_eq!(f.get("NETWORK", ""), "café");
        f.update(&[r"NETWORK=caf\xe9"]);
        assert_eq!(f.get("NETWORK", ""), "café");
        assert!(f.tokens.contains_key("UTF8ONLY"));
        assert!(f.same(r"A[]\^", "a{}|~"));
        f.update(&[
            "CASEMAPPING=rfc1459-strict",
            "CHANTYPES=~",
            "NETWORK=Big\\x20Net",
            "PREFIX=(qaohv)~&@%+",
            "STATUSMSG=@+",
        ]);
        assert!(!f.same("^", "~"));
        assert!(f.same("[", "{"));
        assert_eq!(f.get("NETWORK", ""), "Big Net");
        assert_eq!(f.target("@+~room"), "~room");
        assert_eq!(f.user("~@+Sam!s@h"), ("~@+", "Sam"));
        f.update(&["-CHANTYPES", "CASEMAPPING=ascii", "-NETWORK"]);
        assert!(!f.same("[", "{"));
        assert!(f.channel("#x"));
        assert!(!f.channel("~x"));
        assert!(!f.tokens.contains_key("NETWORK"));
    }

    #[test]
    fn modes_consume_the_right_parameters() {
        let f = Features::default();
        assert_eq!(
            f.changes("+kl-o+v-l", &["key", "30", "Ada", "Tom"]),
            [
                ('k', true, "key"),
                ('l', true, "30"),
                ('o', false, "Ada"),
                ('v', true, "Tom"),
                ('l', false, "")
            ]
        );
    }
}
