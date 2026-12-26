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
    pub fn check_list(&self, params: &[&str]) -> anyhow::Result<()> {
        let advertised = self.get("ELIST", "").to_ascii_uppercase();
        for item in params.iter().flat_map(|s| s.split(',')) {
            let flag = match item.as_bytes() {
                [b'c' | b'C', b'<' | b'>', ..] => 'C',
                [b't' | b'T', b'<' | b'>', ..] => 'T',
                [b'<' | b'>', ..] => 'U',
                [b'!', ..] if item.contains(['*', '?']) || !self.channel(item) => 'N',
                _ if item.contains(['*', '?']) => 'M',
                _ => continue,
            };
            anyhow::ensure!(
                advertised.contains(flag),
                "Server did not advertise ELIST {flag}"
            );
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
            if !key.is_empty()
                && key
                    .bytes()
                    .all(|b| b.is_ascii_uppercase() || b.is_ascii_digit())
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
        if let Some(list) = self.tokens.get("TARGMAX") {
            for pair in list.split(',') {
                if let Some((name, n)) = pair.split_once(':')
                    && name.eq_ignore_ascii_case(cmd)
                {
                    return n.parse().unwrap_or(usize::MAX);
                }
            }
            return 1;
        }
        self.get("MAXTARGETS", "1").parse().unwrap_or(1)
    }

    pub fn channel(&self, name: &str) -> bool {
        name.starts_with(|c: char| self.get("CHANTYPES", "#&+!").contains(c))
    }

    pub fn target<'a>(&self, name: &'a str) -> &'a str {
        let stripped = name.trim_start_matches(|c: char| self.get("STATUSMSG", "").contains(c));
        if self.channel(stripped) {
            stripped
        } else {
            name
        }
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
        let groups = self.get("CHANMODES", "beI,k,l,imnpst");
        let mut plus = true;
        let mut params = args.iter();
        let mut changes = vec![];
        for mode in flags.chars() {
            if matches!(mode, '+' | '-') {
                plus = mode == '+';
                continue;
            }
            let kind = groups.split(',').position(|group| group.contains(mode));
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
