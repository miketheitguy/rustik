use super::{Chat, split};
use anyhow::{Context, Result, ensure};

const RESERVED: &[&str] = &[
    "CONFIG",
    "CERT",
    "SET",
    "UNSET",
    "CONNECTIONS",
    "SWITCH",
    "DROPSERVER",
    "CTCP",
    "CTCPREPLY",
    "CONNECT",
    "CONNECTCERT",
    "SERVERS",
    "NETWORKS",
    "SERVICES",
    "STATUS",
    "THEME",
    "DISCONNECT",
    "RECONNECT",
    "QUIT",
    "HELP",
    "RAW",
    "QUOTE",
    "ALIAS",
    "UNALIAS",
    "IGNORE",
    "UNIGNORE",
    "CLEAR",
    "OP",
    "DEOP",
    "VOICE",
    "DEVOICE",
    "BAN",
    "UNBAN",
    "EXCEPT",
    "UNEXCEPT",
    "INVEX",
    "UNINVEX",
    "MASKS",
    "CREATOR",
    "FEATURES",
    "FIND",
    "GO",
    "QUERY",
    "CLOSE",
    "SAY",
    "ME",
    "MSG",
    "NOTICE",
    "PRIVMSG",
    "RGB",
    "TOPIC",
    "PART",
    "KICK",
    "JOIN",
    "MODE",
    "NICK",
    "PASS",
    "USER",
    "CAP",
    "AUTHENTICATE",
    "OPER",
];

impl Chat {
    pub(super) fn alias(&mut self, args: &str, remove: bool) -> Result<()> {
        let (name, body) = split(args);
        let key = name.trim_start_matches('/').to_ascii_uppercase();
        if remove {
            ensure!(!key.is_empty() && body.is_empty(), "Use /unalias name");
            self.aliases.remove(&key).context("Unknown alias")?;
            self.info(format!("Removed /{key}"));
        } else if args.is_empty() {
            if self.aliases.is_empty() {
                self.info("No aliases. Use /alias name /command args");
            }
            for (name, body) in self.aliases.clone() {
                self.info(format!("/{name} → {body}"));
            }
        } else if body.is_empty() {
            let body = self.aliases.get(&key).context("Unknown alias")?;
            self.info(format!("/{key} → {body}"));
        } else {
            ensure!(
                !key.is_empty()
                    && key
                        .bytes()
                        .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'_' | b'-')),
                "Invalid alias name"
            );
            ensure!(
                !RESERVED.contains(&key.as_str()) && crate::services::index(&key).is_none(),
                "Reserved command /{key}"
            );
            let body = body.strip_prefix('/').unwrap_or(body);
            ensure!(
                !body.is_empty() && !body.starts_with([' ', '/']),
                "Use /alias name /command args"
            );
            let template = format!("/{body}");
            ensure!(
                !self.sensitive_input(&template),
                "Do not store credentials or channel keys in aliases"
            );
            self.aliases.insert(key.clone(), template);
            self.info(format!("Defined /{key}"));
        }
        Ok(())
    }

    pub(crate) fn expand(&self, line: &str) -> Result<String> {
        let mut line = line.to_owned();
        let mut seen = Vec::new();
        while let Some(command) = line.strip_prefix('/') {
            let (name, args) = split(command);
            let name = name.to_ascii_uppercase();
            let Some(body) = self.aliases.get(&name) else {
                break;
            };
            ensure!(
                seen.len() < 8 && !seen.contains(&name),
                "Recursive or too deeply nested alias"
            );
            seen.push(name);
            line = substitute(body, args)?;
        }
        Ok(line)
    }
}

// Scan the template only. Dollar signs in user arguments are literal.
fn substitute(body: &str, args: &str) -> Result<String> {
    let mut output = String::new();
    let mut chars = body.chars().peekable();
    let mut explicit = false;
    while let Some(c) = chars.next() {
        match (c, chars.peek().copied()) {
            ('$', Some('*')) => {
                chars.next();
                output.push_str(args);
                explicit = true;
            }
            ('$', Some(n @ '1'..='9')) => {
                chars.next();
                let arg = args
                    .split(' ')
                    .filter(|s| !s.is_empty())
                    .nth(n as usize - '1' as usize)
                    .with_context(|| format!("Missing alias argument {n}"))?;
                output.push_str(arg);
                explicit = true;
            }
            ('$', Some('$')) => {
                chars.next();
                output.push('$');
            }
            _ => output.push(c),
        }
        ensure!(output.len() <= 8192, "Alias expansion exceeds 8192 bytes");
    }
    if !explicit && !args.is_empty() {
        output.push(' ');
        output.push_str(args);
        ensure!(output.len() <= 8192, "Alias expansion exceeds 8192 bytes");
    }
    Ok(output)
}
