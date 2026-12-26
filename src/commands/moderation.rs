use super::{Chat, split, validate};
use anyhow::{Result, ensure};

impl Chat {
    pub(super) fn moderate(&self, cmd: &str, args: &str) -> Result<Vec<String>> {
        ensure!(self.login.ready, "Waiting for registration");
        let (flag, mode) = match cmd {
            "OP" => ('+', 'o'),
            "DEOP" => ('-', 'o'),
            "VOICE" => ('+', 'v'),
            "DEVOICE" => ('-', 'v'),
            "BAN" => ('+', 'b'),
            "UNBAN" => ('-', 'b'),
            "EXCEPT" => ('+', self.features.exception(false)),
            "UNEXCEPT" => ('-', self.features.exception(false)),
            "INVEX" => ('+', self.features.exception(true)),
            "UNINVEX" => ('-', self.features.exception(true)),
            _ => unreachable!(),
        };
        let list_mode = !matches!(cmd, "OP" | "DEOP" | "VOICE" | "DEVOICE");
        ensure!(
            if list_mode {
                self.features.list_mode(mode) && self.features.symbol(mode).is_none()
            } else {
                self.features.symbol(mode).is_some()
            },
            "Server does not advertise mode {mode}"
        );
        let (first, rest) = split(args);
        let (channel, targets) = if self.features.channel(first) {
            (first, rest)
        } else {
            ensure!(self.current().joined, "Specify a channel or join one first");
            (self.current().name.as_str(), args)
        };
        ensure!(
            !channel.contains([',', ' ', '\x07']) && !channel.starts_with(':'),
            "Invalid channel"
        );
        if targets.is_empty() {
            ensure!(list_mode && flag == '+', "Specify at least one target");
            let list = format!("MODE {channel} +{mode}");
            validate(&list)?;
            return Ok(vec![list]);
        }

        // Leave space for the channel and the mode string in a 15-parameter line.
        let limit = self.features.mode_limit().min(13);
        ensure!(limit > 0, "Server disabled mode changes");
        if list_mode && flag == '+' {
            let count = targets.split_ascii_whitespace().count();
            self.features.check_additions(&vec![mode; count])?;
        }
        let base = format!("MODE {channel} {flag}");
        let mut lines = vec![];
        let mut modes = String::new();
        let mut params = String::new();
        for target in targets.split(' ').filter(|s| !s.is_empty()) {
            ensure!(
                !target.starts_with(':')
                    && !target.contains(',')
                    && !target.contains(char::is_control),
                "Invalid mode target"
            );
            let suffix = if list_mode
                && !self.features.extban(target)
                && !target.contains(['!', '@', '*', '?', '$', ':'])
            {
                "!*@*"
            } else {
                ""
            };
            let extra = 2 + target.len() + suffix.len();
            ensure!(base.len() + extra <= 510, "Mode target is too long");
            if modes.len() == limit || base.len() + modes.len() + params.len() + extra > 510 {
                lines.push(format!("{base}{modes}{params}"));
                modes.clear();
                params.clear();
            }
            modes.push(mode);
            params.push(' ');
            params.push_str(target);
            params.push_str(suffix);
        }
        lines.push(format!("{base}{modes}{params}"));
        for line in &lines {
            validate(line)?;
        }
        Ok(lines)
    }
}
