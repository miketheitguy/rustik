//! Coverage tied to the local specification inventory, with no network dependency.
use crate::{
    chat::Chat,
    features::Features,
    login::Login,
    wire::{Framer, Message},
};
use std::collections::BTreeSet;

pub fn inventory(group: &str) -> BTreeSet<String> {
    let index: serde_json::Value =
        serde_json::from_str(include_str!("../tests/spec-index.json")).unwrap();
    index
        .as_object()
        .unwrap()
        .values()
        .filter_map(|source| source[group].as_array())
        .flatten()
        .map(|name| name.as_str().unwrap().to_owned())
        .collect()
}

fn client() -> Chat {
    let mut c = Chat::new("me", Login::default());
    c.login.ready = true;
    c
}

fn feed(c: &mut Chat, s: &str) -> Vec<String> {
    c.receive(&Message::parse(s).unwrap()).unwrap()
}

#[test]
fn reference_identifiers_and_isupport_lifecycle() {
    let commands = inventory("commands");
    assert_eq!(commands.len(), 49);
    let numerics = inventory("numerics");
    assert_eq!(numerics.len(), 195);
    for name in commands.union(&numerics) {
        let line = format!(":s {} a b :one two", name.to_lowercase());
        let m = Message::parse(&line).unwrap();
        assert_eq!(&m.command, name);
        assert_eq!(m.params, ["a", "b", "one two"]);
    }
    let mut tokens = inventory("tokens");
    assert_eq!(tokens.len(), 24);
    tokens.insert("EXAMPLE.ORG/FLAG".into());
    let mut c = client();
    for token in tokens {
        feed(&mut c, &format!(":s 005 me {token} :PROSE"));
        assert_eq!(c.features.get(&token, "?"), "");
        feed(&mut c, &format!(r":s 005 me {token}=a\x20b :PROSE"));
        feed(&mut c, &format!(":s 105 me {token}=remote :PROSE"));
        assert_eq!(c.features.get(&token, "?"), "a b");
        feed(&mut c, &format!(":s 005 me -{token} :PROSE"));
        assert!(c.features.tokens.is_empty());
    }
}

#[test]
fn every_elist_and_status_subset() {
    for bits in 0..32 {
        let subset = |s: &str| {
            s.chars()
                .enumerate()
                .filter_map(|(i, ch)| (bits & (1 << i) != 0).then_some(ch))
                .collect::<String>()
        };
        let mut c = client();
        let elist = subset("CTUMN");
        let status = subset("~&@%+");
        feed(
            &mut c,
            &format!(
                ":s 005 me CHANTYPES=#! PREFIX=(qaohv)~&@%+ ELIST={elist} STATUSMSG={status} :ok"
            ),
        );
        assert!(c.input("/list !ABCDEroom").is_ok());
        for (i, item) in ["C<3", "t>2", ">10", "#abc*", "!#hidden"]
            .iter()
            .enumerate()
        {
            assert_eq!(
                c.input(&format!("/list #room {item}")).is_ok(),
                bits & (1 << i) != 0,
                "{elist} {item}"
            );
        }
        for (i, symbol) in "~&@%+".chars().enumerate() {
            for verb in ["msg", "notice", "raw PRIVMSG", "raw NOTICE"] {
                assert_eq!(
                    c.input(&format!("/{verb} {symbol}#room hi")).is_ok(),
                    bits & (1 << i) != 0,
                    "{status} {symbol}"
                );
            }
        }
    }
}

#[test]
fn variable_mode_combinations() {
    let mut f = Features::default();
    for limit in 1..=4 {
        f.update(&[&format!("MODES={limit}")]);
        for mut n in 0..6usize.pow(4) {
            let modes: String = (0..4)
                .map(|_| {
                    let ch = b"bkliov"[n % 6] as char;
                    n /= 6;
                    ch
                })
                .collect();
            let allowed = modes.chars().filter(|ch| *ch != 'i').count() <= limit;
            for sign in ['+', '-'] {
                assert_eq!(
                    f.check_modes(&["#lab", &format!("{sign}{modes}")]).is_ok(),
                    allowed,
                    "{limit} {sign}{modes}"
                );
            }
        }
    }
    f.update(&["MODES"]);
    assert!(f.check_modes(&["#lab", "+ooooo"]).is_ok());
    assert!(f.check_modes(&["!ABCDEroom", "O"]).is_ok());
    assert!(f.check_modes(&["!ABCDEroom", "-O", "me"]).is_err());
}

#[test]
fn positional_keys_reasons_and_target_limits() {
    let mut c = client();
    for limit in 1..=8 {
        feed(
            &mut c,
            &format!(
                ":s 005 me TARGMAX=JOIN:{limit},part:{limit},PRIVMSG:{limit},NOTICE:{limit} :ok"
            ),
        );
        for count in 1usize..=16 {
            let rooms: Vec<_> = (0..count).map(|i| format!("#r{i}")).collect();
            let keys: Vec<_> = (0..count)
                .map(|i| {
                    if i % 3 == 1 {
                        String::new()
                    } else {
                        format!("k{i}")
                    }
                })
                .collect();
            for (verb, reason) in [
                ("JOIN", keys.join(",")),
                ("PART", "bye now".into()),
                ("PRIVMSG", "hello".into()),
                ("NOTICE", "hello".into()),
            ] {
                let command = format!("{verb} {} {reason}", rooms.join(","));
                assert_eq!(c.input(&format!("/raw {command}")).is_ok(), count <= limit);
                let lines = c.input(&format!("/{command}")).unwrap();
                assert_eq!(lines.len(), count.div_ceil(limit));
                for (i, line) in lines.iter().enumerate() {
                    let message = Message::parse(line).unwrap();
                    let range = i * limit..count.min((i + 1) * limit);
                    assert_eq!(message.command, verb);
                    assert_eq!(message.arg(0), rooms[range.clone()].join(","));
                    if verb == "JOIN" {
                        assert_eq!(message.arg(1), keys[range].join(","));
                    } else {
                        assert_eq!(message.arg(1), reason);
                    }
                }
            }
        }
    }
}

#[test]
fn every_optional_capability_subset() {
    let caps = [
        "multi-prefix",
        "userhost-in-names",
        "extended-join",
        "message-tags",
        "server-time",
        "echo-message",
        "account-tag",
        "away-notify",
        "account-notify",
        "chghost",
        "invite-notify",
        "setname",
    ];
    for bits in 0..1 << caps.len() {
        let offered: Vec<_> = caps
            .iter()
            .enumerate()
            .filter_map(|(i, &cap)| (bits & (1 << i) != 0).then_some(cap))
            .collect();
        let list = offered.join(" ");
        let mut c = Chat::new("me", Login::default());
        let req = feed(&mut c, &format!(":s CAP * LS :unknown {list}"));
        if offered.is_empty() {
            assert_eq!(req, ["CAP END"]);
            continue;
        }
        assert_eq!(req, [format!("CAP REQ :{list}")]);
        assert_eq!(feed(&mut c, &format!(":s CAP * ACK :{list}")), ["CAP END"]);
        assert_eq!(c.login.enabled.len(), offered.len());
        assert!(feed(&mut c, &format!(":s CAP me DEL :{list}")).is_empty());
        assert!(c.login.enabled.is_empty());
    }
}

#[test]
fn names_preserves_interleaved_changes() {
    let mut c = client();
    for line in [
        ":me JOIN #a",
        ":s 353 me = #a :me Ada",
        ":Bob QUIT :bye",
        ":op MODE #a +v Cat",
        ":Ada NICK Ann",
        ":Don JOIN #a",
        ":Eva PART #a",
        ":op KICK #a Flo",
        ":s 353 me = #a :Bob Cat Eva Flo",
        ":s 366 me #a :end",
    ] {
        feed(&mut c, line);
    }
    assert_eq!(c.current().users.len(), 4);
    for nick in ["me", "Ann", "Cat", "Don"] {
        assert!(c.current().users.contains_key(nick));
    }
    assert_eq!(c.current().users["Cat"], "+");
    assert_eq!(feed(&mut c, ":me JOIN &local"), ["MODE &local"]);
    feed(&mut c, ":s 324 me &local +a");
    assert_eq!(c.current().log.back().unwrap().sender, "warning");
}

#[test]
fn negotiated_tags_and_credentials_are_not_chat() {
    let mut c = client();
    let tagged = "/raw @+typing=active TAGMSG #lab";
    assert!(c.input(tagged).is_err());
    c.login.enabled.insert("message-tags".into());
    assert!(c.input(tagged).is_ok());
    for cmd in [
        "/raw @+a;+a TAGMSG #lab",
        "/raw @;a TAGMSG #lab",
        "/raw TAGMSG #lab",
    ] {
        assert!(c.input(cmd).is_err());
    }
    for line in [
        "@+typing=active :a TAGMSG #lab",
        "AUTHENTICATE secret",
        "PASS secret",
        "OPER a secret",
    ] {
        assert!(feed(&mut c, line).is_empty());
    }
    assert!(c.current().log.is_empty());
}

#[test]
fn reject_every_invalid_standalone_utf8_byte_and_recover() {
    for byte in 128..=255 {
        let mut f = Framer::default();
        let input = [byte, b'\r', b'\n', b'O', b'K', b'\r', b'\n'];
        let frames: Vec<_> = input.into_iter().filter_map(|b| f.push(b)).collect();
        assert!(frames[0].is_err());
        assert_eq!(frames[1].as_deref().unwrap(), "OK");
    }
}

#[test]
fn resource_limits_allow_existing_state_and_removal() {
    let mut c = client();
    for i in 0..255 {
        c.open(&format!("user{i}")).unwrap();
    }
    assert!(c.open("overflow").is_err());
    assert_eq!(c.open("USER0").unwrap(), 1);
    for i in 0..1100 {
        c.features.update(&[&format!("F{i}")]);
    }
    assert_eq!(c.features.tokens.len(), 1024);
    c.features.update(&["F0=updated", "-F1", "NEW"]);
    assert_eq!(c.features.get("F0", ""), "updated");
    assert!(c.features.tokens.contains_key("NEW"));
}
