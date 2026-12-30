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
                let raw = if verb == "PART" {
                    format!("PART {} :{reason}", rooms.join(","))
                } else {
                    command.clone()
                };
                assert_eq!(
                    c.input(&format!("/raw {raw}")).is_ok(),
                    count <= limit,
                    "{raw}"
                );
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

#[test]
fn proposed_unicode_casemapping_is_negotiated() {
    let mut c = client();
    assert!(!c.features.same("CAFÉ", "cafe\u{301}"));
    feed(&mut c, ":s 005 me CASEMAPPING=rfc7613 :ok");
    assert!(c.features.same("CAFÉ", "cafe\u{301}"));
    assert!(c.features.same("#ＦＯＯ", "#foo"));
    assert!(c.features.matches("#CAFÉ*", "#cafe\u{301}42"));
    assert!(!c.features.same("[Sam]", "{sam}"));
    feed(&mut c, ":me JOIN #Café");
    feed(&mut c, ":Éva JOIN #CAFE\u{301}");
    feed(&mut c, ":op MODE #café +o éVA");
    assert_eq!(c.current().users["Éva"], "@");
    feed(&mut c, ":s 005 me -CASEMAPPING :ok");
    assert!(!c.features.same("CAFÉ", "cafe\u{301}"));
    assert!(c.features.same("[Sam]", "{sam}"));
}

#[test]
fn mode_arity_limits_exceptions_and_extbans() {
    let mut c = client();
    feed(&mut c, ":me JOIN #a");
    feed(
        &mut c,
        ":s 005 me CHANMODES=bXJ,k,l,imnst EXCEPTS=X INVEX=J MAXLIST=bXJ:2 EXTBAN=~,qa MODES=4 :ok",
    );
    for (cmd, line) in [
        ("/invex", "MODE #a +J"),
        ("/except #a", "MODE #a +X"),
        ("/except ~a:account", "MODE #a +X ~a:account"),
        ("/invex ~q", "MODE #a +J ~q"),
        ("/uninvex Dan", "MODE #a -J Dan!*@*"),
        ("/unexcept ~a:account", "MODE #a -X ~a:account"),
        ("/mode #a +bX-J m1 m2 m3", "MODE #a +bX-J m1 m2 m3"),
        ("/mode #a +lk-i 12 abc", "MODE #a +lk-i 12 abc"),
        ("/mode #a -l", "MODE #a -l"),
    ] {
        assert_eq!(c.input(cmd).unwrap(), [line]);
    }
    for bad in [
        "/mode #a +bXJ a b c",
        "/raw MODE #a +bXJ a b c",
        "/ban A B C",
        "/mode #a +o",
        "/mode #a +l",
        "/mode #a -l 20",
        "/mode #a +i someone",
    ] {
        assert!(c.input(bad).is_err(), "{bad}");
    }
}

#[test]
fn snapshots_and_live_mask_changes_do_not_overwrite_each_other() {
    let mut c = client();
    feed(&mut c, ":me JOIN #a");
    feed(&mut c, ":s 005 me MAXLIST=beI:1 :ok");
    for (mode, row, end) in [('b', 367, 368), ('e', 348, 349), ('I', 346, 347)] {
        let query = format!("MODE #a +{mode}");
        c.track_query(&Message::parse(&query).unwrap(), std::time::Instant::now());
        feed(&mut c, &format!(":s {row} me #a *!*@one"));
        feed(
            &mut c,
            &format!(":op MODE #a -{mode}+{mode} *!*@two *!*@three"),
        );
        feed(&mut c, &format!(":s {row} me #a *!*@two who 1600000000"));
        feed(&mut c, &format!(":s {end} me #a :done"));
        let got = c.current().masks.lines();
        assert!(got.contains(&format!("+{mode} *!*@one")));
        assert!(!got.contains(&format!("+{mode} *!*@two")));
        assert!(got.contains(&format!("+{mode} *!*@three")));
        feed(&mut c, &format!(":s {end} me #a :empty"));
        assert!(!c.current().masks.lines().iter().any(|s| s.starts_with('+')));
    }
    feed(&mut c, ":op MODE #a +b user!*@*");
    c.input("/masks").unwrap();
    assert_eq!(c.current().log.back().unwrap().body, "+b user!*@*");
    feed(&mut c, ":op KICK #a me :removed");
    assert!(!c.current().masks.lines()[0].starts_with('+'));
}

#[test]
fn safe_channel_creator_lifecycle() {
    let mut c = client();
    feed(&mut c, ":s 005 me CHANTYPES=#!&+ :ok");
    assert_eq!(c.input("/join !!test").unwrap(), ["JOIN !!test"]);
    assert_eq!(
        feed(&mut c, ":me JOIN !ABCDEtest"),
        ["MODE !ABCDEtest O", "MODE !ABCDEtest"]
    );
    assert_eq!(c.input("/creator").unwrap(), ["MODE !ABCDEtest O"]);
    feed(&mut c, ":s 325 me !ABCDEtest Ada");
    assert_eq!(c.current().creator.as_deref(), Some("Ada"));
    feed(&mut c, ":ada NICK :Bea");
    assert_eq!(c.current().creator.as_deref(), Some("Bea"));
    feed(&mut c, ":Bea PART !ABCDEtest");
    assert!(c.current().creator.is_none());
    feed(&mut c, ":s MODE !ABCDEtest +Oo me me");
    assert_eq!(c.current().users["me"], "@");
    assert_eq!(c.current().creator.as_deref(), Some("me"));
    feed(&mut c, ":me PART !ABCDEtest");
    assert!(c.current().creator.is_none());
}

#[test]
fn interleaved_queries_have_independent_deadlines_and_tabs() {
    use std::time::{Duration, Instant};
    let mut c = client();
    let now = Instant::now();
    for (i, request) in ["WHOIS a,b", "WHOIS s Bob", "WHOWAS Carol", "LIST"]
        .iter()
        .enumerate()
    {
        feed(&mut c, &format!(":me JOIN #q{i}"));
        c.track_query(&Message::parse(request).unwrap(), now);
    }
    for (i, line, body) in [
        (1, ":s 319 me A :@#lab  ", "A  @#lab"),
        (4, ":s 322 me #x 6 :topic data", "#x  6 users  topic data"),
        (2, ":s 313 me bob :Operator message", "Operator message"),
        (3, ":s 314 me Carol u h * :real", "real"),
        (1, ":s 318 me a :end A", "end A"),
        (3, ":s 369 me Carol :done", "done"),
        (1, ":s 318 me b :end B", "end B"),
        (4, ":s 323 me :done", "done"),
    ] {
        feed(&mut c, line);
        assert!(
            c.buffers[i].log.back().unwrap().body.ends_with(body),
            "{line}"
        );
    }
    assert!(!c.expire_queries(now + Duration::from_secs(29)));
    assert!(c.expire_queries(now + Duration::from_secs(30)));
    assert_eq!(c.buffers[2].log.back().unwrap().body, "WHOIS Bob timed out");
    feed(&mut c, ":s 318 me Bob :late");
    assert!(c.buffers[0].log.back().unwrap().body.ends_with("late"));
    for i in 0..1000 {
        feed(&mut c, &format!(":s 353 me = #other{i} :Ann Ben"));
        feed(&mut c, &format!(":s 366 me #other{i} :done"));
    }
    assert_eq!(c.buffers.len(), 5);
}

#[test]
fn outgoing_command_grammar_and_utf8_limits() {
    let mut c = client();
    c.features.update(&["USERLEN=3"]);
    assert_eq!(
        c.input("/user 日🌍xy 0 * My Name").unwrap(),
        ["USER 日🌍x 0 * :My Name"]
    );
    assert_eq!(
        c.input("/cap req server-time multi-prefix").unwrap(),
        ["CAP req :server-time multi-prefix"]
    );
    assert_eq!(
        c.input("/userhost a b c d e f").unwrap(),
        ["USERHOST a b c d e", "USERHOST f"]
    );
    assert_eq!(
        c.input("/ison a b c d e f g h i j k l m n o p").unwrap(),
        ["ISON a b c d e f g h i j k l m n o", "ISON p"]
    );
    assert_eq!(c.input("/ping a b").unwrap(), ["PING :a b"]);
    for bad in [
        "/raw PART #a missing colon",
        "/raw USERHOST a b c d e f",
        "/raw PRIVMSG #a",
        "/join 0 key",
        "/join #a key,extra",
        "/nick",
        "/ping :",
        "/raw MODE",
        "/whois",
        "/kill no_reason",
        "/raw INVITE onlyone",
    ] {
        assert!(c.input(bad).is_err(), "{bad}");
    }
}

#[test]
fn capability_refresh_and_identity_updates() {
    let mut c = client();
    feed(&mut c, ":s CAP me LIST :echo-message");
    feed(&mut c, ":s CAP me LIST * :message-tags");
    assert!(c.login.enabled.contains("echo-message"));
    feed(&mut c, ":s CAP me LIST :multi-prefix");
    assert_eq!(c.login.enabled.len(), 2);
    assert!(!c.login.enabled.contains("echo-message"));
    feed(&mut c, ":s 900 me me!u@host account :ok");
    assert_eq!(c.login.account.as_deref(), Some("account"));
    feed(&mut c, ":s 901 me me!u@host :ok");
    assert!(c.login.account.is_none());
    feed(&mut c, ":me JOIN #chat");
    feed(&mut c, ":Al JOIN #chat user :Alice");
    for (line, text) in [
        (":Al AWAY :lunch", "lunch"),
        (":Al CHGHOST new host", "new@host"),
        (":Al SETNAME :Alice Example", "Alice Example"),
        (":Al ACCOUNT Alice", "logged in as Alice"),
        (":Al ACCOUNT *", "logged out"),
        (":Al AWAY", "is back"),
    ] {
        feed(&mut c, line);
        assert!(c.current().log.back().unwrap().body.ends_with(text));
    }
    feed(&mut c, ":s 442 me #chat :not joined");
    assert!(!c.current().joined);
}

#[test]
fn all_indexed_numeric_examples_survive_framing_and_dispatch() {
    let expected = inventory("numerics");
    let mut seen = BTreeSet::new();
    for row in include_str!("../tests/numerics.txt").lines() {
        assert!(seen.insert(row[..3].to_owned()));
        for prefix in [":s ", "", "@time=2026-12-25T03:04:05Z :s "] {
            let mut c = client();
            feed(&mut c, ":me JOIN #lab");
            feed(&mut c, ":me JOIN !ABCDEroom");
            for b in &mut c.buffers {
                b.clear_history();
            }
            let mut f = Framer::default();
            let wire = format!("{prefix}{row}\r\n");
            let mut lines = wire.bytes().filter_map(|b| f.push(b));
            let line = lines.next().unwrap().unwrap();
            assert!(lines.next().is_none());
            let msg = Message::parse(&line).unwrap();
            assert!(c.receive(&msg).unwrap().is_empty(), "{row}");
            let lab = &c.buffers[1];
            match msg.command.as_str() {
                "005" => assert_eq!(c.features.get("NETWORK", ""), "Fixture"),
                "221" => assert_eq!(c.user_modes, "iw"),
                "305" => assert!(!c.away),
                "306" => assert!(c.away),
                "324" => assert_eq!(lab.modes[&'l'], "10"),
                "325" => assert_eq!(c.current().creator.as_deref(), Some("Ada")),
                "332" => assert_eq!(lab.topic, "Café 🌐"),
                "329" | "331" | "333" | "346" | "347" | "348" | "349" | "367" | "368" => {
                    assert!(
                        c.buffers.iter().all(|b| b.log.is_empty() && b.unread == 0),
                        "{row}"
                    );
                }
                "353" => assert_eq!(lab.users["Ada"], "@"),
                "366" => {
                    assert!(lab.users.contains_key("me"));
                    assert!(c.buffers.iter().all(|b| b.log.is_empty()));
                }
                "381" => assert!(c.user_modes.contains('o')),
                "442" => assert!(!lab.joined),
                "900" => assert_eq!(c.login.account.as_deref(), Some("account")),
                "901" => assert!(c.login.account.is_none()),
                _ => assert!(c.buffers.iter().any(|b| !b.log.is_empty()), "{row}"),
            }
            assert_eq!(feed(&mut c, "PING :still alive"), ["PONG :still alive"]);
        }
    }
    assert_eq!(seen, expected);
}

#[test]
fn nickname_reuse_during_names_preserves_the_original_privileges() {
    let mut c = client();
    for line in [
        ":me JOIN #a",
        ":s 353 me = #a :me @Old +Sam",
        ":Old NICK New",
        ":Old JOIN #a",
        ":op MODE #a +vo Old Sam",
        ":s 353 me = #a :Bob",
        ":s 366 me #a :done",
    ] {
        feed(&mut c, line);
    }
    assert_eq!(c.current().users["New"], "@");
    assert_eq!(c.current().users["Old"], "+");
    assert_eq!(c.current().users["Sam"], "@+");
}

#[test]
fn names_timeout_retains_live_updates_and_releases_pending_changes() {
    let mut c = client();
    feed(&mut c, ":me JOIN #lab");
    feed(&mut c, ":s 353 me = #lab :me Ada");
    feed(&mut c, ":Bob JOIN #lab");
    assert!(c.expire_queries(std::time::Instant::now() + std::time::Duration::from_secs(31)));
    assert!(c.current().users.contains_key("Bob"));
    feed(&mut c, ":s 353 me = #lab :me Ada");
    feed(&mut c, ":s 366 me #lab :end");
    assert!(!c.current().users.contains_key("Bob"));
}

#[test]
fn mask_refresh_never_publishes_a_partial_snapshot() {
    let mut c = client();
    feed(&mut c, ":me JOIN #lab");
    for round in 0..2 {
        c.track_query(
            &Message::parse("MODE #lab +b").unwrap(),
            std::time::Instant::now(),
        );
        for i in 0..1500 {
            feed(&mut c, &format!(":s 367 me #lab mask{i}"));
        }
        feed(&mut c, ":s 368 me #lab :done");
        let list = c.current().masks.lines();
        assert_eq!(list.iter().filter(|s| s.starts_with("+b")).count(), 1500);
        assert_eq!(list.len(), 1500 + round);
    }
    feed(&mut c, ":s 367 me #lab new");
    feed(&mut c, ":s 368 me #lab :done");
    assert_eq!(c.current().masks.lines(), ["+b new"]);
}

#[test]
fn stable_reply_destination_survives_rename_but_never_name_reuse() {
    let mut c = client();
    c.input("/query Ada").unwrap();
    let request = Message::parse("WHOIS Bob").unwrap();
    c.track_query(&request, std::time::Instant::now());
    feed(&mut c, ":Ada NICK :Bea");
    feed(&mut c, ":s 313 me Bob :operator");
    assert_eq!(c.current().log.back().unwrap().body, "operator");
    c.input("/close").unwrap();
    c.input("/query Bea").unwrap();
    feed(&mut c, ":s 318 me Bob :done");
    assert!(c.current().log.is_empty());
    assert!(c.buffers[0].log.back().unwrap().body.ends_with("done"));
}

#[test]
fn large_search_and_single_entries_preserve_existing_history() {
    let mut c = client();
    c.info("keep");
    for i in 0..10000 {
        c.current_mut()
            .users
            .insert(format!("long_nickname_for_testing_{i}"), String::new());
    }
    c.input("/find *").unwrap();
    assert!(c.current().log.back().unwrap().body.contains("showing 100"));
    c.info("x".repeat(256 * 1024));
    assert_eq!(c.current().log.front().unwrap().body, "keep");
    assert!(
        c.current()
            .log
            .iter()
            .map(|e| e.sender.len() + e.body.len())
            .sum::<usize>()
            <= 256 * 1024
    );
}
