//! Independent CC0 interoperability fixtures. See tests/README.md.
use crate::{
    features::Features,
    wire::{Message, userhost},
};
use serde_json::Value;

fn cases(input: &str) -> Vec<Value> {
    serde_json::from_str(input).unwrap()
}

fn atoms(v: &Value) -> Message<'_> {
    let tags = v["tags"]
        .as_object()
        .into_iter()
        .flatten()
        .map(|(k, s)| (k.as_str(), s.as_str().unwrap().to_owned()))
        .collect();
    let params = v["params"]
        .as_array()
        .into_iter()
        .flatten()
        .map(|p| p.as_str().unwrap())
        .collect();
    Message {
        tags,
        source: v["source"].as_str().unwrap_or_default(),
        command: v["verb"].as_str().unwrap().into(),
        params,
    }
}

#[test]
fn split() {
    for test in cases(include_str!("../tests/msg-split.json")) {
        let line = test["input"].as_str().unwrap();
        let msg = Message::parse(line).unwrap();
        let expected = atoms(&test["atoms"]);
        assert_eq!(
            msg.command,
            expected.command.to_ascii_uppercase(),
            "{line:?}"
        );
        assert_eq!(msg.params, expected.params, "{line:?}");
        assert_eq!(msg.tags, expected.tags, "{line:?}");
        assert_eq!(msg.source, expected.source, "{line:?}");
    }
}

#[test]
fn join() {
    for test in cases(include_str!("../tests/msg-join.json")) {
        let line = atoms(&test["atoms"]).to_string();
        assert!(
            test["matches"]
                .as_array()
                .unwrap()
                .iter()
                .any(|s| *s == line),
            "{line:?}"
        );
    }
}

#[test]
fn source_parts() {
    for test in cases(include_str!("../tests/userhost-split.json")) {
        let src = test["source"].as_str().unwrap();
        let field = |key: &str| test["atoms"][key].as_str().unwrap_or_default();
        assert_eq!(userhost(src), (field("nick"), field("user"), field("host")));
    }
}

#[test]
fn wildcard_masks() {
    let f = Features::default();
    for test in cases(include_str!("../tests/mask-match.json")) {
        let mask = test["mask"].as_str().unwrap();
        for (key, expected) in [("matches", true), ("fails", false)] {
            for name in test[key].as_array().unwrap() {
                assert_eq!(
                    f.matches(mask, name.as_str().unwrap()),
                    expected,
                    "{mask}  {name}"
                );
            }
        }
    }
}
