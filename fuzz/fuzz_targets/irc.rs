#![no_main]

use libfuzzer_sys::fuzz_target;

// Compile the production parsers without the terminal, networking or KSPs.
#[allow(dead_code)]
#[path = "../../src/features.rs"]
mod features;
#[allow(dead_code)]
#[path = "../../src/wire.rs"]
mod wire;

fuzz_target!(|data: &[u8]| {
    let mut framer = wire::Framer::default();
    let mut features = features::Features::default();
    for &byte in data.iter().chain(b"\n") {
        if let Some(Ok(line)) = framer.push(byte) {
            assert!(!line.contains(['\0', '\n']));
            if let Some(message) = wire::Message::parse(&line) {
                let _ = wire::userhost(message.source);
                if message.command == "005" {
                    features.update(message.params.get(1..).unwrap_or_default());
                }
                let _ = features.user(message.arg(0));
                let _ = features.changes(message.arg(1), &message.params);
            }
            if wire::validate(&line).is_ok() {
                assert!(!line.contains('\r'));
                assert!(line.len() <= 4096 + 510);
            }
        }
    }
    // Malformed input must never poison the next complete frame.
    assert_eq!(
        b"PING :ok\r\n"
            .iter()
            .find_map(|&b| framer.push(b))
            .unwrap()
            .unwrap(),
        "PING :ok"
    );
});
