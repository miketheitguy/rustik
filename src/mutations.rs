//! Small, deterministic parser corpus for ordinary tests on both OSes.
//! Mutate byte boundaries, including truncated and ill-formed UTF-8 input.
pub fn exercise(seed: &[u8], mut check: impl FnMut(&[u8])) {
    check(seed);
    let mut data = seed.to_vec();
    for i in 0..seed.len() {
        check(&seed[..i]);
        for byte in [
            0, 1, b'\r', b'\n', b' ', b'"', b'%', b':', b'/', 0x7f, 0x80, 0xff,
        ] {
            data[i] = byte;
            check(&data);
        }
        data[i] = seed[i];
    }
}
