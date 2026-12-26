use std::env;

fn main() {
    println!("cargo:rerun-if-changed=build.rs");
    if env::var("PROFILE").as_deref() != Ok("release") {
        return;
    }
    let return_protection = match env::var("TARGET").as_deref() {
        Ok("x86_64-pc-windows-msvc") => ["-C", "link-arg=/CETCOMPAT"],
        Ok("aarch64-pc-windows-msvc") => ["-Z", "branch-protection=bti,pac-ret,b-key"],
        _ => return,
    };

    // Environment overrides can replace Cargo's target flags completely.
    let flags = env::var("CARGO_ENCODED_RUSTFLAGS").unwrap_or_default();
    let args: Vec<_> = flags.split('\x1f').collect();
    if env::var_os("CARGO_FEATURE_HARDENED").is_none() {
        println!(
            "cargo:warning=For stack-protected Windows releases run ./packaging/windows/release.ps1"
        );
        return;
    }
    for pair in [
        ["-Z", "stack-protector=all"],
        ["-C", "control-flow-guard=yes"],
        ["-C", "relocation-model=pic"],
        ["-C", "link-arg=/DYNAMICBASE"],
        ["-C", "link-arg=/HIGHENTROPYVA"],
        ["-C", "link-arg=/NXCOMPAT"],
        ["-C", "link-arg=/LARGEADDRESSAWARE"],
        ["-C", "link-arg=/GUARD:CF"],
        return_protection,
    ] {
        assert!(
            args.windows(2).any(|w| w == pair),
            "Missing {} {}. Run ./packaging/windows/release.ps1 without rustflags overrides",
            pair[0],
            pair[1]
        );
    }
}
