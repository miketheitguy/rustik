use std::env;

fn main() {
    println!("cargo:rerun-if-changed=build.rs");
    if env::var("PROFILE").as_deref() != Ok("release") {
        return;
    }
    let flags = env::var("CARGO_ENCODED_RUSTFLAGS").unwrap_or_default();
    let args: Vec<_> = flags.split('\x1f').collect();
    if env::var("CARGO_CFG_TARGET_OS").as_deref() == Ok("linux") {
        if env::var_os("CARGO_FEATURE_HARDENED").is_none() {
            println!(
                "cargo:warning=For hardened Linux releases run bash packaging/linux/release.sh"
            );
            return;
        }
        println!("cargo:rerun-if-env-changed=RUSTIK_CFI");
        let branch = match env::var("CARGO_CFG_TARGET_ARCH").as_deref() {
            Ok("x86_64") => "cf-protection=full",
            Ok("aarch64") => "branch-protection=bti,pac-ret,leaf,gcs",
            _ => panic!("Unsupported hardened Linux architecture"),
        };
        let cfi = match env::var("RUSTIK_CFI").as_deref() {
            Ok("1") | Err(env::VarError::NotPresent) => true,
            Ok("0") => false,
            _ => panic!("RUSTIK_CFI must be 0 or 1"),
        };
        if cfi {
            println!("cargo:rerun-if-changed=packaging/linux/cfi.ignore");
            assert!(
                args.windows(2).any(|w| w == ["-Z", "sanitizer=cfi"])
                    && args.windows(2).any(|w| w == ["-C", "linker-plugin-lto"]),
                "Missing LLVM CFI or linker-plugin LTO. Run bash packaging/linux/release.sh"
            );
        }
        for pair in [
            ["-Z", "ub-checks=yes"],
            ["-C", "link-arg=-Wl,--fatal-warnings"],
            ["-Z", "stack-protector=all"],
            ["-Z", branch],
            ["-C", "relocation-model=pic"],
            ["-C", "relro-level=full"],
            [
                "-C",
                "link-arg=-Wl,-z,now,-z,relro,-z,noexecstack,-z,separate-code,-z,text",
            ],
        ] {
            assert!(
                args.windows(2).any(|w| w == pair),
                "Missing {} {}. Run bash packaging/linux/release.sh",
                pair[0],
                pair[1]
            );
        }
        return;
    }
    let return_protection = match env::var("TARGET").as_deref() {
        Ok("x86_64-pc-windows-msvc") => ["-C", "link-arg=/CETCOMPAT"],
        Ok("aarch64-pc-windows-msvc") => ["-Z", "branch-protection=bti,pac-ret,leaf,b-key"],
        _ => return,
    };

    // Environment overrides can replace Cargo's target flags completely.
    if env::var_os("CARGO_FEATURE_HARDENED").is_none() {
        println!(
            "cargo:warning=For stack-protected Windows releases run ./packaging/windows/release.ps1"
        );
        return;
    }
    // Use LOAD_LIBRARY_SEARCH_DEFAULT_DIRS even before main. Packaged apps
    // need the Windows package dependency graph to resolve VCLibs.
    if env::var_os("CARGO_FEATURE_MSIX").is_none() {
        println!("cargo:rustc-link-arg-bin=rustik=/DEPENDENTLOADFLAG:0x1000");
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
