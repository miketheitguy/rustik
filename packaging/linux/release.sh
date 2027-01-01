#!/usr/bin/env bash
# GNU/Linux release. Keep host build scripts separate from target instrumentation.
set -euo pipefail
cd "$(dirname "$0")/../.."
toolchain=nightly-2026-10-01
host=$(rustc +"$toolchain" -vV | sed -n 's/^host: //p')
target=${RUSTIK_TARGET:-$host}
case "$target" in
    x86_64-unknown-linux-gnu)
        arch_flags='-Z cf-protection=full'
        native_flags='-fcf-protection=full'
        ;;
    aarch64-unknown-linux-gnu)
        arch_flags='-Z branch-protection=bti,pac-ret,leaf,gcs'
        native_flags='-mbranch-protection=pac-ret+leaf+bti'
        ;;
    *) echo "Unsupported release target $target" >&2; exit 1 ;;
esac
cfi=${RUSTIK_CFI-1}
if [[ "$cfi" != 0 && "$cfi" != 1 ]]; then
    echo "RUSTIK_CFI must be 0 or 1" >&2
    exit 1
fi
prefix=
target_key=${target//-/_}
if [[ "$host" != "$target" ]]; then
    prefix="${target%%-*}-linux-gnu-"
    export "CARGO_TARGET_${target_key^^}_LINKER=${prefix}gcc"
fi
# cc-rs otherwise prefers Clang when linker-plugin LTO is active. Its ThinLTO
# objects can conflict with Rust's CFI unit splitting. Keep AWS-LC native.
export "CC_$target_key=${prefix}gcc" "AR_$target_key=${prefix}ar"
# Preserve guarded control stack support on newer GCC toolchains.
if [[ "$target" == aarch64-* ]] && "${prefix}gcc" "$native_flags+gcs" -E -x c /dev/null >/dev/null 2>&1; then
    native_flags+='+gcs'
fi
export CARGO_TARGET_DIR="${CARGO_TARGET_DIR:-$PWD/target/linux}"
unset CARGO_ENCODED_RUSTFLAGS RUSTIK_REQUIRE_SEAL
export RUSTFLAGS="-C relocation-model=pic -C relro-level=full -Z stack-protector=all $arch_flags"
RUSTFLAGS="$RUSTFLAGS -Z ub-checks=yes -C link-arg=-Wl,--fatal-warnings"
export RUSTFLAGS="$RUSTFLAGS -C link-arg=-Wl,-z,now,-z,relro,-z,noexecstack,-z,separate-code,-z,text"
# A loader must also honor the ELF property. Never mark incompatible libraries by force.
if [[ "$cfi" == 1 ]]; then
    # GCC looks for ld.lld in its compiler search path. Use the host's
    # bundled LLD for both native and cross-target LLVM bitcode.
    lld_dir="$(rustc +"$toolchain" --print sysroot)/lib/rustlib/$host/bin/gcc-ld"
    [[ -x "$lld_dir/ld.lld" ]] || { echo "Missing $lld_dir/ld.lld" >&2; exit 1; }
    export COMPILER_PATH="$lld_dir${COMPILER_PATH:+:$COMPILER_PATH}"
    RUSTFLAGS="$RUSTFLAGS -Z unstable-options -C linker-features=+lld -C linker-plugin-lto -Z sanitizer=cfi"
    # Use the linked getrandom entry point. The libc fallback through dlsym
    # is outside LLVM's CFI type graph and traps on first use.
    RUSTFLAGS="$RUSTFLAGS --cfg=getrandom_backend=\"linux_getrandom\""
    # Cargo hashes the flag string but cannot detect edits to the ignorelist.
    cfi_hash=$(sha256sum packaging/linux/cfi.ignore)
    RUSTFLAGS="$RUSTFLAGS -C metadata=${cfi_hash%% *}"
    # Preserve spaces in the absolute ignorelist path across dependency builds.
    export CARGO_ENCODED_RUSTFLAGS="${RUSTFLAGS// /$'\x1f'}"$'\x1f-Z\x1f'"sanitizer-ignorelist=$PWD/packaging/linux/cfi.ignore"
    unset RUSTFLAGS
    echo "LLVM CFI uses rust-lld, without the GNU memory-seal ELF property." >&2
else
    echo "Building $target without LLVM CFI using GNU ld." >&2
    RUSTFLAGS="$RUSTFLAGS -Z unstable-options -C linker-features=-lld -C link-arg=-fuse-ld=bfd"
    if "${prefix}ld.bfd" --help | grep -- '-z memory-seal' >/dev/null; then
        RUSTFLAGS="$RUSTFLAGS -C link-arg=-Wl,-z,memory-seal"
        export RUSTIK_REQUIRE_SEAL=1
    else
        echo "ld.bfd lacks -z memory-seal. ELF mapping sealing unavailable." >&2
    fi
fi
native="-O2 -fPIC -U_FORTIFY_SOURCE -D_FORTIFY_SOURCE=3 -fstack-protector-all -fstack-clash-protection -ftrivial-auto-var-init=zero -fzero-call-used-regs=used-gpr $native_flags"
export "CFLAGS_$target_key=$native"
cargo +"$toolchain" --config .cargo/linux-nightly.toml build --locked --release --bin rustik --bin rustik-ident --example cfi_probe --target "$target" \
    --features hardened -Zbuild-std=std,panic_abort
binary="$CARGO_TARGET_DIR/$target/release/rustik"
python3 tests/elf.py "$binary"
python3 tests/elf.py "$binary-ident"
echo "Hardened executable $binary"
