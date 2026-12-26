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
        arch_flags='-Z branch-protection=bti,pac-ret,gcs'
        native_flags='-mbranch-protection=standard'
        ;;
    *) echo "Unsupported release target $target" >&2; exit 1 ;;
esac
prefix=
if [[ "$host" != "$target" ]]; then
    prefix="${target%%-*}-linux-gnu-"
    target_key=${target//-/_}
    export "CC_$target_key=${prefix}gcc" "AR_$target_key=${prefix}ar"
    export "CARGO_TARGET_${target_key^^}_LINKER=${prefix}gcc"
fi
export CARGO_TARGET_DIR="${CARGO_TARGET_DIR:-$PWD/target/linux}"
unset CARGO_ENCODED_RUSTFLAGS
export RUSTFLAGS="-C relocation-model=pic -C relro-level=full -Z stack-protector=all $arch_flags"
export RUSTFLAGS="$RUSTFLAGS -C link-arg=-Wl,-z,now,-z,relro,-z,noexecstack,-z,separate-code,-z,text"
# A loader must also honor the ELF property. Never mark incompatible libraries by force.
if [[ "${RUSTIK_CFI:-0}" == 1 ]]; then
    RUSTFLAGS="$RUSTFLAGS -Z unstable-options -C linker-features=+lld -C linker-plugin-lto -Z sanitizer=cfi -Z sanitizer-ignorelist=$PWD/packaging/linux/cfi.ignore"
    echo "LLVM CFI uses rust-lld, without the GNU memory-seal ELF property." >&2
else
    RUSTFLAGS="$RUSTFLAGS -Z unstable-options -C linker-features=-lld -C link-arg=-fuse-ld=bfd"
    if "${prefix}ld.bfd" --help | grep -- '-z memory-seal' >/dev/null; then
        RUSTFLAGS="$RUSTFLAGS -C link-arg=-Wl,-z,memory-seal"
        export RUSTIK_REQUIRE_SEAL=1
    else
        echo "ld.bfd lacks -z memory-seal. ELF mapping sealing unavailable." >&2
    fi
fi
native="-O2 -fPIC -U_FORTIFY_SOURCE -D_FORTIFY_SOURCE=3 -fstack-protector-all -fstack-clash-protection $native_flags"
export "CFLAGS_${target//-/_}=$native"
cargo +"$toolchain" build --locked --release --bin rustik --target "$target" \
    --features hardened -Zbuild-std=std,panic_abort
binary="$CARGO_TARGET_DIR/$target/release/rustik"
python3 tests/elf.py "$binary"
echo "Hardened executable $binary"
