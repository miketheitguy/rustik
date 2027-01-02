#!/usr/bin/env bash
# Build native or cross-target unsigned Debian packages entirely on GNU/Linux.
set -euo pipefail
cd "$(dirname "$0")/../.."
root=$PWD
apparmor=${RUSTIK_APPARMOR:-1}
case "$apparmor" in
    0|1) ;;
    *) echo 'RUSTIK_APPARMOR must be 0 or 1' >&2; exit 1 ;;
esac
all=false
check=false
for arg in "$@"; do
    case "$arg" in
        --check) check=true ;;
        --all) all=true ;;
        *) echo "Usage: bash packaging/linux/build-deb.sh [--all] [--check]" >&2; exit 2 ;;
    esac
done
if $all; then
    targets=(aarch64-unknown-linux-gnu x86_64-unknown-linux-gnu)
    for target in "${targets[@]}"; do
        RUSTIK_TARGET="$target" bash packaging/linux/build-deb.sh --check
    done
    if ! $check; then
        for target in "${targets[@]}"; do
            RUSTIK_TARGET="$target" bash packaging/linux/build-deb.sh
        done
    fi
    exit 0
fi
toolchain=nightly-2026-10-01
# Non-interactive WSL launches do not load the user's shell profile.
if ! command -v rustup >/dev/null && [[ -x "${CARGO_HOME:-$HOME/.cargo}/bin/rustup" ]]; then
    export PATH="${CARGO_HOME:-$HOME/.cargo}/bin:$PATH"
fi
missing=()
for tool in rustup rustc cargo gcc g++ make cmake readelf python3 dpkg dpkg-deb dpkg-shlibdeps; do
    command -v "$tool" >/dev/null || missing+=("$tool")
done
if ((${#missing[@]})); then
    echo "Missing Linux tools: ${missing[*]}. See packaging/linux/README.md." >&2
    exit 1
fi
if ! rustup toolchain list | grep -E "^$toolchain-" >/dev/null ||
   ! rustup component list --toolchain "$toolchain" --installed | grep '^rust-src' >/dev/null; then
    echo "Run: rustup toolchain install $toolchain --profile minimal --component rust-src" >&2
    exit 1
fi
host=$(rustc +"$toolchain" -vV | sed -n 's/^host: //p')
target=${RUSTIK_TARGET:-$host}
case "$target" in
    x86_64-unknown-linux-gnu) arch=amd64; machine='Advanced Micro Devices X86-64' ;;
    aarch64-unknown-linux-gnu) arch=arm64; machine=AArch64 ;;
    *) echo "Unsupported Debian target: $target" >&2; exit 1 ;;
esac
if [[ ${RUSTIK_CFI-1} != 1 ]]; then
    echo "Debian packages require CFI enabled." >&2
    exit 1
fi
runner=()
if [[ "$host" != "$target" ]]; then
    cpu=${target%%-*}
    gnu="$cpu-linux-gnu"
    for tool in "$gnu-gcc" "$gnu-ar" "$gnu-objdump" "qemu-$cpu" dpkg-architecture; do
        command -v "$tool" >/dev/null || missing+=("$tool")
    done
    for file in libc.so libc.so.6 libgcc_s.so.1; do
        [[ -f /usr/$gnu/lib/$file ]] || missing+=("/usr/$gnu/lib/$file")
    done
    if ((${#missing[@]})); then
        echo "Missing $arch cross-build prerequisites: ${missing[*]}. See packaging/linux/README.md." >&2
        exit 1
    fi
    runner=(--qemu "$cpu")
fi
version=$(cargo +"$toolchain" metadata --locked --no-deps --format-version 1 |
    python3 -c 'import json, sys
project, = (p for p in json.load(sys.stdin)["packages"] if p["name"] == "rustik")
print(project["version"])')
dpkg --validate-version "$version"
if $check; then
    echo "Debian build prerequisites found for rustik $version ($arch)"
    exit 0
fi

if [[ -z ${CARGO_TARGET_DIR:-} && -n ${WSL_DISTRO_NAME:-} ]]; then
    # Keep Rust build intermediates off the Windows mount.
    export CARGO_TARGET_DIR="${XDG_CACHE_HOME:-$HOME/.cache}/rustik/target/linux"
else
    export CARGO_TARGET_DIR=${CARGO_TARGET_DIR:-"$root/target/linux"}
fi
RUSTIK_TARGET="$target" bash packaging/linux/release.sh
release="$CARGO_TARGET_DIR/$target/release"
python3 tests/cfi.py "$release/examples/cfi_probe" enabled "${runner[@]}"

# Stage on a Linux filesystem so dpkg sees the intended Unix modes under WSL.
work=$(mktemp -d /tmp/rustik-deb.XXXXXXXX)
trap 'rm -rf -- "$work"' EXIT
stage="$work/package"
install -d -m 0755 "$stage/DEBIAN" "$stage/usr/bin" "$work/debian"
for name in rustik rustik-ident; do
    if ! LC_ALL=C readelf -h "$release/$name" | grep -E "Machine: +$machine$" >/dev/null; then
        echo "Expected $arch ELF for $name" >&2
        exit 1
    fi
    install -m 0755 "$release/$name" "$stage/usr/bin/$name"
done
if [[ $apparmor == 1 ]]; then
    policy=packaging/linux/apparmor
    for path in abstractions/rustik-runtime usr.bin.rustik usr.bin.rustik-ident; do
        install -Dm644 "$policy/${path##*/}" "$stage/etc/apparmor.d/$path"
        echo "/etc/apparmor.d/$path" >> "$stage/DEBIAN/conffiles"
    done
    for script in postinst postrm; do
        install -m 0755 "$policy/$script" "$stage/DEBIAN/$script"
    done
fi
# Compute runtime dependencies from the ELF pair and the target libraries.
cat > "$work/debian/control" <<'EOF'
Source: rustik
Section: net
Priority: optional
Maintainer: Rustik <rustik@rustik.invalid>

Package: rustik
Architecture: amd64 arm64
Description: UTF-8 terminal IRC client with optional ident support
EOF
scan=(dpkg-shlibdeps -O package/usr/bin/rustik package/usr/bin/rustik-ident)
if [[ "$host" == "$target" ]]; then
    deps=$(cd "$work" && "${scan[@]}")
else
    deps=$(cd "$work" && CC="$gnu-gcc" dpkg-architecture -a"$arch" -c \
        "${scan[@]}" -l"/usr/$gnu/lib")
    # Cross sysroot symbols may name the builder's packages. Preserve version
    # bounds but depend on the corresponding runtime packages on the target.
    deps=${deps//libgcc-s1-$arch-cross/libgcc-s1}
    deps=${deps//libc6-$arch-cross/libc6}
    deps=${deps//:$arch/}
fi
if [[ "$deps" != shlibs:Depends=?* || "$deps" == *$'\n'* || "$deps" == *-cross* ]]; then
    echo "Could not determine Debian runtime dependencies" >&2
    exit 1
fi
cat > "$stage/DEBIAN/control" <<EOF
Package: rustik
Version: $version
Section: net
Priority: optional
Architecture: $arch
Maintainer: Rustik <rustik@rustik.invalid>
Depends: ca-certificates, ${deps#shlibs:Depends=}
Suggests: libfido2-1
Description: UTF-8 terminal IRC client with optional ident support
 Includes the matching rustik-ident worker. Strict sandboxing requires
 Linux 6.12 or newer with Landlock ABI 6, MDWE and mseal.
EOF
file="rustik_${version}_${arch}.deb"
dpkg-deb --root-owner-group --build "$stage" "$work/$file"
dpkg-deb --info "$work/$file"
dpkg-deb --contents "$work/$file"
dpkg-deb --extract "$work/$file" "$work/verify"
for name in rustik rustik-ident; do
    cmp "$release/$name" "$work/verify/usr/bin/$name"
done
if [[ $apparmor == 1 ]]; then
    python3 tests/apparmor_package.py "$work/$file"
fi
out="$root/target/deb"
mkdir -p "$out"
install -m 0644 "$work/$file" "$out/$file"
cmp "$work/$file" "$out/$file"
sha256sum "$out/$file"
