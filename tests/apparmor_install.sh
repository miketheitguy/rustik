#!/usr/bin/env bash
# Changes system policy and installs/removes a package. Disposable Ubuntu only.
set -euo pipefail
if [[ $EUID == 0 || $# != 2 || $1 != --disposable-guest || ! -f $2 ]]; then
    echo "Run as a regular user in a fresh guest: $0 --disposable-guest PACKAGE.deb" >&2
    exit 2
fi
deb=$(realpath "$2")
cd "$(dirname "$0")/.."
policy=/etc/apparmor.d
client=usr.bin.rustik
worker=usr.bin.rustik-ident
binary=/usr/bin/rustik

sudo aa-enabled
uname -mr
test "$(dpkg-deb -f "$deb" Package)" = rustik
test "$(dpkg-deb -f "$deb" Architecture)" = "$(dpkg --print-architecture)"
test -f "$policy/abi/4.0"
for path in "$binary" "$binary-ident" "$policy/abstractions/rustik-runtime" \
    "$policy"/{,local/,force-complain/,disable/}{"$client","$worker"}; do
    if [[ -e "$path" || -L "$path" ]]; then
        echo "Guest already contains $path" >&2
        exit 1
    fi
done
if sudo grep -Eq '^rustik(-ident)? ' /sys/kernel/security/apparmor/profiles; then
    echo "Guest already has a Rustik profile loaded" >&2
    exit 1
fi
python3 tests/apparmor_package.py "$deb"

# Exercise dpkg's version transitions without fetching an old release. Keep
# the same binaries and vary only the version, policy and maintainer scripts.
fixtures=$(mktemp -d)
version=$(dpkg-deb -f "$deb" Version)
dpkg-deb -R "$deb" "$fixtures/old"
sed -i '/^Version:/s/$/~test2/' "$fixtures/old/DEBIAN/control"
echo '# Older packaged policy' >> "$fixtures/old$policy/$client"
dpkg-deb --root-owner-group -b "$fixtures/old" "$fixtures/old.deb"
mkdir -p "$fixtures/plain/DEBIAN"
cp -r "$fixtures/old/usr" "$fixtures/plain/"
sed '/^Version:/s/~test2$/~test1/' "$fixtures/old/DEBIAN/control" > "$fixtures/plain/DEBIAN/control"
dpkg-deb --root-owner-group -b "$fixtures/plain" "$fixtures/plain.deb"

installed_version() {
    test "$(dpkg-query -W -f='${Version}' rustik)" = "$1"
}

new_home() {
    local folder
    folder=$(sudo mktemp -d /home/rustik-test.XXXXXXXX)
    sudo chown "$(id -u):$(id -g)" "$folder"
    echo "$folder"
}

check_loaded() {
    for profile in rustik rustik-ident; do
        sudo grep -Fx "$profile ($1)" /sys/kernel/security/apparmor/profiles
    done
}

sudo dpkg -i "$fixtures/plain.deb"
installed_version "$version~test1"
test ! -e "$policy/$client"
test ! -e "$policy/$worker"
sudo mkdir -p "$policy/disable" "$policy/force-complain"
sudo ln -s "../$client" "$policy/disable/$client"
sudo ln -s "../$worker" "$policy/force-complain/$worker"
sudo dpkg -i "$fixtures/old.deb"
installed_version "$version~test2"
sudo grep -Fx 'rustik-ident (complain)' /sys/kernel/security/apparmor/profiles
if sudo grep -q '^rustik ' /sys/kernel/security/apparmor/profiles; then
    echo "A disabled client profile was loaded" >&2
    exit 1
fi
sudo unlink "$policy/disable/$client"
sudo ln -s "../$client" "$policy/force-complain/$client"
sudo dpkg -i "$fixtures/old.deb"
check_loaded complain
python3 tests/apparmor.py "$(new_home)" complain
sudo unlink "$policy/force-complain/$client"
sudo unlink "$policy/force-complain/$worker"

# dpkg must preserve a locally edited worker and replace the unedited client.
echo '# Local worker setting' | sudo tee -a "$policy/$worker" >/dev/null
worker_before=$(sudo sha256sum "$policy/$worker")
sudo mkdir -p "$policy/local"
override="$policy/local/$client"
echo '# Local client settings' | sudo tee "$override" >/dev/null
before=$(sudo sha256sum "$override")
python3 tests/apparmor.py "$(new_home)" upgrade "$deb"
installed_version "$version"
check_loaded enforce
cmp "packaging/linux/apparmor/$client" "$policy/$client"
test "$worker_before" = "$(sudo sha256sum "$policy/$worker")"
test "$before" = "$(sudo sha256sum "$override")"
python3 tests/apparmor.py "$(new_home)" enforce

# The standard integration fixtures use a different custom HOME per test,
# plus an explicit RUSTIK_CONFIG, PEM files and disposable token store.
export TMPDIR
TMPDIR=$(new_home)
sudo tee -a "$override" >/dev/null <<EOF
owner @{HOME}/.config/rustik/server-password r,
owner $TMPDIR/tmp*/config.json rwk,
owner $TMPDIR/tmp*/.rustik/{,**} rwk,
owner $TMPDIR/tmp*/certificates/{,**} rwk,
owner $TMPDIR/tmp*/{client.pem,client-key.pem,pin,softhsm.conf} r,
owner $TMPDIR/tmp*/tokens/{,**} rwk,
/usr/lib/@{multiarch}/softhsm/libsofthsm2.so mr,
/usr/lib/@{multiarch}/libstdc++.so.* mr,
EOF
before=$(sudo sha256sum "$override")
# Reconfiguration must consume the new include and replace complain mode.
sudo dpkg -i "$deb"
check_loaded enforce
test "$before" = "$(sudo sha256sum "$override")"
python3 tests/apparmor.py "$(new_home)" password
sudo bash tests/linux_trust.sh "$(id -un)" env TMPDIR="$TMPDIR" python3 tests/terminal.py "$binary"
sudo bash tests/linux_trust.sh "$(id -un)" env TMPDIR="$TMPDIR" RUSTIK_TEST_SOFTHSM=/usr/lib/softhsm/libsofthsm2.so python3 tests/certificates.py "$binary"
sudo bash tests/linux_trust.sh "$(id -un)" env TMPDIR="$TMPDIR" python3 tests/ident.py "$binary"
sudo bash tests/linux_trust.sh "$(id -un)" env TMPDIR="$TMPDIR" python3 tests/conformance.py "$binary"
sudo dpkg --remove rustik
test ! -e "$binary"
test ! -e "$binary-ident"
test -f "$policy/$client"
test -f "$policy/$worker"
sudo dpkg --purge rustik
for file in "$client" "$worker" abstractions/rustik-runtime; do
    test ! -e "$policy/$file"
done
test "$before" = "$(sudo sha256sum "$override")"
for profile in "$client" "$worker"; do
    if sudo find /var/cache/apparmor -name "$profile" -print -quit | grep -q .; then
        echo "Stale cache for $profile" >&2
        exit 1
    fi
done
echo "PASS version upgrades, active session, override, reload, remove and purge"
