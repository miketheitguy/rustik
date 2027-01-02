#!/usr/bin/env bash
# Install a test CA only inside a private mount namespace. Run the requested
# test as an ordinary user, including the unmodified release executables.
set -euo pipefail
export PATH=/usr/sbin:/usr/bin:/sbin:/bin
if [[ $EUID != 0 || $# -lt 2 || $1 == -* ]] || ! uid=$(id -u -- "$1") || [[ $uid == 0 ]]; then
    echo 'Usage: sudo bash tests/linux_trust.sh "$USER" python3 tests/terminal.py BINARY' >&2
    exit 2
fi
exec unshare --mount --propagation private -- bash -euc '
    user=$1
    shift
    # Never write through the original path, even if mount fails.
    dir=/etc/ssl/certs
    mount -t tmpfs -o nodev,nosuid,noexec,mode=0755,size=2m tmpfs "$dir"
    (
        cd "$dir"
        umask 077
        openssl req -new -x509 -newkey ec -pkeyopt ec_paramgen_curve:P-256 -nodes -days 1 \
            -subj /CN=Rustik-loopback-CA -addext basicConstraints=critical,CA:TRUE \
            -keyout ca.key -out ca-certificates.crt
        openssl req -new -newkey ec -pkeyopt ec_paramgen_curve:P-256 -nodes \
            -subj /CN=localhost -keyout rustik-loopback.key -out server.csr
        printf "%s\n" basicConstraints=critical,CA:FALSE subjectAltName=IP:127.0.0.1 \
            extendedKeyUsage=serverAuth > extensions
        openssl x509 -req -in server.csr -CA ca-certificates.crt -CAkey ca.key \
            -days 1 -extfile extensions -out rustik-loopback.crt
        chmod 0644 ca-certificates.crt rustik-loopback.crt
        chown -- "$user" rustik-loopback.key
    )
    mount -o remount,ro,nodev,nosuid,noexec "$dir"
    # Keep the parent terminal size from overriding the fixture PTY.
    exec runuser -u "$user" -- setsid --wait "$@"
' bash "$@"
