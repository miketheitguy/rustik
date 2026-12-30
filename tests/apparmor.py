"""Run as a regular user with a fresh, disposable /home directory."""
import ctypes
import json
import os
from pathlib import Path
import pty
import socket
import subprocess
import sys
import termios

import linux_setup
from terminal import expect_screen, type_line


CLIENT = "/usr/bin/rustik"


def check_label(pid, name, mode):
    label = Path(f"/proc/{pid}/attr/current").read_text().strip()
    assert label == f"{name} ({mode})", (pid, label)


def check_pair(home, config, mode, upgrade, password):
    # Observe exec attachment and the real Px transition, not just loaded names.
    profile = json.loads(config.read_text())
    profile.update(IdentEnabled=True, IdentUser="fixture", IdentLocalPort=9113)
    env = dict(HOME=str(home), TERM="xterm-256color", LANG="C.UTF-8")
    if password:
        profile.update(UseServerPassword=True)
        env["RUSTIK_SERVER_PASSWORD_FILE"] = str(config.with_name("server-password"))
    config.write_text(json.dumps(profile))
    master, slave = pty.openpty()
    try:
        termios.tcsetwinsize(slave, (24, 100))
        with subprocess.Popen([CLIENT], stdin=slave, stdout=slave, stderr=slave, env=env) as proc:
            try:
                expect_screen(master, b"offline")
                check_label(proc.pid, "rustik", mode)
                children = Path(f"/proc/{proc.pid}/task/{proc.pid}/children")
                worker, = children.read_text().split()
                check_label(int(worker), "rustik-ident", mode)
                if upgrade:
                    subprocess.run(["sudo", "dpkg", "-i", upgrade], check=True)
                    check_label(proc.pid, "rustik", "enforce")
                    check_label(int(worker), "rustik-ident", "enforce")
                    type_line(master, "/set Nick AfterUpgrade")
                    expect_screen(master, b"restart")
                    assert json.loads(config.read_text())["Nick"] == "AfterUpgrade"
                    print("PASS live client and worker switched to enforce on upgrade")
                type_line(master, "/quit")
                assert proc.wait(timeout=10) == 0
            finally:
                if proc.poll() is None:
                    proc.kill()
    finally:
        os.close(master)
        os.close(slave)
    print(f"PASS installed client and ident worker labels ({mode})", flush=True)


def denied(operation, *args):
    try:
        operation(*args)
    except PermissionError:
        return
    raise AssertionError(f"Unexpected AppArmor permission for {args}")


def check_hid_policy(name):
    # Ask the kernel about resolved paths without requiring a USB device.
    # sysfs uses a four-digit vendor ID, while HID_ID in uevent uses eight.
    read, write = 1 << 2, 1 << 1  # AA_MAY_READ and AA_MAY_WRITE in sys/apparmor.h
    prefix = b"label\0" + name.encode() + b"\0\x02"  # AA_CLASS_FILE
    for vendor in ("1050", "1234"):
        for entry in ("uevent", "report_descriptor"):
            path = f"/sys/devices/pci0000:00/usb1/1-1/1-1:1.2/0003:{vendor}:0407.0001/{entry}"
            with open("/sys/kernel/security/apparmor/.access", "r+b", buffering=0) as query:
                query.write(prefix + path.encode())
                result = dict(line.split() for line in query.read().splitlines())
            allowed = int(result[b"allow"], 16) & ~int(result[b"deny"], 16)
            expected = read if name == "rustik" and vendor == "1050" else 0
            assert allowed & (read | write) == expected, (name, path, result)


def check_data_files(name, root):
    # Use the normal home layout, outside the integration fixtures' overrides.
    for first in "0123456789abcdef":
        path = root / f"yubikey-{first}{'0' * 63}.json"
        if name == "rustik":
            with path.open("xb") as output:
                output.write(b"fixture")
            assert path.read_bytes() == b"fixture"
        else:
            denied(os.open, path, os.O_RDONLY)
            denied(os.open, path, os.O_WRONLY)
    if name == "rustik":
        for suffix in ("json", "JSON", "JsOn"):
            path = root / "themes" / f"Example.{suffix}"
            path.write_bytes(b"fixture")
            assert path.read_bytes() == b"fixture"
        for slot in ("a" * 63, "a" * 65, "0" * 63 + "g", "A" * 64):
            denied(os.open, root / f"yubikey-{slot}.json", os.O_CREAT | os.O_WRONLY)
        denied(os.open, root / "themes/Example.txt", os.O_CREAT | os.O_WRONLY)


def probe(name, config, unrelated, mode, password):
    # Use a short-lived child without Landlock or seccomp to attribute each
    # denial to AppArmor. No access to actual user secrets is attempted.
    lib = ctypes.CDLL("libapparmor.so.1", use_errno=True)
    if mode == "enforce":
        check_hid_policy(name)
    lib.aa_change_profile.argtypes = [ctypes.c_char_p]
    if lib.aa_change_profile(name.encode()) != 0:
        raise OSError(ctypes.get_errno(), "aa_change_profile")
    with Path("/usr/bin/" + name).open("rb") as binary:
        assert binary.read(4) == b"\x7fELF"
    if mode == "complain":
        assert unrelated.read_bytes() == b"fixture"
        return
    check_data_files(name, unrelated.parent / ".rustik")
    secret = config.with_name("server-password")
    if password and name == "rustik":
        assert secret.read_bytes() == b"fixture\n"
    else:
        denied(os.open, secret, os.O_RDONLY)
    denied(os.open, secret, os.O_WRONLY)
    denied(os.open, config.with_name("other-password"), os.O_RDONLY)
    if name == "rustik":
        assert config.read_bytes()
        # Include the provider's dependencies even on runners without USB.
        fido = ctypes.CDLL("libfido2.so.1")
        fido.fido_init.restype = None
        fido.fido_init(0)
    else:
        denied(os.open, config, os.O_RDONLY)
    denied(os.open, unrelated, os.O_RDONLY)
    denied(os.open, unrelated, os.O_WRONLY)
    denied(os.execv, "/bin/sh", ["sh", "-c", "exit 99"])


def run(home, scenario, upgrade=None):
    mode = "complain" if scenario in ("complain", "upgrade") else "enforce"
    password = scenario == "password"
    assert scenario in ("complain", "upgrade", "enforce", "password")
    assert (scenario == "upgrade") == bool(upgrade)
    assert os.getuid() != 0 and mode in ("complain", "enforce")
    assert home.parent == Path("/home") and home.name.startswith("rustik-test.")
    assert not any(home.iterdir()), "Expected a dedicated empty guest home"
    config = home / ".config/rustik/config.json"
    with socket.socket() as unused:
        unused.bind(("127.0.0.1", 0))
        linux_setup.run(CLIENT, home, unused.getsockname()[1], default_path=True)
        for name in ("server-password", "other-password"):
            with config.with_name(name).open("xb") as out:
                os.fchmod(out.fileno(), 0o600)
                out.write(b"fixture\n")
        check_pair(home, config, mode, upgrade, password)
    if upgrade:
        return
    unrelated = home / "unrelated"
    unrelated.write_bytes(b"fixture")
    for name in ("rustik", "rustik-ident"):
        child = os.fork()
        if child == 0:
            try:
                probe(name, config, unrelated, mode, password)
            except Exception:
                import traceback
                traceback.print_exc()
                os._exit(1)
            os._exit(0)
        assert os.waitpid(child, 0)[1] == 0, name
    print(f"PASS isolated AppArmor file and execution probes ({scenario})")


if __name__ == "__main__":
    if not __debug__:
        raise RuntimeError("Run with assertions enabled")
    run(Path(sys.argv[1]), *sys.argv[2:])
