"""Check Linux first launch and the confined client in a disposable profile."""
import json
import os
from pathlib import Path
import pty
import socket
import subprocess
import sys
import tempfile
import termios

from terminal import expect_screen, type_line


def run(binary, home, port, *, default_path=False):
    base = home / (".config" if default_path else "config")
    config = base / "rustik/config.json"
    env = dict(HOME=str(home), TERM="xterm-256color", LANG="C.UTF-8", PATH=os.defpath)
    if not default_path:
        env["XDG_CONFIG_HOME"] = str(base)
    master, slave = pty.openpty()
    try:
        termios.tcsetwinsize(slave, (24, 100))
        with subprocess.Popen([binary], stdin=slave, stdout=slave, stderr=slave, env=env) as proc:
            try:
                expect_screen(master, b"Nickname")
                type_line(master, "Étoile")
                expect_screen(master, b"Alternate nickname")
                type_line(master, "Backup")
                expect_screen(master, b"IRC username")
                type_line(master, "star")
                expect_screen(master, b"Real name")
                type_line(master, "A Star")
                expect_screen(master, b"@example.invalid")
                type_line(master, "")
                expect_screen(master, b"Network number or name")
                type_line(master, "0")
                expect_screen(master, b"Server")
                type_line(master, "127.0.0.1")
                expect_screen(master, b"TLS port")
                type_line(master, str(port))
                expect_screen(master, b"offline")
                assert config.stat().st_mode & 0o777 == 0o600
                assert config.parent.stat().st_mode & 0o777 == 0o700
                saved = json.loads(config.read_text())
                assert saved.pop("Email").endswith("@example.invalid")
                assert saved == dict(Server="127.0.0.1", Port=port, Nick="Étoile",
                                     AltNick="Backup", User="star", RealName="A Star")
                status = Path(f"/proc/{proc.pid}/status").read_text()
                fields = dict(row.split(":", 1) for row in status.splitlines() if ":" in row)
                for name in ("CapEff", "CapInh", "CapPrm", "CapAmb"):
                    assert int(fields[name], 16) == 0, name
                assert int(fields["NoNewPrivs"]) == 1 and int(fields["Seccomp"]) == 2
                type_line(master, "/set RealName 東京")
                expect_screen(master, b"restart")
                assert json.loads(config.read_text())["RealName"] == "東京"
                type_line(master, "/quit")
                assert proc.wait(timeout=5) == 0
            finally:
                if proc.poll() is None:
                    proc.kill()
    finally:
        os.close(master)
        os.close(slave)


if __name__ == "__main__":
    # Reserve an unused loopback port without listening. Fixed port 1 can
    # time out under WSL instead of refusing the connection immediately.
    with tempfile.TemporaryDirectory() as folder, socket.socket() as unused:
        unused.bind(("127.0.0.1", 0))
        run(sys.argv[1], Path(folder), unused.getsockname()[1])
    print("PASS Linux UTF-8 setup, private profile, confined editing and capability sets")
