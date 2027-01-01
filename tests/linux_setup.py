"""Check Linux first launch and the confined client in a disposable profile."""
from contextlib import contextmanager
import json
import os
from pathlib import Path
import pty
import socket
import subprocess
import sys
import tempfile
import termios
import time

from terminal import expect_screen, type_line


def check_confinement(pid):
    """Check every live thread, including workers already started before confinement."""
    # An existing container may already filter the test runner.
    parent = Path("/proc/self/status").read_text()
    inherited = int(next(row.split()[1] for row in parent.splitlines()
                         if row.startswith("Seccomp_filters:")))
    tasks = Path(f"/proc/{pid}/task")
    deadline = time.monotonic() + 5
    while True:
        pending = []
        for task in tasks.iterdir():
            try:
                status = (task / "status").read_text()
            except FileNotFoundError:
                continue  # A short-lived resolver may have exited.
            fields = dict(row.split(":", 1) for row in status.splitlines() if ":" in row)
            for name in ("CapEff", "CapInh", "CapPrm", "CapAmb"):
                if int(fields[name], 16):
                    pending.append((task.name, name))
            if (int(fields["NoNewPrivs"]) != 1 or int(fields["Seccomp"]) != 2
                    or int(fields["Seccomp_filters"]) <= inherited):
                pending.append((task.name, "no_new_privs/seccomp"))
        if not (tasks / str(pid)).exists():
            raise RuntimeError("Process exited during confinement check")
        if not pending:
            return
        if time.monotonic() >= deadline:
            raise AssertionError(pending)
        time.sleep(0.05)


def check_worker(pid):
    children = Path(f"/proc/{pid}/task/{pid}/children")
    worker, = children.read_text().split()
    worker = int(worker)
    check_confinement(worker)
    if Path(f"/proc/{worker}/comm").read_text().strip() != "rustik-ident":
        raise AssertionError("Expected the ident worker")
    return worker


def run(binary, home, port, *, default_path=False):
    base = home / (".config" if default_path else "config")
    config = base / "rustik/config.json"
    env = dict(HOME=str(home), TERM="xterm-256color", LANG="C.UTF-8", PATH=os.defpath)
    if not default_path:
        env["XDG_CONFIG_HOME"] = str(base)
    with client(binary, env) as (master, pid):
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
        check_confinement(pid)
        type_line(master, "/set RealName 東京")
        expect_screen(master, b"restart")
        assert json.loads(config.read_text())["RealName"] == "東京"


@contextmanager
def client(binary, env):
    master, slave = pty.openpty()
    try:
        termios.tcsetwinsize(slave, (24, 100))
        with subprocess.Popen([binary], stdin=slave, stdout=slave, stderr=slave, env=env) as proc:
            try:
                yield master, proc.pid
                type_line(master, "/quit")
                assert proc.wait(timeout=10) == 0
            finally:
                if proc.poll() is None:
                    proc.kill()
    finally:
        os.close(master)
        os.close(slave)


@contextmanager
def confined_pair(binary, config, env):
    profile = json.loads(config.read_text())
    profile.update(IdentEnabled=True, IdentUser="fixture", IdentLocalPort=9113)
    config.write_text(json.dumps(profile))
    with client(binary, env) as (master, pid):
        expect_screen(master, b"offline")
        check_confinement(pid)
        yield master, pid, check_worker(pid)


if __name__ == "__main__":
    # Reserve an unused loopback port without listening. Fixed port 1 can
    # time out under WSL instead of refusing the connection immediately.
    with tempfile.TemporaryDirectory() as folder, socket.socket() as unused:
        unused.bind(("127.0.0.1", 0))
        run(sys.argv[1], Path(folder), unused.getsockname()[1])
        config = Path(folder) / "config/rustik/config.json"
        env = dict(HOME=folder, XDG_CONFIG_HOME=str(Path(folder) / "config"),
                   TERM="xterm-256color", LANG="C.UTF-8", PATH=os.defpath)
        with confined_pair(sys.argv[1], config, env):
            print("PASS client and ident thread capabilities, no_new_privs and seccomp filters")
    print("PASS Linux UTF-8 setup, private profile and confined editing")
