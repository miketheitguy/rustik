"""Run two independent IRC servers on loopback from unpacked Ubuntu packages."""
from contextlib import contextmanager
import os
from pathlib import Path
import socket
import subprocess
import sys
import tempfile
import time

from terminal import expect_screen, launch, type_line


@contextmanager
def daemon(name, root, home):
    with socket.socket() as reserve:
        reserve.bind(("127.0.0.1", 0))
        port = reserve.getsockname()[1]
    config = home / "ircd.conf"
    if name == "ngircd":
        config.write_text(f"""[Global]
Name = irc.rustik.test
Listen = 127.0.0.1
Ports = {port}
PidFile = {home}/ngircd.pid
MotdPhrase = test
[Options]
Ident = no
DNS = no
PAM = no
""", encoding="utf8")
        args = ["-n", "-f", str(config)]
    else:
        config.write_text(f"""<server name="irc.rustik.test" id="001" network="TestIRC" description="Local test">
<path configdir="{home}" datadir="{home}" logdir="{home}" moduledir="{root}/usr/lib/inspircd/modules">
<bind address="127.0.0.1" port="{port}" type="clients">
<connect name="test" allow="127.0.0.1" resolvehostnames="no" useident="no">
""", encoding="utf8")
        args = ["--nofork", "--nopid", "--nolog", "--config", str(config)]
    env = dict(os.environ, LD_LIBRARY_PATH=str(root / "usr/lib/x86_64-linux-gnu"))
    with subprocess.Popen([root / "usr/sbin" / name, *args], cwd=home, env=env,
                          stdout=subprocess.PIPE, stderr=subprocess.STDOUT) as proc:
        try:
            for _ in range(100):
                if proc.poll() is not None:
                    raise RuntimeError(proc.stdout.read().decode(errors="replace")[-1500:])
                try:
                    peer = socket.create_connection(("127.0.0.1", port), timeout=8)
                    break
                except ConnectionRefusedError:
                    time.sleep(0.05)
            else:
                raise TimeoutError(name)
            with peer:
                yield peer, port
        finally:
            proc.terminate()
            try:
                proc.wait(timeout=3)
            except subprocess.TimeoutExpired:
                proc.kill()


def scenario(binary, home, peer, port):
    def send(line):
        peer.sendall((line + "\r\n").encode())

    with peer.makefile("rb") as reader:
        def until(marker):
            for _ in range(100):
                raw = reader.readline()
                assert raw, f"EOF before {marker}"
                line = raw.decode("utf8").rstrip("\r\n")
                if line.startswith("PING "):
                    send("PONG " + line[5:])
                if marker in line:
                    return line
            raise AssertionError(marker)

        send("NICK Observer")
        send("USER obs 0 * :Δείγμα")
        until(" 001 Observer ")
        send("JOIN #lab")
        until(" 366 Observer #lab ")

        # A bound, non-listening port makes startup fail locally. Switch to
        # the daemon using explicit plaintext on loopback with no secrets.
        with socket.socket() as closed:
            closed.bind(("127.0.0.1", 0))
            profile = dict(Server="127.0.0.1", Port=closed.getsockname()[1], Nick="Tester",
                           LinuxSandbox={"ExtraPorts": [port]})

            def exercise(terminal):
                expect_screen(terminal, b"offline")
                type_line(terminal, f"/connect irc://127.0.0.1:{port}/lab")
                assert until(" JOIN ").startswith(":Tester!")
                send("PRIVMSG #lab :Καλημέρα")
                expect_screen(terminal, "Καλημέρα".encode())
                type_line(terminal, "café 🌍")
                assert until(" PRIVMSG #lab :café 🌍").startswith(":Tester!")
                type_line(terminal, "/msg Observer سلام")
                assert until(" PRIVMSG Observer :سلام").startswith(":Tester!")
                type_line(terminal, "/whois Observer")
                expect_screen(terminal, "Δείγμα".encode())
                send("MODE #lab +o Tester")
                # Both Tester and :Tester are valid final parameters.
                assert until(" MODE #lab +o ").rsplit(" ", 1)[1].removeprefix(":") == "Tester"
                type_line(terminal, "/topic #lab 霜降")
                assert until(" TOPIC #lab ").rstrip().endswith("霜降")
                type_line(terminal, "/ban #lab *!*@unused.invalid")
                assert "unused.invalid" in until(" MODE #lab +b ")
                type_line(terminal, "/unban #lab *!*@unused.invalid")
                assert "unused.invalid" in until(" MODE #lab -b ")
                type_line(terminal, "/nick NewTester")
                assert "NewTester" in until(" NICK ")
                type_line(terminal, "/kick #lab Observer 拜拜")
                assert "拜拜" in until(" KICK #lab Observer ")
                type_line(terminal, "/invite Observer #lab")
                until(" INVITE Observer ")
                send("JOIN #lab")
                until(" 366 Observer #lab ")
                type_line(terminal, "/part #lab all done")
                assert until(" PART #lab").startswith(":NewTester!")
                type_line(terminal, "/quit done")
                expect_screen(terminal, b"\x1b[?1049l")

            launch(binary, home, profile, exercise)


if __name__ == "__main__":
    for server in ("ngircd", "inspircd"):
        with tempfile.TemporaryDirectory() as tmp:
            with daemon(server, Path(sys.argv[2]).resolve(), Path(tmp)) as (connection, number):
                scenario(str(Path(sys.argv[1]).resolve()), Path(tmp), connection, number)
                print("PASS", server, "registration, JOIN, chat, WHOIS, TOPIC, MODE, bans, NICK, KICK, INVITE, rejoin, PART, exit")
