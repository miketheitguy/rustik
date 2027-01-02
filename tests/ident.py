"""Exercise ident over loopback only. Runs both address families on the same port."""
import json
import os
from pathlib import Path
import shutil
import socket
import struct
import subprocess
import sys
import tempfile
import time

from terminal import expect_screen, launch, loopback, tls_fixture, type_line


PORT = int(os.environ.get("RUSTIK_TEST_IDENT_PORT", "9113"))


def linux_worker_status(binary):
    """Check the actual release process after its sandbox and listener are active."""
    helper = Path(binary).with_name("rustik-ident")
    auto = PORT == 113
    env = dict(RUSTIK_IDENT_PORT=str(PORT), RUSTIK_IDENT_AUTO=str(int(auto)),
               RUSTIK_IDENT_GATEWAY_PORTS="[5000]")
    request = dict(id=1, peer="127.0.0.1:6697", user="test", seconds=10,
                   mode="Auto" if auto else "Direct")
    body = json.dumps({"Begin": request}).encode()
    parent, child = socket.socketpair()
    with parent, child, subprocess.Popen([helper], stdin=child, env=env) as worker:
        child.close()
        try:
            parent.settimeout(5)
            parent.sendall(struct.pack(">H", len(body)) + body)
            with parent.makefile("rb") as stream:
                size, = struct.unpack(">H", stream.read(2))
                assert size <= 1024
                reply = json.loads(stream.read(size))
            assert "listening" in reply["notice"], reply
            status = Path(f"/proc/{worker.pid}/status").read_text()
            fields = dict(line.split(":", 1) for line in status.splitlines() if ":" in line)
            start = int(Path("/proc/sys/net/ipv4/ip_unprivileged_port_start").read_text())
            for field in ("CapEff", "CapPrm", "CapInh", "CapAmb"):
                keep = auto and PORT < start and field in ("CapEff", "CapPrm")
                assert int(fields[field], 16) == (1 << 10 if keep else 0), field
            assert int(fields["Seccomp"]) == 2 and int(fields["NoNewPrivs"]) == 1
        finally:
            parent.close()
            try:
                worker.wait(timeout=6)
            except subprocess.TimeoutExpired:
                worker.kill()
                raise
        assert worker.returncode == 0
    print(f"PASS helper capabilities, seccomp and no_new_privs on TCP {PORT}")


def ident(host, client_port, server_port, expected):
    with socket.create_connection((host, PORT), timeout=3) as callback:
        callback.sendall(f"{client_port}, {server_port}\r\n".encode())
        with callback.makefile("rb") as reader:
            reply = reader.readline(256)
            assert reply == f"{client_port} , {server_port} : {expected}\r\n".encode(), reply


def unrelated_callback(client_port, server_port):
    # Same loopback network and correct ports, but not the IRC socket's peer.
    with socket.create_connection(("127.0.0.1", PORT), timeout=3,
                                  source_address=("127.0.0.2", 0)) as callback:
        try:
            callback.sendall(f"{client_port}, {server_port}\r\n".encode())
            assert callback.recv(256) == b"", "Unrelated host received an ident response"
        except (ConnectionResetError, ConnectionAbortedError, BrokenPipeError):
            pass


def closed(host):
    deadline = time.monotonic() + 4
    while True:
        try:
            with socket.create_connection((host, PORT), timeout=5):
                pass
        except ConnectionRefusedError:
            return
        if time.monotonic() >= deadline:
            raise AssertionError(f"Ident still listening on {host}")
        time.sleep(.05)


def registration(stream):
    stream.settimeout(5)
    with stream.makefile("rb") as reader:
        assert reader.readline() == b"CAP LS 302\r\n"
        assert reader.readline() == b"NICK Tester\r\n"
        assert reader.readline().startswith(b"USER ")


def welcome_without_ident(term, listener, port):
    # A second registration to the same peer and port must retire on 001,
    # independently of the other registrations sharing this listener.
    type_line(term, f"/connect irc://127.0.0.1:{port}")
    conn, source = listener.accept()
    with conn, conn.makefile("rb") as reader:
        registration(conn)
        conn.sendall(b":s CAP * LS :\r\n")
        assert reader.readline() == b"CAP END\r\n"
        conn.sendall(b":s 001 Tester :welcome\r\nPING :ready\r\n")
        assert reader.readline().strip() in (b"PONG :ready", b"PONG ready")
        ident("127.0.0.1", source[1], port, "ERROR : NO-USER")
        type_line(term, "/disconnect done")
        assert reader.readline() == b"QUIT :done\r\n"
        type_line(term, "/dropserver")


def main(binary):
    if sys.platform == "linux":
        linux_worker_status(binary)
    openssl = shutil.which("openssl") or r"C:\Program Files\Git\usr\bin\openssl.exe"
    with tempfile.TemporaryDirectory() as tmp, loopback() as first, loopback() as second, \
            socket.create_server(("::1", 0), family=socket.AF_INET6) as third:
        cert, _, context = tls_fixture(openssl, tmp, binary)
        a, b, c = [s.getsockname()[1] for s in (first, second, third)]
        for sock in (first, second, third):
            sock.settimeout(10)
        settings = dict(Server="127.0.0.1", Port=a, Nick="Tester",
                        IdentEnabled=True, IdentUser="alpha", IdentTimeoutSeconds=25, IdentLocalPort=PORT,
                        IdentGatewayMode="Auto" if PORT == 113 else "Direct",
                        IdentUsers={f"irc://127.0.0.1:{b}": "beta", f"irc://[::1]:{c}": "gamma"})
        if sys.platform == "linux":
            settings["LinuxSandbox"] = {"ExtraPorts": [b, c]}

        def exercise(term):
            expect_screen(term, b"offline")
            type_line(term, "/connect")
            conn, source = first.accept()
            unrelated_callback(source[1], a)
            ident("127.0.0.1", 1, a, "ERROR : NO-USER")
            with conn, context.wrap_socket(conn, server_side=True) as tls:
                registration(tls)
                type_line(term, f"/connect irc://127.0.0.1:{b}")
                plain, other = second.accept()
                with plain:
                    registration(plain)
                    unrelated_callback(other[1], b)
                    welcome_without_ident(term, second, b)
                    ident("127.0.0.1", 1, b, "ERROR : NO-USER")
                    ident("127.0.0.1", other[1], b, "USERID : OTHER,UTF-8 : beta")
                    ident("127.0.0.1", source[1], a, "USERID : OTHER,UTF-8 : alpha")
                    closed("127.0.0.1")
                    type_line(term, f"/connect irc://[::1]:{c}")
                    v6, peer = third.accept()
                    with v6:
                        registration(v6)
                        ident("::1", peer[1], c, "USERID : OTHER,UTF-8 : gamma")
                        closed("::1")
                        type_line(term, "/switch 1")
                        type_line(term, "/quit done")
                        assert tls.recv(1024) == b"QUIT :done\r\n"
                        assert plain.recv(1024) == b"QUIT\r\n"
                        assert v6.recv(1024) == b"QUIT\r\n"

        launch(binary, Path(tmp), settings, exercise, tls_cert=cert)
        print("PASS direct IRC peer only, pre-TLS callback, 001 retirement, concurrent ident, aliases, IPv4, IPv6, cleanup and switching")


if __name__ == "__main__":
    main(str(Path(sys.argv[1]).resolve()))
