"""Exercise the real binary over a native PTY and a loopback IRC connection."""
import base64
import os
import queue
from pathlib import Path
import select
import shutil
import socket
import ssl
import subprocess
import sys
import tempfile
import threading
import time

if os.name == "nt":
    from winpty import Backend, PtyProcess
else:
    import pty
    import termios


def expect_screen(fd, marker):
    data = bytearray()
    deadline = time.monotonic() + 5
    while marker not in data:
        timeout = max(0, deadline - time.monotonic())
        if os.name == "nt":
            try:
                data.extend(fd.output.get(timeout=timeout))
            except queue.Empty:
                raise AssertionError((marker, data[-800:]))
            continue
        assert select.select([fd], [], [], timeout)[0], (marker, data[-500:])
        data.extend(os.read(fd, 16384))
    return data


def exchange(server, terminal, context, version, group):
    with context.wrap_socket(server, server_side=True) as secured:
        assert secured.version() == version, secured.version()
        assert "ECDHE" in secured.cipher()[0] or version == "TLSv1.3"
        if group and hasattr(secured, "group"):
            assert secured.group().lower() == group.lower(), secured.group()
        irc_session(secured, terminal)
        print(version, group or "default group", secured.cipher()[0])


def irc_session(server, terminal):
    def type_line(line):
        if os.name == "nt":
            terminal.write(line + "\r")
        else:
            os.write(terminal, (line + "\r").encode())

    with server.makefile("rb") as reader:
        def expect(line):
            received = reader.readline()
            assert received == (line + "\r\n").encode(), (received, line)

        def send(line):
            server.sendall((line + "\r\n").encode())

        expect("CAP LS 302")
        expect("NICK Tester")
        expect("USER rustik 0 * :rustik")
        send("PING :a b")
        expect("PONG :a b")
        send(":s CAP * LS * :multi-prefix")
        send(":s CAP * LS :server-time sasl=EXTERNAL,PLAIN")
        expect("CAP REQ :multi-prefix server-time sasl")
        send(":s CAP * ACK :multi-prefix server-time sasl")
        if server.context.verify_mode == ssl.CERT_REQUIRED:
            assert server.getpeercert()["subject"][0][0] == ("commonName", "Tester")
            expect("AUTHENTICATE EXTERNAL")
            send("AUTHENTICATE +")
            expect("AUTHENTICATE +")
        else:
            expect("AUTHENTICATE PLAIN")
            send("AUTHENTICATE +")
            data = base64.b64encode("\0Tester\0test-秘密".encode()).decode("ascii")
            expect("AUTHENTICATE " + data)
        send(":s 903 Tester :SASL authentication successful")
        expect("CAP END")
        send(":s 001 Tester :welcome")
        expect("JOIN #lab")
        send(":s 005 Tester NETWORK=Lab PREFIX=(ov)@+ UTF8ONLY :are supported")
        send(":Tester!a@localhost JOIN :#lab")
        send(":s 353 Tester = #lab :Tester @Ada")
        send(":s 366 Tester #lab :end")
        send("@time=2026-01-01T12:34:56Z :Ada!u@h PRIVMSG #lab :\x1b]0;bad\x07\x04123456你好")
        screen = expect_screen(terminal, "你好".encode())
        assert b"\x1b[38;2;18;52;86m" in screen
        assert b"\x1b]0;bad" not in screen
        assert b"12:34" in screen
        server.sendall(b":Ada!u@h PRIVMSG #lab :legacy-caf\xe9\r\n")
        warning = expect_screen(terminal, b"invalid UTF-8")
        assert b"legacy-caf" not in warning
        send("PING :東京🌐")
        expect("PONG :東京🌐")
        type_line("café 🌍")
        expect("PRIVMSG #lab :café 🌍")
        type_line("/me waves")
        expect("PRIVMSG #lab :\x01ACTION waves\x01")
        type_line("/rgb 09aaff 你好")
        expect("PRIVMSG #lab :\x0409aaff你好\x0f")
        type_line("/quit bye")
        expect("QUIT :bye")
        expect_screen(terminal, b"\x1b[?1049l")


def windows_test(listener, args, context, version, group):
    proc = PtyProcess.spawn(args, dimensions=(24, 100), backend=Backend.ConPTY)
    proc.output = queue.Queue()

    def drain():
        try:
            while data := proc.read(16384):
                proc.output.put(data.encode())
        except (EOFError, ConnectionError):
            pass

    threading.Thread(target=drain, daemon=True).start()
    try:
        server, _ = listener.accept()
        with server:
            server.settimeout(5)
            exchange(server, proc, context, version, group)
        assert proc.wait() == 0
    finally:
        proc.close(force=True)
    print("Loopback IRC and Windows ConPTY test passed")


def run(binary, cert, context, version, group=None, identity=None):
    with socket.socket() as listener:
        listener.bind(("127.0.0.1", 0))
        listener.settimeout(8)
        listener.listen()
        args = [binary, "127.0.0.1", "Tester", "--ca-file", str(cert), "--port",
                str(listener.getsockname()[1]), "--join", "#lab"]
        if identity:
            args.extend(["--sasl-external", "--client-cert", str(identity[0]), "--client-key", str(identity[1])])
        else:
            args.extend(["--sasl", "Tester"])
        if os.name == "nt":
            return windows_test(listener, args, context, version, group)
        master, slave = pty.openpty()
        termios.tcsetwinsize(slave, (24, 100))
        original = termios.tcgetattr(slave)
        with subprocess.Popen(args, stdin=slave, stdout=slave, stderr=slave,
                              env=dict(os.environ, TERM="xterm-256color", COLORTERM="truecolor")) as proc:
            try:
                server, _ = listener.accept()
                with server:
                    server.settimeout(5)
                    exchange(server, master, context, version, group)
                assert proc.wait(timeout=5) == 0
                assert termios.tcgetattr(slave) == original
            finally:
                if proc.poll() is None:
                    proc.kill()
    os.close(master)
    os.close(slave)
    print("Loopback IRC and xterm PTY test passed")


def main(binary):
    os.environ["RUSTIK_SASL_PASSWORD"] = "test-秘密"
    openssl = shutil.which("openssl") or r"C:\Program Files\Git\usr\bin\openssl.exe"
    with tempfile.TemporaryDirectory() as tmp:
        cert, key = Path(tmp) / "tls.pem", Path(tmp) / "key.pem"
        subprocess.run([
            openssl, "req", "-new", "-x509", "-newkey", "ec", "-pkeyopt",
            "ec_paramgen_curve:P-256", "-nodes", "-days", "1",
            "-subj", "/CN=localhost", "-addext", "subjectAltName=IP:127.0.0.1",
            "-addext", "basicConstraints=critical,CA:FALSE",
            "-keyout", str(key), "-out", str(cert),
        ], check=True)
        context = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
        context.load_cert_chain(cert, key)
        run(binary, cert, context, "TLSv1.3")
        context.maximum_version = ssl.TLSVersion.TLSv1_2
        for cipher in ("AES256-GCM-SHA384", "AES128-GCM-SHA256", "CHACHA20-POLY1305"):
            context.set_ciphers("ECDHE-ECDSA-" + cipher)
            run(binary, cert, context, "TLSv1.2")
        if hasattr(context, "set_groups") and ssl.OPENSSL_VERSION_INFO >= (3, 5):
            context.maximum_version = ssl.TLSVersion.TLSv1_3
            for group in ("X25519MLKEM768", "SecP384r1MLKEM1024", "SecP256r1MLKEM768", "X25519"):
                context.set_groups(group)
                run(binary, cert, context, "TLSv1.3", group)

        client, secret = Path(tmp) / "client.pem", Path(tmp) / "client-key.pem"
        subprocess.run([
            openssl, "req", "-new", "-x509", "-newkey", "ec", "-pkeyopt",
            "ec_paramgen_curve:P-256", "-nodes", "-days", "1",
            "-subj", "/CN=Tester", "-addext", "extendedKeyUsage=clientAuth",
            "-addext", "basicConstraints=critical,CA:FALSE",
            "-keyout", str(secret), "-out", str(client),
        ], check=True)
        mtls = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
        mtls.load_cert_chain(cert, key)
        mtls.verify_mode = ssl.CERT_REQUIRED
        mtls.load_verify_locations(cafile=str(client))
        run(binary, cert, mtls, "TLSv1.3", identity=(client, secret))
        mtls.maximum_version = ssl.TLSVersion.TLSv1_2
        run(binary, cert, mtls, "TLSv1.2", identity=(client, secret))
        print("SASL EXTERNAL passed with a verified client certificate")


if __name__ == "__main__":
    main(str(Path(sys.argv[1]).resolve()))
