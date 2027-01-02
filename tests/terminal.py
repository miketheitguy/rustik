"""Exercise system server trust and the interactive client on a native PTY."""
from functools import cache
from unittest.mock import patch
import base64
import errno
import hashlib
import json
import os
import queue
import re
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
    # Ratatui can reposition the cursor between adjacent wide graphemes.
    while marker not in data and marker not in re.sub(rb"\x1b\[[0-9;]*H", b"", data):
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


def type_line(terminal, line):
    if os.name == "nt":
        terminal.write(line + "\r")
    else:
        os.write(terminal, (line + "\r").encode())


def exchange(listener, terminal, context, version, group):
    startup = expect_screen(terminal, b"rustik")
    assert b"\x1b[?1002h" in startup and b"\x1b[?1006h" in startup, startup[:350]
    type_line(terminal, "/connect")
    exercise = version == "TLSv1.3" and not group and context.verify_mode == ssl.CERT_NONE
    for stage in (["disconnect", "reconnect", "url", "chat"] if exercise else ["chat"]):
        server, _ = listener.accept()
        with server, context.wrap_socket(server, server_side=True) as secured:
            secured.settimeout(5)
            assert secured.version() == version, secured.version()
            assert "ECDHE" in secured.cipher()[0] or version == "TLSv1.3"
            if group and hasattr(secured, "group"):
                assert secured.group().lower() == group.lower(), secured.group()
            irc_session(secured, terminal, stage)
            print(version, group or "default group", secured.cipher()[0], stage)
        if stage in ("disconnect", "url"):
            expect_screen(terminal, b"TestDisconnect" if stage == "url" else b"offline")
            port = listener.getsockname()[1]
            if stage == "disconnect":
                # Exercise the installed files and live switching while offline.
                themes = Path(os.environ["RUSTIK_CONFIG"]).parent / ".rustik" / "themes"
                assert (themes / "Harbor.json").is_file()
                type_line(terminal, "/theme export Harbor Twilight")
                expect_screen(terminal, b"Exported")
                path = themes / "Twilight.json"
                colors = json.loads(path.read_text(encoding="utf-8"))
                colors["Accent"] = "#A1B2C3"
                path.write_text(json.dumps(colors), encoding="utf-8")
                type_line(terminal, "/theme reload")
                expect_screen(terminal, b"Loaded 6")
                type_line(terminal, "/set Theme twilight")
                expect_screen(terminal, b"38;2;161;178;195")
                type_line(terminal, "/set RealName Café 🌐")
                # Ratatui may reuse the "Saved" prefix from the previous row.
                expect_screen(terminal, b"restart")
                saved = json.loads(Path(os.environ["RUSTIK_CONFIG"]).read_text(encoding="utf-8"))
                assert saved["RealName"] == "Café 🌐" and saved["Theme"] == "twilight"
                assert saved["Sasl"] == "PLAIN" and saved["Port"] == port
                type_line(terminal, "/config RealName")
                expect_screen(terminal, '"Café'.encode())
                type_line(terminal, "/servers show Libera")
                expect_screen(terminal, b"irc.libera.chat")
                type_line(terminal, "/servers add TestNet irc://127.0.0.1:1")
                type_line(terminal, f"/servers add TestNet ircs://127.0.0.1:{port}")
                type_line(terminal, "/connect testNET")
            else:
                type_line(terminal, f"/connect irc://127.0.0.1:{port}/%23public")
                plain, _ = listener.accept()
                with plain, plain.makefile("rb") as reader:
                    plain.settimeout(5)
                    assert reader.readline() == b"CAP LS 302\r\n"
                    assert reader.readline() == b"NICK Tester\r\n"
                    assert reader.readline() == b"USER rustik 0 * :rustik\r\n"
                    plain.sendall(b":s CAP * LS :sasl=PLAIN\r\n")
                    assert reader.readline() == b"CAP END\r\n"
                    plain.sendall(b":s 001 Tester :welcome\r\n")
                    assert reader.readline() == b"JOIN #public\r\n"
                    expect_screen(terminal, b"PLAINTEXT")
                    type_line(terminal, "/disconnect")
                    assert reader.readline() == b"QUIT\r\n"
                expect_screen(terminal, b"offline")
                type_line(terminal, f"/connect ircs://127.0.0.1:{port}/%23lab")


def irc_session(server, terminal, stage):
    def enter(line):
        type_line(terminal, line)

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
            assert server.getpeercert()["subject"][0][0] in (
            ("commonName", "Tester"), ("commonName", "rustik IRC client"),
            ("commonName", os.environ.get("RUSTIK_TEST_CERT_NAME"))
            )
            expect("AUTHENTICATE EXTERNAL")
            send("AUTHENTICATE +")
            expect("AUTHENTICATE +")
        else:
            expect("AUTHENTICATE PLAIN")
            send("AUTHENTICATE +")
            data = base64.b64encode("\0Tester\0test-秘密".encode()).decode("ascii")
            expect("AUTHENTICATE " + data)
        send(":s 900 Tester Tester!a@localhost LabAccount :logged in")
        send(":s 903 Tester :SASL authentication successful")
        expect("CAP END")
        send(":s 001 Tester :welcome")
        expect("JOIN #lab")
        send(":s 004 Tester irc.lab.test TestIRCd-1 i o")
        send(":s 005 Tester NETWORK=Lab PREFIX=(ov)@+ UTF8ONLY :are supported")
        send(":Tester!a@localhost JOIN :#lab")
        send(":s 332 Tester #lab :WelcomeToLab")
        send(":s 333 Tester #lab TopicSetter 1700000000")
        send(":s 353 Tester = #lab :Tester @Ada")
        send(":s 366 Tester #lab :end")
        if stage != "chat":
            # Ratatui skips cells that match the previous frame.
            marker = {"disconnect": "~~~~~~", "reconnect": "^^^^^^", "url": "%%%%%%"}[stage]
            send(f":Ada!u@h PRIVMSG #lab :{marker}")
            expect_screen(terminal, marker.encode())
            if stage == "disconnect":
                enter("/alias hello /msg $1 café $2")
                enter("/ignore Noisy")
                enter("/op Ada")
                expect("MODE #lab +o Ada")
                enter("/deop Ada")
                expect("MODE #lab -o Ada")
                enter("/voice Ada")
                expect("MODE #lab +v Ada")
                enter("/ban Bad")
                expect("MODE #lab +b Bad!*@*")
                send(":Noisy!u@h PRIVMSG #lab :forbidden")
                send(":Ada!u@h PRIVMSG #lab :visible")
                assert b"forbidden" not in expect_screen(terminal, b"visible")
                enter("/clear")
                enter("/disconnect pause")
                expect("QUIT :pause")
            elif stage == "reconnect":
                enter("/hello Ada 🌐")
                expect("PRIVMSG Ada :café 🌐")
                enter("/reconnect")
                expect("QUIT :Reconnecting")
            else:
                send("ERROR :TestDisconnect")
            return
        send("@time=2026-01-01T12:34:56Z :Ada!u@h PRIVMSG #lab :\x1b]0;bad\x07\x04123456你好")
        screen = expect_screen(terminal, "你好".encode())
        # Force a full redraw to inspect cells reused from earlier timestamps.
        if os.name == "nt":
            terminal.write("\x0c")
        else:
            os.write(terminal, b"\x0c")
        redraw = expect_screen(terminal, "你好".encode())
        screen += redraw
        assert b"38;2;18;52;86" in screen, screen[-800:]
        assert b"\x1b]0;bad" not in screen
        assert b"12:34" in screen
        assert b"Nicks" in screen and b"Ada" in screen
        assert b"TOPIC" in screen and b"WelcomeToLab" in screen
        assert b"TopicSetter" not in screen
        # Check the channel frame only. The earlier connection log can
        # contain the Landlock warning about namespace restrictions.
        assert b"names" not in redraw, redraw[-1000:]
        server.sendall(b":Ada!u@h PRIVMSG #lab :legacy-caf\xe9\r\n")
        warning = expect_screen(terminal, b"UTF-8")
        assert b"legacy-caf" not in warning
        send("PING :東京🌐")
        expect("PONG :東京🌐")
        send(":s 375 Tester :start")
        send(":s 372 Tester :Welcome to TestLabMOTD")
        send(":s 376 Tester :end")
        enter("/status")
        status = expect_screen(terminal, b"TestLabMOTD")
        assert b"Succeeded" in status and b"LabAccount" in status, status[-1000:]
        assert b"TestIRCd-1" in status
        assert b"PONGs sent" in status
        if server.context.verify_mode == ssl.CERT_REQUIRED:
            assert b"/cert setup" not in status
        else:
            assert b"/cert setup" in status, status[-1400:]
        send("PING :during-status")
        expect("PONG :during-status")
        enter("")
        expect_screen(terminal, b"history")
        # F2 is SS3 Q in xterm. Open status halfway through a UTF-8 draft.
        def keys(text):
            if os.name == "nt":
                terminal.write(text)
            else:
                os.write(terminal, text.encode())

        # F3 releases the host's mouse while the server remains live.
        keys("\x1bOR")
        native = expect_screen(terminal, b"Select text")
        assert b"\x1b[?1002l" in native and b"\x1b[?1006l" in native
        send(":Ada PRIVMSG #lab :SelectionBacklog")
        send("PING :selection")
        expect("PONG :selection")
        keys("\x03\x1bOR")
        resumed = expect_screen(terminal, b"SelectionBacklog")
        assert b"\x1b[?1002h" in resumed and b"\x1b[?1006h" in resumed
        # Neither embedded Enter nor commands are dispatched on paste.
        keys("\x1b[200~paste 🌐\r\n/quit\t界\x1b[201~")
        expect_screen(terminal, "界".encode())
        send("PING :pasted")
        expect("PONG :pasted")
        enter("")
        expect("PRIVMSG #lab :paste 🌐 /quit 界")

        # Arrow recall is local to the buffer, editable, and restores the
        # unsent UTF-8 draft with its cursor when we return to the newest line.
        keys("\x1b[A")
        enter("!")
        expect("PRIVMSG #lab :paste 🌐 /quit 界!")
        keys("界x\x1b[D\x1b[A\x1b[B")
        enter("!")
        expect("PRIVMSG #lab :界!x")
        enter("/query Ada")
        keys("\x1b[A")
        enter("private")
        expect("PRIVMSG Ada :private")
        enter("/go #lab")
        keys("\x1b[A\x1b[A")
        enter("?")
        expect("PRIVMSG #lab :界!x?")

        # SGR wheel and touch-as-button motion. Preserve the unsent draft
        # and respond to keepalives even while reading older messages.
        for index in range(24):
            send(f":Ada PRIVMSG #lab :scrollLine{index:02}")
        send(":Ada PRIVMSG #lab :ZZZZZZ")
        expect_screen(terminal, b"ZZZZZZ")
        keys("café")
        keys("\x1b[<64;45;10M")
        expect_screen(terminal, b"Scrollback")
        send("PING :scrolling")
        expect("PONG :scrolling")
        keys("\x1b[<65;45;10M")
        expect_screen(terminal, b"ZZZZZZ")
        keys("\x1b[<0;45;10M\x1b[<32;45;14M\x1b[<0;45;14m")
        expect_screen(terminal, b"Scrollback")
        keys("\x1b[<0;45;14M\x1b[<32;45;10M\x1b[<0;45;10m")
        expect_screen(terminal, b"ZZZZZZ")
        # Taps on the two paging controls.
        keys("\x1b[<0;5;23M\x1b[<0;5;23m")
        expect_screen(terminal, b"Scrollback")
        keys("\x1b[<0;15;23M\x1b[<0;15;23m")
        expect_screen(terminal, b"ZZZZZZ")
        keys("\x1bOQ")
        expect_screen(terminal, b"TestLabMOTD")
        keys("\x1bOQ")
        enter(" 🌍")
        expect("PRIVMSG #lab :café 🌍")
        if server.context.verify_mode != ssl.CERT_REQUIRED:
            enter("/cert later")
            expect_screen(terminal, b"dismissed")
            send("PING :after-dismissal")
            expect("PONG :after-dismissal")
        # The nick pane at 24 rows fits 19 names. Ctrl+Down reveals the
        # twentieth. Neither modified arrow should replace the draft.
        users = " ".join(f"User{i:02}" for i in range(17))
        send(f":s 353 Tester = #lab :@Ada Tester {users} ZZZTail")
        send(":s 366 Tester #lab :end")
        expect_screen(terminal, b"Ctrl+")
        keys("still here\x1b[1;5B")
        expect_screen(terminal, b"ZZZTail")
        keys("\x1b[1;5A")
        expect_screen(terminal, b"Ada")
        enter("")
        expect("PRIVMSG #lab :still here")
        enter("/ns HELP CERT")
        expect("PRIVMSG NickServ :HELP CERT")
        keys("/nickserv IDENTIFY Tester dummy-secret")
        masked = expect_screen(terminal, "••".encode())
        keys("\r")
        expect("PRIVMSG NickServ :IDENTIFY Tester dummy-secret")
        keys("\x1b[A")
        enter(" MORE")
        expect("PRIVMSG NickServ :HELP CERT MORE")
        enter("/query NickServ")
        keys("\x0c")
        masked += expect_screen(terminal, b"credentials")
        assert b"dummy-secret" not in masked
        enter("/go #lab")
        enter("/me waves")
        expect("PRIVMSG #lab :\x01ACTION waves\x01")
        enter("/rgb 09aaff 你好")
        expect("PRIVMSG #lab :\x0409aaff你好\x0f")
        enter("/quit bye")
        expect("QUIT :bye")
        shutdown = expect_screen(terminal, b"\x1b[?1049l")
        assert b"\x1b[?1006l" in shutdown and b"\x1b[?1002l" in shutdown, shutdown[-350:]


def windows_test(args, exercise):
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
        exercise(proc)
        assert proc.wait() == 0
    finally:
        proc.close(force=True)


def loopback():
    # WSL can report EADDRINUSE at listen() after assigning an ephemeral port.
    for attempt in range(5):
        try:
            return socket.create_server(("127.0.0.1", 0))
        except OSError as error:
            if error.errno != errno.EADDRINUSE or attempt == 4:
                raise


def run(binary, cert, context, version, group=None, identity=None):
    with loopback() as listener:
        listener.settimeout(8)
        profile = dict(Server="127.0.0.1", Nick="Tester", Port=listener.getsockname()[1],
                       Join=["#lab"])
        if isinstance(identity, str):
            profile.update(Sasl="EXTERNAL", ClientCertThumbprint=identity)
        elif identity:
            profile.update(Sasl="EXTERNAL", ClientCert=str(identity[0]), ClientKey=str(identity[1]))
        else:
            profile.update(Sasl="PLAIN", SaslAccount="Tester")
        launch(binary, cert.parent, profile,
               lambda terminal: exchange(listener, terminal, context, version, group), tls_cert=cert)
        print("Loopback IRC terminal test passed")


@cache
def windows_fixture_command():
    # Only the Rust test executable can accept a private, in-memory test anchor.
    result = subprocess.run(
        ["cargo", "test", "--locked", "--bin", "rustik", "--no-run", "--message-format=json"],
        cwd=Path(__file__).resolve().parents[1], check=True, stdout=subprocess.PIPE)
    artifacts = [json.loads(line) for line in result.stdout.splitlines()]
    exe, = [a["executable"] for a in artifacts
            if a.get("executable") and a["target"]["name"] == "rustik"]
    return [exe, "--ignored", "--exact", "config::tests::loopback_terminal", "--nocapture"]


def launch(binary, home, profile, exercise, *, tls_cert=None):
    args = [binary]
    if tls_cert is not None and os.name == "nt":
        args = windows_fixture_command()
    config = home / "config.json"
    config.write_text(json.dumps(profile), encoding="utf-8")
    os.environ["RUSTIK_CONFIG"] = str(config)
    os.environ["USERPROFILE" if os.name == "nt" else "HOME"] = str(home)
    if os.name == "nt":
        if tls_cert is None:
            return windows_test(args, exercise)
        der = ssl.PEM_cert_to_DER_cert(tls_cert.read_text(encoding="ascii"))
        os.environ["RUSTIK_LOOPBACK_TEST_DER"] = base64.b64encode(der).decode("ascii")
        try:
            return windows_test(args, exercise)
        finally:
            del os.environ["RUSTIK_LOOPBACK_TEST_DER"]
    master, slave = pty.openpty()
    try:
        termios.tcsetwinsize(slave, (24, 100))
        original = termios.tcgetattr(slave)
        with subprocess.Popen(args, stdin=slave, stdout=slave, stderr=slave,
                              env=dict(os.environ, TERM="xterm-256color", COLORTERM="truecolor")) as proc:
            try:
                exercise(master)
                assert proc.wait(timeout=5) == 0
                assert termios.tcgetattr(slave) == original
            except Exception:
                if proc.poll() is not None:
                    print("Client exited during exercise", proc.returncode)
                raise
            finally:
                if proc.poll() is None:
                    proc.kill()
    finally:
        os.close(master)
        os.close(slave)


def tls_fixture(openssl, tmp, binary):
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
    if os.name == "nt":
        windows_fixture_command()
    # A user-controlled OpenSSL environment must not replace system trust.
    with patch.dict(os.environ, SSL_CERT_FILE=str(cert), SSL_CERT_DIR=str(tmp)):
        check_untrusted(binary, Path(tmp), context)
    if sys.platform == "linux":
        # The test namespace exposes a real system bundle and a leaf signed by it.
        # Only the Python server needs the leaf and key.
        fixture = Path("/etc/ssl/certs")
        if not (fixture / "rustik-loopback.crt").is_file():
            raise RuntimeError("Run Linux TLS tests with tests/linux_trust.sh")
        shutil.copyfile(fixture / "rustik-loopback.crt", cert)
        shutil.copyfile(fixture / "rustik-loopback.key", key)
        context = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
        context.load_cert_chain(cert, key)
    return cert, key, context


def check_untrusted(binary, home, context):
    # The shipped executable must refuse the self-signed fixture before IRC login.
    with loopback() as listener:
        listener.settimeout(8)
        profile = dict(Server="127.0.0.1", Nick="Tester", Port=listener.getsockname()[1])

        def exercise(term):
            expect_screen(term, b"offline")
            type_line(term, "/connect")
            conn, _ = listener.accept()
            with conn:
                conn.settimeout(8)
                try:
                    with context.wrap_socket(conn, server_side=True):
                        raise AssertionError("Release client trusted an unknown issuer")
                except ssl.SSLError as err:
                    assert err.reason in ("TLSV1_ALERT_UNKNOWN_CA", "SSLV3_ALERT_BAD_CERTIFICATE",
                                          "SSLV3_ALERT_CERTIFICATE_UNKNOWN"), err
            expect_screen(term, b"reconnect")
            type_line(term, "/quit")

        launch(binary, home, profile, exercise)
        print("Release client rejected an untrusted TLS issuer")


def network_preferences(binary):
    with tempfile.TemporaryDirectory() as tmp, loopback() as first, loopback() as second, loopback() as manual:
        home = Path(tmp)
        directory = home / ".rustik" / "servers.json"
        directory.parent.mkdir(mode=0o700)
        entries = {name: [f"irc://127.0.0.1:{sock.getsockname()[1]}"]
                   for name, sock in zip(("Alpha", "Beta", "Manual"), (first, second, manual))}
        directory.write_text(json.dumps(entries))
        profile = dict(Server="127.0.0.1", Port=manual.getsockname()[1], Nick="Tester")

        def cancel(term):
            expect_screen(term, b"offline")
            if os.name == "nt":
                term.write("\x1bOS")
            else:
                os.write(term, b"\x1bOS")
            expect_screen(term, b"Autoconnect")
            if os.name == "nt":
                term.write("manual \x1b")
            else:
                os.write(term, b"manual \x1b")
            expect_screen(term, b"offline")
            type_line(term, "/quit")

        launch(binary, home, profile, cancel)
        assert json.loads(directory.read_text()) == entries

        def configure(term):
            expect_screen(term, b"offline")
            type_line(term, "/networks")
            expect_screen(term, b"Autoconnect")
            assert not select.select([first, second, manual], [], [], 0.25)[0]
            type_line(term, " \x1b[B ")
            expect_screen(term, b"saved")
            assert not select.select([first, second, manual], [], [], 0.25)[0]
            type_line(term, "/quit")

        launch(binary, home, profile, configure)
        saved = json.loads(directory.read_text())
        for name in ("Alpha", "Beta"):
            assert saved[name] == dict(Servers=entries[name], AutoConnect=True)
        assert saved["Manual"] == entries["Manual"]

        def verify(term):
            first.settimeout(6)
            second.settimeout(6)
            with first.accept()[0] as a, second.accept()[0] as b:
                for client in (a, b):
                    client.settimeout(5)
                    with client.makefile("rb") as reader:
                        assert reader.readline() == b"CAP LS 302\r\n"
                assert not select.select([manual], [], [], 0.25)[0]
                type_line(term, "/quit")

        launch(binary, home, profile, verify)
        print("PASS offline startup and two opt-in networks after restart")


def main(binary):
    with patch.dict(os.environ):
        network_preferences(binary)
    os.environ.pop("NO_COLOR", None)
    os.environ["RUSTIK_SASL_PASSWORD"] = "test-秘密"
    openssl = shutil.which("openssl") or r"C:\Program Files\Git\usr\bin\openssl.exe"
    with tempfile.TemporaryDirectory() as tmp:
        cert, key, context = tls_fixture(openssl, tmp, binary)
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

        if os.name != "nt":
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
        if os.name == "nt" and "RUSTIK_TEST_PUBLIC_CERT" in os.environ:
            der = base64.b64decode(os.environ["RUSTIK_TEST_PUBLIC_CERT"], validate=True)
            mtls = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
            mtls.load_cert_chain(cert, key)
            mtls.verify_mode = ssl.CERT_REQUIRED
            mtls.load_verify_locations(cadata=ssl.DER_cert_to_PEM_cert(der))
            run(binary, cert, mtls, "TLSv1.3", identity=hashlib.sha1(der).hexdigest())
            run(binary, cert, mtls, "TLSv1.3", identity=hashlib.sha512(der).hexdigest())
            version = "TLSv1.3"
            if os.environ.get("RUSTIK_TEST_CERT_PROVIDER") != "vbs ML-DSA-87":
                mtls.maximum_version = ssl.TLSVersion.TLSv1_2
                version = "TLSv1.2"
            run(binary, cert, mtls, version, identity=hashlib.sha256(der).hexdigest())
            print("SASL EXTERNAL passed with SHA-1, SHA-256 and SHA-512 certificate fingerprints")


if __name__ == "__main__":
    main(str(Path(sys.argv[1]).resolve()))
