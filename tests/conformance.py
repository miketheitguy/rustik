"""Black-box audit. Failed comparisons are reported together and exit nonzero."""
import os
from pathlib import Path
import select
import shutil
import sys
import tempfile

from terminal import expect_screen, launch, loopback, tls_fixture, type_line


def audit(stream, reader, terminal):
    checks = []

    def send(line):
        stream.sendall((line + "\r\n").encode())

    def read():
        data = reader.readline(8704)
        assert data.endswith(b"\r\n"), data
        return data[:-2].decode("utf8")

    def check(name, observed, expected):
        # Drain completed redraws between checks so a full PTY cannot stall
        # the client's event loop. Leave the final screen restore for QUIT.
        if os.name != "nt" and name != "Graceful QUIT":
            while select.select([terminal], [], [], 0)[0]:
                if not os.read(terminal, 16384):
                    break
        ok = observed == expected
        checks.append(ok)
        print("PASS" if ok else "FAIL", name, flush=True)
        if not ok:
            print(f"    observed {observed!r}, expected {expected!r}", flush=True)

    def received_before(marker):
        lines = []
        for _ in range(32):
            line = read()
            if line == marker:
                return lines
            lines.append(line)
        raise AssertionError(f"Missing synchronization marker {marker}")

    def command(name, text, expected, *, may_reject=False):
        # A PING typed after the command puts an observable bound on the
        # response, including rejection. No absence-of-output sleep checks.
        token = f"after{len(checks)}"
        type_line(terminal, text)
        type_line(terminal, "/ping " + token)
        observed = received_before("PING " + token)
        check(name, observed, [] if may_reject and not observed else expected)

    def incoming(name, lines, expected):
        token = f"before{len(checks)}"
        for line in lines:
            send(line)
        send("PING :" + token)
        check(name, received_before("PONG :" + token), expected)

    check("CAP, NICK, USER order", [read() for _ in range(3)],
          ["CAP LS 302", "NICK Tester", "USER rustik 0 * :rustik"])
    incoming("Pre-registration PING with opaque token", [":srv pInG :a b"], ["PONG :a b"])
    incoming("Retry only the unavailable registration nick", [
        ":srv 433 * Tester :Nickname in use",
    ], ["NICK Backup"])
    incoming("No retry loop if both nicknames are taken", [
        ":srv 433 * Backup :Nickname in use",
    ], [])
    incoming("Legacy CAP rejection and welcome", [
        ":srv 421 Tester CAP :Unknown command", ":srv 001 Actual :Welcome",
    ], ["JOIN #lab"])
    incoming("No automatic reply to NOTICE", [
        ":Actual!a@h JOIN #lab", ":srv 353 Actual = #lab :Actual @Ada",
        ":srv 366 Actual #lab :End", ":Ada!a@h NOTICE Actual :test",
    ], [])
    incoming("CTCP PING UTF-8 payload, case and missing delimiter", [
        ":Ada!a@h PRIVMSG Actual :\x01pInG  café  東京 ",
    ], ["NOTICE Ada :\x01PING  café  東京 \x01"])
    incoming("CTCP channel query receives a private response", [
        ":Ada!a@h PRIVMSG #lab :\x01CLIENTINFO\x01",
    ], ["NOTICE Ada :\x01CLIENTINFO ACTION CLIENTINFO FINGER PING TIME USERINFO VERSION\x01"])
    incoming("CTCP FINGER reveals no personal details", [
        ":Ada!a@h PRIVMSG Actual :\x01fInGeR\x01",
    ], ["NOTICE Ada :\x01FINGER Private\x01"])
    incoming("CTCP USERINFO on a channel reveals no personal details", [
        ":Ada!a@h PRIVMSG #lab :\x01USERINFO",
    ], ["NOTICE Ada :\x01USERINFO Private\x01"])
    incoming("CTCP reply loops, echoes, mixed frames and DCC suppressed", [
        ":Ada!a@h NOTICE Actual :\x01PING hi\x01",
        ":Actual!a@h PRIVMSG #lab :\x01VERSION\x01",
        ":Ada!a@h PRIVMSG #lab :\x01ACTION \x01",
        ":Ada!a@h PRIVMSG Actual :\x01VERSION\x01\x01PING hi\x01",
        ":Ada!a@h PRIVMSG Actual :\x01DCC SEND test 1 1\x01",
    ], [])
    command("CTCP VERSION sent as a whole frame", "/ctcp Ada version", ["PRIVMSG Ada :\x01VERSION\x01"])
    command("CTCP reply via NOTICE", "/ctcpreply Ada PING λ", ["NOTICE Ada :\x01PING λ\x01"])
    command("CTCP rejects channel replies", "/ctcpreply #lab PING no", [])
    command("CTCP ignore enabled", "/ignore Quiet", [])
    incoming("No CTCP response to ignored sender", [
        f":Quiet!a@h PRIVMSG Actual :\x01{verb}\x01" for verb in ("VERSION", "FINGER", "USERINFO")
    ], [])
    command("CTCP ignore removed", "/unignore Quiet", [])
    incoming("CTCP burst limit across rotating senders", [
        f":Nick{i}!a@h PRIVMSG Actual :\x01PING {i}\x01" for i in range(8)
    ], [f"NOTICE Nick{i} :\x01PING {i}\x01" for i in range(2)])
    command("Assigned nickname selects joined channel", "hello", ["PRIVMSG #lab :hello"])
    command("Default MODES=3 via shortcut", "/op A B C D",
            ["MODE #lab +ooo A B C", "MODE #lab +o D"])
    command("Default MODES=3 via /mode", "/mode #lab +oooo A B C D",
            ["MODE #lab +ooo A B C", "MODE #lab +o D"], may_reject=True)
    command("Modern unadvertised STATUSMSG", "/msg @#lab before", [])
    command("Modern unadvertised LIST user filter", "/list >2", [])
    incoming("Accept token updates and ignore remote ISUPPORT", [
        ":srv 005 Actual CHANTYPES=#&!+ MODES=2 TARGMAX=privmsg:2,JOIN:1 ELIST=M STATUSMSG=@ :supported here",
        ":other 105 Actual MODES=1 TARGMAX=PRIVMSG:1 :remote features",
    ], [])
    command("Advertised STATUSMSG", "/msg @#lab after", ["PRIVMSG @#lab :after"])
    command("Advertised CHANTYPES includes +", "/topic +work", ["TOPIC +work"])
    command("RFC 2811 creator mode on a safe channel", "/mode !ABCDEroom +O Ada", [])
    command("Case-insensitive TARGMAX", "/msg A,B,C hi", ["PRIVMSG A,B :hi", "PRIVMSG C :hi"])
    command("TARGMAX for JOIN", "/join #one,#two", ["JOIN #one", "JOIN #two"], may_reject=True)
    command("Advertised MODES via shortcut", "/voice A B C",
            ["MODE #lab +vv A B", "MODE #lab +v C"])
    command("Advertised MODES via /mode", "/mode #lab +vvv A B C",
            ["MODE #lab +vv A B", "MODE #lab +v C"], may_reject=True)
    command("ELIST M permits a positive mask", "/list #abc*", ["LIST #abc*"])
    command("ELIST M alone does not permit N", "/list #lab !#hidden", [])
    incoming("Server raises MODES above the historical limit", [
        ":srv 005 Actual MODES=4 :supported here",
    ], [])
    command("Advertised MODES=4 supersedes the default", "/op A B C D",
            ["MODE #lab +oooo A B C D"])
    incoming("Negate features and advertise ELIST N", [
        ":srv 005 Actual -MODES -TARGMAX -CHANTYPES ELIST=N :supported here"
    ], [])
    command("Modern CHANTYPES default after removal", "/topic +work", ["TOPIC #lab :+work"])
    command("ELIST N permits negative mask", "/list #lab !#hidden", ["LIST #lab !#hidden"])
    command("ELIST N alone does not permit M", "/list #abc*", [])
    command("TARGMAX removal", "/msg A,B hi", ["PRIVMSG A :hi", "PRIVMSG B :hi"])
    command("MODES removal", "/voice A B C", ["MODE #lab +vvv A B C"])
    command("Reject client source", "/raw :Other PRIVMSG #lab :hi", [])
    command("Reject two-parameter client PONG", "/pong srv token", [])
    command("Reject numeric command", "/raw 001 Other :example", [])
    command("RFC 2811 channel mask via shortcut", "/op #room:*.example.org Ada",
            ["MODE #room:*.example.org +o Ada"])
    command("RFC 2811 channel mask via /mode", "/mode #room:*.example.org +o Ada",
            ["MODE #room:*.example.org +o Ada"])
    command("Empty trailing parameter clears topic", "/topic #lab :", ["TOPIC #lab :"])
    command("Creator query remains legal", "/mode !ABCDEroom O", ["MODE !ABCDEroom O"])
    command("Unnegotiated tags", "/raw @+typing=active TAGMSG #lab", [])
    incoming("Negotiate tags and apply independent limits", [
        ":srv CAP Actual NEW :message-tags",
        ":srv 005 Actual CHANLIMIT=#&:3 TOPICLEN=5 NICKLEN=7 TARGMAX=JOIN:1,PART:1 :ok",
    ], ["CAP REQ :message-tags"])
    incoming("Enable message tags", [":srv CAP Actual ACK :message-tags"], [])
    command("Negotiated TAGMSG", "/raw @+typing=active TAGMSG #lab", ["@+typing=active TAGMSG #lab"])
    command("Reject duplicate tag", "/raw @+a;+a TAGMSG #lab", [])
    incoming("Disable message tags", [":srv CAP Actual DEL :message-tags"], [])
    command("Revoke TAGMSG", "/raw @+typing=active TAGMSG #lab", [])
    command("Raw NICK length", "/raw NICK TooLongHere", [])
    command("Reject oversized topic", "/topic #lab beyond", [])
    command("Topic at limit", "/topic #lab hello", ["TOPIC #lab :hello"])
    command("CHANLIMIT per prefix", "/join #a,#b,#c", [])
    command("Keep JOIN keys positional", "/join #a,#b ka,kb", ["JOIN #a ka", "JOIN #b kb"])
    command("Repeat PART reason", "/part #a,#b bye now", ["PART #a :bye now", "PART #b :bye now"])
    command("Raw target limits", "/raw JOIN #a,#b ka,kb", [])
    command("Raw variable modes", "/raw MODE #lab +vvvv a b c d", [])
    command("Batch five names per USERHOST", "/userhost a b c d e f", ["USERHOST a b c d e", "USERHOST f"])
    command("Raw USERHOST over five", "/raw USERHOST a b c d e f", [])
    command("Multiword PING token", "/ping hello world", ["PING :hello world"])
    command("Multiword CAP REQ", "/cap req multi-prefix echo-message", ["CAP req :multi-prefix echo-message"])
    incoming("Split CAP LIST", [
        ":srv CAP Actual LIST * :multi-prefix", ":srv CAP Actual LIST :message-tags",
    ], [])
    command("Tags enabled by CAP LIST", "/raw @+example.org/id=1 TAGMSG #lab", ["@+example.org/id=1 TAGMSG #lab"])
    incoming("Empty CAP LIST", [":srv CAP Actual LIST :"], [])
    command("Empty list revokes tags", "/raw @+example.org/id=1 TAGMSG #lab", [])
    incoming("Channel action limits", [
        ":srv 005 Actual CHANTYPES=#!&+ USERLEN=3 CHANMODES=bXJ,k,l,imnst EXCEPTS=X INVEX=J EXTBAN=~,a MAXLIST=bXJ:1 :ok",
    ], [])
    command("UTF-8 username truncation", "/user 测试ab 0 * A Name", ["USER 测试a 0 * :A Name"])
    command("Combined MAXLIST", "/mode #lab +bX mask mask2", [])
    command("Reject missing key argument", "/mode #lab +k", [])
    command("Reject extra argument on limit removal", "/mode #lab -l 10", [])
    command("Ban exception extban", "/except ~a:account", ["MODE #lab +X ~a:account"])
    command("Invite exception list", "/invex", ["MODE #lab +J"])
    incoming("Mask list with intervening mode", [
        ":srv 346 Actual #lab *!*@a", ":Ada MODE #lab +J *!*@b", ":srv 347 Actual #lab :done",
    ], [])
    command("Safe channel creation", "/join !!room", ["JOIN !!room"])
    incoming("Resolve assigned name and inspect creator", [
        ":Actual!a@h JOIN !ABCDEroom",
    ], ["MODE !ABCDEroom O", "MODE !ABCDEroom"])
    incoming("Safe creator and anonymity replies", [
        ":srv 325 Actual !ABCDEroom Actual", ":srv 324 Actual !ABCDEroom +a",
    ], [])
    command("Explicit creator query", "/creator", ["MODE !ABCDEroom O"])
    command("Return to lab", "/go #lab", [])
    incoming("Self KICK", [":Ada!a@h KICK #lab Actual :bye"], [])
    command("No normal channel chat after KICK", "after", [])
    command("Unadvertised server silence", "/silence +*!*@noise", [])
    incoming("Advertise server silence", [":srv 005 Actual SILENCE=1 :ok"], [])
    command("Advertised server silence", "/silence +*!*@noise", ["SILENCE +*!*@noise"])
    command("Silence limit", "/silence +a +b", [])
    # Only the final comparison changes the assigned nickname. No fixture
    # connects to an advertised hostname or elicits an automatic response.
    rows = Path(__file__).with_name("numerics.txt").read_text(encoding="utf8").splitlines()
    incoming("All indexed numeric examples followed by PING", [":srv " + row for row in rows], [])
    type_line(terminal, "/quit done")
    check("Graceful QUIT", read(), "QUIT :done")
    expect_screen(terminal, b"\x1b[?1049l")
    return checks


def main(binary):
    openssl = shutil.which("openssl") or r"C:\Program Files\Git\usr\bin\openssl.exe"
    with tempfile.TemporaryDirectory() as tmp, loopback() as listener:
        listener.settimeout(8)
        cert, _, context = tls_fixture(openssl, tmp, binary)
        profile = dict(Server="127.0.0.1", Nick="Tester", AltNick="Backup",
                       Email="private@example.invalid", Port=listener.getsockname()[1],
                       Join=["#lab"])
        results = []

        def exercise(terminal):
            expect_screen(terminal, b"offline")
            type_line(terminal, "/connect")
            raw, _ = listener.accept()
            raw.settimeout(8)
            with raw, context.wrap_socket(raw, server_side=True) as stream, stream.makefile("rb") as reader:
                results.extend(audit(stream, reader, terminal))

        launch(binary, Path(tmp), profile, exercise, tls_cert=cert)
        print(f"{sum(results)} passed, {results.count(False)} failed")
        return 0 if results and all(results) else 1


if __name__ == "__main__":
    sys.exit(main(str(Path(sys.argv[1]).resolve())))
