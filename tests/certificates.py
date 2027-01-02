"""Exercise the TUI certificate manager and a disposable SoftHSM token."""
import hashlib
import json
import os
import re
from pathlib import Path
import shutil
import ssl
import subprocess
import sys
import tempfile

from terminal import expect_screen, launch, loopback, irc_session, tls_fixture, type_line


def run(*args):
    subprocess.run(args, check=True, stdout=subprocess.DEVNULL)


def client_auth(binary, home, profile, identity, version, assign=False):
    ctx = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
    ctx.minimum_version = ctx.maximum_version = version
    ctx.load_cert_chain(home / "tls.pem", home / "key.pem")
    ctx.verify_mode = ssl.CERT_REQUIRED
    ctx.verify_flags |= ssl.VERIFY_X509_PARTIAL_CHAIN
    ctx.load_verify_locations(cafile=str(identity))
    der = ssl.PEM_cert_to_DER_cert(identity.read_text())
    with loopback() as server:
        if assign:
            url = f"ircs://127.0.0.1:{server.getsockname()[1]}"
            directory = home / ".rustik" / "servers.json"
            directory.write_text(json.dumps({"LabNet": ["irc://other.invalid", url]}))
            def choose(term):
                expect_screen(term, b"offline")
                type_line(term, "/clear")
                type_line(term, "/alias")
                expect_screen(term, b"No aliases")
                type_line(term, "/cert assign labnet 1")
                expect_screen(term, b"Assigned")
                # A cursor-show escape can still belong to the assignment
                # frame. Wait for a response drawn after clearing so the
                # terminal cannot reuse individual letters of the network name.
                type_line(term, "/clear")
                type_line(term, "/alias")
                expect_screen(term, b"No aliases")
                type_line(term, "/cert assignments")
                expect_screen(term, b"LabNet")
                type_line(term, "/quit")
            launch(binary, home, profile, choose)
            profile = json.loads((home / "config.json").read_text())
            assert "Sasl" not in profile
            assert profile["CertificateAssignments"] == [dict(Network="LabNet", Endpoint=url,
                ClientCertThumbprint=hashlib.sha512(der).hexdigest(), ClientCertProvider="PEM")]
        server.settimeout(7)
        def exercise(term):
            expect_screen(term, b"offline")
            type_line(term, "/connect")
            connection, _ = server.accept()
            with connection, ctx.wrap_socket(connection, server_side=True) as tls:
                tls.settimeout(5)
                assert tls.getpeercert(binary_form=True) == der
                irc_session(tls, term, "chat")
        launch(binary, home, dict(profile, Port=server.getsockname()[1]), exercise)
    print("Verified EXTERNAL", version.name, profile.get("ClientCertProvider", "PEM"))


def export_dialog(term, identity, restored):
    type_line(term, "/cert export " + identity)
    expect_screen(term, b"password")
    secret = "test-秘密"
    type_line(term, secret)
    assert secret.encode() not in expect_screen(term, b"Confirm")
    type_line(term, secret)
    output = expect_screen(term, b"ENCRYPTED")
    assert secret.encode() not in output and b"BEGIN PRIVATE KEY" not in output
    if os.name == "nt":
        term.write("\x1b")
    else:
        os.write(term, b"\x1b")
    expect_screen(term, restored)


def yubikey_commands(term):
    # Help and rejected requests must stay local and never prompt a device.
    # Clear scrollback so Ratatui must repaint every character of the response.
    for command, marker in [
        ("/cert yubikey", b"-backup"),
        ("/CeRt YuBiKeY LiSt", b"slots"),
        ("/CeRt YuBiKeY AdD-BaCkUp 0 NeW", b"list"),
        ("/CeRt CrEaTe", b"alg=P-256"),
        ("/cert assignments", b"certificate"),
        ("/CeRt cReAtE YuBiKeY ALG=BAD", b"alg=P-384"),
        ("/cert create yubikey new reuse=1", b"reuse="),
        ("/cert create yubikey AlG=p-384 ReUse=0", b"list"),
        ("/connectcert ircs://example.invalid", b"YubiKey"),
    ]:
        type_line(term, "/clear")
        expect_screen(term, b"\x1b[?25h")
        type_line(term, command)
        expect_screen(term, marker)
    type_line(term, "/clear")
    expect_screen(term, b"\x1b[?25h")


def windows_store(binary, home, profile):
    def exercise(term):
        expect_screen(term, b"offline")
        yubikey_commands(term)
        type_line(term, "/cert setup")
        expect_screen(term, b"Recommended")
        type_line(term, "/cert use")
        expect_screen(term, b"pending")
        type_line(term, "/cert providers")
        expect_screen(term, b"User\\My")
        type_line(term, "/clear")
        expect_screen(term, b"\x1b[?25h")
        type_line(term, "/CeRt CrEaTe Lab")
        expect_screen(term, b"unsupported")
        name = os.environ.get("RUSTIK_TEST_CERT_NAME")
        if name:
            provider = os.environ["RUSTIK_TEST_CERT_PROVIDER"]
            assert re.fullmatch("rustik-test-[0-9a-f]{32}", name)
            assert provider in ("software", "vbs ML-DSA-87", "software exportable")
            type_line(term, "/clear")
            expect_screen(term, b"\x1b[?25h")
            type_line(term, f"/CeRt CrEaTe {provider.upper()} CN={name}")
            expect_screen(term, b"NickServ")
            term.write("\x0c")
            data = expect_screen(term, b"Created ")
            while b"\x1b[?25h" not in data.split(b"Created ")[-1]:
                data.extend(term.output.get(timeout=5))
            row = re.sub(rb"\x1b\[[0-9;?]*[ -/]*[@-~]", b"", data.split(b"Created ")[-1])
            number = re.search(rb"show (\d+)", row)
            assert b"NickServ" in row and b"/cert use" in row, row
            assert json.loads((home / "config.json").read_text()) == profile
            shown = re.search(rb"[0-9a-f]{128}", re.sub(rb"\s", b"", row.split(b"NickServ", 1)[-1].split(b"While", 1)[0]))
            assert shown, row
            assert number, data[-500:]
            # Clear the previous rows so ConPTY must emit the whole protection
            # label even when characters coincide with the enrollment output.
            type_line(term, "/clear")
            expect_screen(term, b"\x1b[?25h")
            type_line(term, "/cert show " + number[1].decode())
            if provider.endswith("exportable"):
                expect_screen(term, b"permitted")
                # ConPTY can reuse a digit from the previously visible PEM.
                # Wait for the restored chat footer. Verify the digest below.
                export_dialog(term, number[1].decode(), b"Older")
            else:
                result = expect_screen(term, b"non-exportable")
            if provider.startswith("vbs"):
                assert b"protected" in result and b"ML-DSA-87" in result
            type_line(term, "/cert use")
            expect_screen(term, b"EXTERNAL")
            saved = json.loads((home / "config.json").read_text())
            assert saved["Sasl"] == "EXTERNAL"
            assert saved["ClientCertThumbprint"] == shown[0].decode(), (saved["ClientCertThumbprint"], row)
            type_line(term, "/cert use")
            expect_screen(term, b"pending")
            type_line(term, "/cert clear")
            expect_screen(term, b"restart")
        type_line(term, "/quit")

    launch(binary, home, profile, exercise)
    assert not (home / "certificates").exists()
    assert json.loads((home / "config.json").read_text()) == profile
    print("Windows rejected Linux PEM creation without changing the profile")


def managed(binary, home, profile):
    def exercise(term):
        expect_screen(term, b"offline")
        yubikey_commands(term)
        type_line(term, "/CeRt CrEaTe Lab")
        expect_screen(term, b"show")
        # The scrollback row can be partially repainted over the export dialog.
        # The normal chat footer always returns when the dialog closes.
        export_dialog(term, "Lab", b"Older")
        type_line(term, "/cert list")
        expect_screen(term, b"PEM")
        type_line(term, "/cert use")
        expect_screen(term, b"EXTERNAL")
        type_line(term, "/cert fingerprint")
        expect_screen(term, b"SHA-512")
        type_line(term, "/quit")
    launch(binary, home, profile, exercise)
    saved = json.loads((home / "config.json").read_text())
    directory = home / "certificates" / "Lab"
    cert = directory / "certificate.pem"
    validity = subprocess.check_output(
        ["openssl", "x509", "-in", cert, "-noout", "-dates"], text=True
    ).splitlines()
    start, end = [ssl.cert_time_to_seconds(line.split("=", 1)[1]) for line in validity]
    assert end - start in (7304 * 86400, 7305 * 86400), validity
    der = ssl.PEM_cert_to_DER_cert(cert.read_text())
    if os.name != "nt":
        assert (directory / "private-key.pem").stat().st_mode & 0o777 == 0o400
        assert saved["ClientCertThumbprint"] == hashlib.sha512(der).hexdigest()
        assert saved["ClientCertProvider"] == "PEM"
        sha256 = hashlib.sha256(der).hexdigest()
        def select_by_hash(term):
            expect_screen(term, b"offline")
            type_line(term, "/set Thumbprint " + sha256)
            expect_screen(term, b"restart")
            export_dialog(term, "", b"restart")
            type_line(term, "/quit")
        launch(binary, home, profile, select_by_hash)
        by_hash = json.loads((home / "config.json").read_text())
        assert by_hash["ClientCertThumbprint"].lower() == sha256
        client_auth(binary, home, by_hash, cert, ssl.TLSVersion.TLSv1_2)
        client_auth(binary, home, profile, cert, ssl.TLSVersion.TLSv1_3, assign=True)
    client_auth(binary, home, saved, cert, ssl.TLSVersion.TLSv1_3)


def token(binary, home, profile, module):
    conf = home / "softhsm.conf"
    store = home / "tokens"
    store.mkdir(mode=0o700)
    # Explicit settings keep SoftHSM from logging missing defaults to
    # /dev/log, outside the installed client's AppArmor permissions.
    conf.write_text(f"directories.tokendir = {store}\n"
                    "objectstore.backend = file\n"
                    "log.level = ERROR\n"
                    "slots.mechanisms = ALL\n"
                    "slots.removable = false\n", encoding="utf-8")
    os.environ["SOFTHSM2_CONF"] = str(conf)
    os.environ["RUSTIK_PKCS11_STORE"] = str(store)
    pin = home / "pin"
    pin.write_text("123456\n")
    pin.chmod(0o600)
    os.environ["RUSTIK_PKCS11_PIN_FILE"] = str(pin)
    os.environ["RUSTIK_PKCS11_MODULE"] = module
    run("softhsm2-util", "--module", module, "--init-token", "--free", "--label", "Rustik Test",
        "--so-pin", "12345678", "--pin", "123456")
    tool = ["pkcs11-tool", "--module", module, "--token-label", "Rustik Test",
            "--login", "--pin", "123456"]
    # OpenSSL 3.0 otherwise produces a v1 leaf with -new -force_pubkey.
    # Exercise the same v3 client certificate on all supported Ubuntu releases.
    extensions = home / "client.cnf"
    extensions.write_text("basicConstraints=critical,CA:FALSE\n"
                          "keyUsage=critical,digitalSignature\n"
                          "extendedKeyUsage=clientAuth\n", encoding="ascii")
    previous = None
    for index, curve in enumerate(["prime256v1", "secp384r1"], 1):
        key_id = f"{index:02x}"
        public, pubpem = home / "pub.der", home / "pub.pem"
        cert, der = home / "leaf.pem", home / "leaf.der"
        run(*tool, "--keypairgen", "--key-type", "EC:" + curve, "--usage-sign",
            "--sensitive", "--id", key_id, "--label", "Lab key")
        run(*tool, "--read-object", "--type", "pubkey", "--id", key_id, "-o", public)
        run("openssl", "pkey", "-pubin", "-inform", "DER", "-in", public, "-out", pubpem)
        run("openssl", "x509", "-new", "-force_pubkey", pubpem, "-subj", "/CN=Tester",
            "-CA", home / "tls.pem", "-CAkey", home / "key.pem", "-set_serial", str(index),
            "-days", "1", "-extfile", extensions, "-out", cert)
        run("openssl", "x509", "-in", cert, "-outform", "DER", "-out", der)
        run(*tool, "--write-object", der, "--type", "cert", "--id", key_id, "--label", "Lab")
        base = dict(profile, ClientCertProvider="PKCS11", Sasl="EXTERNAL")
        digest = hashlib.sha512(der.read_bytes()).hexdigest()
        if previous:
            # Prepare two signers on one token at startup. The explicit
            # assignment is prepared first, then the primary TLS identity.
            base["CertificateAssignments"] = [dict(Endpoint="ircs://other.invalid:6697",
                ClientCertThumbprint=previous, ClientCertProvider="PKCS11")]
        previous = digest
        client_auth(binary, home, dict(base, ClientCertThumbprint=digest), cert, ssl.TLSVersion.TLSv1_3)
        uri = "pkcs11:token=Rustik%20Test;id=%" + key_id
        client_auth(binary, home, dict(base, ClientCertUri=uri + ";object=Lab;type=cert",
                                       ClientKeyUri=uri + ";object=Lab%20key;type=private"),
                    cert, ssl.TLSVersion.TLSv1_2)


if __name__ == "__main__":
    os.environ.pop("NO_COLOR", None)
    module = os.environ.pop("RUSTIK_TEST_SOFTHSM", None)
    os.environ.pop("RUSTIK_PKCS11_MODULE", None)
    os.environ.pop("RUSTIK_PKCS11_PIN_FILE", None)
    with tempfile.TemporaryDirectory() as folder:
        home = Path(folder)
        profile = dict(Server="127.0.0.1", Port=1, Nick="Tester", Join=["#lab"])
        if os.name == "nt":
            windows_store(sys.argv[1], home, profile)
        else:
            tls_fixture(shutil.which("openssl"), home, sys.argv[1])
            managed(sys.argv[1], home, profile)
            if module:
                token(sys.argv[1], home, profile, module)
