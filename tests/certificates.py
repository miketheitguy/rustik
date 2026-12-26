"""Exercise the TUI certificate manager and a disposable SoftHSM token."""
import hashlib
import json
import os
from pathlib import Path
import shutil
import ssl
import subprocess
import sys
import tempfile

from terminal import expect_screen, launch, loopback, irc_session, tls_fixture, type_line


def run(*args):
    subprocess.run(args, check=True, stdout=subprocess.DEVNULL)


def client_auth(binary, home, profile, identity, version):
    ctx = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
    ctx.minimum_version = ctx.maximum_version = version
    ctx.load_cert_chain(home / "tls.pem", home / "key.pem")
    ctx.verify_mode = ssl.CERT_REQUIRED
    ctx.verify_flags |= ssl.VERIFY_X509_PARTIAL_CHAIN
    ctx.load_verify_locations(cafile=str(identity))
    der = ssl.PEM_cert_to_DER_cert(identity.read_text())
    with loopback() as server:
        server.settimeout(7)
        def exercise(term):
            connection, _ = server.accept()
            with connection, ctx.wrap_socket(connection, server_side=True) as tls:
                tls.settimeout(5)
                assert tls.getpeercert(binary_form=True) == der
                irc_session(tls, term, "chat")
        launch(binary, home, dict(profile, Port=server.getsockname()[1]), exercise)
    print("Verified EXTERNAL", version.name, profile.get("ClientCertProvider", "PEM"))


def windows_store(binary, home, profile):
    def exercise(term):
        expect_screen(term, b"offline")
        type_line(term, "/cert providers")
        expect_screen(term, b"CurrentUser")
        type_line(term, "/cert create Lab CREATE")
        expect_screen(term, b"unsupported")
        type_line(term, "/quit")

    launch(binary, home, profile, exercise)
    assert not (home / "certificates").exists()
    assert json.loads((home / "config.json").read_text()) == profile
    print("Windows rejected Linux PEM creation without changing the profile")


def managed(binary, home, profile):
    def exercise(term):
        expect_screen(term, b"offline")
        type_line(term, "/cert create Lab CREATE")
        expect_screen(term, b"show")
        type_line(term, "/cert list")
        expect_screen(term, b"PEM")
        type_line(term, "/cert select Lab")
        expect_screen(term, b"EXTERNAL")
        type_line(term, "/cert fingerprint")
        expect_screen(term, b"SHA-512")
        type_line(term, "/quit")
    launch(binary, home, profile, exercise)
    saved = json.loads((home / "config.json").read_text())
    directory = home / "certificates" / "Lab"
    cert = directory / "certificate.pem"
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
            type_line(term, "/quit")
        launch(binary, home, profile, select_by_hash)
        by_hash = json.loads((home / "config.json").read_text())
        assert by_hash["ClientCertThumbprint"].lower() == sha256
        client_auth(binary, home, by_hash, cert, ssl.TLSVersion.TLSv1_2)
    client_auth(binary, home, saved, cert, ssl.TLSVersion.TLSv1_3)


def token(binary, home, profile, module):
    conf = home / "softhsm.conf"
    store = home / "tokens"
    store.mkdir(mode=0o700)
    conf.write_text(f"directories.tokendir = {store}\nobjectstore.backend = file\n")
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
            "-days", "1", "-out", cert)
        run("openssl", "x509", "-in", cert, "-outform", "DER", "-out", der)
        run(*tool, "--write-object", der, "--type", "cert", "--id", key_id, "--label", "Lab")
        base = dict(profile, ClientCertProvider="PKCS11", Sasl="EXTERNAL")
        digest = hashlib.sha512(der.read_bytes()).hexdigest()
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
        ca, _, _ = tls_fixture(shutil.which("openssl") or r"C:\Program Files\Git\usr\bin\openssl.exe", home)
        profile = dict(Server="127.0.0.1", Port=1, CaFile=str(ca), Nick="Tester", Join=["#lab"])
        if os.name == "nt":
            windows_store(sys.argv[1], home, profile)
        else:
            managed(sys.argv[1], home, profile)
            if module:
                token(sys.argv[1], home, profile, module)
