"""Check the unsigned Windows bundle and its packages without installing them or modifying trust."""
import argparse
from io import BytesIO
import platform
from pathlib import Path
import struct
import subprocess
import xml.etree.ElementTree as ET
from zipfile import ZipFile

TARGET = Path(__file__).resolve().parents[1] / "target"
ARCHES = {"x64": ("x86_64", 0x8664), "arm64": ("aarch64", 0xAA64)}
NS = "http://schemas.microsoft.com/appx/manifest/uap/windows10/"
UAP10 = "{" + NS + "10}"
UAP18 = "{" + NS + "18}"


def check_image(path, arch):
    image = path.read_bytes()
    pe, = struct.unpack_from("<I", image, 0x3c)
    assert image[pe:pe+4] == b"PE\0\0"
    machine, sections = struct.unpack_from("<HH", image, pe+4)
    assert machine == ARCHES[arch][1], path
    size, flags = struct.unpack_from("<HH", image, pe+20)
    assert flags & 0x20, "Missing large address support"
    opt = pe + 24
    assert struct.unpack_from("<H", image, opt)[0] == 0x20B, "Expected PE32+"
    dll_flags, = struct.unpack_from("<H", image, opt+70)
    assert dll_flags & 0x4160 == 0x4160, "Expected high entropy, ASLR, NX and CFG"
    # PE32+ load configuration (directory 10). A CFG header bit alone
    # doesn't establish instrumentation or a populated indirect target table.
    config, length = struct.unpack_from("<II", image, opt + 112 + 10*8)
    assert length >= 148, "Missing load configuration"
    for i in range(sections):
        header = opt + size + 40*i
        rva, length, raw = struct.unpack_from("<III", image, header + 12)
        if rva <= config and config + 148 <= rva + length:
            base = raw + config - rva
            cookie, = struct.unpack_from("<Q", image, base + 88)
            table, count, guard = struct.unpack_from("<QQI", image, base + 128)
            assert cookie and table and count and guard & 0x500 == 0x500, "Missing security cookie or CFG table"
            break
    else:
        raise AssertionError("Invalid load configuration address")
    for api in (b"GetProcessMitigationPolicy", b"SetProcessMitigationPolicy", b"SetDefaultDllDirectories",
                b"CryptExportPublicKeyInfo", b"CryptEncodeObjectEx", b"BCryptHash",
                b"NCryptSignHash", b"CryptVerifyCertificateSignatureEx",
                b"CertSetCertificateContextProperty", b"CryptAcquireCertificatePrivateKey"):
        assert api + b"\0" in image, f"Missing {api!r} in {path}"
    assert b"CertCreateSelfSignCertificate\0" not in image, "Unexpected implicit certificate signing"
    if arch == "arm64":
        # Smoke check for B-key signed returns and BTI landing pads in executable code.
        for i in range(sections):
            header = opt + size + 40*i
            if image[header:header+8].rstrip(b"\0") == b".text":
                length, start = struct.unpack_from("<II", image, header+16)
                # ARM64 instructions occupy aligned little-endian 32-bit words.
                instructions = struct.iter_unpack("<I", image[start:start+length])
                signing, auth = 0xD503237F, 0xD50323FF
                bti = {0xD503245F, 0xD503249F, 0xD50324DF}
                expected = bti | {signing, auth}
                found = {word for word, in instructions if word in expected}
                assert signing in found, "Missing PACIBSP"
                assert auth in found, "Missing AUTIBSP"
                assert found & bti, "Missing BTI"
                break
        else:
            raise AssertionError("Missing code section")
    print("PASS", arch, path)


def check_package(bundle, identity, entry):
    arch = entry.attrib["Architecture"]
    package = f"rustik-{arch}.msix"
    assert entry.get("Type") == "application"
    assert entry.get("Version") == identity.get("Version")
    assert entry.get("FileName") == package
    assert int(entry.attrib["Size"]) == bundle.getinfo(package).file_size
    target = ARCHES[arch][0] + "-pc-windows-msvc"
    binary = TARGET / "msix-build" / target / "release/rustik.exe"
    check_image(binary, arch)
    with ZipFile(BytesIO(bundle.read(package))) as z:
        assert sorted(z.namelist()) == sorted([
            "rustik.exe", "Assets/StoreLogo.png", "Assets/Square44.png",
            "Assets/Square150.png", "AppxManifest.xml", "AppxBlockMap.xml",
            "[Content_Types].xml",
        ])
        image = z.read("rustik.exe")
        assert image == binary.read_bytes()
        assert b"AppContainer registry (RustikProfile)" in image
        assert b"GetAppContainerRegistryLocation\x00" in image
        for api in (b"RegCreateKeyTransactedW", b"RegOpenKeyTransactedW"):
            assert api + b"\x00" not in image, f"Transactional registry API in {package}"
        root = ET.fromstring(z.read("AppxManifest.xml"))
        assert not root.findall(".//{*}RegistryWriteVirtualization")
    inner, = root.findall("./{*}Identity")
    assert inner.attrib == {**identity.attrib, "ProcessorArchitecture": arch}
    dependency, = root.findall("./{*}Dependencies/{*}PackageDependency")
    assert dependency.get("Name") == "Microsoft.VCLibs.140.00.UWPDesktop"
    app, = root.findall("./{*}Applications/{*}Application")
    assert app.get("Executable") == "rustik.exe"
    assert app.get(UAP18 + "EntryPoint") == "Isolated.App"
    assert app.get(UAP18 + "RuntimeBehavior") == "appSilo"
    assert app.get(UAP18 + "TrustLevel") == app.get(UAP10 + "TrustLevel") == "appContainer"
    assert app.get(UAP10 + "Subsystem") == "console"
    assert app.get(UAP10 + "SupportsMultipleInstances") == "true"
    ext, = app.findall("./{*}Extensions/*")
    assert ext.attrib == {"Category": "windows.appExecutionAlias"}
    alias, = ext.findall("./{*}AppExecutionAlias")
    assert alias.get(UAP10 + "Subsystem") == "console"
    command, = alias.findall("./{*}ExecutionAlias")
    assert command.get("Alias") == "rustik.exe"
    caps = root.findall("./{*}Capabilities/*")
    foundation = "{http://schemas.microsoft.com/appx/manifest/foundation/windows10}Capability"
    assert [(cap.tag, cap.get("Name")) for cap in caps] == [
        (foundation, "internetClientServer"),
        (foundation, "privateNetworkClientServer"),
        ("{" + NS.rstrip("/") + "}Capability", "sharedUserCertificates"),
    ]
    print("PASS", package, "isolation, alias, networking and certificate capabilities")
    arm_host = platform.machine().lower() in ("arm64", "aarch64")
    if arch == "arm64" and not arm_host:
        print("SKIP direct ARM64 activation on", platform.machine())
        return
    # Outside the package the client must stop before accessing user data.
    result = subprocess.run([binary], capture_output=True, timeout=8)
    # Under x64 emulation the required dynamic-code policy can fail before
    # the token check. Only this specific early refusal is inconclusive.
    if (arch == "x64" and arm_host and result.returncode == 1 and not result.stdout
            and result.stderr.strip() == b"Error: Windows dynamic code policy failed verification"):
        print("SKIP x64 isolation token check: emulation rejected the dynamic code policy."
              " Verify direct activation on native x64.")
        return
    assert result.returncode != 0 and b"requires Win32 app isolation" in result.stderr, result
    print("PASS direct activation refused")


def check_bundle(path, publisher):
    manifest = "AppxMetadata/AppxBundleManifest.xml"
    with ZipFile(path) as bundle:
        assert sorted(bundle.namelist()) == sorted([
            "rustik-x64.msix", "rustik-arm64.msix", manifest,
            "AppxBlockMap.xml", "[Content_Types].xml",
        ])
        root = ET.fromstring(bundle.read(manifest))
        identity, = root.findall("./{*}Identity")
        template = ET.parse(TARGET.parent / "packaging/windows/AppxManifest.xml")
        expected, = template.findall("./{*}Identity")
        for key in ("Name", "Version"):
            assert identity.get(key) == expected.attrib[key]
        assert identity.get("Publisher")
        if publisher is not None:
            assert identity.get("Publisher") == publisher, "Unexpected bundle publisher"
        entries = root.findall("./{*}Packages/{*}Package")
        assert sorted(p.get("Architecture") for p in entries) == sorted(ARCHES)
        for entry in entries:
            check_package(bundle, identity, entry)
    print("PASS", path.name, identity.attrib)


if __name__ == "__main__":
    if not __debug__:
        raise RuntimeError("Run Python with assertions enabled")
    parser = argparse.ArgumentParser()
    parser.add_argument("--bundle", type=Path, default=TARGET / "msix" / "rustik.msixbundle")
    parser.add_argument("--publisher", help="require this exact publisher in the bundle and both packages")
    parser.add_argument("--desktop", action="store_true", help="also check desktop tools for both architectures")
    args = parser.parse_args()
    if args.desktop:
        for arch in ARCHES:
            desktop = TARGET / "release"
            if arch == "arm64":
                desktop /= "arm64"
            check_image(desktop / "rustik.exe", arch)
    check_bundle(args.bundle, args.publisher)
