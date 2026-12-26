"""Check the unsigned Windows packages without installing them or modifying trust."""
import argparse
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


def check_package(shared, arch, binary, ident=False):
    variant = "isolated-usercerts" if shared else "isolated"
    if ident:
        variant += "-ident"
    package = TARGET / "msix" / f"rustik-{variant}-{arch}.msix"
    with ZipFile(package) as z:
        assert sorted(z.namelist()) == sorted([
            "rustik.exe", "Assets/StoreLogo.png", "Assets/Square44.png",
            "Assets/Square150.png", "AppxManifest.xml", "AppxBlockMap.xml",
            "[Content_Types].xml",
        ])
        assert z.read("rustik.exe") == binary.read_bytes()
        root = ET.fromstring(z.read("AppxManifest.xml"))
    identity, = root.findall("./{*}Identity")
    assert identity.get("ProcessorArchitecture") == arch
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
    allowed = ["internetClientServer", "privateNetworkClientServer"] if ident else ["internetClient"]
    if shared:
        allowed.append("sharedUserCertificates")
    assert [c.get("Name") for c in root.findall("./{*}Capabilities/*")] == allowed
    print("PASS", package.name, allowed)


if __name__ == "__main__":
    if not __debug__:
        raise RuntimeError("Run Python with assertions enabled")
    parser = argparse.ArgumentParser()
    parser.add_argument("arch", nargs="?", choices=ARCHES, default="x64")
    parser.add_argument("--desktop", action="store_true", help="also check both desktop tools")
    parser.add_argument("--ident", action="store_true", help="also check the opt-in ident packages")
    args = parser.parse_args()
    arch = args.arch
    if args.desktop:
        desktop = TARGET / "release"
        if arch == "arm64":
            desktop /= "arm64"
        for name in ("rustik.exe", "rustik-cert.exe"):
            check_image(desktop / name, arch)
    target = ARCHES[arch][0] + "-pc-windows-msvc"
    binary = TARGET / "msix-build" / target / "release/rustik.exe"
    check_image(binary, arch)
    for shared in (False, True):
        check_package(shared, arch, binary)
        if args.ident:
            check_package(shared, arch, binary, True)
    if arch == "arm64" and platform.machine().lower() not in ("arm64", "aarch64"):
        print("SKIP direct ARM64 activation on", platform.machine())
        raise SystemExit(0)
    # Execute the build output directly, outside the package. The guard
    # must run before registry, configuration, terminal or network access.
    result = subprocess.run([binary], capture_output=True, timeout=8)
    assert result.returncode != 0 and b"requires Win32 app isolation" in result.stderr, result
    print("PASS direct activation refused")
