"""Check the unsigned Windows bundle and its packages without installing them or modifying trust."""
import argparse
from io import BytesIO
from pathlib import Path
import runpy
import struct
import xml.etree.ElementTree as ET
from zipfile import ZipFile

# The packaging script runs Python in isolated mode, without the script directory.
check_paths = runpy.run_path(str(Path(__file__).with_name("build_paths.py")))["check_paths"]

TARGET = Path(__file__).resolve().parents[1] / "target"
ARCHES = {"x64": ("x86_64", 0x8664), "arm64": ("aarch64", 0xAA64)}
NS = "http://schemas.microsoft.com/appx/manifest/uap/windows10/"
UAP10 = "{" + NS + "10}"
UAP18 = "{" + NS + "18}"


def check_cet(image, opt, size, sections):
    # IMAGE_DEBUG_TYPE_EX_DLLCHARACTERISTICS carries the CET compatibility bit.
    debug, length = struct.unpack_from("<II", image, opt + 112 + 6*8)
    assert length and length % 28 == 0, "Missing or invalid PE debug directory"
    for i in range(sections):
        rva, count, raw = struct.unpack_from("<III", image, opt + size + 40*i + 12)
        if rva <= debug and debug + length <= rva + count:
            start = raw + debug - rva
            for pos in range(start, start + length, 28):
                kind, n, data_rva, offset = struct.unpack_from("<IIII", image, pos + 12)
                if kind == 20:
                    assert data_rva and offset and n >= 2 and offset + n <= len(image)
                    flags, = struct.unpack_from("<H", image, offset)
                    assert flags & 1, "Missing x64 CET compatibility"
                    return
    raise AssertionError("Missing extended DLL characteristics")


def check_platform(root):
    family, = root.findall("./{*}Dependencies/{*}TargetDeviceFamily")
    assert family.get("Name") == "Windows.Desktop"
    assert family.get("MinVersion") == "10.0.26100.2161", "Unexpected Windows minimum version"


def check_negative_fixtures():
    check_paths(b"src/main.rs\0/cargo/registry/src/example.c", "relative paths")
    for sample in (rb"C:\Users\Sam\CARGO~1\example.c", b"/home/sam/crate/src/lib.rs",
                   str(TARGET / "rustik.pdb").encode("utf-16-le")):
        try:
            check_paths(sample, "fixture")
        except RuntimeError:
            continue
        raise AssertionError("Accepted embedded build path")

    image = bytearray(512)
    struct.pack_into("<II", image, 112 + 6*8, 4096, 28)
    struct.pack_into("<III", image, 240 + 12, 4096, 128, 320)
    struct.pack_into("<IIII", image, 320 + 12, 20, 4, 4124, 348)
    struct.pack_into("<I", image, 348, 1)
    check_cet(image, 0, 240, 1)
    image[348] = 0
    manifest = ET.parse(TARGET.parent / "packaging/windows/AppxManifest.xml").getroot()
    check_platform(manifest)
    manifest.find("./{*}Dependencies/{*}TargetDeviceFamily").set("MinVersion", "10.0.19041.0")
    for check, args in [(check_cet, (image, 0, 240, 1)), (check_platform, (manifest,))]:
        try:
            check(*args)
        except AssertionError:
            continue
        raise AssertionError(f"{check.__name__} accepted invalid package metadata")


def check_image(path, arch, *, packaged):
    image = path.read_bytes()
    check_paths(image, path.name)
    # Smoke check for the pinned standard library's UB diagnostics.
    assert b"unsafe precondition(s) violated" in image, "Missing Rust UB check diagnostics"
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
    if arch == "x64":
        check_cet(image, opt, size, sections)
    # PE32+ load configuration (directory 10). A CFG header bit alone
    # doesn't establish instrumentation or a populated indirect target table.
    config, length = struct.unpack_from("<II", image, opt + 112 + 10*8)
    assert length >= 148, "Missing load configuration"
    for i in range(sections):
        header = opt + size + 40*i
        characteristics, = struct.unpack_from("<I", image, header + 36)
        assert characteristics & 0xa0000000 != 0xa0000000, "Writable executable section"
    for i in range(sections):
        header = opt + size + 40*i
        rva, length, raw = struct.unpack_from("<III", image, header + 12)
        if rva <= config and config + 148 <= rva + length:
            base = raw + config - rva
            # IMAGE_LOAD_CONFIG_DIRECTORY64.DependentLoadFlags. Packaged
            # imports use the package graph, desktop uses DEFAULT_DIRS.
            load_flags, = struct.unpack_from("<H", image, base + 78)
            assert load_flags == (0 if packaged else 0x1000), "Unexpected DLL search flags"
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
    # Check the release verifier, independently of the loopback test binary.
    for api in (b"CertGetCertificateChain", b"CertVerifyCertificateChainPolicy"):
        assert api + b"\x00" in image, f"Missing Windows trust API {api!r} in {path}"
    assert b"Opening CA certificate bundle" not in image, f"CA file loader in {path}"
    assert b"ISRG Root X1" not in image, f"Embedded WebPKI root sample in {path}"
    assert b"RUSTIK_LOOPBACK_TEST_DER" not in image, f"Test trust override in {path}"
    # Smoke checks for the pinned toolchain. Samples do not prove coverage.
    for i in range(sections):
        header = opt + size + 40*i
        if image[header:header+8].rstrip(b"\0") == b".text":
            length, start = struct.unpack_from("<II", image, header+16)
            code = image[start:start+length]
            break
    else:
        raise AssertionError("Missing code section")
    if arch == "x64":
        assert b"\x0f\xae\xe8" in code, "Missing LFENCE sample"
    else:
        signing, auth = 0xD503237F, 0xD50323FF
        bti = {0xD503245F, 0xD503249F, 0xD50324DF}
        expected = bti | {signing, auth}
        found = {word for word, in struct.iter_unpack("<I", code) if word in expected}
        assert signing in found, "Missing PACIBSP"
        assert auth in found, "Missing AUTIBSP"
        assert found & bti, "Missing BTI"
        barrier = struct.pack("<III", 0xD65F03C0, 0xD5033F9F, 0xD5033FDF)
        assert code.find(barrier) % 4 == 0, "Missing RET / DSB SY / ISB sample"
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
    check_image(binary, arch, packaged=True)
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
    check_platform(root)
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
    print("PASS", package, "manifest isolation settings, alias, networking and certificate capabilities")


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
    check_negative_fixtures()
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
            check_image(desktop / "rustik.exe", arch, packaged=False)
    check_bundle(args.bundle, args.publisher)
