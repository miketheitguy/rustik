"""Check the unsigned Windows packages without installing them or modifying trust."""
from pathlib import Path
import subprocess
import xml.etree.ElementTree as ET
from zipfile import ZipFile

TARGET = Path(__file__).resolve().parents[1] / "target"
BINARY = TARGET / "msix-build/x86_64-pc-windows-msvc/release/rustik.exe"
NS = "http://schemas.microsoft.com/appx/manifest/uap/windows10/"
UAP10 = "{" + NS + "10}"
UAP18 = "{" + NS + "18}"


def check_package(shared):
    variant = "isolated-usercerts" if shared else "isolated"
    package = TARGET / "msix" / f"rustik-{variant}-x64.msix"
    with ZipFile(package) as z:
        assert sorted(z.namelist()) == sorted([
            "rustik.exe", "Assets/StoreLogo.png", "Assets/Square44.png",
            "Assets/Square150.png", "AppxManifest.xml", "AppxBlockMap.xml",
            "[Content_Types].xml",
        ])
        assert z.read("rustik.exe") == BINARY.read_bytes()
        root = ET.fromstring(z.read("AppxManifest.xml"))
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
    allowed = ["internetClient"]
    if shared:
        allowed.append("sharedUserCertificates")
    assert [c.get("Name") for c in root.findall("./{*}Capabilities/*")] == allowed
    print("PASS", package.name, allowed)


if __name__ == "__main__":
    if not __debug__:
        raise RuntimeError("Run Python with assertions enabled")
    for shared in (False, True):
        check_package(shared)
    # Execute the build output directly, outside the package. The guard
    # must run before registry, configuration, terminal or network access.
    result = subprocess.run([BINARY], capture_output=True, timeout=8)
    assert result.returncode != 0 and b"requires Win32 app isolation" in result.stderr, result
    print("PASS direct activation refused")
