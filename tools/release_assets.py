"""Assemble Rustik's unsigned GitHub Release files from verified package builds."""
import argparse
import hashlib
from pathlib import Path
import re
import shutil
import subprocess
import tomllib
import xml.etree.ElementTree as ET
from zipfile import ZipFile

ROOT = Path(__file__).resolve().parents[1]


def release_version(tag):
    manifest = tomllib.loads((ROOT / "Cargo.toml").read_text(encoding="utf-8"))
    version = manifest["package"]["version"]
    if not re.fullmatch(r"[0-9]+\.[0-9]+\.[0-9]+", version):
        raise ValueError(f"Expected a stable Rustik version, got {version}")
    if tag and tag != f"v{version}":
        raise ValueError(f"Tag {tag} does not match v{version}")
    lock = tomllib.loads((ROOT / "Cargo.lock").read_text(encoding="utf-8"))
    locked = [entry["version"] for entry in lock["package"] if entry["name"] == "rustik"]
    if locked != [version]:
        raise ValueError("Cargo.lock and Cargo.toml disagree on the Rustik version")
    template = ET.parse(ROOT / "packaging/windows/AppxManifest.xml")
    identity, = template.findall("./{*}Identity")
    if identity.get("Version") != f"{version}.0":
        raise ValueError("The four-part MSIX version must match Cargo.toml")
    return version


def assemble(bundle, debs, output, tag):
    version = release_version(tag)
    packages = []
    for arch in ("amd64", "arm64"):
        package = debs / f"rustik_{version}_{arch}.deb"
        fields = subprocess.check_output(
            ["dpkg-deb", "-f", package, "Package", "Version", "Architecture"], text=True
        )
        metadata = dict(line.split(": ", 1) for line in fields.splitlines())
        if metadata != {"Package": "rustik", "Version": version, "Architecture": arch}:
            raise ValueError(f"Unexpected Debian metadata for {package.name}: {metadata}")
        packages.append(package)

    # Export only the two members verified on Windows, never arbitrary ZIP paths.
    with ZipFile(bundle) as archive:
        root = ET.fromstring(archive.read("AppxMetadata/AppxBundleManifest.xml"))
        identity, = root.findall("./{*}Identity")
        if identity.get("Name") != "Rustik.Client" or identity.get("Version") != f"{version}.0":
            raise ValueError("Unexpected MSIX bundle identity or version")
        entries = root.findall("./{*}Packages/{*}Package")
        expected = [(arch, f"rustik-{arch}.msix") for arch in ("arm64", "x64")]
        if sorted((entry.attrib["Architecture"], entry.attrib["FileName"]) for entry in entries) != expected:
            raise ValueError("Expected exactly one ARM64 and one x64 MSIX")
        members = {name: archive.read(name) for _, name in expected}

    output.mkdir(parents=True, exist_ok=False)
    for package in packages:
        shutil.copyfile(package, output / package.name)
    shutil.copyfile(bundle, output / "rustik.msixbundle")
    for name, data in members.items():
        (output / name).write_bytes(data)
    checksums = []
    for path in sorted(output.iterdir()):
        digest = hashlib.sha256(path.read_bytes()).hexdigest()
        checksums.append(f"{digest}  {path.name}\n")
    (output / "SHA256SUMS").write_text("".join(checksums), encoding="ascii", newline="\n")


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--bundle", type=Path, default=ROOT / "target/msix/rustik.msixbundle")
    parser.add_argument("--debs", type=Path, default=ROOT / "target/deb")
    parser.add_argument("--output", type=Path, required=True, help="new release directory")
    parser.add_argument("--tag", default="", help="expected vMAJOR.MINOR.PATCH for publication")
    args = parser.parse_args()
    assemble(args.bundle, args.debs, args.output, args.tag)
