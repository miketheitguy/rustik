"""Inspect a built .deb without installing it or loading kernel policy."""
from pathlib import Path
import shutil
import stat
import subprocess
import sys
import tempfile

SOURCE = Path(__file__).resolve().parents[1] / "packaging/linux/apparmor"
PROFILES = ("usr.bin.rustik", "usr.bin.rustik-ident")
FILES = (*PROFILES, "abstractions/rustik-runtime")


def verify(package):
    with tempfile.TemporaryDirectory() as tmp:
        root = Path(tmp)
        subprocess.run(["dpkg-deb", "-R", package, root], check=True)
        control = root / "DEBIAN"
        policies = root / "etc/apparmor.d"
        expected = {f"/etc/apparmor.d/{name}" for name in FILES}
        assert set((control / "conffiles").read_text().splitlines()) == expected
        assert not (policies / "local").exists(), "Never ship site overrides"
        for name in FILES:
            path = policies / name
            assert path.read_bytes() == (SOURCE / path.name).read_bytes()
            assert stat.S_IMODE(path.lstat().st_mode) == 0o644
        for name in ("postinst", "postrm"):
            script = control / name
            assert script.read_bytes() == (SOURCE / name).read_bytes()
            assert stat.S_IMODE(script.lstat().st_mode) == 0o755
            subprocess.run(["/bin/sh", "-n", script], check=True)
        for name in ("rustik", "rustik-ident"):
            assert stat.S_IMODE((root / "usr/bin" / name).lstat().st_mode) == 0o755
        parser = shutil.which("apparmor_parser")
        if not parser or not Path("/etc/apparmor.d/abi/4.0").is_file():
            print("SKIP offline parser check (requires AppArmor 4 or newer)")
        else:
            # Compile the packaged abstraction, never a previously installed copy.
            for abi in ("4.0", "5.0"):
                features = Path("/etc/apparmor.d/abi") / abi
                if features.is_file():
                    subprocess.run([parser, "-Q", "-K", "--kernel-features", features,
                                    "-b", policies, "-I", "/etc/apparmor.d",
                                    *(policies / p for p in PROFILES)], check=True)
                    print(f"PASS AppArmor parser with kernel features {abi}")
    print("PASS packaged AppArmor profiles, conffiles and maintainer scripts")


if __name__ == "__main__":
    if not __debug__:
        raise RuntimeError("Run with assertions enabled")
    verify(sys.argv[1])
