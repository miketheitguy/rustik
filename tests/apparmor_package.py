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
        deps, = (line for line in (control / "control").read_text().splitlines()
                 if line.startswith("Depends:"))
        assert "ca-certificates" in [dep.strip() for dep in deps.split(":", 1)[1].split(",")]
        bundle = "/etc/ssl/certs/ca-certificates.crt"
        assert bundle + " r," in (policies / PROFILES[0]).read_text()
        assert bundle not in (policies / PROFILES[1]).read_text()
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
        # A chrootless offline install must never operate on the host. Use
        # stand-ins for all external commands, including cache removal.
        commands = root / "stubs"
        commands.mkdir()
        for name in ("aa-enabled", "apparmor_parser", "rm"):
            stub = commands / name
            stub.write_text('#!/bin/sh\necho "$0" >> "$PATH/calls"\nexit 1\n')
            stub.chmod(0o755)
        for name, arg in (("postinst", "configure"), ("postrm", "purge")):
            result = subprocess.run(["/bin/sh", control / name, arg], check=True,
                                    env=dict(PATH=str(commands), DPKG_ROOT=str(root)),
                                    capture_output=True)
            assert not result.stderr
        assert not (commands / "calls").exists()
        subprocess.run(["/bin/sh", control / "postinst", "configure"],
                       env=dict(PATH=str(commands)), check=True)
        assert (commands / "calls").read_text().splitlines() == [str(commands / "aa-enabled")]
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
