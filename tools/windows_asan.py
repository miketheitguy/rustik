"""Cargo runner for x64 MSVC AddressSanitizer tests."""
import os
from pathlib import Path
import subprocess
import sys

RUNTIME = "clang_rt.asan_dynamic-x86_64.dll"


def test_environment():
    env = os.environ.copy()
    # Respect a developer shell's selected toolset, including non-default versions.
    for entry in os.get_exec_path():
        directory = Path(entry.strip('"'))
        if directory.is_absolute() and (directory / RUNTIME).is_file():
            return env

    root = os.environ.get("ProgramFiles(x86)")
    if root:
        finder = Path(root) / "Microsoft Visual Studio/Installer/vswhere.exe"
        if finder.is_file():
            result = subprocess.check_output(
                [finder, "-utf8", "-latest", "-products", "*", "-requires",
                 "Microsoft.VisualStudio.Component.VC.ASAN", "-find",
                 rf"VC\Tools\MSVC\*\bin\Hostx64\x64\{RUNTIME}"],
                encoding="utf-8-sig",
            )
            # One Visual Studio installation can contain multiple MSVC versions.
            versions = {}
            for line in result.splitlines():
                dll = Path(line)
                if dll.is_absolute() and dll.is_file():
                    version = dll.parents[3].name.split(".")
                    if all(part.isdigit() for part in version):
                        versions[tuple(map(int, version))] = dll.parent
            if versions:
                directory = versions[max(versions)]
                env["PATH"] = os.pathsep.join([str(directory), *os.get_exec_path()])
                return env

    raise SystemExit(
        f"Missing {RUNTIME}. Install C++ AddressSanitizer in Visual Studio Installer "
        "or run from an x64 Visual Studio developer prompt."
    )


def main(args):
    return subprocess.run(args, env=test_environment()).returncode


if __name__ == "__main__":
    sys.exit(main(sys.argv[1:]))
