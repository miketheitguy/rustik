"""Check release bytes for build paths without printing private directory names."""
import os
from pathlib import Path
import re

USER_SOURCE = re.compile(
    rb"(?:[a-z]:/users/|/home/)[^/\0\r\n]+/[^:\0\r\n]{1,512}\.(?:rs|c|h|cpp|pdb)\b"
)


def check_paths(image, label):
    # Include native __FILE__ strings and UTF-16 Windows paths. Look for home
    # directories from other builders as well as this checkout's actual roots.
    roots = {Path.home(), Path(__file__).resolve().parents[1]}
    for name in ("CARGO_HOME", "RUSTUP_HOME", "CARGO_TARGET_DIR"):
        if os.environ.get(name):
            roots.add(Path(os.environ[name]).resolve())
    markers = [p.as_posix().rstrip("/") + "/" for p in roots if p != p.parent]
    # bytes.lower() folds ASCII only, preserving non-ASCII path components.
    image = image.lower()
    for encoding in ("utf-8", "utf-16-le"):
        data = image.replace("\\".encode(encoding), "/".encode(encoding))
        if any(p.encode(encoding).lower() in data for p in markers):
            raise RuntimeError(f"{label}: embedded local build directory")
        if encoding == "utf-8" and USER_SOURCE.search(data):
            raise RuntimeError(f"{label}: embedded user source path")
