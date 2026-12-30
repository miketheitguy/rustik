"""Run local security checks without a CI service. See tests/README.md."""
import os
from pathlib import Path
import subprocess
import sys

ROOT = Path(__file__).resolve().parents[1]
NIGHTLY = "+nightly-2026-10-01"


def run(*args, cwd=ROOT, env=None):
    print("+", *args, flush=True)
    subprocess.run(args, cwd=cwd, check=True, env=env)


def main():
    # Keep libFuzzer out of production dependencies and check both lockfiles.
    for cwd in (ROOT, ROOT / "fuzz"):
        run("cargo", "deny", "--locked", "check", "advisories", "sources", cwd=cwd)
    run("cargo", "test", "--locked", "--", "mutated_", "pcp_peer_rejects_spoofed_replies")
    run("cargo", NIGHTLY, "miri", "test", "--locked", "--bin", "rustik", "wire::tests")
    if sys.platform == "win32":
        # The Cargo runner in .cargo/asan.toml locates the MSVC runtime.
        run("cargo", NIGHTLY, "--config", ".cargo/windows-nightly.toml",
            "--config", ".cargo/asan.toml", "test", "--locked", "--profile", "asan",
            "--target-dir", "target/asan", "--bin", "rustik")
        print("Run the Linux leg for coverage-guided libFuzzer testing.")
    elif sys.platform.startswith("linux"):
        run("cargo", "fetch", "--locked", "--manifest-path", "fuzz/Cargo.toml")
        # Keep generated cases out of the tracked seed directory.
        (ROOT / "fuzz/corpus/irc").mkdir(parents=True, exist_ok=True)
        run("cargo", NIGHTLY, "fuzz", "run", "irc", "--sanitizer", "address",
            "fuzz/corpus/irc", "fuzz/seeds", "--", "-runs=10000", "-max_len=9000",
            env=dict(os.environ, CARGO_NET_OFFLINE="true"))
    else:
        raise SystemExit("Run on a supported Rustik host (Windows or GNU/Linux)")


if __name__ == "__main__":
    main()
