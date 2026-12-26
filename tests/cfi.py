"""Check CFI enforcement in the separate probe built with the release flags."""
from pathlib import Path
import resource
import signal
import subprocess
import sys


def check(binary, enabled):
    resource.setrlimit(resource.RLIMIT_CORE, (0, 0))
    result = subprocess.run([binary], capture_output=True, text=True, timeout=10)
    expected = ["matching call passed"]
    if enabled:
        statuses = {-signal.SIGILL, -signal.SIGTRAP}
    else:
        statuses = {0}
        expected.append("mismatched call returned")
    if result.returncode not in statuses or result.stderr.splitlines() != expected:
        raise RuntimeError(f"unexpected CFI probe result {result.returncode} {result.stderr!r}")
    outcome = signal.Signals(-result.returncode).name if enabled else "returned"
    print(f"PASS matching call succeeded, mismatched call {outcome}")


if __name__ == "__main__":
    if len(sys.argv) != 3 or sys.argv[2] not in {"enabled", "disabled"}:
        sys.exit("usage: python3 tests/cfi.py PATH_TO_PROBE enabled|disabled")
    check(Path(sys.argv[1]).resolve(), sys.argv[2] == "enabled")
