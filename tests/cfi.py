"""Check CFI enforcement in the separate probe built with the release flags."""
import argparse
from pathlib import Path
import resource
import signal
import subprocess


def check(binary, enabled, qemu=None):
    resource.setrlimit(resource.RLIMIT_CORE, (0, 0))
    prefix = [f"qemu-{qemu}", "-L", f"/usr/{qemu}-linux-gnu"] if qemu else []
    result = subprocess.run([*prefix, binary], capture_output=True, text=True, timeout=10)
    expected = ["matching call passed"]
    if enabled:
        statuses = {-signal.SIGILL, -signal.SIGTRAP}
    else:
        statuses = {0}
        expected.append("mismatched call returned")
    lines = result.stderr.splitlines()
    if qemu and enabled and result.returncode in statuses and len(lines) == 2:
        # QEMU can append its own diagnostic when propagating a guest trap.
        if lines[-1].startswith(f"qemu: uncaught target signal {-result.returncode} "):
            lines.pop()
    if result.returncode not in statuses or lines != expected:
        raise RuntimeError(f"unexpected CFI probe result {result.returncode} {result.stderr!r}")
    outcome = signal.Signals(-result.returncode).name if enabled else "returned"
    runner = f"qemu-{qemu}" if qemu else "native"
    print(f"PASS ({runner}) matching call succeeded, mismatched call {outcome}")


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("probe", type=Path)
    parser.add_argument("mode", choices=("enabled", "disabled"))
    parser.add_argument("--qemu", choices=("x86_64", "aarch64"))
    args = parser.parse_args()
    check(args.probe.resolve(), args.mode == "enabled", args.qemu)
