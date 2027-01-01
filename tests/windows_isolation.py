"""Inspect a running MSIX client or test resource denials in a temporary AppContainer."""
import argparse
import ctypes as ct
from ctypes.wintypes import DWORD, HANDLE
import os
from pathlib import Path
import subprocess
import tempfile
import time

from hello_appcontainer import check, kernel, run, security, test_binary


def require(condition, explanation):
    if not condition:
        raise AssertionError(explanation)


def token_field(token, kind):
    # Fixed-size flags or a TOKEN_MANDATORY_LABEL with its inline SID.
    data = (ct.c_size_t * 32)()
    size = DWORD()
    check(security.GetTokenInformation(token, kind, data, ct.sizeof(data), ct.byref(size)))
    if kind != 25:
        require(size.value == 4, "Unexpected token flag size")
        return data[0]
    string = ct.c_wchar_p()
    check(security.ConvertSidToStringSidW(HANDLE(data[0]), ct.byref(string)))
    try:
        return string.value
    finally:
        kernel.LocalFree(string)


def inspect(process, installed):
    token = HANDLE()
    check(security.OpenProcessToken(process, 8, ct.byref(token)))  # TOKEN_QUERY
    try:
        require(token_field(token, 29) == 1, "Expected AppContainer token")
        require(token_field(token, 25) == "S-1-16-4096", "Expected Low integrity")
        if installed:
            require(token_field(token, 48) == 1, "Expected app silo token")
    finally:
        kernel.CloseHandle(token)
    # PROCESS_MITIGATION_POLICY, mask, expected value. Ignore unrelated OS flags.
    for policy, mask, expected, name in (
        (2, 7, 1, "dynamic code"),
        (3, 3, 3, "strict handles"),
        (6, 1, 1, "legacy extension points"),
        (10, 7, 7, "image loading"),
        (7, 1, 1, "Control Flow Guard"),
    ):
        flags = DWORD()
        check(kernel.GetProcessMitigationPolicy(process, policy, ct.byref(flags), ct.sizeof(flags)))
        require(flags.value & mask == expected, f"Unexpected {name} policy {flags.value:#x}")


def installed(pid, package):
    # GetProcessMitigationPolicy requires PROCESS_QUERY_INFORMATION.
    kernel.OpenProcess.restype = HANDLE
    process = HANDLE(kernel.OpenProcess(0x400, False, pid))
    check(process)
    try:
        buf = ct.create_unicode_buffer(256)
        n = DWORD(len(buf))
        code = kernel.GetPackageFullName(process, ct.byref(n), buf)
        if code:
            raise ct.WinError(code)
        require(buf.value == package and package.startswith("Rustik.Client_"),
                "PID does not match the registered Rustik package")
        inspect(process, True)
        print("PASS installed Rustik AppContainer, Low integrity, app silo and mitigations", package)
    finally:
        kernel.CloseHandle(process)


def prepare(folder, sid, cleanup):
    private = Path(cleanup.enter_context(tempfile.TemporaryDirectory())) / "private"
    private.write_bytes(b"fixture")
    (folder / "private-path").write_text(str(private), encoding="utf-8")
    (folder / "public").write_bytes(b"fixture")
    (folder / "peer").write_text(str(os.getpid()), encoding="ascii")
    (folder / "certificates").mkdir()
    (folder / "certificates/ca.pem").write_bytes(b"fixture")
    # An in-tree junction tests rejection independently of the target ACL.
    subprocess.run(["powershell.exe", "-NoProfile", "-NonInteractive", "-Command",
                    "$ErrorActionPreference = 'Stop'; New-Item -ItemType Junction "
                    "-Path junction -Target (Resolve-Path certificates).Path"],
                   cwd=folder, check=True, stdout=subprocess.DEVNULL)
    scratch = folder / "scratch"
    scratch.mkdir()
    subprocess.run(["icacls", scratch, "/grant", f"*{sid}:(OI)(CI)(M)"], check=True,
                   stdout=subprocess.DEVNULL)


def observe(process, folder):
    scratch = folder / "scratch"
    deadline = time.monotonic() + 12
    while not (scratch / "ready").exists():
        require(time.monotonic() < deadline, "Resource test timed out")
        require(kernel.WaitForSingleObject(process, 25) == 258, "Resource test exited early")
    inspect(process, False)
    (scratch / "checked").touch(exist_ok=False)


if __name__ == "__main__":
    parser = argparse.ArgumentParser()
    parser.add_argument("--pid", type=int)
    parser.add_argument("--package")
    args = parser.parse_args()
    if args.pid is not None or args.package is not None:
        if not args.pid or not args.package:
            parser.error("Use --pid and --package together")
        installed(args.pid, args.package)
    else:
        test = "windows_security::tests::resource_boundaries"
        run(test_binary(test), test, prepare, observe)
        print("PASS temporary AppContainer policies, file reads/writes and process access denials")
