"""Opt-in Passport preflight. Uses a temporary AppContainer, no installed package."""
import ctypes as ct
from ctypes.wintypes import DWORD, HANDLE, WORD
from contextlib import ExitStack
import json
import os
from pathlib import Path
import shutil
import subprocess
import tempfile
import uuid

ROOT = Path(__file__).resolve().parents[1]
TEST = "cert::windows::tests::hello_appcontainer_preflight"
kernel = ct.WinDLL("kernel32", use_last_error=True)
security = ct.WinDLL("advapi32", use_last_error=True)
userenv = ct.WinDLL("userenv", use_last_error=True)


class StartupInfoEx(ct.Structure):
    _fields_ = [
        ("cb", DWORD), ("names", HANDLE * 3), ("geometry", DWORD * 7),
        ("flags", DWORD), ("show", WORD), ("reserved_size", WORD),
        ("reserved", HANDLE), ("stdio", HANDLE * 3), ("attributes", HANDLE),
    ]


class ProcessInfo(ct.Structure):
    _fields_ = [("process", HANDLE), ("thread", HANDLE), ("pid", DWORD), ("tid", DWORD)]


class SidAndAttributes(ct.Structure):
    _fields_ = [("sid", HANDLE), ("attributes", DWORD)]


class SecurityCapabilities(ct.Structure):
    _fields_ = [("sid", HANDLE), ("caps", ct.POINTER(SidAndAttributes)),
                ("count", DWORD), ("reserved", DWORD)]


def check(ok):
    if not ok:
        raise ct.WinError(ct.get_last_error())


def check_hr(hr):
    if hr:
        raise OSError(f"AppContainer profile error 0x{hr & 0xffffffff:08X}")


def test_binary(test=TEST):
    result = subprocess.run([
        "cargo", "test", "--locked", "--features", "msix", "--bin", "rustik",
        "--no-run", "--message-format=json",
    ], cwd=ROOT, check=True, capture_output=True)
    artifacts = [json.loads(line) for line in result.stdout.splitlines()]
    binary, = [item["executable"] for item in artifacts
               if item.get("executable") and item["target"]["name"] == "rustik"]
    # A filter matching zero tests would also return exit code zero.
    listing = subprocess.check_output([binary, "--include-ignored", "--list", "--exact", test])
    if test.encode() + b": test" not in listing:
        raise RuntimeError(f"Missing isolated test {test}")
    return binary


def run(binary, test=TEST, prepare=None, observe=None):
    name = "Rustik.IsolationTest." + uuid.uuid4().hex
    sid = HANDLE()
    with ExitStack() as cleanup:
        check_hr(userenv.CreateAppContainerProfile(name, name, name, None, 0, ct.byref(sid)))
        cleanup.callback(lambda: check_hr(userenv.DeleteAppContainerProfile(name)))
        cleanup.callback(security.FreeSid, sid)
        identity = ct.c_wchar_p()
        check(security.ConvertSidToStringSidW(sid, ct.byref(identity)))
        cleanup.callback(kernel.LocalFree, identity)
        folder = cleanup.enter_context(tempfile.TemporaryDirectory())
        exe = Path(folder) / "rustik-test.exe"
        shutil.copyfile(binary, exe)
        # Grant only this temporary profile read/execute on its own test copy.
        subprocess.run(["icacls", folder, "/grant", f"*{identity.value}:(OI)(CI)(RX)"],
                       check=True, stdout=subprocess.DEVNULL)
        if prepare is not None:
            prepare(Path(folder), identity.value, cleanup)

        # Rustik's sharedUserCertificates capability. No network access required.
        shared = HANDLE()
        check(security.ConvertStringSidToSidW("S-1-15-3-9", ct.byref(shared)))
        cleanup.callback(kernel.LocalFree, shared)
        capability = SidAndAttributes(shared, 4)  # SE_GROUP_ENABLED
        caps = SecurityCapabilities(sid, ct.pointer(capability), 1, 0)
        size = ct.c_size_t()
        kernel.InitializeProcThreadAttributeList(None, 1, 0, ct.byref(size))
        attributes = ct.create_string_buffer(size.value)
        check(kernel.InitializeProcThreadAttributeList(attributes, 1, 0, ct.byref(size)))
        cleanup.callback(kernel.DeleteProcThreadAttributeList, attributes)
        # PROC_THREAD_ATTRIBUTE_SECURITY_CAPABILITIES
        check(kernel.UpdateProcThreadAttribute(attributes, 0, 0x20009, ct.byref(caps),
                                               ct.sizeof(caps), None, None))
        startup = StartupInfoEx()
        startup.cb = ct.sizeof(startup)
        startup.attributes = ct.addressof(attributes)
        proc = ProcessInfo()
        args = [str(exe), "--include-ignored", "--exact", test, "--test-threads=1"]
        command = ct.create_unicode_buffer(subprocess.list2cmdline(args))
        # EXTENDED_STARTUPINFO_PRESENT | CREATE_NO_WINDOW, no inherited handles.
        check(kernel.CreateProcessW(str(exe), command, None, None, False, 0x08080000,
                                    None, folder, ct.byref(startup), ct.byref(proc)))
        handle = HANDLE(proc.process)
        cleanup.callback(kernel.CloseHandle, handle)
        cleanup.callback(kernel.CloseHandle, HANDLE(proc.thread))
        if observe is not None:
            try:
                observe(handle, Path(folder))
            except BaseException:
                if kernel.WaitForSingleObject(handle, 0) == 258:
                    check(kernel.TerminateProcess(handle, 1))
                    kernel.WaitForSingleObject(handle, 5000)
                raise
        if kernel.WaitForSingleObject(handle, 15000) != 0:
            check(kernel.TerminateProcess(handle, 1))
            kernel.WaitForSingleObject(handle, 5000)
            raise TimeoutError(f"Isolated test {test} timed out")
        code = DWORD()
        check(kernel.GetExitCodeProcess(handle, ct.byref(code)))
        if code.value:
            raise RuntimeError(f"AppContainer test {test} failed (exit 0x{code.value:08X})")


if __name__ == "__main__":
    run(test_binary())
    print("PASS Windows Hello RSA-2048 preflight in a temporary AppContainer")
