"""Inspect the actual ELF launcher, independently of the build configuration."""
from pathlib import Path
import os
import re
import subprocess
import sys
from build_paths import check_paths


def check(binary):
    contents = binary.read_bytes()
    check_paths(contents, binary.name)
    env = dict(os.environ, LC_ALL="C")
    text = subprocess.check_output(
        ["readelf", "-W", "-h", "-l", "-S", "-d", "-n", "--dyn-syms", binary],
        text=True, env=env
    )

    def require(ok, description):
        if not ok:
            raise RuntimeError(f"{binary}: {description}")

    if binary.name == "rustik":
        require(b"/etc/ssl/certs/ca-certificates.crt" in contents, "missing system trust path")
        require(b"ISRG Root X1" not in contents, "embedded WebPKI root sample")
        require(b"SSL_CERT_FILE" not in contents, "unexpected environment trust override")

    require(b"unsafe precondition(s) violated" in contents, "missing Rust UB check diagnostics")
    require(re.search(r"Type:\s+DYN", text) and " PIE" in text, "missing PIE")
    require("GNU_RELRO" in text and "BIND_NOW" in text, "missing full RELRO")
    require(re.search(r"GNU_STACK.* RW ", text), "missing non-executable stack")
    require(not re.search(r"^\s*LOAD.*RWE", text, re.M), "writable executable segment")
    require(re.search(r"^\s*LOAD.* R E ", text, re.M) and
            re.search(r"^\s*LOAD.* R   ", text, re.M), "missing separate code segment")
    for name in ("TEXTREL", "RPATH", "RUNPATH"):
        require(f"({name})" not in text, f"unexpected {name}")
    require("__stack_chk_fail" in text, "missing canary failure handler")
    if os.environ.get("RUSTIK_REQUIRE_SEAL") == "1":
        require("memory seal" in text.lower() or "memory_seal" in text.lower(),
                "missing GNU memory seal property")
    print("PASS PIE, full RELRO, NX, no W+X, stack check handler")
    notes = [row.strip() for row in text.splitlines() if "Properties:" in row]
    print("ELF notes", *notes or ["no architecture properties advertised"])
    # Look for evidence of compiler instrumentation separately from the
    # loader's compatibility notes. A sample cannot prove full coverage.
    section = re.search(r"\]\s+\.text\s+PROGBITS\s+\w+\s+(\w+)\s+(\w+)", text)
    require(section, "missing .text section")
    start = int(section[1], 16)
    code = contents[start:start + int(section[2], 16)]
    if "X86-64" in text:
        require(bytes.fromhex("f30f1efa") in code, "missing ENDBR64")
        if "SHSTK" not in text:
            print("WARNING: loader cannot infer x86 shadow stack compatibility")
    elif "AArch64" in text:
        for inst, name in [("3f2303d5", "PACIASP"), ("bf2303d5", "AUTIASP"),
                           ("5f2403d5", "BTI c")]:
            require(bytes.fromhex(inst) in code, f"missing {name}")
        print("PASS found PACIASP, AUTIASP and BTI c in .text")
        for prop in ("BTI", "PAC", "GCS"):
            if prop not in text:
                print(f"WARNING: no AArch64 {prop} ELF property")


if __name__ == "__main__":
    check(Path(sys.argv[1]))
