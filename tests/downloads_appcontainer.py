"""Opt-in DownloadsFolder + Mark of the Web test in a temporary AppContainer."""
import ctypes as ct
import os
from pathlib import Path
import subprocess
from unittest.mock import patch
import uuid

from hello_appcontainer import check_hr, run, test_binary

TEST = "attachment::tests::native_downloads"
PAYLOAD = b"Rustik attachment test\r\n"


def downloads():
    # Use FOLDERID_Downloads so the parent checks the actual redirected location.
    guid = ct.create_string_buffer(uuid.UUID("374DE290-123F-4565-9164-39C4925E467B").bytes_le)
    path = ct.c_wchar_p()
    check_hr(ct.windll.shell32.SHGetKnownFolderPath(guid, 0, None, ct.byref(path)))
    try:
        return Path(path.value)
    finally:
        ct.windll.ole32.CoTaskMemFree(path)


def prepare(folder, sid, cleanup):
    # Only the staging directory gets a write grant. Leave Downloads ACLs alone.
    data = folder / "scratch"
    data.mkdir()
    subprocess.run(["icacls", str(data), "/grant", f"*{sid}:(OI)(CI)(M)",
                    "/setintegritylevel", "(OI)(CI)L"], check=True, stdout=subprocess.DEVNULL)
    cleanup.enter_context(patch.dict(os.environ, TEMP=str(data), TMP=str(data)))


def main():
    binary = test_binary(TEST)
    identifier = uuid.uuid4().hex
    target = downloads() / f"rustik-東京-{identifier}.txt"
    if os.path.lexists(target):
        raise FileExistsError(target)
    try:
        with patch.dict(os.environ, RUSTIK_TEST_DOWNLOAD_ID=identifier):
            run(binary, TEST, prepare)
        if target.read_bytes() != PAYLOAD:
            raise AssertionError("Unexpected file contents")
        zone = Path(str(target) + ":Zone.Identifier").read_bytes().rstrip(b"\0").splitlines()
        if not {b"ZoneId=3", b"ZoneId=4"}.intersection(zone):
            raise AssertionError("Expected an Internet or Restricted Sites mark")
        print("PASS AppContainer Downloads, contents, duplicate refusal and Mark of the Web")
    finally:
        if target.is_file() and not target.is_symlink() and target.read_bytes() == PAYLOAD:
            target.unlink()


if __name__ == "__main__":
    main()
