"""Check the ASan launcher without starting a test executable or showing dialogs."""
import os
from pathlib import Path
import runpy
import subprocess
import unittest
from unittest.mock import patch

RUNNER = runpy.run_path(str(Path(__file__).resolve().parents[1] / "tools/windows_asan.py"))


class AsanRunnerTests(unittest.TestCase):
    def setUp(self):
        self.root = Path.cwd() / "Visual Studio fixture"
        self.files = set()
        files = patch.object(Path, "is_file", lambda path: path in self.files)
        files.start()
        self.addCleanup(files.stop)
        environment = patch.dict(os.environ, {"ProgramFiles(x86)": str(self.root), "PATH": ""})
        environment.start()
        self.addCleanup(environment.stop)

    def runtime(self, version):
        dll = self.root / version / "bin/Hostx64/x64" / RUNNER["RUNTIME"]
        self.files.add(dll)
        return dll

    def test_missing_runtime_stops_before_launch(self):
        with patch.object(subprocess, "run") as launch:
            with self.assertRaisesRegex(SystemExit, "Missing clang_rt.*AddressSanitizer"):
                RUNNER["main"](["test.exe"])
            launch.assert_not_called()

    def test_developer_shell_keeps_its_path_and_test_result(self):
        os.environ["PATH"] = str(self.runtime("14.9").parent)
        args = ["test.exe", "--exact", "some_test"]
        with patch.object(subprocess, "run") as launch:
            launch.return_value.returncode = 101
            self.assertEqual(RUNNER["main"](args), 101)
            launch.assert_called_once_with(args, env=os.environ.copy())

    def test_visual_studio_discovery_only_changes_child_path(self):
        finder = self.root / "Microsoft Visual Studio/Installer/vswhere.exe"
        self.files.add(finder)
        latest = self.runtime("14.10")
        output = f"{latest}\n{self.runtime('14.9')}\n"
        with patch.object(subprocess, "check_output", return_value=output):
            env = RUNNER["test_environment"]()
        self.assertEqual(os.get_exec_path(env)[0], str(latest.parent))
        self.assertEqual(os.environ["PATH"], "")


if __name__ == "__main__":
    unittest.main()
