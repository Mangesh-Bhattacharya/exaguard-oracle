"""The shell collector and the PowerShell wrapper restate facts from the Python
code: which evidence keys exist, which command or file feeds each one, and which
report formats and severities the CLI accepts. These tests keep them in step,
and run the shell collector for real where bash exists.
"""
import json
import os
import re
import shutil
import subprocess
import sys
import tempfile
import unittest
from pathlib import Path

from exaguard.cli import SEVERITY_ORDER
from exaguard.core.collector import COMMAND_PLAN, FILE_PLAN

ROOT = Path(__file__).resolve().parent.parent
SH = ROOT / "collectors" / "exaguard-collect.sh"
PS1 = ROOT / "collectors" / "Invoke-ExaGuard.ps1"
SH_TEXT = SH.read_text(encoding="utf-8")
PS1_TEXT = PS1.read_text(encoding="utf-8")


def _sh_array(name):
    body = re.search(rf"^{name}=\((.*?)^\)", SH_TEXT, re.S | re.M)
    assert body, f"{name} array not found in {SH.name}"
    return dict(re.findall(r'^\s+"([a-z_]+)\|(.+)"$', body.group(1), re.M))


class TestShellCollector(unittest.TestCase):
    def test_command_keys_and_argv_match_python(self):
        sh = _sh_array("COMMANDS")
        self.assertEqual(set(sh), set(COMMAND_PLAN), "command keys drifted from COMMAND_PLAN")
        for key, (argv, _desc) in COMMAND_PLAN.items():
            self.assertEqual(sh[key].split(), argv, f"{key} runs a different command")

    def test_file_keys_and_paths_match_python(self):
        sh = _sh_array("FILES")
        self.assertEqual(set(sh), set(FILE_PLAN), "file keys drifted from FILE_PLAN")
        for key, (path, _desc) in FILE_PLAN.items():
            self.assertEqual(sh[key].replace("\\$", "$"), path, f"{key} reads a different file")

    def test_checked_out_with_lf_endings(self):
        self.assertNotIn(b"\r\n", SH.read_bytes(), "CRLF in the shell collector breaks bash")

    @unittest.skipIf(os.name == "nt" or not shutil.which("bash"), "needs bash")
    def test_bundle_it_writes_scans_cleanly(self):
        with tempfile.TemporaryDirectory() as tmp:
            dest = Path(tmp, "bundle")
            run = subprocess.run(["bash", str(SH), "-t", "10", str(dest)],
                                 capture_output=True, text=True, check=False)
            self.assertEqual(run.returncode, 0, run.stderr)
            manifest = json.loads((dest / "manifest.json").read_text(encoding="utf-8"))
            self.assertEqual(sorted(manifest["keys_attempted"]),
                             sorted(set(COMMAND_PLAN) | set(FILE_PLAN)))
            self.assertEqual(manifest["files"], len(list(dest.glob("*.txt"))))
            scan = subprocess.run(
                [sys.executable, "-m", "exaguard", "scan", "--bundle", str(dest),
                 "--no-ai", "--fail-on", "none", "-f", "json"],
                capture_output=True, text=True, cwd=ROOT, check=False)
            self.assertEqual(scan.returncode, 0, scan.stderr)
            self.assertIn("score", json.loads(scan.stdout))

    def test_rejects_bad_arguments(self):
        if os.name == "nt" or not shutil.which("bash"):
            self.skipTest("needs bash")
        for argv in ([], ["-t", "soon", "x"], ["a", "b"]):
            rc = subprocess.run(["bash", str(SH), *argv], capture_output=True,
                                check=False).returncode
            self.assertEqual(rc, 2, f"{argv} should be a usage error")


class TestPowerShellWrapper(unittest.TestCase):
    def _validate_set(self, param):
        m = re.search(r"\[ValidateSet\(([^)]*)\)\]\s*\[string\]\s*\$" + param, PS1_TEXT)
        self.assertIsNotNone(m, f"-{param} ValidateSet not found")
        return re.findall(r"'([^']+)'", m.group(1))

    def test_formats_are_ones_the_cli_accepts(self):
        accepted = {"console", "text", "json", "md", "markdown", "html", "sarif"}
        self.assertTrue(set(self._validate_set("Format")) <= accepted)

    def test_fail_on_matches_cli_severities(self):
        self.assertEqual(self._validate_set("FailOn"), SEVERITY_ORDER + ["none"])

    def test_streams_the_collector_that_exists(self):
        self.assertIn("'exaguard-collect.sh'", PS1_TEXT)


if __name__ == "__main__":
    unittest.main()
