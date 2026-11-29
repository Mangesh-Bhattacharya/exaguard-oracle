"""CLI contract: exit codes, formats, and bad input."""
import io
import json
import os
import tempfile
import unittest
from contextlib import redirect_stderr, redirect_stdout
from pathlib import Path

from exaguard.cli import EXIT_FINDINGS, EXIT_OK, EXIT_USAGE, main


def run(argv):
    out, err = io.StringIO(), io.StringIO()
    with redirect_stdout(out), redirect_stderr(err):
        code = main(argv)
    return code, out.getvalue(), err.getvalue()


class TestExitCodes(unittest.TestCase):
    def test_insecure_demo_rack_exits_nonzero(self):
        code, _, _ = run(["scan", "--demo", "--no-ai", "-f", "json"])
        self.assertEqual(code, EXIT_FINDINGS)

    def test_fail_on_none_always_exits_zero(self):
        code, _, _ = run(["scan", "--demo", "--no-ai", "--fail-on", "none", "-f", "json"])
        self.assertEqual(code, EXIT_OK)

    def test_fail_on_critical_still_trips_on_demo(self):
        code, _, _ = run(["scan", "--demo", "--no-ai", "--fail-on", "critical", "-f", "json"])
        self.assertEqual(code, EXIT_FINDINGS)

    def test_unknown_check_id_is_a_usage_error(self):
        code, _, err = run(["scan", "--demo", "--only", "EXA-NOPE-999"])
        self.assertEqual(code, EXIT_USAGE)
        self.assertIn("unknown check", err)

    def test_missing_bundle_is_a_usage_error(self):
        code, _, err = run(["scan", "--bundle", "/nonexistent/path/xyz"])
        self.assertEqual(code, EXIT_USAGE)
        self.assertIn("bundle", err.lower())

    def test_no_subcommand_prints_help(self):
        code, out, _ = run([])
        self.assertEqual(code, EXIT_USAGE)
        self.assertIn("usage", out.lower())


class TestFormats(unittest.TestCase):
    def test_json_is_valid_and_complete(self):
        _, out, _ = run(["scan", "--demo", "--no-ai", "-f", "json"])
        data = json.loads(out)
        for key in ("score", "grade", "findings", "host", "counts", "ai_backend"):
            self.assertIn(key, data)
        self.assertGreater(len(data["findings"]), 20)

    def test_sarif_is_valid_2_1_0(self):
        _, out, _ = run(["scan", "--demo", "--no-ai", "-f", "sarif"])
        doc = json.loads(out)
        self.assertEqual(doc["version"], "2.1.0")
        run0 = doc["runs"][0]
        rule_ids = {r["id"] for r in run0["tool"]["driver"]["rules"]}
        for result in run0["results"]:
            self.assertIn(result["ruleId"], rule_ids)
            self.assertIn(result["level"], ("error", "warning", "note"))

    def test_html_is_self_contained(self):
        _, out, _ = run(["scan", "--demo", "--no-ai", "-f", "html"])
        self.assertTrue(out.lstrip().startswith("<!DOCTYPE html>"))
        self.assertIn("<style>", out)
        self.assertNotIn("<script", out.lower())   # no JS, nothing to load
        self.assertNotIn("http://", out.replace("http://www.w3.org", ""))

    def test_markdown_has_findings_section(self):
        _, out, _ = run(["scan", "--demo", "--no-ai", "-f", "md"])
        self.assertIn("# ExaGuard assessment", out)
        self.assertIn("## Findings", out)

    def test_console_output_is_ascii_only(self):
        _, out, _ = run(["scan", "--demo", "--no-ai", "-f", "console", "--verbose"])
        plain = out.replace("\033", "")
        plain.encode("cp1252")   # raises if a Windows console could not print it
        self.assertIn("SCORE", plain)

    def test_output_file_is_written(self):
        with tempfile.TemporaryDirectory() as d:
            target = Path(d, "nested", "report.html")
            run(["scan", "--demo", "--no-ai", "-f", "html", "-o", str(target)])
            self.assertTrue(target.is_file())
            self.assertIn("<!DOCTYPE html>", target.read_text(encoding="utf-8"))


class TestOtherCommands(unittest.TestCase):
    def test_checks_lists_the_library(self):
        code, out, _ = run(["checks"])
        self.assertEqual(code, EXIT_OK)
        self.assertIn("EXA-OS-001", out)

    def test_checks_json(self):
        _, out, _ = run(["checks", "--json"])
        data = json.loads(out)
        self.assertTrue(all("severity" in c for c in data))

    def test_doctor_runs_anywhere(self):
        code, out, _ = run(["doctor"])
        self.assertEqual(code, EXIT_OK)
        self.assertIn("controls", out)

    def test_doctor_json(self):
        _, out, _ = run(["doctor", "--json"])
        data = json.loads(out)
        self.assertIn("ai_backends", data)
        self.assertIn("host", data)

    def test_explain_known_check(self):
        code, out, _ = run(["explain", "EXA-CELL-001"])
        self.assertEqual(code, EXIT_OK)
        self.assertIn("EXA-CELL-001", out)

    def test_explain_is_case_insensitive(self):
        code, _, _ = run(["explain", "exa-os-001"])
        self.assertEqual(code, EXIT_OK)

    def test_explain_names_its_evidence_source(self):
        # A silent fall back to the sample rack would describe a fictional
        # cell's configuration as though it were the reader's own host.
        _, out, _ = run(["explain", "EXA-CELL-001"])
        self.assertIn("evidence:", out)

    def test_explain_uses_a_supplied_bundle(self):
        from exaguard.core.collector import Collector
        demo = Collector(mode="demo").bundle_dir
        _, out, _ = run(["explain", "EXA-OS-001", "--bundle", str(demo)])
        self.assertIn(f"evidence: bundle {demo}", out)

    def test_explain_rejects_a_missing_bundle(self):
        code, _, err = run(["explain", "EXA-OS-001", "--bundle", "/nonexistent/xyz"])
        self.assertEqual(code, EXIT_USAGE)
        self.assertIn("bundle", err.lower())

    def test_explain_unknown_check(self):
        code, _, err = run(["explain", "EXA-FAKE-001"])
        self.assertEqual(code, EXIT_USAGE)

    def test_only_runs_a_single_check(self):
        _, out, _ = run(["scan", "--demo", "--no-ai", "--only", "EXA-OS-001", "-f", "json"])
        data = json.loads(out)
        self.assertEqual([f["check_id"] for f in data["findings"]], ["EXA-OS-001"])

    def test_collect_writes_a_manifest(self):
        with tempfile.TemporaryDirectory() as d:
            dest = os.path.join(d, "bundle")
            code, _, _ = run(["collect", dest])
            self.assertEqual(code, EXIT_OK)
            manifest = json.loads(Path(dest, "manifest.json").read_text())
            self.assertIn("host", manifest)
            self.assertIn("keys_attempted", manifest)


if __name__ == "__main__":
    unittest.main()
