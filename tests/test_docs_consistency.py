"""The README, the website and the banner all restate facts that live in the
code: the control list, each control's severity and component, the finding
counts on the sample rack, and the size of this test suite.

Every one of those was hand-maintained and every one of them had drifted. These
tests make drift a build failure instead of something a reader discovers.
"""
import json
import re
import subprocess
import sys
import unittest
from collections import Counter
from pathlib import Path

from exaguard.checks import REGISTRY

ROOT = Path(__file__).resolve().parent.parent
README = (ROOT / "README.md").read_text(encoding="utf-8")
SITE = (ROOT / "docs" / "index.html").read_text(encoding="utf-8")
BANNER = (ROOT / "docs" / "assets" / "gen_banner.py").read_text(encoding="utf-8")


def demo_scan():
    out = subprocess.run(
        [sys.executable, "-m", "exaguard", "scan", "--demo", "--no-ai",
         "--fail-on", "none", "-f", "json"],
        capture_output=True, text=True, cwd=ROOT, check=False,
    )
    return json.loads(out.stdout)


class TestReadme(unittest.TestCase):
    ROWS = re.findall(r'^\| `(EXA-[A-Z]+-\d+)` \| (\w+) \| ([\w-]+) \| (.+?) \|$',
                      README, re.M)

    def test_table_lists_every_control_exactly_once(self):
        ids = [r[0] for r in self.ROWS]
        self.assertEqual(len(ids), len(set(ids)), "duplicate row in the README table")
        self.assertEqual(set(ids), set(REGISTRY),
                         "README control table is out of step with the registry")

    def test_severity_component_and_title_match_the_registry(self):
        for cid, sev, comp, title in self.ROWS:
            chk = REGISTRY[cid]
            self.assertEqual(sev, chk.severity.value, f"{cid} severity")
            self.assertEqual(comp, chk.component, f"{cid} component")
            self.assertEqual(title.strip(), chk.title, f"{cid} title")

    def test_per_component_counts_match(self):
        actual = Counter(c.component for c in REGISTRY.values())
        for comp, claimed in re.findall(r'^\| `([\w-]+)` \| (\d+) \|', README, re.M):
            self.assertEqual(int(claimed), actual[comp],
                             f"README claims {claimed} {comp} controls, registry has {actual[comp]}")

    def test_headline_control_count(self):
        self.assertIn(f"{len(REGISTRY)} deterministic security controls", README)


class TestWebsite(unittest.TestCase):
    ENTRIES = re.findall(r'^\["(EXA-[A-Z]+-\d+)","(\w+)","(\w+)","([\w-]+)"', SITE, re.M)

    @classmethod
    def setUpClass(cls):
        cls.scan = demo_scan()
        cls.truth = {f["check_id"]: f for f in cls.scan["findings"]}

    def test_site_embeds_every_control(self):
        self.assertEqual({e[0] for e in self.ENTRIES}, set(REGISTRY))

    def test_embedded_findings_match_a_real_scan(self):
        for cid, sev, status, comp in self.ENTRIES:
            f = self.truth[cid]
            self.assertEqual(sev, f["severity"], f"{cid} severity on the site")
            self.assertEqual(status, f["status"], f"{cid} status on the site")
            self.assertEqual(comp, f["component"], f"{cid} component on the site")

    def test_severity_is_not_overwritten_by_a_pass(self):
        # A control that passed keeps its own severity; "met" is the result,
        # not a severity. Regression test for the three that had both conflated.
        for cid, sev, _status, _comp in self.ENTRIES:
            self.assertIn(sev, ("critical", "high", "medium", "low", "info"),
                          f"{cid} carries a status where a severity belongs")

    def test_hero_score_matches_the_scan(self):
        m = re.search(r'scard-num">(\d+)</span>', SITE)
        self.assertIsNotNone(m, "hero score not found on the page")
        self.assertEqual(int(m.group(1)), self.scan["score"])


class TestBanner(unittest.TestCase):
    def test_severity_strip_matches_the_sample_rack(self):
        counts = demo_scan()["severity_counts"]
        pairs = re.findall(r'\("#\w+", "(\d+)", "(\w+)"\)', BANNER)
        self.assertTrue(pairs, "banner severity strip not found")
        for claimed, label in pairs:
            self.assertEqual(int(claimed), counts[label],
                             f"banner shows {claimed} {label}, scan reports {counts[label]} "
                             "- regenerate with docs/assets/gen_banner.py")


class TestSuiteSize(unittest.TestCase):
    def test_claimed_test_count_is_current(self):
        total = unittest.defaultTestLoader.discover(str(ROOT / "tests")).countTestCases()
        for label, text in (("README badge", README), ("website", SITE)):
            for claimed in re.findall(r'tests-(\d+)-|<b>(\d+)</b><span>tests', text):
                value = int(claimed[0] or claimed[1])
                self.assertEqual(value, total,
                                 f"{label} claims {value} tests, the suite has {total}")


if __name__ == "__main__":
    unittest.main()
