import unittest

from exaguard.core.model import Assessment, Finding, Severity, Status


def f(cid, status, sev, component="os"):
    return Finding(check_id=cid, title=cid, status=status, severity=sev, component=component)


class TestScoring(unittest.TestCase):
    def setUp(self):
        self.a = Assessment(host={}, started_at="t")

    def test_all_pass_is_100(self):
        self.a.findings = [f("A", Status.PASS, Severity.CRITICAL),
                           f("B", Status.PASS, Severity.LOW)]
        self.assertEqual(self.a.score, 100)
        self.assertEqual(self.a.grade, "A")

    def test_all_fail_is_zero(self):
        self.a.findings = [f("A", Status.FAIL, Severity.CRITICAL),
                           f("B", Status.FAIL, Severity.HIGH)]
        self.assertEqual(self.a.score, 0)
        self.assertEqual(self.a.grade, "F")

    def test_warn_costs_half_of_fail(self):
        warn = Assessment(host={}, started_at="t")
        warn.findings = [f("A", Status.WARN, Severity.HIGH), f("B", Status.PASS, Severity.HIGH)]
        fail = Assessment(host={}, started_at="t")
        fail.findings = [f("A", Status.FAIL, Severity.HIGH), f("B", Status.PASS, Severity.HIGH)]
        self.assertEqual(warn.score, 75)
        self.assertEqual(fail.score, 50)

    def test_skipped_does_not_affect_score(self):
        self.a.findings = [f("A", Status.PASS, Severity.HIGH),
                           f("B", Status.SKIPPED, Severity.CRITICAL)]
        self.assertEqual(self.a.score, 100)
        self.assertEqual(self.a.severity_counts["critical"], 0)

    def test_no_evaluated_checks_scores_zero_not_crash(self):
        self.a.findings = [f("A", Status.SKIPPED, Severity.HIGH)]
        self.assertEqual(self.a.score, 0)

    def test_empty_assessment(self):
        self.assertEqual(self.a.score, 0)
        self.assertEqual(self.a.counts["pass"], 0)

    def test_top_findings_sorted_by_severity(self):
        self.a.findings = [f("LOW", Status.FAIL, Severity.LOW),
                           f("CRIT", Status.FAIL, Severity.CRITICAL),
                           f("MED", Status.FAIL, Severity.MEDIUM),
                           f("OK", Status.PASS, Severity.CRITICAL)]
        ids = [x.check_id for x in self.a.top_findings(10)]
        self.assertEqual(ids, ["CRIT", "MED", "LOW"])

    def test_fingerprint_is_stable_and_distinct(self):
        a = f("X", Status.FAIL, Severity.HIGH)
        b = f("X", Status.FAIL, Severity.HIGH)
        c = f("Y", Status.FAIL, Severity.HIGH)
        self.assertEqual(a.fingerprint, b.fingerprint)
        self.assertNotEqual(a.fingerprint, c.fingerprint)

    def test_json_roundtrip(self):
        import json
        self.a.findings = [f("A", Status.FAIL, Severity.HIGH)]
        d = json.loads(self.a.to_json())
        self.assertEqual(d["findings"][0]["status"], "fail")
        self.assertEqual(d["tool"], "exaguard")


if __name__ == "__main__":
    unittest.main()
