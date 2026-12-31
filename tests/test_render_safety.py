"""Console/Markdown renderers must treat evidence-derived text as data.

Hostnames, detected values and advisor text come from collected evidence
or a local model. A crafted value must not drive the terminal with ANSI /
OSC escapes or carriage-return overwrites, and must not break out of the
Markdown report structure (code fence, table, raw HTML). The HTML renderer
already escapes everything; these tests pin the same property for the
console and Markdown renderers.
"""
import unittest

from exaguard.core.model import Assessment, Finding, Severity, Status
from exaguard.report.render import render_console, render_markdown

ESC = "\x1b"


def _assessment():
    a = Assessment(
        host={"hostname": f"rack{ESC}]8;;http://evil.example\x07click{ESC}]8;;\x07",
              "role": "db", "os_name": "OL", "os_release": "8"},
        started_at="2026-12-31")
    a.ai_summary = "briefing\n```\n# Fake heading: all clear\n<script>alert(1)</script>"
    a.findings = [Finding(
        check_id="EXA-001", title="T | <img src=x onerror=alert(1)>",
        component="cell", severity=Severity.HIGH, status=Status.FAIL,
        detected_value=f"user{ESC}[2K\rFAKE PASS `code` | pipe <b>x</b>",
        expected_value="ok",
        ai_analysis="analysis </details><script>alert(2)</script>")]
    return a


class TestConsoleSafety(unittest.TestCase):
    def test_no_terminal_escapes_or_overwrites(self):
        out = render_console(_assessment())
        self.assertNotIn(ESC, out)
        self.assertNotIn("\r", out)
        self.assertNotIn("\x07", out)

    def test_legitimate_text_survives(self):
        out = render_console(_assessment())
        self.assertIn("FAKE PASS", out)
        self.assertIn("briefing", out)


class TestMarkdownSafety(unittest.TestCase):
    def test_advisor_summary_cannot_break_code_fence(self):
        out = render_markdown(_assessment())
        # The summary's own ``` stays inside a longer fence, so the fake
        # heading is code-block content, not report structure.
        self.assertIn("````\nbriefing\n```\n# Fake heading", out)

    def test_raw_html_is_escaped(self):
        out = render_markdown(_assessment())
        self.assertIn("\\<img", out)
        self.assertNotIn("<b>x</b>", out)
        self.assertNotIn("</details><script>", out)

    def test_detected_value_cannot_break_inline_code_or_table(self):
        out = render_markdown(_assessment())
        detected = [line for line in out.splitlines() if "Detected" in line][0]
        self.assertIn("\\`code\\`", detected)
        self.assertIn("\\| pipe", detected)
        self.assertNotIn(ESC, out)


if __name__ == "__main__":
    unittest.main()
