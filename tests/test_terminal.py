import io
import unittest
from pathlib import Path

from reportiq import security, terminal
from reportiq.loader import load_report
from reportiq.models import Engagement, Finding, Report

SAMPLE = Path(__file__).parent.parent / "examples" / "sample-report.yaml"
UNSAFE = "\x1b[2J\x1b]0;pwned\x07evil\rovertype\u202egnp.exe\x9b31m"


class SummaryTests(unittest.TestCase):
    def setUp(self):
        self.report = load_report(SAMPLE)

    def test_plain_summary_has_everything_and_no_escape_codes(self):
        text = terminal.render_summary(self.report, [Path("output/report.html")], color=False)
        for needle in ("Overall risk:  CRITICAL", "F-01", "SQL Injection in Login Form",
                       "9.8", "N/A", "Summary: 1 Critical", "Saved:", "output/report.html"):
            self.assertIn(needle, text)
        self.assertNotIn("\x1b", text)

    def test_color_summary_uses_severity_colours(self):
        text = terminal.render_summary(self.report, color=True)
        self.assertIn("\x1b[1;97;41m", text)  # critical badge
        self.assertIn("\x1b[1;31m", text)     # high

    def test_long_titles_are_truncated_to_the_width(self):
        self.report.findings[0].title = "A" * 300
        text = terminal.render_summary(self.report, width=60)
        line = next(ln for ln in text.splitlines() if ln.startswith("F-01"))
        self.assertLessEqual(len(line), 60)
        self.assertTrue(line.endswith("..."))

    def test_full_view_lists_every_section(self):
        text = terminal.render_full(self.report)
        for needle in ("Description:", "Impact:", "Steps to reproduce:", "Remediation:", "CVSS:3.1/AV:N"):
            self.assertIn(needle, text)

    def test_hostile_text_cannot_reach_the_terminal(self):
        finding = Finding(id="F-01", title=UNSAFE, severity="Low", affected=[UNSAFE],
                          description=UNSAFE, remediation=UNSAFE, impact=UNSAFE)
        report = Report(Engagement(title=UNSAFE, client=UNSAFE, tester=UNSAFE), UNSAFE, [finding])
        for text in (terminal.render_summary(report, [Path(UNSAFE)]), terminal.render_full(report)):
            for bad in ("\x1b", "\r", "\x07", "\x9b", "\u202e"):
                self.assertNotIn(bad, text)

    def test_color_is_off_when_not_a_terminal(self):
        self.assertFalse(terminal.use_color(io.StringIO()))


class SecurityTextTests(unittest.TestCase):
    def test_terminal_safe(self):
        cleaned = security.terminal_safe(UNSAFE)
        for bad in ("\x1b", "\r", "\x07", "\x9b", "\u202e"):
            self.assertNotIn(bad, cleaned)

    def test_clean_text_strips_bidi_and_c1_controls(self):
        self.assertEqual(security.clean_text("a\u202eb\x9bc\x1bd"), "abcd")
        self.assertEqual(security.clean_text("keep\nnewlines\tand tabs"), "keep\nnewlines\tand tabs")


if __name__ == "__main__":
    unittest.main()
