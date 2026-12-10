import tempfile
import textwrap
import unittest
from pathlib import Path

from reportiq.loader import ReportError, load_report

BASE = """
engagement: {{title: T, client: C, tester: X}}
findings:
{findings}
"""


def write(findings: str) -> Path:
    tmp = Path(tempfile.mkdtemp()) / "r.yaml"
    tmp.write_text(BASE.format(findings=textwrap.indent(textwrap.dedent(findings), "  ")))
    return tmp


class LoaderTests(unittest.TestCase):
    def test_sorted_by_severity_and_ids_assigned(self):
        path = write("""
        - {title: Low one, cvss_vector: "AV:N/AC:H/PR:N/UI:R/S:U/C:N/I:L/A:N", description: d, remediation: r}
        - {title: Crit one, cvss_vector: "AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H", description: d, remediation: r}
        - {title: Info one, severity: Informational, description: d, remediation: r}
        """)
        report = load_report(path)
        self.assertEqual([f.id for f in report.findings], ["F-01", "F-02", "F-03"])
        self.assertEqual([f.severity for f in report.findings], ["Critical", "Low", "Informational"])
        self.assertEqual(report.overall_risk(), "Critical")
        self.assertEqual(report.counts()["Critical"], 1)

    def test_severity_mismatch_is_an_error(self):
        path = write("""
        - {title: X, severity: Low, cvss_vector: "AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H", description: d, remediation: r}
        """)
        with self.assertRaisesRegex(ReportError, "does not match"):
            load_report(path)

    def test_missing_fields_reported_together(self):
        path = write("""
        - {title: X, cvss_vector: "AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H"}
        """)
        with self.assertRaises(ReportError) as ctx:
            load_report(path)
        message = str(ctx.exception)
        self.assertIn("'description' is required", message)
        self.assertIn("'remediation' is required", message)

    def test_vector_or_informational_required(self):
        path = write("""
        - {title: X, description: d, remediation: r}
        """)
        with self.assertRaisesRegex(ReportError, "cvss_vector"):
            load_report(path)

    def test_invalid_status_and_missing_evidence(self):
        path = write("""
        - title: X
          severity: Informational
          description: d
          remediation: r
          status: Maybe
          evidence: [{path: nope.png}]
        """)
        with self.assertRaises(ReportError) as ctx:
            load_report(path)
        self.assertIn("status must be", str(ctx.exception))
        self.assertIn("evidence file not found", str(ctx.exception))

    def test_unquoted_colon_in_list_item_gives_helpful_error(self):
        # YAML reads `- http://x (parameter: user)` as a mapping, not text.
        path = write("""
        - title: X
          severity: Informational
          description: d
          remediation: r
          affected:
            - http://x/login (parameter: user)
        """)
        with self.assertRaisesRegex(ReportError, "wrap it in quotes"):
            load_report(path)

    def test_missing_file(self):
        with self.assertRaises(ReportError):
            load_report("/nonexistent/file.yaml")

    def test_sample_report_loads(self):
        sample = Path(__file__).parent.parent / "examples" / "sample-report.yaml"
        report = load_report(sample)
        self.assertEqual(len(report.findings), 6)
        self.assertEqual(report.findings[0].score, 9.8)


if __name__ == "__main__":
    unittest.main()
