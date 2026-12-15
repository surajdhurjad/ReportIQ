"""Structure and safety of the professional standard HTML and DOCX reports, plus --demo and file naming."""
import contextlib
import io
import os
import re
import tempfile
import unittest
from pathlib import Path

from docx import Document

from reportiq.cli import main
from reportiq.loader import load_report
from reportiq.render_docx import render_docx
from reportiq.render_html import render_html

ROOT = Path(__file__).parent.parent
SAMPLE = ROOT / "examples" / "sample-report.yaml"
PACKAGED_SAMPLE = ROOT / "src" / "reportiq" / "sample"

SECTIONS = ("Document Control", "Table of Contents", "Executive Summary", "Scope and Methodology",
            "Risk Rating Methodology", "Summary of Findings", "Detailed Findings", "Remediation Roadmap",
            "Appendix A: Tools Used", "Appendix B: CVSS Metric Breakdown")


@contextlib.contextmanager
def chdir(path):
    previous = os.getcwd()
    os.chdir(path)
    try:
        yield
    finally:
        os.chdir(previous)


def run(*args: str) -> tuple[int, str]:
    out = io.StringIO()
    with contextlib.redirect_stdout(out), contextlib.redirect_stderr(io.StringIO()):
        code = main(list(args))
    return code, out.getvalue()


class ModelHelperTests(unittest.TestCase):
    def setUp(self):
        self.report = load_report(SAMPLE)

    def test_toc_lists_every_section_and_finding(self):
        titles = [t for _, _, t, _ in self.report.toc()]
        for section in ("Executive Summary", "Remediation Roadmap", "Appendix A: Tools Used"):
            self.assertIn(section, titles)
        self.assertIn("F-01: SQL Injection in Login Form", titles)
        self.assertEqual(sum(1 for lvl, *_ in self.report.toc() if lvl == 2), len(self.report.findings))

    def test_roadmap_groups_follow_severity(self):
        priorities = [p for p, _, _ in self.report.roadmap()]
        self.assertEqual(priorities, ["Immediate", "Short term", "Medium term", "Long term", "Best practice"])

    def test_key_findings_prefer_critical_and_high(self):
        self.assertEqual([f.severity for f in self.report.key_findings()], ["Critical", "High"])

    def test_risk_statement(self):
        text = self.report.risk_statement()
        self.assertIn("overall risk rating is Critical", text)
        self.assertIn("F-01", text)
        self.assertIn("9.8", text)


class HtmlReportTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.html = render_html(load_report(SAMPLE))

    def test_all_standard_sections_are_present_in_order(self):
        positions = [self.html.index(name) for name in SECTIONS]
        self.assertEqual(positions, sorted(positions))
        self.assertIn("END OF REPORT", self.html)

    def test_front_matter_and_branding(self):
        for needle in ("Version History", "Contacts", "Distribution", "Confidentiality and Disclaimer",
                       "John Smith, Technical Lead", "NIST SP 800-115", "Hashcat 6.2",
                       "Strategic Recommendations", "--accent:#12263F"):
            self.assertIn(needle, self.html)
        self.assertRegex(self.html, r'class="logo" src="data:image/png;base64,')

    def test_print_layout_has_page_numbers_and_running_text(self):
        self.assertIn('counter(page) " of " counter(pages)', self.html)
        self.assertIn("@page cover", self.html)
        self.assertIn("Confidential  |  Acme Lab Ltd (fictional)", self.html)

    def test_toc_links_resolve_to_real_anchors(self):
        for anchor in re.findall(r'<a href="#([^"]+)"', self.html):
            self.assertIn(f'id="{anchor}"', self.html, anchor)

    def test_medium_badge_has_readable_text_colour(self):
        self.assertIn("background:#f9a825;color:#1d2733", self.html)
        self.assertIn("background:#b71c1c;color:#fff", self.html)

    def test_page_header_text_cannot_inject_css_or_html(self):
        directory = Path(tempfile.mkdtemp())
        evil = 'x"; } body { display:none } </style><script>alert(1)</script> /*'
        path = directory / "r.yaml"
        path.write_text(
            f"engagement: {{title: '{evil.replace(chr(39), '')}', client: C, tester: X, "
            f"classification: '{evil.replace(chr(39), '')}'}}\n"
            "findings:\n  - {title: F, severity: Informational, description: d, remediation: r}\n"
        )
        html = render_html(load_report(path))
        self.assertEqual(html.count("<style>"), 1)
        self.assertEqual(html.count("</style>"), 1)
        self.assertNotIn("<script", html.lower())
        # the two page-margin rules that carry user text must keep it inside one quoted CSS string
        carrying_text = [ln for ln in html.splitlines()
                         if ln.strip().startswith(("@top-right { content:\"", "@bottom-left { content:\""))]
        self.assertEqual(len(carrying_text), 2)
        for line in carrying_text:
            string = line.split("content:", 1)[1].split(";", 1)[0]
            self.assertEqual(string.count('"'), 2, line)
            for forbidden in ("{", "}", "<", ">", "\\"):
                self.assertNotIn(forbidden, string)

    def test_ampersand_in_the_page_header_survives_as_a_css_escape(self):
        path = Path(tempfile.mkdtemp()) / "r.yaml"
        path.write_text("engagement: {title: 'Johnson & Johnson Test', client: 'AT&T', tester: X}\nfindings:\n"
                        "  - {title: F, severity: Informational, description: d, remediation: r}\n")
        html = render_html(load_report(path))
        self.assertIn("Johnson \\26  Johnson Test", html)  # \26 is how CSS writes "&"
        self.assertIn("AT\\26 T", html)
        self.assertNotIn("&amp;26", html)

    def test_defaults_when_optional_front_matter_is_missing(self):
        path = Path(tempfile.mkdtemp()) / "m.yaml"
        path.write_text("engagement: {title: T, client: C, tester: X}\nfindings:\n"
                        "  - {title: F, severity: Informational, description: d, remediation: r}\n")
        html = render_html(load_report(path))
        self.assertIn("Confidentiality and Disclaimer", html)
        self.assertIn("prepared solely for C", html)
        self.assertNotIn("Version History", html)
        self.assertIn("Not specified.", html)


class DocxReportTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.path = Path(tempfile.mkdtemp()) / "r.docx"
        render_docx(load_report(SAMPLE), cls.path)
        cls.doc = Document(str(cls.path))
        cls.xml = cls.doc.element.xml
        cls.footer_xml = cls.doc.sections[0].footer._element.xml

    def headings(self):
        return [p.text for p in self.doc.paragraphs if p.style.name.startswith("Heading")]

    def test_numbered_sections_and_findings(self):
        headings = self.headings()
        for expected in ("1  Executive Summary", "2  Scope and Methodology", "3  Risk Rating Methodology",
                         "4  Summary of Findings", "5  Detailed Findings", "6  Remediation Roadmap",
                         "5.1  F-01: SQL Injection in Login Form", "Appendix A: Tools Used",
                         "Appendix B: CVSS Metric Breakdown"):
            self.assertIn(expected, headings)

    def test_front_matter_text_present(self):
        text = "\n".join(p.text for p in self.doc.paragraphs)
        for needle in ("Document Control", "Table of Contents", "Confidentiality and Disclaimer", "END OF REPORT"):
            self.assertIn(needle, text)

    def test_a4_page_and_cover_has_no_header_or_footer(self):
        section = self.doc.sections[0]
        self.assertAlmostEqual(section.page_width.mm, 210, delta=0.5)
        self.assertAlmostEqual(section.page_height.mm, 297, delta=0.5)
        self.assertTrue(section.different_first_page_header_footer)
        self.assertEqual("".join(p.text for p in section.first_page_footer.paragraphs), "")

    def test_footer_has_page_x_of_y_fields_and_classification(self):
        self.assertIn(" PAGE ", self.footer_xml)
        self.assertIn(" NUMPAGES ", self.footer_xml)
        self.assertIn("Confidential  |  Acme Lab Ltd (fictional)", self.footer_xml)

    def test_toc_field_is_present_with_cached_entries(self):
        self.assertIn('TOC \\o "1-2"', self.xml)
        self.assertIn("5.1   F-01: SQL Injection in Login Form", self.xml)

    def test_document_properties(self):
        props = self.doc.core_properties
        self.assertEqual(props.title, "Internal Network and Web Application Penetration Test")
        self.assertEqual(props.author, "Jane Doe, OSCP, CEH, CPENT")

    def test_images_chart_logo_and_evidence(self):
        self.assertGreaterEqual(len(self.doc.inline_shapes), 4)  # logo + chart + 2 evidence

    def test_no_markup_leaks_into_the_text(self):
        text = "\n".join(p.text for p in self.doc.paragraphs)
        self.assertNotIn("`", text)
        self.assertNotIn("```", text)

    def test_numbered_steps_restart_for_each_finding(self):
        starts = [p.text for p in self.doc.paragraphs if p.text.startswith("1.\t")]
        self.assertGreaterEqual(len(starts), 3)

    def test_severity_cells_are_shaded(self):
        xml = self.xml.lower()
        self.assertIn('w:fill="b71c1c"', xml)  # Critical
        self.assertIn('w:fill="f9a825"', xml)  # Medium


class DemoAndNamingTests(unittest.TestCase):
    def snapshot(self):
        return sorted(str(p.relative_to(PACKAGED_SAMPLE)) for p in PACKAGED_SAMPLE.rglob("*"))

    def test_demo_writes_only_into_reports_and_never_next_to_the_sample(self):
        work = Path(tempfile.mkdtemp())
        before = self.snapshot()
        with chdir(work):
            code, text = run("--demo")
        self.assertEqual(code, 0)
        self.assertEqual(sorted(p.name for p in work.iterdir()), ["reports"])
        produced = sorted(p.name for p in (work / "reports").iterdir())
        self.assertEqual(produced, ["sample-report.docx", "sample-report.html"])
        self.assertEqual(before, self.snapshot())
        self.assertIn("built-in sample report", text)
        self.assertNotIn("reportiq-demo-", text)  # no temp path leaks into the output

    def test_demo_respects_output_and_format_flags(self):
        out = Path(tempfile.mkdtemp()) / "mine"
        self.assertEqual(run("--demo", "-o", str(out), "-f", "html")[0], 0)
        self.assertEqual([p.name for p in out.iterdir()], ["sample-report.html"])

    def test_default_output_folder_is_reports(self):
        work = Path(tempfile.mkdtemp())
        with chdir(work):
            self.assertEqual(run("-s", str(SAMPLE), "-f", "html")[0], 0)
        self.assertTrue((work / "reports" / "sample-report.html").exists())

    def test_file_name_comes_from_the_findings_file(self):
        folder = Path(tempfile.mkdtemp())
        findings = folder / "acme-q3.yaml"
        findings.write_text(SAMPLE.read_text())
        (folder / "logo.png").write_bytes((ROOT / "examples" / "logo.png").read_bytes())
        (folder / "evidence").mkdir()
        for name in ("sqli-login.png", "kerberoast.png"):
            (folder / "evidence" / name).write_bytes((ROOT / "examples" / "evidence" / name).read_bytes())
        out = folder / "out"
        self.assertEqual(run("-s", str(findings), "-o", str(out), "-f", "html")[0], 0)
        self.assertTrue((out / "acme-q3.html").exists())

    def test_unsafe_file_stem_falls_back_to_report(self):
        folder = Path(tempfile.mkdtemp())
        findings = folder / "my findings (v2).yaml"
        findings.write_text("engagement: {title: T, client: C, tester: X}\nfindings:\n"
                            "  - {title: F, severity: Informational, description: d, remediation: r}\n")
        out = folder / "out"
        self.assertEqual(run("-s", str(findings), "-o", str(out), "-f", "html")[0], 0)
        self.assertTrue((out / "report.html").exists())

    def test_explicit_name_still_wins(self):
        out = Path(tempfile.mkdtemp())
        run("-s", str(SAMPLE), "-o", str(out), "-n", "custom", "-f", "html")
        self.assertTrue((out / "custom.html").exists())


if __name__ == "__main__":
    unittest.main()
