import tempfile
import unittest
from pathlib import Path
from unittest import mock

from docx import Document

from reportiq.cli import main
from reportiq.loader import load_report
from reportiq.render_html import render_html, rich_text
from reportiq.textblocks import parse_blocks

SAMPLE = Path(__file__).parent.parent / "examples" / "sample-report.yaml"


class TextBlockTests(unittest.TestCase):
    def test_paragraphs_lists_and_code(self):
        text = "Intro line\ncontinued.\n\n- a\n- b\n\n1. one\n2. two\n\n```\nid\nroot\n```"
        kinds = [k for k, _ in parse_blocks(text)]
        self.assertEqual(kinds, ["p", "ul", "ol", "code"])
        self.assertEqual(parse_blocks(text)[0][1], "Intro line continued.")

    def test_numbered_list_keeps_its_start_number(self):
        blocks = parse_blocks("4. fourth\n5. fifth")
        self.assertEqual(blocks, [("ol", (4, ["fourth", "fifth"]))])
        self.assertIn('<ol start="4">', str(rich_text("4. fourth\n5. fifth")))

    def test_html_is_escaped(self):
        html = str(rich_text("<script>alert(1)</script> and `<b>`"))
        self.assertNotIn("<script>", html)
        self.assertIn("&lt;script&gt;", html)
        self.assertIn("<code>&lt;b&gt;</code>", html)

    def test_code_block_is_escaped(self):
        html = str(rich_text("```\n<img src=x onerror=alert(1)>\n```"))
        self.assertNotIn("<img", html)


class RenderTests(unittest.TestCase):
    def test_html_contains_key_sections(self):
        html = render_html(load_report(SAMPLE))
        for needle in ("Executive Summary", "SQL Injection in Login Form", "CVSS 9.8",
                       "Remediation Roadmap", "data:image/png;base64,", "F-06"):
            self.assertIn(needle, html)

    def test_cli_build_creates_html_and_docx(self):
        out = Path(tempfile.mkdtemp())
        code = main(["-s", str(SAMPLE), "-o", str(out)])
        self.assertEqual(code, 0)
        self.assertGreater((out / "sample-report.html").stat().st_size, 10_000)
        doc = Document(str(out / "sample-report.docx"))
        text = "\n".join(p.text for p in doc.paragraphs)
        self.assertIn("SQL Injection in Login Form", text)
        self.assertEqual(len(doc.tables) >= 3, True)

    def test_open_flag_launches_browser_with_file_uri(self):
        out = Path(tempfile.mkdtemp())
        with mock.patch("reportiq.cli.webbrowser.open") as opener:
            self.assertEqual(main(["-s", str(SAMPLE), "-o", str(out), "-f", "html", "--open"]), 0)
        opener.assert_called_once()
        self.assertTrue(opener.call_args.args[0].startswith("file://"))

    def test_open_flag_is_ignored_without_html(self):
        out = Path(tempfile.mkdtemp())
        with mock.patch("reportiq.cli.webbrowser.open") as opener:
            self.assertEqual(main(["-s", str(SAMPLE), "-o", str(out), "-f", "docx", "--open"]), 0)
        opener.assert_not_called()

    def test_cli_returns_error_code_on_bad_input(self):
        self.assertEqual(main(["-c", "/no/such/file.yaml"]), 1)
        self.assertEqual(main(["--cvss", "nonsense"]), 1)

    def test_init_refuses_to_overwrite(self):
        target = Path(tempfile.mkdtemp()) / "r.yaml"
        self.assertEqual(main(["-i", str(target)]), 0)
        self.assertEqual(main(["-i", str(target)]), 1)
        # the generated starter file must itself be valid
        self.assertEqual(main(["-c", str(target)]), 0)


if __name__ == "__main__":
    unittest.main()
