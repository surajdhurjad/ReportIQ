"""The findings-file standard: fields, schema, guide, template, docs and validation stay in sync."""
import json
import tempfile
import textwrap
import unittest
from pathlib import Path

from reportiq import fields, guide
from reportiq.cli import main
from reportiq.loader import ReportError, load_report

ROOT = Path(__file__).parent.parent
SAMPLE = ROOT / "examples" / "sample-report.yaml"
BASE = "engagement: {title: T, client: C, tester: X}\nfindings:\n"


def write(body: str, engagement: str | None = None, directory: Path | None = None) -> Path:
    directory = directory or Path(tempfile.mkdtemp())
    head = BASE if engagement is None else f"engagement: {engagement}\nfindings:\n"
    path = directory / "r.yaml"
    path.write_text(head + textwrap.indent(textwrap.dedent(body), "  "))
    return path


VECTOR = "AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H"
INFO = ("- {title: F, severity: Informational, description: A description long enough to pass, "
        "remediation: A remediation that is long enough}\n")
THIN = f"- {{title: F, cvss_vector: '{VECTOR}', description: short, remediation: fix}}\n"


class SyncTests(unittest.TestCase):
    def test_schema_file_matches_the_generated_schema(self):
        committed = json.loads((ROOT / "schema" / "report.schema.json").read_text())
        self.assertEqual(committed, fields.json_schema())

    def test_every_field_is_documented(self):
        doc = (ROOT / "docs" / "FINDINGS-FORMAT.md").read_text()
        for title, specs in fields.SECTIONS:
            for spec in specs:
                self.assertIn(f"`{spec.name}`", doc, f"{title}.{spec.name} missing from FINDINGS-FORMAT.md")

    def test_every_field_is_in_the_terminal_guide(self):
        text = guide.render_guide()
        for _, specs in fields.SECTIONS:
            for spec in specs:
                self.assertIn(spec.name, text)
        self.assertNotIn("\x1b", text)

    def test_packaged_sample_is_identical_to_the_example(self):
        package = ROOT / "src" / "reportiq" / "sample"
        pairs = [("sample-report.yaml", "sample-report.yaml"), ("logo.png", "logo.png"),
                 ("evidence/sqli-login.png", "evidence/sqli-login.png"),
                 ("evidence/kerberoast.png", "evidence/kerberoast.png")]
        for example, bundled in pairs:
            self.assertEqual((ROOT / "examples" / example).read_bytes(), (package / bundled).read_bytes(), example)

    def test_sample_is_clean(self):
        report = load_report(SAMPLE)
        self.assertEqual(report.warnings, [])
        self.assertEqual(report.advice, [])

    def test_loader_rejects_what_the_schema_does_not_know(self):
        item = fields.json_schema()["properties"]["findings"]["items"]
        self.assertEqual(fields.ALLOWED_FINDING, set(item["properties"]))

    def test_schema_validates_good_files_and_rejects_typos(self):
        try:
            import jsonschema
        except ImportError:
            self.skipTest("jsonschema not installed")
        import yaml
        schema = fields.json_schema()

        def check(path: Path):
            data = json.loads(json.dumps(yaml.safe_load(path.read_text()), default=str))
            jsonschema.validate(data, schema)

        check(SAMPLE)
        starter = Path(tempfile.mkdtemp()) / "s.yaml"
        self.assertEqual(main(["-i", str(starter)]), 0)
        check(starter)
        bad = write(f"- {{title: F, cvss_vecter: '{VECTOR}', description: d, remediation: r}}\n")
        with self.assertRaises(jsonschema.ValidationError):
            check(bad)


class TemplateAndGuideTests(unittest.TestCase):
    def test_starter_template_is_valid_and_has_no_advice(self):
        target = Path(tempfile.mkdtemp()) / "t.yaml"
        self.assertEqual(main(["-i", str(target)]), 0)
        report = load_report(target)
        self.assertEqual(report.advice, [])
        self.assertEqual(report.warnings, [])
        text = target.read_text()
        self.assertIn("yaml-language-server: $schema=https://raw.githubusercontent.com/", text)
        self.assertNotIn("__SCHEMA_URL__", text)

    def test_minimal_example_in_the_guide_is_valid(self):
        path = Path(tempfile.mkdtemp()) / "m.yaml"
        path.write_text(guide.MINIMAL_EXAMPLE)
        self.assertEqual(len(load_report(path).findings), 1)

    def test_guide_action_prints_the_guide(self):
        import contextlib
        import io
        out = io.StringIO()
        with contextlib.redirect_stdout(out):
            self.assertEqual(main(["-g"]), 0)
        for needle in ("findings file format", "required", "recommended", "optional",
                       "Rules of the professional standard", "Smallest valid file", "cvss_vector"):
            self.assertIn(needle, out.getvalue())

    def test_schema_action_prints_pure_json(self):
        import contextlib
        import io
        out = io.StringIO()
        with contextlib.redirect_stdout(out):
            self.assertEqual(main(["--schema"]), 0)
        self.assertEqual(json.loads(out.getvalue()), fields.json_schema())


class UnknownFieldTests(unittest.TestCase):
    def test_typo_gets_a_suggestion(self):
        path = write(f"- {{title: F, cvss_vecter: '{VECTOR}', description: d, remediation: r}}\n")
        with self.assertRaises(ReportError) as ctx:
            load_report(path)
        self.assertIn("unknown field 'cvss_vecter' (did you mean 'cvss_vector'?)", str(ctx.exception))

    def test_unknown_field_without_a_close_match_points_to_the_guide(self):
        path = write("- {title: F, severity: Informational, description: d, remediation: r, zzzzzz: 1}\n")
        with self.assertRaisesRegex(ReportError, "reportiq -g"):
            load_report(path)

    def test_unknown_top_level_and_engagement_fields(self):
        path = write(INFO, engagement="{title: T, client: C, tester: X, clinet: Y}")
        with self.assertRaisesRegex(ReportError, r"did you mean 'client'"):
            load_report(path)
        top = Path(tempfile.mkdtemp()) / "t.yaml"
        top.write_text("engagement: {title: T, client: C, tester: X}\nfinding:\n  - {title: F}\n")
        with self.assertRaisesRegex(ReportError, r"did you mean 'findings'"):
            load_report(top)

    def test_x_prefixed_notes_are_allowed_and_ignored(self):
        path = write("- {title: F, severity: Informational, description: d, remediation: r, x-ticket: JIRA-1}\n",
                     engagement="{title: T, client: C, tester: X, x-note: hello}")
        self.assertEqual(len(load_report(path).findings), 1)

    def test_all_problems_are_reported_together(self):
        path = write("- {title: F, cvss_vecter: x, descripton: d}\n")
        with self.assertRaises(ReportError) as ctx:
            load_report(path)
        message = str(ctx.exception)
        self.assertIn("cvss_vecter", message)
        self.assertIn("descripton", message)
        self.assertIn("'remediation' is required", message)


class NewFieldTests(unittest.TestCase):
    def test_engagement_extras_are_loaded(self):
        report = load_report(SAMPLE)
        eng = report.engagement
        self.assertEqual(eng.reviewer, "John Smith, Technical Lead")
        self.assertEqual(len(eng.version_history), 2)
        self.assertEqual(eng.contacts[0].name, "Jane Doe")
        self.assertIn("NIST SP 800-115", eng.standards)
        self.assertTrue(eng.logo.endswith("logo.png"))
        self.assertEqual(eng.issue_date, "09 March 2026")
        self.assertEqual(len(report.key_recommendations), 4)

    def test_contact_needs_a_name_and_history_a_version(self):
        path = write(INFO, engagement="{title: T, client: C, tester: X, contacts: [{role: boss}], "
                                      "version_history: [{date: 2026-01-01}]}")
        with self.assertRaises(ReportError) as ctx:
            load_report(path)
        self.assertIn("contacts[1]: 'name' is required", str(ctx.exception))
        self.assertIn("version_history[1]: 'version' is required", str(ctx.exception))

    def test_accent_color_must_be_a_hex_colour(self):
        for bad in ("red", "#12", "#12345G", "12263F", "#12263F; background:url(x)"):
            with self.subTest(color=bad):
                path = write(INFO, engagement=f"{{title: T, client: C, tester: X, accent_color: '{bad}'}}")
                with self.assertRaisesRegex(ReportError, "accent_color"):
                    load_report(path)
        ok = write(INFO, engagement="{title: T, client: C, tester: X, accent_color: '#AABBCC'}")
        self.assertEqual(load_report(ok).engagement.accent_color, "#AABBCC")

    def test_logo_goes_through_the_image_checks(self):
        directory = Path(tempfile.mkdtemp())
        (directory / "logo.txt").write_text("not an image")
        path = write(INFO, engagement="{title: T, client: C, tester: X, logo: logo.txt}", directory=directory)
        with self.assertRaisesRegex(ReportError, "engagement.logo"):
            load_report(path)
        outside = write(INFO, engagement="{title: T, client: C, tester: X, logo: /etc/passwd}")
        with self.assertRaisesRegex(ReportError, "engagement.logo"):
            load_report(outside)


class AdviceTests(unittest.TestCase):
    def test_thin_report_gets_advice_but_still_loads(self):
        path = write(THIN)
        advice = "\n".join(load_report(path).advice)
        for needle in ("executive_summary", "scope", "standards", "report_date", "'affected'", "'impact'",
                       "steps_to_reproduce", "'cwe' or 'owasp'", "'evidence'", "very short"):
            self.assertIn(needle, advice)

    def test_informational_findings_are_not_nagged_for_impact_or_evidence(self):
        advice = "\n".join(load_report(write(INFO)).advice)
        self.assertNotIn("'impact'", advice)
        self.assertNotIn("'evidence'", advice)

    def test_advice_never_blocks_and_check_lists_all_of_it(self):
        import contextlib
        import io
        path = write(THIN)
        out = io.StringIO()
        with contextlib.redirect_stdout(out):
            self.assertEqual(main(["-c", str(path), "--strict"]), 0)  # advice is not a warning
        self.assertIn("[i]", out.getvalue())
        self.assertNotIn("... and", out.getvalue())

    def test_scan_shows_only_a_short_preview(self):
        import contextlib
        import io
        path = write(THIN)
        out = io.StringIO()
        with contextlib.redirect_stdout(out):
            self.assertEqual(main(["-s", str(path), "-o", tempfile.mkdtemp(), "-f", "html"]), 0)
        self.assertIn("... and", out.getvalue())
        self.assertIn("reportiq -c FILE", out.getvalue())

    def test_quiet_hides_advice(self):
        import contextlib
        import io
        path = write(THIN)
        out = io.StringIO()
        with contextlib.redirect_stdout(out):
            main(["-s", str(path), "-o", tempfile.mkdtemp(), "-f", "html", "-q"])
        self.assertNotIn("[i]", out.getvalue())


if __name__ == "__main__":
    unittest.main()
