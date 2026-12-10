import os
import stat
import tempfile
import textwrap
import unittest
from pathlib import Path
from unittest import mock

from reportiq import security
from reportiq.cli import main
from reportiq.loader import ReportError, load_report
from reportiq.render_html import render_html

PNG = b"\x89PNG\r\n\x1a\n" + b"\x00" * 32
SAMPLE = Path(__file__).parent.parent / "examples" / "sample-report.yaml"


def workspace() -> Path:
    return Path(tempfile.mkdtemp()).resolve()


def write_report(directory: Path, findings: str, engagement: str = "{title: T, client: C, tester: X}") -> Path:
    path = directory / "r.yaml"
    path.write_text(f"engagement: {engagement}\nfindings:\n" + textwrap.indent(textwrap.dedent(findings), "  "))
    return path


INFO = """
- title: F
  severity: Informational
  description: d
  remediation: r
"""


class EvidencePathTests(unittest.TestCase):
    def evidence_report(self, ev_path: str, directory: Path) -> Path:
        return write_report(directory, INFO + f"  evidence: [{{path: '{ev_path}'}}]\n")

    def test_valid_png_is_accepted(self):
        d = workspace()
        (d / "ok.png").write_bytes(PNG)
        report = load_report(self.evidence_report("ok.png", d))
        self.assertEqual(len(report.findings[0].evidence), 1)

    def test_parent_directory_escape_is_rejected(self):
        d = workspace()
        outside = workspace() / "outside.png"
        outside.write_bytes(PNG)
        sub = d / "report"
        sub.mkdir()
        rel = os.path.relpath(outside, sub)
        with self.assertRaisesRegex(ReportError, "escapes the report directory"):
            load_report(self.evidence_report(rel, sub))

    def test_absolute_path_outside_is_rejected(self):
        d = workspace()
        with self.assertRaisesRegex(ReportError, "escapes the report directory"):
            load_report(self.evidence_report("/etc/passwd", d))

    @unittest.skipIf(os.name == "nt", "symlinks need privileges on Windows")
    def test_symlink_escape_is_rejected(self):
        d = workspace()
        target = workspace() / "real.png"
        target.write_bytes(PNG)
        (d / "link.png").symlink_to(target)
        with self.assertRaisesRegex(ReportError, "escapes the report directory"):
            load_report(self.evidence_report("link.png", d))

    def test_non_image_extension_is_rejected(self):
        d = workspace()
        (d / "notes.txt").write_text("secret")
        with self.assertRaisesRegex(ReportError, "PNG, JPEG or GIF"):
            load_report(self.evidence_report("notes.txt", d))

    def test_svg_is_rejected(self):
        d = workspace()
        (d / "x.svg").write_text("<svg onload='alert(1)'/>")
        with self.assertRaisesRegex(ReportError, "PNG, JPEG or GIF"):
            load_report(self.evidence_report("x.svg", d))

    def test_fake_png_is_rejected_by_signature(self):
        d = workspace()
        (d / "fake.png").write_text("this is not a png")
        with self.assertRaisesRegex(ReportError, "does not match"):
            load_report(self.evidence_report("fake.png", d))

    def test_oversized_image_is_rejected(self):
        d = workspace()
        (d / "big.png").write_bytes(PNG)
        with mock.patch.object(security, "MAX_IMAGE_BYTES", 10):
            with self.assertRaisesRegex(ReportError, "larger than"):
                load_report(self.evidence_report("big.png", d))


class InputLimitTests(unittest.TestCase):
    def test_oversized_yaml_is_rejected(self):
        path = write_report(workspace(), INFO)
        with mock.patch.object(security, "MAX_INPUT_BYTES", 10):
            with self.assertRaisesRegex(ReportError, "larger than"):
                load_report(path)

    def test_yaml_aliases_are_rejected(self):
        d = workspace()
        path = d / "r.yaml"
        path.write_text(
            "x: &a [1, 2]\nengagement: {title: T, client: C, tester: X}\n"
            "findings:\n  - {title: F, severity: Informational, description: d, remediation: r, cwe: *a}\n"
        )
        with self.assertRaisesRegex(ReportError, "aliases"):
            load_report(path)

    def test_non_utf8_is_rejected(self):
        d = workspace()
        path = d / "r.yaml"
        path.write_bytes(b"\xff\xfe\x00bad")
        with self.assertRaisesRegex(ReportError, "UTF-8"):
            load_report(path)

    def test_too_many_findings(self):
        path = write_report(workspace(), INFO)
        with mock.patch.object(security, "MAX_FINDINGS", 0):
            with self.assertRaisesRegex(ReportError, "Too many"):
                load_report(path)

    def test_control_characters_are_stripped(self):
        d = workspace()
        path = d / "r.yaml"
        path.write_text(
            'engagement: {title: "T\\x00itle", client: C, tester: X}\n'
            "findings:\n  - {title: F, severity: Informational, description: d, remediation: r}\n"
        )
        self.assertEqual(load_report(path).engagement.title, "Title")


class OutputTests(unittest.TestCase):
    def test_output_name_traversal_is_rejected(self):
        out = workspace()
        for bad in ("../x", "a/b", "..", "", ".hidden", "a b", "x" * 101):
            with self.subTest(name=bad):
                with self.assertRaises(security.SecurityError):
                    security.output_path(out, bad, "html")

    def test_cli_refuses_traversal_name_and_writes_nothing(self):
        out = workspace() / "out"
        self.assertEqual(main(["-s", str(SAMPLE), "-o", str(out), "-n", "../escaped"]), 1)
        self.assertFalse((out.parent / "escaped.html").exists())

    @unittest.skipIf(os.name == "nt", "symlinks need privileges on Windows")
    def test_symlink_destination_is_refused(self):
        out = workspace()
        victim = workspace() / "victim.txt"
        victim.write_text("keep me")
        (out / "sample-report.html").symlink_to(victim)
        self.assertEqual(main(["-s", str(SAMPLE), "-o", str(out), "-f", "html"]), 1)
        self.assertEqual(victim.read_text(), "keep me")

    @unittest.skipIf(os.name == "nt", "POSIX permissions only")
    def test_outputs_are_owner_only(self):
        out = workspace()
        self.assertEqual(main(["-s", str(SAMPLE), "-o", str(out)]), 0)
        for name in ("sample-report.html", "sample-report.docx"):
            mode = stat.S_IMODE((out / name).stat().st_mode)
            self.assertEqual(mode, 0o600, name)


class HtmlSafetyTests(unittest.TestCase):
    def test_hostile_text_is_escaped_everywhere(self):
        d = workspace()
        payload = "<script>alert(1)</script>"
        path = d / "r.yaml"
        path.write_text(
            f'engagement: {{title: "{payload}", client: "{payload}", tester: "{payload}"}}\n'
            "findings:\n"
            f'  - {{title: "{payload}", severity: Informational, description: "{payload}", '
            f'remediation: "{payload}", affected: ["{payload}"], owner: "{payload}"}}\n'
        )
        html = render_html(load_report(path))
        self.assertNotIn(payload, html)
        self.assertIn("&lt;script&gt;", html)

    def test_report_ships_a_strict_csp(self):
        html = render_html(load_report(SAMPLE))
        self.assertIn("Content-Security-Policy", html)
        self.assertIn("default-src 'none'", html)
        self.assertNotIn("<script", html.lower())


class SecretLintTests(unittest.TestCase):
    def test_detects_common_secrets_without_echoing_them(self):
        samples = {
            "AWS access key ID": "key AKIAIOSFODNN7EXAMPLE leaked",
            "private key block": "-----BEGIN RSA PRIVATE KEY-----",
            "GitHub token": "ghp_" + "a" * 36,
            "NTLM hash pair": "aad3b435b51404eeaad3b435b51404ee:31d6cfe0d16ae931b73c59d7e0c089c0",
            "Kerberos ticket hash": "$krb5tgs$23$*svc$LAB.LOCAL$...",
            "plaintext credential": "login with password: Winter2026!",
        }
        for label, text in samples.items():
            with self.subTest(label=label):
                self.assertIn(label, security.scan_secrets(text))

    def test_placeholders_and_prose_are_not_flagged(self):
        harmless = (
            "password: ********", "password: <redacted>", "password: [REDACTED]", "token: removed",
            "the password policy is weak", "Use a strong password.", "token: xxxx",
        )
        for text in harmless:
            with self.subTest(text=text):
                self.assertEqual(security.scan_secrets(text), [])

    def test_loader_warns_and_strict_fails(self):
        d = workspace()
        path = write_report(d, INFO.replace("description: d", "description: 'admin password: Summer2026!'"))
        report = load_report(path)
        self.assertEqual(len(report.warnings), 1)
        self.assertNotIn("Summer2026", report.warnings[0])
        self.assertEqual(main(["-c", str(path)]), 0)
        self.assertEqual(main(["-c", str(path), "--strict"]), 1)
        self.assertEqual(main(["-s", str(path), "-o", str(d / "o"), "--strict"]), 1)

    def test_sample_report_is_clean(self):
        self.assertEqual(load_report(SAMPLE).warnings, [])


if __name__ == "__main__":
    unittest.main()
