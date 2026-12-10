import contextlib
import io
import os
import tempfile
import unittest
from pathlib import Path
from unittest import mock

from reportiq import banner
from reportiq.cli import build_parser, main

ROOT = Path(__file__).parent.parent
SAMPLE = ROOT / "examples" / "sample-report.yaml"


def run(*args: str) -> tuple[int, str, str]:
    """Run the CLI in-process. Returns (exit code, stdout, stderr)."""
    out, err = io.StringIO(), io.StringIO()
    with contextlib.redirect_stdout(out), contextlib.redirect_stderr(err):
        try:
            code = main(list(args))
        except SystemExit as exc:  # argparse exits for -h, -V and usage errors
            code = exc.code if isinstance(exc.code, int) else 1
    return code, out.getvalue(), err.getvalue()


def tmp() -> str:
    return tempfile.mkdtemp()


@contextlib.contextmanager
def chdir(path):
    """Change directory temporarily (contextlib.chdir needs Python 3.11)."""
    previous = os.getcwd()
    os.chdir(path)
    try:
        yield
    finally:
        os.chdir(previous)


class ScanTests(unittest.TestCase):
    def test_results_are_shown_in_the_terminal_without_open(self):
        out = tmp()
        code, text, _ = run("-s", str(SAMPLE), "-o", out)
        self.assertEqual(code, 0)
        for needle in ("[*] Reading", "SQL Injection in Login Form", "Overall risk", "Saved:", "[+] Done in"):
            self.assertIn(needle, text)
        self.assertTrue((Path(out) / "sample-report.html").exists())
        self.assertTrue((Path(out) / "sample-report.docx").exists())

    def test_long_flag_is_equivalent(self):
        code, text, _ = run("--scan", str(SAMPLE), "-o", tmp(), "-f", "html")
        self.assertEqual(code, 0)
        self.assertIn("F-01", text)

    def test_multi_value_format_flag_works_before_or_after(self):
        out = tmp()
        self.assertEqual(run("-f", "html", "docx", "-s", str(SAMPLE), "-o", out)[0], 0)
        self.assertEqual(run("-s", str(SAMPLE), "-o", out, "-f", "html", "docx")[0], 0)
        self.assertTrue((Path(out) / "sample-report.docx").exists())

    def test_name_flag(self):
        out = tmp()
        run("-s", str(SAMPLE), "-o", out, "-n", "acme", "-f", "html")
        self.assertTrue((Path(out) / "acme.html").exists())

    def test_full_flag_prints_findings(self):
        _, text, _ = run("-s", str(SAMPLE), "-o", tmp(), "-f", "html", "--full")
        self.assertIn("Remediation:", text)

    def test_quiet_flag_prints_only_paths(self):
        out = tmp()
        _, text, _ = run("-s", str(SAMPLE), "-o", out, "-f", "html", "-q")
        self.assertEqual(text.strip(), str(Path(out) / "sample-report.html"))

    def test_open_flag_launches_browser(self):
        with mock.patch("reportiq.cli.webbrowser.open") as opener:
            self.assertEqual(run("-s", str(SAMPLE), "-o", tmp(), "-f", "html", "--open")[0], 0)
        opener.assert_called_once()
        self.assertTrue(opener.call_args.args[0].startswith("file://"))

    def test_open_flag_is_ignored_without_html(self):
        with mock.patch("reportiq.cli.webbrowser.open") as opener:
            run("-s", str(SAMPLE), "-o", tmp(), "-f", "docx", "--open")
        opener.assert_not_called()


class OtherActionTests(unittest.TestCase):
    def test_check_validates_without_writing(self):
        out = Path(tmp())
        with chdir(out):
            code, text, _ = run("-c", str(SAMPLE))
        self.assertEqual(code, 0)
        self.assertIn("The file is valid.", text)
        self.assertEqual(list(out.iterdir()), [])

    def test_init_creates_a_valid_starter_and_refuses_to_overwrite(self):
        target = Path(tmp()) / "mine.yaml"
        code, text, _ = run("-i", str(target))
        self.assertEqual(code, 0)
        self.assertIn("reportiq -s", text)
        self.assertEqual(run("-i", str(target))[0], 1)
        self.assertEqual(run("-i", str(target), "--force")[0], 0)
        self.assertEqual(run("-c", str(target))[0], 0)

    def test_init_without_a_name_uses_report_yaml(self):
        folder = Path(tmp())
        with chdir(folder):
            self.assertEqual(run("-i")[0], 0)
        self.assertTrue((folder / "report.yaml").exists())

    def test_cvss_calculator(self):
        code, text, _ = run("--cvss", "AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H")
        self.assertEqual(code, 0)
        self.assertIn("9.8 (Critical)", text)
        self.assertEqual(run("--cvss", "nonsense")[0], 1)

    def test_version(self):
        code, text, _ = run("-V")
        self.assertEqual(code, 0)
        self.assertEqual(text.strip(), "ReportIQ 1.0.0")


class HelpAndUsageTests(unittest.TestCase):
    def test_help_lists_every_flag_and_examples(self):
        code, text, _ = run("-h")
        self.assertEqual(code, 0)
        for flag in ("--scan", "--check", "--init", "--cvss", "--output", "--name", "--format", "--open",
                     "--full", "--quiet", "--no-banner", "--strict", "--force", "--version", "--help",
                     "--guide", "--demo", "--schema"):
            self.assertIn(flag, text)
        for section in ("actions (choose one)", "output options", "display and safety options", "examples:",
                        "exit status"):
            self.assertIn(section, text)
        self.assertIn("reportiq -s engagement.yaml", text)

    def test_no_arguments_shows_help(self):
        code, text, _ = run()
        self.assertEqual(code, 0)
        self.assertIn("actions (choose one)", text)

    def test_exactly_one_action_is_required(self):
        self.assertEqual(run("-o", "out")[0], 2)
        self.assertEqual(run("-s", str(SAMPLE), "-c", str(SAMPLE))[0], 2)

    def test_unknown_format_is_rejected(self):
        self.assertEqual(run("-s", str(SAMPLE), "-f", "exe")[0], 2)

    def test_parser_name_is_reportiq(self):
        self.assertEqual(build_parser().prog, "reportiq")


class ErrorOutputTests(unittest.TestCase):
    def test_errors_use_status_style_and_exit_1(self):
        code, _, err = run("-s", "/no/such/file.yaml")
        self.assertEqual(code, 1)
        self.assertIn("[-] error: Input file not found", err)

    def test_multi_line_validation_errors_stay_readable(self):
        bad = Path(tmp()) / "bad.yaml"
        bad.write_text("engagement: {title: T, client: C, tester: X}\n"
                       "findings:\n  - {title: A, severity: Informational}\n")
        code, _, err = run("-c", str(bad))
        self.assertEqual(code, 1)
        self.assertIn("Validation failed", err)
        self.assertIn("'description' is required", err)
        self.assertIn("'remediation' is required", err)
        self.assertGreaterEqual(len(err.strip().splitlines()), 3)

    def test_hostile_text_in_errors_cannot_reach_the_terminal(self):
        _, _, err = run("-s", "/no/such/\x1b[2J\x07evil\u202e.yaml")
        for bad in ("\x1b", "\x07", "\u202e"):
            self.assertNotIn(bad, err)

    def test_strict_turns_warnings_into_errors(self):
        path = Path(tmp()) / "r.yaml"
        path.write_text("engagement: {title: T, client: C, tester: X}\nfindings:\n"
                        "  - {title: F, severity: Informational, remediation: r,"
                        " description: 'admin password: Summer2026!'}\n")
        code, _, err = run("-c", str(path))
        self.assertEqual(code, 0)
        self.assertIn("[!] warning:", err)
        self.assertNotIn("Summer2026", err)
        code, _, err = run("-c", str(path), "--strict")
        self.assertEqual(code, 1)
        self.assertIn("--strict", err)


class BannerTests(unittest.TestCase):
    def test_banner_content(self):
        text = banner.render_banner()
        self.assertIn("ReportIQ v1.0.0", text)
        self.assertIn("CVSS v3.1", text)
        self.assertNotIn("\x1b", text)
        self.assertIn("\x1b[", banner.render_banner(color=True))

    def test_banner_is_ascii_only(self):
        banner.render_banner().encode("ascii")

    def test_should_show_rules(self):
        tty, pipe = mock.Mock(), mock.Mock()
        tty.isatty.return_value, pipe.isatty.return_value = True, False
        self.assertTrue(banner.should_show(tty))
        self.assertFalse(banner.should_show(pipe))
        self.assertFalse(banner.should_show(tty, quiet=True))
        self.assertFalse(banner.should_show(tty, no_banner=True))

    def test_not_printed_when_output_is_piped(self):
        _, text, _ = run("-s", str(SAMPLE), "-o", tmp(), "-f", "html")
        self.assertNotIn("Professional pentest reports", text)


@unittest.skipUnless(os.name == "posix", "needs a pseudo-terminal")
class RealTerminalTests(unittest.TestCase):
    """Run the real program inside a pseudo-terminal, like a user at a prompt."""

    @staticmethod
    def terminal_run(*args: str) -> str:
        import pty
        import sys

        chunks: list[bytes] = []

        def read(fd: int) -> bytes:
            data = os.read(fd, 65536)
            chunks.append(data)
            return data

        env = {**os.environ, "PYTHONPATH": str(ROOT / "src")}
        with mock.patch.dict(os.environ, env, clear=True), contextlib.redirect_stdout(io.StringIO()):
            pty.spawn([sys.executable, "-m", "reportiq", *args], read)
        return b"".join(chunks).decode().replace("\r\n", "\n")

    def test_banner_comes_first_then_status_then_results(self):
        text = self.terminal_run("-s", str(SAMPLE), "-o", tmp(), "-f", "html")
        banner_at = text.index("ReportIQ v1.0.0")
        reading_at = text.index("[*]")
        table_at = text.index("SEVERITY")
        done_at = text.index("[+]")
        self.assertLess(banner_at, reading_at)
        self.assertLess(reading_at, table_at)
        self.assertLess(table_at, done_at)
        self.assertIn("\x1b[", text)  # colours on a real terminal

    def test_no_banner_and_quiet_hide_it(self):
        for flag in ("--no-banner", "-q"):
            with self.subTest(flag=flag):
                text = self.terminal_run("-s", str(SAMPLE), "-o", tmp(), "-f", "html", flag)
                self.assertNotIn("Professional pentest reports", text)

    def test_help_shows_the_banner_on_a_terminal(self):
        text = self.terminal_run("-h")
        self.assertLess(text.index("ReportIQ v1.0.0"), text.index("actions (choose one)"))


if __name__ == "__main__":
    unittest.main()
