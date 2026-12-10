"""ReportIQ command line interface.

    reportiq -s report.yaml          scan a findings file, show results, write the report
    reportiq -c report.yaml          check a findings file and get advice
    reportiq -i report.yaml          create an annotated starter findings file
    reportiq -g                      explain the findings file format
    reportiq --demo                  run the built-in sample report
    reportiq --schema                print the JSON Schema for editors
    reportiq --cvss AV:N/AC:L/...    calculate a CVSS v3.1 score
"""
from __future__ import annotations

import argparse
import json
import shutil
import sys
import tempfile
import time
import webbrowser
from importlib import resources
from pathlib import Path

from . import __url__, __version__, banner, cvss, fields, guide, security, terminal
from .loader import ReportError, load_report
from .render_docx import render_docx
from .render_html import render_html
from .render_pdf import PDFUnavailable, render_pdf

STARTER = Path(__file__).parent / "templates" / "starter.yaml"
FORMATS = ["html", "docx", "pdf"]

_USAGE = "reportiq (-s FILE | -c FILE | -i [FILE] | -g | --demo | --schema | --cvss VECTOR) [options]"
_DESCRIPTION = (
    "ReportIQ turns a simple YAML findings file into a professional pentest report\n"
    "(HTML, DOCX, PDF) with automatic CVSS v3.1 scoring, a severity chart and a\n"
    "remediation tracker. Results are also shown right in the terminal."
)
_EXAMPLES = f"""\
examples:
  reportiq -g                                learn the findings file format (fields, rules, example)
  reportiq -i engagement.yaml                create a fully commented starter file to edit
  reportiq -c engagement.yaml                check the file and get advice on what is missing
  reportiq -s engagement.yaml                scan it: results here, HTML + DOCX written to ./reports
  reportiq -s engagement.yaml -o out --open  choose the output folder and open the report in a browser
  reportiq -s engagement.yaml --full             also print every finding in full in the terminal
  reportiq -s engagement.yaml -f html docx pdf   choose the output formats
  reportiq -s engagement.yaml --strict           fail if passwords, keys or tokens are found in the text
  reportiq --demo                            see what ReportIQ produces, no file needed
  reportiq --schema > report.schema.json     editor auto-complete and validation (VS Code, JetBrains)
  reportiq --cvss AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H

exit status: 0 success, 1 error (bad input, validation failure, --strict warning), 2 usage error
documentation: {__url__}
"""


class _HelpFormatter(argparse.RawDescriptionHelpFormatter):
    def __init__(self, prog: str) -> None:
        width = min(shutil.get_terminal_size((100, 24)).columns, 100)
        super().__init__(prog, max_help_position=32, width=width)


class _HelpAction(argparse.Action):
    """-h / --help: banner first (on a terminal), then the help text."""

    def __init__(self, option_strings, dest=argparse.SUPPRESS, default=argparse.SUPPRESS, help=None):
        super().__init__(option_strings, dest=dest, default=default, nargs=0, help=help)

    def __call__(self, parser, namespace, values, option_string=None):
        if banner.should_show(sys.stdout):
            print(banner.render_banner(terminal.use_color()))
        parser.print_help()
        parser.exit()


def build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(
        prog="reportiq",
        usage=_USAGE,
        description=_DESCRIPTION,
        epilog=_EXAMPLES,
        formatter_class=_HelpFormatter,
        add_help=False,
    )

    actions = parser.add_argument_group("actions (choose one)")
    one = actions.add_mutually_exclusive_group(required=True)
    one.add_argument("-s", "--scan", metavar="FILE",
                     help="read a findings file, show the results, write the report")
    one.add_argument("-c", "--check", metavar="FILE",
                     help="check a findings file for mistakes and get advice (writes nothing)")
    one.add_argument("-i", "--init", metavar="FILE", nargs="?", const="report.yaml",
                     help="create a fully commented starter findings file (default: report.yaml)")
    one.add_argument("-g", "--guide", action="store_true",
                     help="explain the findings file format: fields, rules and an example")
    one.add_argument("--demo", action="store_true",
                     help="run the built-in sample report (no file needed)")
    one.add_argument("--schema", action="store_true",
                     help="print the JSON Schema for editor auto-complete and validation")
    one.add_argument("--cvss", metavar="VECTOR",
                     help="calculate a CVSS v3.1 score, e.g. AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H")

    out = parser.add_argument_group("output options (used with -s and --demo)")
    out.add_argument("-o", "--output", metavar="DIR", default="reports",
                     help="folder for the report files (default: reports)")
    out.add_argument("-n", "--name", metavar="NAME", default=None,
                     help="file name without extension (default: the findings file's name)")
    out.add_argument("-f", "--format", metavar="FMT", nargs="+", choices=FORMATS, default=["html", "docx"],
                     help="formats to write: html, docx, pdf (default: html docx)")
    out.add_argument("--open", action="store_true", help="open the HTML report in your browser")

    show = parser.add_argument_group("display and safety options")
    show.add_argument("--full", action="store_true", help="also print every finding in full in the terminal")
    show.add_argument("-q", "--quiet", action="store_true", help="print only the saved file names")
    show.add_argument("--no-banner", action="store_true", help="do not print the banner")
    show.add_argument("--strict", action="store_true",
                      help="treat warnings (credentials found in the text) as errors")

    other = parser.add_argument_group("other")
    other.add_argument("--force", action="store_true", help="overwrite an existing file (with -i)")
    other.add_argument("-V", "--version", action="version", version=f"ReportIQ {__version__}",
                       help="show the version and exit")
    other.add_argument("-h", "--help", action=_HelpAction, help="show this help and exit")
    return parser


# ---------------------------------------------------------------------------
# output helpers
# ---------------------------------------------------------------------------
def _print_lines(mark: str, text: str, stream, color: bool) -> None:
    """Print a (possibly multi-line) message as a status line. Text is sanitised line by line."""
    first, *rest = text.split("\n")
    print(terminal.status(mark, first, color), file=stream)
    for line in rest:
        print("    " + security.terminal_safe(line), file=stream)


def _report_warnings(report, strict: bool) -> bool:
    """Print warnings. Returns True when --strict makes them fatal."""
    color = terminal.use_color(sys.stderr)
    for warning in report.warnings:
        _print_lines("!", f"warning: {warning}", sys.stderr, color)
    if strict and report.warnings:
        _print_lines("-", "error: warnings treated as errors (--strict)", sys.stderr, color)
        return True
    return False


def _show_advice(report, args: argparse.Namespace, everything: bool) -> None:
    """Quality advice: what is missing to reach the professional standard. Never blocks a build."""
    if args.quiet or not report.advice:
        return
    color = terminal.use_color()
    shown = report.advice if everything else report.advice[:3]
    count = len(report.advice)
    noun = "suggestion" if count == 1 else "suggestions"
    print(terminal.status("i", f"{count} {noun} to reach the professional standard:", color))
    for tip in shown:
        print("    - " + security.terminal_safe(tip))
    if not everything and count > len(shown):
        print(f"    ... and {count - len(shown)} more. Run: reportiq -c FILE")


def _show_results(report, args: argparse.Namespace, written=()) -> None:
    """Print the results table (and optionally every finding) to the terminal."""
    color = terminal.use_color()
    if args.quiet:
        for path in written:
            print(path)
        return
    print(terminal.render_summary(report, written, color), end="")
    if args.full:
        print(terminal.render_full(report, color), end="")


# ---------------------------------------------------------------------------
# actions
# ---------------------------------------------------------------------------
def _default_name(source: str) -> str:
    """Output file name taken from the findings file (acme.yaml -> acme), if it is a safe name."""
    stem = Path(source).stem
    try:
        security.output_path(".", stem, "html")
    except security.SecurityError:
        return "report"
    return stem


def _scan(args: argparse.Namespace, label: str | None = None) -> int:
    color = terminal.use_color()
    started = time.monotonic()
    if not args.quiet:
        print(terminal.status("*", f"Reading {label or args.scan}", color))
    report = load_report(args.scan)
    if _report_warnings(report, args.strict):
        return 1
    out_dir = Path(args.output)
    formats = sorted(set(args.format))
    name = args.name or _default_name(args.scan)
    # Resolve every destination first so a bad name fails before anything is written.
    targets = {fmt: security.output_path(out_dir, name, fmt) for fmt in formats}
    out_dir.mkdir(parents=True, exist_ok=True)
    html = render_html(report)
    written = []
    for fmt, path in targets.items():
        if fmt == "html":
            path.write_text(html, encoding="utf-8")
        elif fmt == "docx":
            render_docx(report, path)
        else:
            render_pdf(html, path)
        security.restrict_permissions(path)
        written.append(path)
    _show_results(report, args, written)
    _show_advice(report, args, everything=False)
    if not args.quiet:
        print(terminal.status("+", f"Done in {time.monotonic() - started:.1f}s", color))
    if args.open and "html" in targets:
        webbrowser.open(targets["html"].resolve().as_uri())
    return 0


def _check(args: argparse.Namespace) -> int:
    color = terminal.use_color()
    if not args.quiet:
        print(terminal.status("*", f"Checking {args.check}", color))
    report = load_report(args.check)
    if _report_warnings(report, args.strict):
        return 1
    if not args.quiet:
        _show_results(report, args)
        _show_advice(report, args, everything=True)
        print(terminal.status("+", "The file is valid.", color))
    return 0


def _cvss(args: argparse.Namespace) -> int:
    result = cvss.calculate(args.cvss)
    print(f"Vector:         {result.vector}")
    print(f"Base score:     {result.base_score:.1f} ({result.severity})")
    print(f"Impact:         {result.impact}")
    print(f"Exploitability: {result.exploitability}")
    for name, value in result.describe():
        print(f"  {name:<20} {value}")
    return 0


def _guide(args: argparse.Namespace) -> int:
    print(guide.render_guide(terminal.use_color()), end="")
    return 0


def _schema(args: argparse.Namespace) -> int:
    print(json.dumps(fields.json_schema(), indent=2))
    return 0


def _demo(args: argparse.Namespace) -> int:
    """Scan the sample report bundled with the program. It is copied to a temporary folder first,
    so nothing is ever written next to the sample and the reports land in --output."""
    sample = resources.files("reportiq") / "sample"
    with tempfile.TemporaryDirectory(prefix="reportiq-demo-") as tmp:
        work = Path(tmp) / "sample"
        with resources.as_file(sample) as source:
            shutil.copytree(source, work)
        args.scan = str(work / "sample-report.yaml")
        return _scan(args, label="the built-in sample report")


def _schema_url() -> str:
    raw = __url__.replace("https://github.com/", "https://raw.githubusercontent.com/")
    return f"{raw}/main/schema/report.schema.json"


def _init(args: argparse.Namespace) -> int:
    color = terminal.use_color()
    target = Path(args.init)
    if target.exists() and not args.force:
        _print_lines("-", f"error: {target} already exists (use --force to overwrite)",
                     sys.stderr, terminal.use_color(sys.stderr))
        return 1
    target.write_text(STARTER.read_text(encoding="utf-8").replace("__SCHEMA_URL__", _schema_url()), encoding="utf-8")
    print(terminal.status("+", f"Created {target}", color))
    print(terminal.status("*", f"Read the comments, edit it, then check it:  reportiq -c {target}", color))
    print(terminal.status("*", f"Then scan it:  reportiq -s {target} --open", color))
    return 0


def main(argv: list[str] | None = None) -> int:
    argv = list(sys.argv[1:] if argv is None else argv)
    parser = build_parser()
    if not argv:  # like most tools: no arguments shows the banner and the help
        if banner.should_show(sys.stdout):
            print(banner.render_banner(terminal.use_color()))
        parser.print_help()
        return 0
    args = parser.parse_args(argv)
    if banner.should_show(sys.stdout, args.quiet or args.schema, args.no_banner):  # --schema prints pure JSON
        print(banner.render_banner(terminal.use_color()))
    try:
        if args.scan is not None:
            return _scan(args)
        if args.check is not None:
            return _check(args)
        if args.cvss is not None:
            return _cvss(args)
        if args.guide:
            return _guide(args)
        if args.schema:
            return _schema(args)
        if args.demo:
            return _demo(args)
        return _init(args)
    except (ReportError, cvss.CVSSError, security.SecurityError, PDFUnavailable) as exc:
        _print_lines("-", f"error: {exc}", sys.stderr, terminal.use_color(sys.stderr))
        return 1


if __name__ == "__main__":
    sys.exit(main())
