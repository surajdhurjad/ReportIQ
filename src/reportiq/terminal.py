"""Results shown in the terminal (colour only when writing to a real terminal)."""
from __future__ import annotations

import os
import shutil
import sys
import textwrap
from collections.abc import Iterable
from pathlib import Path

from .models import Report
from .security import terminal_safe
from .textblocks import parse_blocks

_STYLES = {
    "Critical": "1;97;41",
    "High": "1;31",
    "Medium": "1;33",
    "Low": "1;32",
    "Informational": "1;36",
}


_MARKS = {"*": "1;34", "+": "1;32", "!": "1;33", "-": "1;31", "i": "1;36"}


def status(mark: str, message: str, color: bool = False) -> str:
    """A tool-style status line: [*] working, [+] success, [!] warning, [-] error, [i] advice."""
    return f"{_paint('[' + mark + ']', _MARKS[mark], color)} {terminal_safe(message)}"


def use_color(stream=None) -> bool:
    """Colour only for an interactive terminal; honour the NO_COLOR convention."""
    stream = stream or sys.stdout
    return bool(stream.isatty()) and "NO_COLOR" not in os.environ and os.environ.get("TERM") != "dumb"


def _paint(text: str, style: str, color: bool) -> str:
    return f"\033[{style}m{text}\033[0m" if color else text


def _width(width: int | None) -> int:
    return width or min(shutil.get_terminal_size((100, 24)).columns, 120)


def _truncate(text: str, limit: int) -> str:
    return text if len(text) <= limit else text[: max(limit - 3, 1)] + "..."


def render_summary(
    report: Report, written: Iterable[Path] = (), color: bool = False, width: int | None = None
) -> str:
    """Overview table: overall risk, one line per finding, counts, saved files."""
    width = _width(width)
    eng = report.engagement
    overall = report.overall_risk()
    lines = [
        "",
        _paint(terminal_safe(eng.title), "1", color),
        f"Client: {terminal_safe(eng.client)}   Tester: {terminal_safe(eng.tester)}",
        "Overall risk: " + _paint(f" {overall.upper()} ", _STYLES[overall], color)
        + f"   Findings: {len(report.findings)}",
        "",
        _paint(f"{'ID':<5} {'SEVERITY':<13} {'CVSS':>4}  TITLE", "1", color),
        "-" * min(width, 78),
    ]
    title_width = max(width - 27, 20)
    for f in report.findings:
        score = f"{f.score:.1f}" if f.cvss else "N/A"
        severity = _paint(f"{f.severity:<13}", _STYLES[f.severity], color)
        lines.append(f"{f.id:<5} {severity} {score:>4}  {_truncate(terminal_safe(f.title), title_width)}")
    counts = report.counts()
    parts = [_paint(f"{n} {sev}", _STYLES[sev], color) for sev, n in counts.items() if n]
    lines += ["", "Summary: " + " | ".join(parts)]
    written = list(written)
    if written:
        lines += ["", "Saved:"] + [f"  {terminal_safe(str(p))}" for p in written]
    return "\n".join(lines) + "\n"


def _wrap(text: str, width: int, indent: str = "  ") -> list[str]:
    out: list[str] = []
    for kind, payload in parse_blocks(text):
        if kind == "p":
            out.append(textwrap.fill(terminal_safe(payload), width, initial_indent=indent, subsequent_indent=indent))
        elif kind == "ul":
            for item in payload:
                out.append(textwrap.fill(
                    terminal_safe(item), width, initial_indent=indent + "- ", subsequent_indent=indent + "  "))
        elif kind == "ol":
            start, items = payload
            for offset, item in enumerate(items):
                prefix = f"{start + offset}. "
                out.append(textwrap.fill(
                    terminal_safe(item), width, initial_indent=indent + prefix,
                    subsequent_indent=indent + " " * len(prefix)))
        else:
            out.extend(f"{indent}    {terminal_safe(line)}" for line in payload.split("\n"))
    return out


def render_full(report: Report, color: bool = False, width: int | None = None) -> str:
    """Every finding in full, for reading in the terminal (reportiq scan --full)."""
    width = _width(width)
    lines: list[str] = []
    for f in report.findings:
        score = f" (CVSS {f.score:.1f})" if f.cvss else ""
        lines += [
            "",
            "=" * min(width, 78),
            _paint(f" {f.severity.upper()} ", _STYLES[f.severity], color) + f" {f.id}  {terminal_safe(f.title)}{score}",
            "=" * min(width, 78),
        ]
        if f.affected:
            lines.append("Affected: " + terminal_safe(", ".join(f.affected)))
        if f.cvss:
            lines.append("Vector:   " + f.cvss.vector)
        tags = f.cwe + f.owasp + f.mitre_attack
        if tags:
            lines.append("Tags:     " + terminal_safe(", ".join(tags)))
        for heading, body in (
            ("Description", f.description), ("Impact", f.impact),
            ("Steps to reproduce", f.steps_to_reproduce), ("Remediation", f.remediation),
        ):
            if body:
                lines += ["", _paint(heading + ":", "1", color)] + _wrap(body, width)
    return "\n".join(lines) + "\n"
