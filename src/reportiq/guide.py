"""`reportiq -g`: the findings-file format, explained in the terminal.

The tables are generated from fields.py, so the guide always matches what the loader accepts.
"""
from __future__ import annotations

import shutil
import textwrap

from . import fields
from .terminal import _paint

MINIMAL_EXAMPLE = """\
engagement:
  title: Web Application Penetration Test
  client: Example Corp
  tester: Your Name, OSCP
findings:
  - title: SQL Injection in Login Form
    cvss_vector: AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H
    description: The login form builds its SQL query from user input without sanitising it.
    remediation: Use parameterized queries for every database call.
"""

_REQUIRED_LABEL = {"yes": ("required", "1;31"), "recommended": ("recommended", "1;33"), "no": ("optional", "2")}


def _section(title: str, specs: tuple[fields.Field, ...], width: int, color: bool) -> list[str]:
    lines = ["", _paint(title, "1;36", color)]
    for spec in specs:
        label, style = _REQUIRED_LABEL[spec.required]
        head = f"  {spec.name:<20}"
        tag = _paint(f"{label:<12}", style, color)
        body = spec.description + (f"  e.g. {spec.example}" if spec.example else "")
        wrapped = textwrap.wrap(body, max(width - 36, 30)) or [""]
        lines.append(f"{head}{tag} {wrapped[0]}")
        lines.extend(" " * 35 + part for part in wrapped[1:])
    return lines


def render_guide(color: bool = False, width: int | None = None) -> str:
    width = width or min(shutil.get_terminal_size((100, 24)).columns, 110)
    out = [
        "",
        _paint("ReportIQ findings file format", "1", color),
        "A findings file is a YAML file. Create a ready-to-edit, fully commented template with:",
        "  reportiq -i report.yaml",
    ]
    for title, specs in fields.SECTIONS:
        out += _section(title, specs, width, color)
    out += ["", _paint("Rules of the professional standard", "1;36", color)]
    for number, tip in enumerate(fields.TIPS, start=1):
        out += textwrap.wrap(tip, width - 6, initial_indent=f"  {number}. ".ljust(6),
                             subsequent_indent="     ")
    out += ["", _paint("Smallest valid file", "1;36", color)]
    out += ["  " + line for line in MINIMAL_EXAMPLE.splitlines()]
    out += [
        _paint("Next steps", "1;36", color),
        "  reportiq -i report.yaml      create the annotated template",
        "  reportiq -c report.yaml      check your file and get advice on what is missing",
        "  reportiq --schema            JSON Schema for editor auto-complete (VS Code, JetBrains)",
        "  Full reference with examples: docs/FINDINGS-FORMAT.md",
        "",
    ]
    return "\n".join(out)
