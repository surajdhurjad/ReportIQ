"""Self-contained HTML renderer (also the source for PDF export)."""
from __future__ import annotations

import base64
import re
from pathlib import Path

from jinja2 import Environment, FileSystemLoader, select_autoescape
from markupsafe import Markup, escape

from . import __version__
from .charts import severity_chart_png
from .models import (
    CVSS_RANGES,
    SEVERITY_COLORS,
    SEVERITY_DEFINITIONS,
    SEVERITY_ORDER,
    TIMEFRAMES,
    Report,
)
from .security import IMAGE_MIME
from .textblocks import parse_blocks

_TEMPLATES = Path(__file__).parent / "templates"
_INLINE_CODE = re.compile(r"`([^`]+)`")


def _inline(text: str) -> Markup:
    """Escape text and turn `backtick` spans into <code>. Every piece is escaped by markupsafe."""
    parts: list[Markup] = []
    position = 0
    for match in _INLINE_CODE.finditer(text):
        parts.append(escape(text[position:match.start()]))
        parts.append(Markup("<code>{}</code>").format(match.group(1)))
        position = match.end()
    parts.append(escape(text[position:]))
    return Markup("").join(parts)


def rich_text(value: str) -> Markup:
    """Convert plain text with light syntax into safe HTML (built only from escaped pieces)."""
    out: list[Markup] = []
    for kind, payload in parse_blocks(value):
        if kind == "p":
            out.append(Markup("<p>{}</p>").format(_inline(payload)))
        elif kind == "ul":
            items = Markup("").join(Markup("<li>{}</li>").format(_inline(i)) for i in payload)
            out.append(Markup("<ul>{}</ul>").format(items))
        elif kind == "ol":
            start, entries = payload
            items = Markup("").join(Markup("<li>{}</li>").format(_inline(i)) for i in entries)
            out.append(Markup('<ol start="{}">{}</ol>').format(int(start), items))
        else:
            out.append(Markup("<pre>{}</pre>").format(payload))
    return Markup("\n").join(out)


_CSS_UNSAFE = re.compile(r"[\"'\\<>{};\x00-\x1f]")


def css_text(value: str) -> str:
    """Make text safe to place inside a quoted CSS string (page header/footer text).

    Quotes, backslashes, braces, semicolons, angle brackets and control characters are replaced with
    spaces, so the text cannot end the string, open a rule or close the <style> element. An ampersand
    becomes the CSS escape \\26 (which displays as "&"), so no character that HTML escaping would change
    is left. The result is a plain string and needs no Markup.
    """
    return _CSS_UNSAFE.sub(" ", str(value)).replace("&", "\\26 ")


def first_line(value: str, limit: int = 170) -> str:
    """The first sentence or bullet of a text field, for compact tables."""
    for kind, payload in parse_blocks(value):
        text = payload[0] if kind == "ul" else (payload[1][0] if kind == "ol" else payload)
        if kind != "code" and text:
            return text if len(text) <= limit else text[: limit - 3].rstrip() + "..."
    return ""


def _data_uri(path: str) -> str:
    mime = IMAGE_MIME[Path(path).suffix.lower()]  # extension was validated in the loader
    return f"data:{mime};base64,{base64.b64encode(Path(path).read_bytes()).decode()}"


def render_html(report: Report) -> str:
    env = Environment(
        loader=FileSystemLoader(str(_TEMPLATES)),
        autoescape=select_autoescape(["html", "j2"]),
        trim_blocks=True,
        lstrip_blocks=True,
    )
    env.filters["rich"] = rich_text
    env.filters["css_text"] = css_text
    env.filters["first_line"] = first_line
    chart = base64.b64encode(severity_chart_png(report.counts())).decode()
    evidence_uris = {
        f.id: [(_data_uri(e.path), e.caption) for e in f.evidence] for f in report.findings
    }
    return env.get_template("report.html.j2").render(
        report=report,
        eng=report.engagement,
        counts=report.counts(),
        overall=report.overall_risk(),
        chart=chart,
        evidence=evidence_uris,
        colors=SEVERITY_COLORS,
        severities=SEVERITY_ORDER,
        definitions=SEVERITY_DEFINITIONS,
        ranges=CVSS_RANGES,
        timeframes=TIMEFRAMES,
        toc=report.toc(),
        logo=_data_uri(report.engagement.logo) if report.engagement.logo else "",
        version=__version__,
    )
