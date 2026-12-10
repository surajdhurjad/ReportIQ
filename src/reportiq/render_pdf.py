"""Optional PDF export through WeasyPrint (install with: pip install 'reportiq[pdf]')."""
from __future__ import annotations

from pathlib import Path


class PDFUnavailable(RuntimeError):
    pass


def render_pdf(html: str, output: str | Path) -> None:
    try:
        from weasyprint import HTML
    except ImportError as exc:  # pragma: no cover - depends on environment
        raise PDFUnavailable(
            "PDF export needs WeasyPrint. Install it with:  pip install 'reportiq[pdf]'\n"
            "Alternative: open the HTML report in a browser and choose Print -> Save as PDF "
            "(print styles are built in)."
        ) from exc
    HTML(string=html).write_pdf(str(output))
