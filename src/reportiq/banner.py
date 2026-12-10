"""The start-up banner shown first on every interactive run."""
from __future__ import annotations

from . import __version__

_ART = (
    ' ____                               _     ___   ___',
    '|  _ \\   ___   _ __    ___   _ __  | |_  |_ _| / _ \\',
    "| |_) | / _ \\ | '_ \\  / _ \\ | '__| | __|  | | | | | |",
    '|  _ < |  __/ | |_) || (_) || |    | |_   | | | |_| |',
    '|_| \\_\\ \\___| | .__/  \\___/ |_|     \\__| |___| \\__\\_\\',
    '              |_|',
)
TAGLINE = "Professional pentest reports from your findings"
FEATURES = "CVSS v3.1 scoring  |  HTML, DOCX, PDF  |  built for red teams"
NOTICE = "For authorised security testing and reporting only."


def render_banner(color: bool = False) -> str:
    """Return the banner text. Colour only when asked (real terminal)."""
    art = "\n".join(_ART)
    if color:
        art = f"\033[1;36m{art}\033[0m"
        title = f"\033[1mReportIQ v{__version__}\033[0m"
        notice = f"\033[2m{NOTICE}\033[0m"
    else:
        title = f"ReportIQ v{__version__}"
        notice = NOTICE
    return f"\n{art}\n\n  {title}  -  {TAGLINE}\n  {FEATURES}\n  {notice}\n"


def should_show(stream, quiet: bool = False, no_banner: bool = False) -> bool:
    """Show the banner on a real terminal only, so piped output and scripts stay clean."""
    return bool(stream.isatty()) and not quiet and not no_banner
