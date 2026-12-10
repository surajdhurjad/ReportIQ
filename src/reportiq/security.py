"""Security controls for handling untrusted input and sensitive output.

A report YAML file is treated as untrusted: it may come from a colleague, a
shared repo or a template. These checks stop it from reading arbitrary files,
exhausting resources or writing outside the chosen output directory.
"""
from __future__ import annotations

import contextlib
import os
import re
from pathlib import Path

import yaml

# ---- limits -----------------------------------------------------------------
MAX_INPUT_BYTES = 5 * 1024 * 1024      # report YAML
MAX_IMAGE_BYTES = 10 * 1024 * 1024     # one evidence image
MAX_FINDINGS = 500

# SVG is deliberately excluded: it can contain scripts. Types are verified by
# magic bytes, not just by file extension.
_IMAGE_MAGIC: dict[str, tuple[bytes, ...]] = {
    ".png": (b"\x89PNG\r\n\x1a\n",),
    ".jpg": (b"\xff\xd8\xff",),
    ".jpeg": (b"\xff\xd8\xff",),
    ".gif": (b"GIF87a", b"GIF89a"),
}
IMAGE_MIME = {".png": "image/png", ".jpg": "image/jpeg", ".jpeg": "image/jpeg", ".gif": "image/gif"}

_OUTPUT_NAME = re.compile(r"^[A-Za-z0-9][A-Za-z0-9._-]{0,99}$")
# Control characters, C1 controls and bidirectional overrides ("Trojan Source" spoofing)
_CONTROL_CHARS = re.compile(r"[\x00-\x08\x0b\x0c\x0e-\x1f\x7f-\x9f\u202a-\u202e\u2066-\u2069]")
_TERMINAL_UNSAFE = re.compile(r"[\x00-\x1f\x7f-\x9f\u202a-\u202e\u2066-\u2069]")


class SecurityError(ValueError):
    """Raised when input or output handling would violate a security rule."""


# ---- input hardening -----------------------------------------------------------
def clean_text(value: str) -> str:
    """Strip control characters (they corrupt DOCX XML and can hide content)."""
    return _CONTROL_CHARS.sub("", value)


def terminal_safe(text: str) -> str:
    """Make untrusted text safe to print: escape sequences, carriage returns and
    bidi overrides could otherwise rewrite what the operator sees in their terminal."""
    return _TERMINAL_UNSAFE.sub(" ", text)


def reject_yaml_aliases(text: str) -> None:
    """Refuse YAML anchors/aliases: they are never needed here and enable
    'billion laughs' style resource exhaustion. Only parses events; builds no objects."""
    try:
        for event in yaml.parse(text, Loader=yaml.SafeLoader):
            if isinstance(event, yaml.AliasEvent):
                raise SecurityError("YAML aliases (*name) are not allowed in report files")
    except yaml.YAMLError:
        return  # syntax errors are reported by the real loader with better context


def check_image(path_str: str, base_dir: Path) -> Path:
    """Validate an evidence image path. Returns the resolved path.

    * must resolve (after following symlinks) inside the report's directory
    * must be a PNG/JPEG/GIF by extension AND by file signature
    * must be under MAX_IMAGE_BYTES
    """
    base_dir = base_dir.resolve()
    candidate = (base_dir / path_str).resolve()
    if not candidate.is_relative_to(base_dir):
        raise SecurityError(f"evidence path escapes the report directory: {path_str}")
    if not candidate.is_file():
        raise SecurityError(f"evidence file not found: {path_str}")
    ext = candidate.suffix.lower()
    if ext not in _IMAGE_MAGIC:
        raise SecurityError(f"evidence must be PNG, JPEG or GIF (got '{ext or 'no extension'}'): {path_str}")
    if candidate.stat().st_size > MAX_IMAGE_BYTES:
        raise SecurityError(f"evidence image larger than {MAX_IMAGE_BYTES // (1024 * 1024)} MB: {path_str}")
    with candidate.open("rb") as handle:
        head = handle.read(8)
    if not any(head.startswith(magic) for magic in _IMAGE_MAGIC[ext]):
        raise SecurityError(f"file content does not match its '{ext}' extension: {path_str}")
    return candidate


# ---- output hardening ----------------------------------------------------------
def output_path(out_dir: str | Path, name: str, extension: str) -> Path:
    """Build an output path that cannot escape out_dir or follow a symlink."""
    if not _OUTPUT_NAME.match(name):
        raise SecurityError(
            "output name may only contain letters, digits, '.', '_' and '-' (no path separators)"
        )
    path = Path(out_dir) / f"{name}.{extension}"
    if path.is_symlink():
        raise SecurityError(f"refusing to write through a symlink: {path}")
    return path


def restrict_permissions(path: Path) -> None:
    """Reports are sensitive: make them readable by the owner only (0600)."""
    with contextlib.suppress(OSError):  # e.g. filesystems without POSIX permissions
        os.chmod(path, 0o600)


# ---- sensitive-data lint ------------------------------------------------------
_PLACEHOLDER = re.compile(
    r"^(?:[*xX._-]+|<[^>]*>|\[[^\]]*\]|\{[^}]*\}|redacted|removed|hidden|censored)$", re.IGNORECASE
)
_GENERIC = re.compile(
    r"""(?ix)\b(password|passwd|pwd|secret|api[_-]?key|token)\b\s*[:=]\s*["']?([^\s"']{4,})"""
)
_PATTERNS: list[tuple[str, re.Pattern[str]]] = [
    ("AWS access key ID", re.compile(r"\b(?:AKIA|ASIA)[0-9A-Z]{16}\b")),
    ("private key block", re.compile(r"-----BEGIN (?:[A-Z]+ )?PRIVATE KEY-----")),
    ("GitHub token", re.compile(r"\bgh[pousr]_[A-Za-z0-9]{30,}\b")),
    ("Slack token", re.compile(r"\bxox[baprs]-[A-Za-z0-9-]{10,}\b")),
    ("JWT", re.compile(r"\beyJ[\w-]{8,}\.eyJ[\w-]{8,}\.[\w-]{8,}\b")),
    ("NTLM hash pair", re.compile(r"\b[a-fA-F0-9]{32}:[a-fA-F0-9]{32}\b")),
    ("Kerberos ticket hash", re.compile(r"\$krb5(?:tgs|asrep)\$")),
]


def scan_secrets(text: str) -> list[str]:
    """Return labels of credential-like material found in text (never the values)."""
    found = {label for label, rx in _PATTERNS if rx.search(text)}
    for match in _GENERIC.finditer(text):
        if not _PLACEHOLDER.match(match.group(2)):
            found.add("plaintext credential")
    return sorted(found)
