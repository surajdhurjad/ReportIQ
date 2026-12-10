"""Tiny, safe text-to-blocks parser shared by the HTML and DOCX renderers.

Supported syntax inside finding fields:
  * blank line            -> new paragraph
  * lines starting "- "   -> bullet list
  * lines starting "1. "  -> numbered list
  * ```fenced blocks```   -> preformatted code / command output
"""
from __future__ import annotations

import re

_FENCE = re.compile(r"```[\w+-]*\n(.*?)```", re.S)
_NUMBERED = re.compile(r"^\d+[.)]\s+")


def parse_blocks(text: str) -> list[tuple[str, object]]:
    """Return a list of ('p'|'ul'|'ol'|'code'; 'ol' payload is (start_number, items), payload) tuples."""
    text = (text or "").replace("\r\n", "\n").strip("\n")
    blocks: list[tuple[str, object]] = []
    pieces = _FENCE.split(text)
    for index, piece in enumerate(pieces):
        if index % 2 == 1:  # captured code group
            blocks.append(("code", piece.rstrip("\n")))
            continue
        for para in re.split(r"\n\s*\n", piece.strip()):
            para = para.strip()
            if not para:
                continue
            lines = [ln.rstrip() for ln in para.split("\n")]
            if all(ln.lstrip().startswith("- ") for ln in lines):
                blocks.append(("ul", [ln.lstrip()[2:].strip() for ln in lines]))
            elif all(_NUMBERED.match(ln.lstrip()) for ln in lines):
                start = int(re.match(r"\d+", lines[0].lstrip()).group())
                blocks.append(("ol", (start, [_NUMBERED.sub("", ln.lstrip()) for ln in lines])))
            else:
                blocks.append(("p", " ".join(ln.strip() for ln in lines)))
    return blocks
