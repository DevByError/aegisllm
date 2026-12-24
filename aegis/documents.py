"""Locate the untrusted <document> part of a message.

Tags inside a document can't be trusted, so everything between the first opening
and last closing tag counts. If the tags don't balance, it runs to the end.
"""
from __future__ import annotations

import re

TAG = re.compile(r"<\s*(/?)\s*document\b[^>]*>", re.IGNORECASE)


def untrusted_region(text: str) -> tuple[int, int] | None:
    tags = [(m.start(), m.end(), bool(m.group(1))) for m in TAG.finditer(text)]
    if not tags:
        return None
    opens = sum(not closing for _, _, closing in tags)
    start = 0 if tags[0][2] else tags[0][0]
    balanced = tags[-1][2] and opens <= len(tags) - opens
    return start, tags[-1][1] if balanced else len(text)


def pieces(region: str) -> list[tuple[bool, str]]:
    """The region cut into (is_tag, text) pieces."""
    out, pos = [], 0
    for m in TAG.finditer(region):
        if m.start() > pos:
            out.append((False, region[pos:m.start()]))
        out.append((True, m.group(0)))
        pos = m.end()
    if pos < len(region):
        out.append((False, region[pos:]))
    return out
