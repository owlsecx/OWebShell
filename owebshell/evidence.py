from __future__ import annotations

import re

class LineIndex:
    """Map character offsets to 1-based line numbers."""
    def __init__(self, text: str) -> None:
        self.starts = [0]
        for m in re.finditer("\n", text):
            self.starts.append(m.end())
        self.text = text

    def line_of(self, offset: int) -> int:
        lo, hi = 0, len(self.starts) - 1
        while lo < hi:
            mid = (lo + hi + 1) // 2
            if self.starts[mid] <= offset:
                lo = mid
            else:
                hi = mid - 1
        return lo + 1

    def line_text(self, lineno: int) -> str:
        i = lineno - 1
        if i < 0 or i >= len(self.starts):
            return ""
        end = self.starts[i + 1] - 1 if i + 1 < len(self.starts) else len(self.text)
        return self.text[self.starts[i]:end]

def make_evidence(text: str, start: int, end: int, width: int = 140) -> str:
    """Single-line snippet around a match, defanged of control characters."""
    s = max(0, start - 30)
    e = min(len(text), max(end, start + 1) + 30)
    frag = text[s:e]
    frag = re.sub(r"[\r\n\t]+", " ", frag)
    frag = "".join(ch if ch.isprintable() else "·" for ch in frag)
    if len(frag) > width:
        frag = frag[:width - 1] + "…"
    return frag.strip()
