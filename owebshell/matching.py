from __future__ import annotations

import re
from typing import Any, Dict, List, Optional

from .evidence import LineIndex, make_evidence
from .rules import RULES, _TAINT_RE
from .severity import make_finding

_MAX_HITS_PER_RULE = 5

def _downgrade(sev: str, steps: int = 2) -> str:
    order = ["info", "low", "medium", "high", "critical"]
    i = max(0, order.index(sev) - steps) if sev in order else 0
    return order[i]

def _is_tainted(text: str, start: int, end: int, window: int = 260) -> bool:
    s = max(0, start - window)
    e = min(len(text), end + window)
    return bool(_TAINT_RE.search(text, s, e))

def _is_commented(text: str, start: int, lang: str) -> bool:
    """Cheap check: is the match on a line that starts with a comment marker?"""
    ls = text.rfind("\n", 0, start) + 1
    prefix = text[ls:start].lstrip()
    if lang in ("php", "aspx", "jsp"):
        return prefix.startswith("//") or prefix.startswith("*") or prefix.startswith("/*")
    if lang == "perl":                           # documentation between =word and =cut
        pod = text.rfind("\n=", 0, start) + 1     # 0 also when the file itself starts with one
        if text[pod:pod + 1] == "=" and text[pod + 1:pod + 2].isalpha() and not text.startswith("cut", pod + 1):
            return True
    if lang in ("perl", "py", "config"):
        return prefix.startswith("#")
    if lang == "asp":
        return prefix.startswith("'") or prefix.lower().startswith("rem ")
    return False

def match_rules(text: str, lang: str, packs: set, layer: int = 0,
                idx: Optional[LineIndex] = None) -> List[Dict[str, Any]]:
    findings: List[Dict[str, Any]] = []
    idx = idx or LineIndex(text)
    eff_lang = lang
    # carrier files containing PHP tags are matched as PHP too
    langs_try = {eff_lang}
    if lang == "carrier":
        if re.search(r"<\?(php|=)", text, re.I):
            langs_try.add("php")
        if re.search(r"<%", text):
            langs_try |= {"asp", "aspx", "jsp"}
    for rule in RULES:
        if rule["pack"] not in packs:
            continue
        if not (rule["langs"] & langs_try):
            continue
        hits = 0
        for m in rule["rx"].finditer(text):
            if hits >= _MAX_HITS_PER_RULE:
                break
            if _is_commented(text, m.start(), lang) and rule["pack"] != "signatures":
                continue
            sev = rule["severity"]
            title = rule["title"]
            if rule["need_taint"]:
                if _is_tainted(text, m.start(), m.end()):
                    title += " (request input nearby)"
                else:
                    sev = _downgrade(sev, 2)
                    title = title.replace(" on user-controlled input", "").replace(
                        " with user input", "") + " (no direct request input)"
            hits += 1
            findings.append(make_finding(
                rule["id"], sev, title, rule["pack"], rule["mitre"],
                line=idx.line_of(m.start()) if layer == 0 else 0,
                evidence=make_evidence(text, m.start(), m.end()),
                fix=rule["fix"], layer=layer))
    return findings
