from __future__ import annotations

from collections import Counter
from typing import Any, Dict

from .colours import C

_GRADE_COLOR = {"A+": C.GREEN + C.BOLD, "A": C.GREEN, "B": C.GREEN, "C": C.YELLOW,
                "D": C.ORANGE, "E": C.RED, "F": C.RED + C.BOLD}

def grade_color(g: str) -> str:
    return _GRADE_COLOR.get(g, C.WHITE)

def _letter(score: float) -> str:
    if score >= 97: return "A+"
    if score >= 90: return "A"
    if score >= 80: return "B"
    if score >= 70: return "C"
    if score >= 60: return "D"
    if score >= 50: return "E"
    return "F"

def compute_posture(report: Dict[str, Any]) -> Dict[str, Any]:
    files = report.get("files", [])
    vc = Counter(f["verdict"] for f in files if f["status"] == "scanned")
    sc = Counter()
    mitre = Counter()
    rules = Counter()
    for f in files:
        for x in f["findings"]:
            sc[x["severity"]] += 1
            rules[x["rule"]] += 1
            for t in x["mitre"]:
                mitre[t] += 1
    penalty = (vc["malicious"] * 60 + vc["likely"] * 30 + vc["suspicious"] * 10
               + min(20, vc["review"] * 2))
    score = max(0.0, 100.0 - penalty)
    caps = []
    if vc["malicious"]:
        score = min(score, 30); caps.append("confirmed web shell / backdoor present → F")
    elif vc["likely"]:
        score = min(score, 59); caps.append("likely malicious file present → max E")
    elif vc["suspicious"] >= 3:
        score = min(score, 69); caps.append("≥3 suspicious files → max D")
    if score >= 97 and (sc["high"] or sc["critical"]):
        score = 96
    grade = _letter(score)
    if grade == "A+" and sc["medium"]:
        grade = "A"
    return {
        "score": int(round(score)), "grade": grade, "verdicts": dict(vc),
        "severities": dict(sc), "caps": caps,
        "top_rules": rules.most_common(10), "mitre": mitre.most_common(),
    }
