from __future__ import annotations

from typing import Any, Dict, List

from .colours import C, color

SEVERITIES: List[str] = ["critical", "high", "medium", "low", "info"]

_SEV_RANK: Dict[str, int] = {"info": 0, "low": 1, "medium": 2, "high": 3, "critical": 4}

_SEV_WEIGHT: Dict[str, int] = {
    "critical": 60, "high": 30, "medium": 14, "low": 5, "info": 1,
}

_SEV_COLOR: Dict[str, str] = {
    "critical": C.RED + C.BOLD, "high": C.RED, "medium": C.ORANGE,
    "low": C.YELLOW, "info": C.BLUE,
}

_SEV_ICON: Dict[str, str] = {
    "critical": "[✘✘]", "high": "[✘]", "medium": "[!]",
    "low": "[~]", "info": "[i]",
}

_SARIF_LEVEL: Dict[str, str] = {
    "critical": "error", "high": "error", "medium": "warning",
    "low": "note", "info": "note",
}

def sev_label(sev: str) -> str:
    return color(f"{_SEV_ICON.get(sev, '[?]')} {sev.upper():<8}", _SEV_COLOR.get(sev, C.WHITE))

def sev_at_least(sev: str, minimum: str) -> bool:
    return _SEV_RANK.get(sev, 0) >= _SEV_RANK.get(minimum, 0)

def normalize_sev(s: str, default: str = "low") -> str:
    s = (s or "").strip().lower()
    aliases = {"crit": "critical", "hi": "high", "med": "medium", "moderate": "medium",
               "lo": "low", "information": "info", "informational": "info"}
    s = aliases.get(s, s)
    return s if s in _SEV_RANK else default

def make_finding(rule_id: str, severity: str, title: str, pack: str,
                 mitre: List[str], line: int = 0, evidence: str = "",
                 detail: str = "", fix: str = "", layer: int = 0) -> Dict[str, Any]:
    return {
        "rule": rule_id, "severity": normalize_sev(severity, "info"), "title": title,
        "pack": pack, "mitre": list(mitre), "line": int(line),
        "evidence": evidence, "detail": detail, "fix": fix, "layer": layer,
    }
