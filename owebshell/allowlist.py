from __future__ import annotations

import fnmatch
import json
import os
import re
from pathlib import Path
from typing import Any, Dict, List, Optional

from .identity import __version__
from .ui import stamp

class Allowlist:
    """Known-good material to cut false positives.

    JSON schema:
      {"hashes": {"<sha256>": "note", ...},
       "globs":  ["vendor/*", "*/phpmyadmin/*"],
       "rules":  ["UPL-FORM", "BDR-ENVDUMP"],
       "rule_globs": {"SNK-PHP-CMD": ["admin/tools/*.php"]}}
    A plain text file with one sha256 per line is accepted too.
    """

    def __init__(self) -> None:
        self.hashes: Dict[str, str] = {}
        self.globs: List[str] = []
        self.rules: set = set()
        self.rule_globs: Dict[str, List[str]] = {}
        self.source: str = ""

    @classmethod
    def load(cls, path: Optional[str]) -> "Allowlist":
        al = cls()
        if not path:
            return al
        p = Path(path).expanduser()
        al.source = str(p)
        try:
            raw = p.read_text(encoding="utf-8", errors="replace")
        except OSError as e:
            raise ValueError(f"cannot read allowlist {p}: {e}")
        raw_s = raw.strip()
        if raw_s.startswith("{"):
            try:
                data = json.loads(raw_s)
            except ValueError as e:
                raise ValueError(f"allowlist JSON error: {e}")
            hs = data.get("hashes", {})
            if isinstance(hs, list):
                hs = {h: "" for h in hs}
            al.hashes = {str(k).lower(): str(v) for k, v in hs.items()
                         if re.fullmatch(r"[0-9a-fA-F]{64}", str(k))}
            al.globs = [str(g) for g in data.get("globs", [])]
            al.rules = {str(r).upper() for r in data.get("rules", [])}
            rg = data.get("rule_globs", {})
            if isinstance(rg, dict):
                al.rule_globs = {str(k).upper(): [str(x) for x in v] for k, v in rg.items()
                                 if isinstance(v, list)}
        else:
            for ln in raw.splitlines():
                ln = ln.split("#", 1)[0].strip()
                m = re.match(r"([0-9a-fA-F]{64})(\s+(.*))?$", ln)
                if m:
                    al.hashes[m.group(1).lower()] = (m.group(3) or "").strip()
                elif ln:
                    al.globs.append(ln)
        return al

    def path_allowed(self, rel: str) -> bool:
        r = rel.replace(os.sep, "/")
        return any(fnmatch.fnmatch(r, g) for g in self.globs)

    def hash_allowed(self, digest: Optional[str]) -> bool:
        return bool(digest) and digest.lower() in self.hashes

    def finding_allowed(self, rule: str, rel: str) -> bool:
        if rule.upper() in self.rules:
            return True
        r = rel.replace(os.sep, "/")
        return any(fnmatch.fnmatch(r, g) for g in self.rule_globs.get(rule.upper(), []))

    def to_json(self) -> str:
        return json.dumps({"hashes": self.hashes, "globs": self.globs,
                           "rules": sorted(self.rules), "rule_globs": self.rule_globs}, indent=2)

    def __len__(self) -> int:
        return len(self.hashes) + len(self.globs) + len(self.rules) + len(self.rule_globs)

def build_allowlist_from_scan(report: Dict[str, Any], only_clean: bool = True) -> Dict[str, Any]:
    """Create a hash allowlist from files of a scan (by default only clean ones)."""
    hashes = {}
    for f in report.get("files", []):
        if not f.get("sha256"):
            continue
        if only_clean and f.get("verdict") not in ("clean",):
            continue
        hashes[f["sha256"]] = f["path"]
    return {"hashes": hashes, "globs": [], "rules": [], "rule_globs": {},
            "generated": stamp(), "tool": f"OWebShell {__version__}"}
