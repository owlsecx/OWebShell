from __future__ import annotations

import json
import re
from pathlib import Path
from typing import Any, Dict, Optional

from .config_store import _BASELINE_DIR
from .identity import __version__
from .ui import err, stamp

def snapshot(report: Dict[str, Any]) -> Dict[str, Any]:
    return {
        "tool": "OWebShell", "version": __version__, "created": stamp(),
        "target": report.get("target"),
        "files": {f["path"]: {"sha256": f.get("sha256"), "size": f.get("size"),
                              "mtime": f.get("mtime"), "score": f.get("score")}
                  for f in report.get("files", []) if f.get("sha256")},
    }

def default_baseline_path(target: str) -> Path:
    tag = re.sub(r"[^A-Za-z0-9._-]", "_", Path(target).expanduser().resolve().as_posix().strip("/"))[-80:]
    return _BASELINE_DIR / f"{tag or 'root'}.json"

def save_baseline(report: Dict[str, Any], path: Optional[str] = None) -> Optional[Path]:
    p = Path(path).expanduser() if path else default_baseline_path(report.get("target", "root"))
    try:
        p.parent.mkdir(parents=True, exist_ok=True)
        p.write_text(json.dumps(snapshot(report), indent=2), encoding="utf-8")
        return p
    except OSError as e:
        err(f"Cannot write baseline: {e}")
        return None

def load_baseline(path: str) -> Optional[Dict[str, Any]]:
    p = Path(path).expanduser()
    try:
        data = json.loads(p.read_text(encoding="utf-8"))
        if not isinstance(data, dict) or "files" not in data:
            raise ValueError("not an OWebShell baseline")
        return data
    except (OSError, ValueError) as e:
        err(f"Cannot load baseline {p}: {e}")
        return None

def diff_baseline(base: Dict[str, Any], report: Dict[str, Any]) -> Dict[str, Any]:
    old = base.get("files", {})
    new = {f["path"]: f for f in report.get("files", []) if f.get("sha256")}
    added = sorted(set(new) - set(old))
    removed = sorted(set(old) - set(new))
    modified = sorted(p for p in set(new) & set(old) if new[p]["sha256"] != old[p].get("sha256"))
    risky = [p for p in added + modified if new[p]["score"] >= 25]
    return {
        "baseline": base.get("created"), "target": report.get("target"),
        "added": [{"path": p, "score": new[p]["score"], "verdict": new[p]["verdict"]} for p in added],
        "modified": [{"path": p, "score": new[p]["score"], "verdict": new[p]["verdict"],
                      "old_score": old[p].get("score", 0)} for p in modified],
        "removed": removed, "risky": risky,
        "regression": bool(risky),
    }

def annotate_with_baseline(report: Dict[str, Any], d: Dict[str, Any]) -> None:
    """Flag new/modified files in the report so analysts see change context."""
    added = {x["path"] for x in d["added"]}
    mod = {x["path"] for x in d["modified"]}
    for f in report.get("files", []):
        if f["path"] in added:
            f["change"] = "new"
        elif f["path"] in mod:
            f["change"] = "modified"
