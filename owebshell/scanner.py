from __future__ import annotations

import fnmatch
import os
import re
import time
from collections import Counter
from datetime import datetime
from pathlib import Path
from typing import Any, Dict, Iterable, List, Optional, Tuple

from .allowlist import Allowlist
from .config_store import CONFIG
from .decode import decode_candidates
from .evidence import LineIndex, make_evidence
from .fileio import looks_binary, read_file_safe, sha256_bytes, sha256_file, shannon, to_text
from .heuristics import _EMBED_RE, carrier_heuristics, content_heuristics, hfind, path_heuristics
from .identity import __version__
from .matching import match_rules
from .packs import detect_lang
from .posture import compute_posture
from .rules import select_packs
from .scoring import malice_score, verdict_for
from .severity import _SEV_RANK
from .ui import stamp

def scan_bytes(data: bytes, lang: str, packs: set, decode: bool = True,
               depth: int = 3) -> Tuple[List[Dict[str, Any]], Dict[str, Any]]:
    """Scan an in-memory buffer. Pure function — no filesystem access."""
    text = to_text(data)
    idx = LineIndex(text)
    findings = match_rules(text, lang, packs, 0, idx)
    metrics: Dict[str, Any] = {"layers": 0}
    if decode and depth > 0 and lang != "config":
        frontier = [(text, 0)]
        layers_found = 0
        budget = 40
        while frontier and budget > 0:
            cur, lvl = frontier.pop()
            if lvl >= depth:
                continue
            for off, method, dec in decode_candidates(cur):
                budget -= 1
                if budget <= 0:
                    break
                layers_found = max(layers_found, lvl + 1)
                sub_lang = "php" if lang == "carrier" else lang
                sub = match_rules(dec, sub_lang, packs, lvl + 1)
                line = idx.line_of(off) if lvl == 0 else 0
                for f in sub:
                    f["detail"] = (f"found after {method} decode (layer {lvl + 1})"
                                   + (f"; blob at line {line}" if line else ""))
                    f["line"] = line
                findings.extend(sub)
                if any(_SEV_RANK[f["severity"]] >= 3 for f in sub) and "heuristics" in packs:
                    findings.append(hfind("HEU-DECODED",
                                          f"{method} layer {lvl + 1} hides: " +
                                          ", ".join(sorted({f['rule'] for f in sub}))[:120],
                                          line=line, evidence=make_evidence(dec, 0, 80)))
                frontier.append((dec, lvl + 1))
        metrics["layers"] = layers_found
    if "heuristics" in packs:
        hf, hm = content_heuristics(data, text, lang, findings)
        findings.extend(hf)
        metrics.update(hm)
        if lang == "carrier":
            # carriers only matter if they embed code
            pass
    else:
        metrics["entropy"] = round(shannon(data), 3)
    return findings, metrics

def scan_file(path: Path, rel: str, packs: set, allow: Allowlist,
              neighbours_mtime: Optional[float] = None,
              lang_override: Optional[str] = None,
              neighbours_ctime: Optional[float] = None) -> Dict[str, Any]:
    rec: Dict[str, Any] = {
        "path": rel, "abs": str(path), "lang": None, "size": 0, "sha256": None,
        "score": 0, "verdict": "clean", "findings": [], "metrics": {},
        "status": "scanned", "note": "", "mtime": None,
    }
    lang = lang_override or detect_lang(path)
    rec["lang"] = lang
    try:
        st = path.lstat()
        rec["size"] = st.st_size
        rec["mtime"] = datetime.fromtimestamp(st.st_mtime).strftime("%Y-%m-%d %H:%M:%S")
    except OSError as e:
        rec["status"] = "error"; rec["note"] = str(e)
        return rec
    max_bytes = int(float(CONFIG.get("max_file_mb", 8.0)) * 1024 * 1024)
    if lang is None:
        rec["status"] = "skipped"; rec["note"] = "not a web script"
        return rec
    if allow.path_allowed(rel):
        rec["status"] = "allowed"; rec["note"] = "path allowlisted"
        return rec
    data, note = read_file_safe(path, max_bytes)
    if data is None:
        rec["status"] = "skipped" if "symlink" in note or "regular" in note else "error"
        rec["note"] = note
        return rec
    rec["note"] = note
    rec["sha256"] = sha256_bytes(data) if not note else sha256_file(path)
    if allow.hash_allowed(rec["sha256"]):
        rec["status"] = "allowed"; rec["note"] = "hash allowlisted"
        if allow.hashes.get(rec["sha256"]):
            rec["note"] += f" ({allow.hashes[rec['sha256']]})"
        return rec
    findings: List[Dict[str, Any]] = []
    if lang == "carrier":
        text = to_text(data)
        if not _EMBED_RE.search(text):
            rec["status"] = "skipped"; rec["note"] = "static file without embedded code"
            if "heuristics" in packs:
                rec["findings"] = [f for f in path_heuristics(path, rel, lang, st, None)]
                if rec["findings"]:
                    rec["status"] = "scanned"
            rec["score"] = malice_score(rec["findings"])
            rec["verdict"] = verdict_for(rec["score"])
            return rec
        if "heuristics" in packs:
            findings.extend(carrier_heuristics(data, text, path))
    elif looks_binary(data) and lang != "config":
        # a .php that is binary: phar archive or junk — still check for embedded stubs
        rec["metrics"]["binary"] = True
        if not re.search(rb"<\?php|__HALT_COMPILER", data[:max_bytes], re.I):
            rec["status"] = "skipped"; rec["note"] = "binary content"
            return rec
    try:
        f2, metrics = scan_bytes(data, lang, packs, bool(CONFIG.get("decode_layers", True)),
                                 int(CONFIG.get("max_decode_depth", 3)))
    except RecursionError:
        f2, metrics = [], {"error": "recursion limit"}
    except Exception as e:  # never crash on a hostile file
        f2, metrics = [], {"error": f"{type(e).__name__}: {e}"}
        rec["note"] = (rec["note"] + "; " if rec["note"] else "") + "analysis error"
    findings.extend(f2)
    if "heuristics" in packs:
        findings.extend(path_heuristics(path, rel, lang, st, neighbours_mtime, neighbours_ctime))
    # allowlisted rule suppression
    rec["accepted"] = sorted({f["rule"] for f in findings if allow.finding_allowed(f["rule"], rel)})
    findings = [f for f in findings if not allow.finding_allowed(f["rule"], rel)]
    # de-duplicate identical rule+line+layer
    seen = set()
    uniq = []
    for f in findings:
        k = (f["rule"], f["line"], f["layer"], f["evidence"][:40])
        if k in seen:
            continue
        seen.add(k)
        uniq.append(f)
    uniq.sort(key=lambda f: (-_SEV_RANK[f["severity"]], f["line"], f["rule"]))
    rec["findings"] = uniq
    rec["metrics"].update(metrics)
    rec["score"] = malice_score(uniq)
    rec["verdict"] = verdict_for(rec["score"])
    return rec

# ═══════════════════════════════════════════════════════════════
# TREE WALKER
# ═══════════════════════════════════════════════════════════════

def _excluded(rel_dir: str, excludes: List[str]) -> bool:
    r = rel_dir.replace(os.sep, "/")
    for ex in excludes:
        ex = ex.strip().strip("/")
        if not ex:
            continue
        if r == ex or r.endswith("/" + ex) or ("/" + ex + "/") in ("/" + r + "/") \
                or fnmatch.fnmatch(r, ex):
            return True
    return False

def iter_targets(root: Path, excludes: List[str]) -> Iterable[Tuple[Path, str]]:
    """Yield (path, relative) for every regular file below root, safely."""
    if root.is_file():
        yield root, root.name
        return
    follow = bool(CONFIG.get("follow_symlinks", False))
    seen_dirs: set = set()
    for dirpath, dirnames, filenames in os.walk(root, followlinks=follow, onerror=lambda e: None):
        dp = Path(dirpath)
        try:
            key = (dp.stat().st_dev, dp.stat().st_ino)
            if key in seen_dirs:
                dirnames[:] = []
                continue
            seen_dirs.add(key)
        except OSError:
            pass
        rel_dir = os.path.relpath(dirpath, root)
        rel_dir = "" if rel_dir == "." else rel_dir
        dirnames[:] = sorted(d for d in dirnames
                             if not _excluded(os.path.join(rel_dir, d) if rel_dir else d, excludes))
        for fn in sorted(filenames):
            rel = os.path.join(rel_dir, fn) if rel_dir else fn
            yield dp / fn, rel.replace(os.sep, "/")

def _dir_median_times(paths: List[Tuple[Path, str]], field: str) -> Dict[str, float]:
    buckets: Dict[str, List[float]] = {}
    for p, rel in paths:
        try:
            m = getattr(p.lstat(), field)
        except OSError:
            continue
        buckets.setdefault(os.path.dirname(rel), []).append(m)
    med = {}
    for d, vals in buckets.items():
        if len(vals) >= 4:
            vals.sort()
            med[d] = vals[len(vals) // 2]
    return med

def scan_tree(target: str, packs: Optional[set] = None, allow: Optional[Allowlist] = None,
              progress: Optional[Any] = None, include_all_ext: Optional[bool] = None
              ) -> Dict[str, Any]:
    t0 = time.time()
    root = Path(target).expanduser()
    packs = packs if packs is not None else select_packs(CONFIG.get("packs", "all"))
    allow = allow or Allowlist()
    report: Dict[str, Any] = {
        "tool": "OWebShell", "version": __version__, "target": str(root),
        "started": stamp(), "packs": sorted(packs), "files": [], "errors": [],
        "allowlist": allow.source, "stats": {}, "posture": {},
    }
    if not root.exists():
        report["error"] = f"path not found: {root}"
        return report
    excludes = [e for e in str(CONFIG.get("exclude_dirs", "")).split(",") if e.strip()]
    all_ext = CONFIG.get("scan_all_ext", False) if include_all_ext is None else include_all_ext
    targets = list(iter_targets(root, excludes))
    medians = _dir_median_times(targets, "st_mtime")
    changed = _dir_median_times(targets, "st_ctime")
    total = len(targets)
    counts = Counter()
    for i, (p, rel) in enumerate(targets, 1):
        lang = detect_lang(p)
        override = None
        if lang is None and all_ext:
            override = "carrier"
        if lang is None and override is None:
            # sniff extension-less files (e.g. CGI scripts) by shebang
            if not p.suffix:
                try:
                    with open(p, "rb") as fh:
                        head = fh.read(64)
                    if head.startswith(b"#!"):
                        if b"perl" in head:
                            override = "perl"
                        elif b"python" in head:
                            override = "py"
                        elif b"php" in head:
                            override = "php"
                except OSError:
                    pass
            if override is None:
                counts["ignored"] += 1
                continue
        if progress:
            try:
                progress(i, total, rel)
            except Exception:
                pass
        rec = scan_file(p, rel, packs, allow, medians.get(os.path.dirname(rel)), override,
                        changed.get(os.path.dirname(rel)))
        counts[rec["status"]] += 1
        if rec["status"] == "error":
            report["errors"].append(f"{rel}: {rec['note']}")
        if rec["status"] in ("scanned", "allowed") or rec["findings"]:
            report["files"].append(rec)
    report["files"].sort(key=lambda r: (-r["score"], r["path"]))
    report["elapsed"] = round(time.time() - t0, 2)
    report["stats"] = {
        "walked": total, "scanned": counts["scanned"], "allowed": counts["allowed"],
        "skipped": counts["skipped"], "errors": counts["error"], "ignored": counts["ignored"],
    }
    report["accepted"] = [{"path": f["path"], "rules": f["accepted"]} for f in report["files"] if f.get("accepted")]
    if not counts["scanned"] and not counts["allowed"]:
        report["error"] = (f"nothing was scanned in {root}: no web script found"
                           + (f", {counts['error']} file(s) could not be read" if counts["error"] else ""))
    report["posture"] = compute_posture(report)
    return report
