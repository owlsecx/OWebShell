from __future__ import annotations

import os
import re
import stat
import time
from pathlib import Path
from typing import Any, Dict, List, Optional, Tuple

from .config_store import CONFIG
from .decode import _printable_ratio
from .evidence import LineIndex, make_evidence
from .fileio import _SHELL_NAMES, _UPLOAD_DIR_RE, shannon, shannon_str
from .packs import CARRIER_EXT, LANG_EXT, SCRIPT_LANGS
from .rules import FIX_OBF, FIX_REMOVE, FIX_UPLOAD, HEURISTIC_RULES
from .severity import _SEV_RANK, make_finding

def heuristic_meta(rid: str) -> Tuple[str, str, List[str]]:
    for r, sev, title, pack, mitre in HEURISTIC_RULES:
        if r == rid:
            return sev, title, mitre
    return "info", rid, []

def hfind(rid: str, detail: str = "", line: int = 0, evidence: str = "",
          sev: Optional[str] = None, fix: str = "") -> Dict[str, Any]:
    dsev, title, mitre = heuristic_meta(rid)
    return make_finding(rid, sev or dsev, title, "heuristics", mitre, line=line,
                        evidence=evidence, detail=detail, fix=fix or FIX_OBF)

_ALPHABET = re.compile("ABCDEFGHIJKLMNOPQRSTUVWXYZ|abcdefghijklmnopqrstuvwxyz")

def _line_is_obfuscated(ln: str, lang: str = "") -> bool:
    s = _ALPHABET.sub("", ln.strip())            # a character list is not packed text
    if lang in ("perl", "py") and s.startswith("#"):
        return False
    if len(s) < 120:
        return False
    ws = sum(1 for ch in s if ch.isspace()) / len(s)
    ent = shannon_str(s)
    alnum = sum(1 for ch in s if ch.isalnum()) / len(s)
    return (ent > 5.0 and ws < 0.03) or (alnum > 0.92 and ws < 0.01 and len(s) > 300)

def find_islands(text: str, lang: str = "") -> Dict[str, Any]:
    """Locate contiguous runs of obfuscated lines amid otherwise readable code.

    Returns {islands: [(start_line, end_line, chars)], obf_ratio, longest}.
    A file that is *entirely* packed is reported via entropy instead; the
    island detector is designed for the classic injection pattern where a
    single packed line is spliced into a legitimate CMS file.
    """
    lines = text.split("\n")
    flags = [_line_is_obfuscated(l, lang) for l in lines]
    islands: List[Tuple[int, int, int]] = []
    i = 0
    while i < len(lines):
        if flags[i]:
            j = i
            chars = 0
            while j < len(lines) and flags[j]:
                chars += len(lines[j]); j += 1
            islands.append((i + 1, j, chars))
            i = j
        else:
            i += 1
    total_chars = max(1, len(text))
    obf_chars = sum(c for _, _, c in islands)
    return {
        "islands": islands, "obf_ratio": obf_chars / total_chars,
        "longest": max((c for _, _, c in islands), default=0),
        "lines": len(lines),
    }

def path_heuristics(path: Path, rel: str, lang: Optional[str], st: Optional[os.stat_result],
                    neighbours_mtime: Optional[float],
                    neighbours_ctime: Optional[float] = None) -> List[Dict[str, Any]]:
    out: List[Dict[str, Any]] = []
    name = path.name
    lname = name.lower()
    parts = lname.split(".")
    # double extension: shell.php.jpg  /  image.jpg.php
    if len(parts) >= 3:
        exts = ["." + p for p in parts[1:]]
        script_in = [e for e in exts if e in LANG_EXT]
        carrier_in = [e for e in exts if e in CARRIER_EXT]
        if script_in and carrier_in:
            out.append(hfind("HEU-DOUBLEEXT", f"extensions: {''.join(exts)}", evidence=name,
                             fix="Rename/remove; configure the server to only map the final extension."))
    module = path.suffix.lower() == ".pm"        # Perl modules are not served by a web server
    if lang in SCRIPT_LANGS:
        if not module and _UPLOAD_DIR_RE.search("/" + rel.replace(os.sep, "/").rsplit("/", 1)[0] + "/"):
            out.append(hfind("HEU-UPLOADDIR", f"script located under {rel.rsplit('/', 1)[0] or '.'}",
                             evidence=rel, fix=FIX_UPLOAD))
        if any(seg.startswith(".") and seg not in (".", "..", ".well-known")
               for seg in rel.replace(os.sep, "/").split("/")):
            out.append(hfind("HEU-HIDDEN", "hidden path component", evidence=rel,
                             fix="Hidden scripts are rarely legitimate; verify against source control."))
        if not module and _SHELL_NAMES.match(lname):
            out.append(hfind("HEU-NAME", "name matches web-shell naming list", evidence=name,
                             fix=FIX_REMOVE))
    if st is not None and lang in SCRIPT_LANGS:
        if st.st_mode & stat.S_IWOTH:
            out.append(hfind("HEU-PERMS", f"mode {stat.filemode(st.st_mode)}", evidence=rel,
                             fix="chmod o-w; web content should be read-only to the web server user."))
        days = max(1, int(CONFIG.get("recent_days", 7)))
        age = time.time() - st.st_mtime
        if age < days * 86400 and neighbours_mtime and (neighbours_mtime - st.st_mtime) < -30 * 86400:
            out.append(hfind("HEU-RECENT",
                             f"modified {age / 86400:.1f}d ago; directory median is "
                             f"{(time.time() - neighbours_mtime) / 86400:.0f}d old",
                             evidence=rel, fix="Compare with the vendor release or VCS history."))
        # packages and archives keep old dates: only a file placed later than its neighbours counts
        if (st.st_ctime - st.st_mtime > 180 * 86400 and neighbours_ctime
                and st.st_ctime - neighbours_ctime > 86400):
            out.append(hfind("HEU-TIMESTOMP",
                             f"ctime is {(st.st_ctime - st.st_mtime) / 86400:.0f} days after mtime and "
                             f"{(st.st_ctime - neighbours_ctime) / 86400:.0f} days after the rest of the directory",
                             evidence=rel,
                             fix="mtime may have been back-dated (touch -r); trust ctime and logs."))
    return out

_EMBED_RE = re.compile(r"<\?php|<\?=|<%@\s*Page|<%@\s*page|<%\s*(eval|execute|Response)|"
                       r"<script[^>]+runat\s*=\s*['\"]?server|<jsp:", re.I)
_IMG_MAGIC = [(b"\xff\xd8\xff", "JPEG"), (b"\x89PNG", "PNG"), (b"GIF8", "GIF"),
              (b"BM", "BMP"), (b"\x00\x00\x01\x00", "ICO"), (b"RIFF", "WEBP")]

def carrier_heuristics(data: bytes, text: str, path: Path) -> List[Dict[str, Any]]:
    out: List[Dict[str, Any]] = []
    m = _EMBED_RE.search(text)
    if not m:
        return out
    ext = path.suffix.lower()
    kind = next((k for mg, k in _IMG_MAGIC if data.startswith(mg)), None)
    if kind or ext in (".jpg", ".jpeg", ".png", ".gif", ".bmp", ".ico", ".webp"):
        idx = LineIndex(text)
        out.append(hfind("HEU-POLYGLOT", f"{kind or ext} file carries server-side code tag",
                         line=idx.line_of(m.start()),
                         evidence=make_evidence(text, m.start(), m.end()), fix=FIX_UPLOAD))
    elif ext in (".txt", ".log", ".bak", ".old", ".swp", ".tmp", ".dat", ".css", ".js"):
        idx = LineIndex(text)
        out.append(hfind("HEU-POLYGLOT", f"server-side code inside {ext} file (include target?)",
                         line=idx.line_of(m.start()), sev="high",
                         evidence=make_evidence(text, m.start(), m.end()), fix=FIX_UPLOAD))
    return out

def content_heuristics(data: bytes, text: str, lang: str, findings: List[Dict[str, Any]]
                       ) -> Tuple[List[Dict[str, Any]], Dict[str, Any]]:
    out: List[Dict[str, Any]] = []
    metrics: Dict[str, Any] = {}
    ent = shannon(data)
    metrics["entropy"] = round(ent, 3)
    thr = float(CONFIG.get("entropy_threshold", 5.6))
    if lang in SCRIPT_LANGS and len(data) > 512 and ent >= thr:
        out.append(hfind("HEU-ENTROPY", f"entropy {ent:.2f} bits/byte (threshold {thr})",
                         sev="high" if ent >= thr + 0.4 else "medium"))
    isl = find_islands(text, lang)
    metrics["islands"] = len(isl["islands"])
    metrics["obf_ratio"] = round(isl["obf_ratio"], 3)
    if lang in SCRIPT_LANGS and isl["islands"]:
        lines = text.split("\n")
        if isl["obf_ratio"] < 0.6 and isl["lines"] > 5:
            s, e, chars = max(isl["islands"], key=lambda t: t[2])
            out.append(hfind("HEU-ISLAND",
                             f"{len(isl['islands'])} island(s), largest lines {s}-{e} "
                             f"({chars:,} chars, {isl['obf_ratio']*100:.0f}% of file)",
                             line=s, evidence=make_evidence(lines[s - 1], 0, 60)))
        longest_line = max((len(l) for l in lines), default=0)
        if longest_line > 4000:
            out.append(hfind("HEU-LONGLINE", f"longest line {longest_line:,} chars"))
    metrics["lines"] = isl["lines"]
    if lang in SCRIPT_LANGS:
        np_ratio = 1 - _printable_ratio(data[:65536])
        metrics["nonprint"] = round(np_ratio, 3)
        if 0.05 < np_ratio < 0.30:
            out.append(hfind("HEU-NONPRINT", f"{np_ratio*100:.1f}% non-printable bytes"))
        stripped = re.sub(r"\s+", "", text)
        sink_hits = [f for f in findings if f["pack"] in ("sinks", "signatures") and
                     _SEV_RANK[f["severity"]] >= 3]
        if 0 < len(stripped) < 400 and sink_hits:
            out.append(hfind("HEU-TINY", f"{len(stripped)} non-space chars, "
                                         f"{len(sink_hits)} execution sink(s)", sev="high",
                             fix=FIX_REMOVE))
        caps = {f["pack"] for f in findings if _SEV_RANK[f["severity"]] >= 2}
        cap_ids = {f["rule"].split("-")[1] if "-" in f["rule"] else f["rule"] for f in findings}
        if len(caps & {"sinks", "obfuscation", "uploaders", "backdoor"}) >= 3 or \
           len(cap_ids & {"PHP", "FILEMGR", "DBDUMP", "REVSHELL", "MOVE", "SYSRECON"}) >= 3:
            out.append(hfind("HEU-COMBO", "capabilities: " + ", ".join(sorted(caps)),
                             fix=FIX_REMOVE))
    return out, metrics
