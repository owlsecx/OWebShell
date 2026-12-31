from __future__ import annotations

import math
from pathlib import Path
from typing import Any, Dict, List, Optional

from .allowlist import Allowlist, build_allowlist_from_scan
from .baseline import annotate_with_baseline, default_baseline_path, diff_baseline, load_baseline, save_baseline, snapshot
from .colours import C, color
from .config_store import CONFIG, _ALLOW_FILE, _APP_DIR, _CONFIG_FILE, _DEFAULT_CONFIG, save_config
from .decode import decode_candidates
from .demo import run_demo
from .evidence import LineIndex, make_evidence
from .exporters import _safe_name
from .fileio import read_file_safe, sha256_bytes, sha256_file, shannon, shannon_str, to_text
from .heuristics import find_islands
from .identity import __author__, __version__, __website__
from .matching import match_rules
from .output import offer_export
from .packs import LANG_NAMES, PACKS, detect_lang
from .posture import compute_posture
from .render import filter_findings, flagged_files, render_file_detail, render_file_table, render_posture, render_report, render_stats, score_bar
from .rules import all_rule_meta, select_packs
from .scanner import scan_bytes, scan_file
from .scoring import VERDICTS, malice_score, verdict_color, verdict_for
from .severity import SEVERITIES, _SEV_COLOR, _SEV_WEIGHT, normalize_sev, sev_label
from .spinner import Spinner, run_scan_interactive
from .ui import ask, confirm, err, hint, info, menu_choice, ok, pause, print_header, section, table, warn

_LAST: Dict[str, Any] = {"report": None, "allow": None}

def _ask_path(prompt: str = "Web root / directory or file to scan", must_file: bool = False
              ) -> Optional[str]:
    raw = ask(prompt).strip().strip("'\"")
    if not raw:
        err("No path given."); return None
    p = Path(raw).expanduser()
    if not p.exists():
        err(f"Path not found: {p}"); return None
    if must_file and not p.is_file():
        err("Please give a file, not a directory."); return None
    return str(p)

def _current_allow() -> Allowlist:
    al = _LAST.get("allow")
    if al is None:
        al = Allowlist()
        if _ALLOW_FILE.exists():
            try:
                al = Allowlist.load(str(_ALLOW_FILE))
            except ValueError as e:
                warn(str(e))
        _LAST["allow"] = al
    return al

def _remember(rep: Dict[str, Any]) -> None:
    _LAST["report"] = rep

def _packs_or_default() -> set:
    try:
        return select_packs(CONFIG.get("packs", "all"))
    except ValueError as e:
        warn(f"{e} — using all packs")
        return set(PACKS)

def module_full_scan() -> None:
    print_header("Full Scan — Web Root")
    target = _ask_path()
    if not target:
        return
    rep = run_scan_interactive(target, _packs_or_default(), _current_allow())
    filter_findings(rep, normalize_sev(CONFIG.get("min_severity", "low")))
    _remember(rep)
    render_report(rep)
    offer_export(rep)

def module_quick() -> None:
    print_header("Quick Posture Grade")
    target = _ask_path()
    if not target:
        return
    rep = run_scan_interactive(target, _packs_or_default(), _current_allow())
    filter_findings(rep, normalize_sev(CONFIG.get("min_severity", "low")))
    _remember(rep)
    render_stats(rep)
    render_posture(rep)
    render_file_table(rep, limit=15)
    offer_export(rep)

def module_file() -> None:
    print_header("Deep Single-File Analysis")
    target = _ask_path("File to analyse", must_file=True)
    if not target:
        return
    p = Path(target)
    lang = detect_lang(p)
    if lang is None:
        warn("Unknown extension — analysing as a carrier/static file.")
        lang = "carrier"
    with Spinner("analysing"):
        rec = scan_file(p, p.name, _packs_or_default(), _current_allow(), None, lang)
    if rec["status"] != "scanned":
        info(f"Status: {rec['status']} — {rec['note']}")
    render_file_detail(rec)
    if not rec["findings"] and rec["status"] == "scanned":
        ok("No indicators found in this file.")
    rep = {"target": target, "files": [rec], "packs": sorted(_packs_or_default()),
           "stats": {"walked": 1, "scanned": 1}, "elapsed": 0}
    rep["posture"] = compute_posture(rep)
    _remember(rep)
    offer_export(rep, label=_safe_name(target))

def module_snippet() -> None:
    print_header("Analyse Pasted Code (offline)")
    langs = {"1": "php", "2": "asp", "3": "aspx", "4": "jsp", "5": "perl", "6": "py", "7": "config"}
    for k, v in langs.items():
        print(f"  {color('['+k+']', C.GREEN)}  {LANG_NAMES[v]}")
    lang = langs.get(ask("Language", "1"), "php")
    info("Paste code, then a line containing only END (or Ctrl-D):")
    lines: List[str] = []
    try:
        while True:
            ln = input()
            if ln.strip() == "END":
                break
            lines.append(ln)
    except EOFError:
        pass
    code = "\n".join(lines)
    if not code.strip():
        err("Nothing pasted."); return
    findings, metrics = scan_bytes(code.encode("utf-8", "replace"), lang, _packs_or_default())
    rec = {"path": "<pasted>", "lang": lang, "size": len(code), "sha256": sha256_bytes(code.encode()),
           "findings": findings, "metrics": metrics, "score": malice_score(findings), "note": ""}
    rec["verdict"] = verdict_for(rec["score"])
    render_file_detail(rec)

def module_decode() -> None:
    print_header("Decode-Layer Viewer (static, never executed)")
    target = _ask_path("File to unwrap", must_file=True)
    if not target:
        return
    data, note = read_file_safe(Path(target), int(float(CONFIG["max_file_mb"]) * 1048576))
    if data is None:
        err(note); return
    text = to_text(data)
    idx = LineIndex(text)
    frontier = [(text, 0, "source")]
    shown = 0
    depth = int(CONFIG.get("max_decode_depth", 3))
    while frontier and shown < 20:
        cur, lvl, how = frontier.pop(0)
        if lvl >= depth:
            continue
        for off, method, dec in decode_candidates(cur):
            shown += 1
            section(f"Layer {lvl + 1} · {method}" + (f" · blob at line {idx.line_of(off)}" if lvl == 0 else ""))
            preview = dec[:600]
            for ln in preview.splitlines()[:14]:
                print(color("  │ " + "".join(c if c.isprintable() else "·" for c in ln)[:110], C.MAGENTA))
            if len(dec) > 600:
                print(color(f"  │ … {len(dec) - 600:,} more chars", C.DIM))
            sub = match_rules(dec, "php" if detect_lang(Path(target)) in (None, "carrier") else
                              detect_lang(Path(target)) or "php", set(PACKS), lvl + 1)
            for f in sub[:6]:
                print(f"  │ {sev_label(f['severity'])} {f['rule']}  {f['title']}")
            frontier.append((dec, lvl + 1, method))
    if shown == 0:
        ok("No statically decodable payloads found.")
    else:
        warn(f"{shown} hidden layer(s) decoded. Content shown for analysis only.")

def module_entropy() -> None:
    print_header("Entropy & Islands-of-Obfuscation Map")
    target = _ask_path("File to map", must_file=True)
    if not target:
        return
    data, note = read_file_safe(Path(target), int(float(CONFIG["max_file_mb"]) * 1048576))
    if data is None:
        err(note); return
    text = to_text(data)
    ent = shannon(data)
    isl = find_islands(text)
    section("Whole file")
    print(f"  │ Size     : {len(data):,} bytes, {isl['lines']:,} lines")
    print(f"  │ Entropy  : {ent:.3f} bits/byte  {score_bar(ent / 8 * 100, 24, invert=True)}")
    print(f"  │ Islands  : {len(isl['islands'])}   obfuscated share {isl['obf_ratio']*100:.1f}%")
    section("Line-band heatmap (entropy per band)")
    lines = text.split("\n")
    bands = 30
    per = max(1, math.ceil(len(lines) / bands))
    blocks = " ▁▂▃▄▅▆▇█"
    heat = ""
    for i in range(0, len(lines), per):
        chunk = "\n".join(lines[i:i + per])
        e = shannon_str(chunk)
        lvl = min(8, int(max(0.0, e - 3.0) / 3.0 * 8))
        clr = C.GREEN if e < 4.8 else (C.YELLOW if e < 5.4 else C.RED)
        heat += color(blocks[lvl], clr)
    print("  │ " + heat)
    print(color(f"  │ each block ≈ {per} line(s); red = likely packed data", C.DIM))
    if isl["islands"]:
        section("Islands")
        rows = []
        for s, e, chars in sorted(isl["islands"], key=lambda t: -t[2])[:15]:
            seg = "\n".join(lines[s - 1:e])
            rows.append([f"{s}-{e}", f"{chars:,}", f"{shannon_str(seg):.2f}",
                         make_evidence(seg, 0, 40, 50)])
        table(["Lines", "Chars", "Entropy", "Preview"], rows, max_col=52)

def module_baseline() -> None:
    print_header("Baseline Snapshot / Change Diff")
    opts = {"1": "Create baseline for a directory", "2": "Diff a directory against a baseline",
            "B": "Back"}
    ch = menu_choice(opts)
    if ch in (None, "B"):
        return
    target = _ask_path()
    if not target:
        return
    rep = run_scan_interactive(target, _packs_or_default(), _current_allow())
    _remember(rep)
    if ch == "1":
        dp = default_baseline_path(target)
        path = ask("Baseline file", str(dp))
        p = save_baseline(rep, path)
        if p:
            ok(f"Baseline saved → {p}  ({len(snapshot(rep)['files'])} hashed files)")
            if flagged_files(rep):
                warn("The baseline contains flagged files — review them before trusting it.")
        return
    path = ask("Baseline file", str(default_baseline_path(target)))
    base = load_baseline(path)
    if not base:
        return
    d = diff_baseline(base, rep)
    annotate_with_baseline(rep, d)
    render_diff(d)
    offer_export(rep)

def render_diff(d: Dict[str, Any]) -> None:
    section(f"Changes since baseline ({d.get('baseline')})")
    print(f"  │ new {len(d['added'])}   modified {len(d['modified'])}   removed {len(d['removed'])}")
    rows = []
    for x in d["added"]:
        rows.append([color("NEW", C.MAGENTA), x["path"], color(str(x["score"]), verdict_color(x["verdict"])),
                     x["verdict"]])
    for x in d["modified"]:
        rows.append([color("MOD", C.YELLOW), x["path"],
                     color(f"{x['old_score']}→{x['score']}", verdict_color(x["verdict"])), x["verdict"]])
    for p in d["removed"][:20]:
        rows.append([color("DEL", C.DIM), p, "-", "-"])
    if rows:
        print()
        table(["Change", "File", "Score", "Verdict"], rows, max_col=60)
    if d["regression"]:
        err(f"{len(d['risky'])} new/modified file(s) score ≥25 — investigate immediately.")
    else:
        ok("No risky changes relative to the baseline.")

def module_allowlist() -> None:
    while True:
        print_header("Allowlist Manager (known-good hashes)")
        al = _current_allow()
        info(f"Active allowlist: {al.source or _ALLOW_FILE}  — {len(al.hashes)} hashes, "
             f"{len(al.globs)} globs, {len(al.rules)} suppressed rules")
        opts = {"1": "Build from last scan (clean files only)",
                "2": "Add a file's SHA-256 (mark known-good)",
                "3": "Add a path glob (e.g. vendor/*)",
                "4": "Suppress a rule ID globally",
                "5": "Load allowlist from file",
                "6": "Show allowlist JSON",
                "B": "Back"}
        ch = menu_choice(opts)
        if ch in (None, "B"):
            return
        if ch == "1":
            rep = _LAST.get("report")
            if not rep:
                err("Run a scan first."); continue
            data = build_allowlist_from_scan(rep)
            al.hashes.update(data["hashes"])
            ok(f"Added {len(data['hashes'])} clean file hashes.")
        elif ch == "2":
            t = _ask_path("Known-good file", must_file=True)
            if not t:
                continue
            h = sha256_file(Path(t))
            if h:
                al.hashes[h] = ask("Note", Path(t).name)
                ok(f"{h} allowlisted.")
        elif ch == "3":
            g = ask("Glob (relative to scan root)")
            if g:
                al.globs.append(g); ok(f"Glob added: {g}")
        elif ch == "4":
            r = ask("Rule ID (see Rule Browser)").upper()
            if r in {m["id"] for m in all_rule_meta()}:
                al.rules.add(r); ok(f"Rule {r} suppressed.")
            else:
                err("Unknown rule ID.")
        elif ch == "5":
            t = _ask_path("Allowlist file (JSON or sha256 list)", must_file=True)
            if t:
                try:
                    _LAST["allow"] = Allowlist.load(t); ok("Loaded.")
                except ValueError as e:
                    err(str(e))
            continue
        elif ch == "6":
            print(color(al.to_json()[:4000], C.DIM)); pause(); continue
        if confirm(f"Save allowlist to {_ALLOW_FILE}?", True):
            try:
                _APP_DIR.mkdir(parents=True, exist_ok=True)
                _ALLOW_FILE.write_text(al.to_json(), encoding="utf-8")
                al.source = str(_ALLOW_FILE)
                ok(f"Saved → {_ALLOW_FILE}")
            except OSError as e:
                err(f"Cannot save: {e}")

def render_rules(pack: Optional[str] = None) -> None:
    meta = all_rule_meta()
    for pk, desc in PACKS.items():
        if pack and pk != pack:
            continue
        rs = [m for m in meta if m["pack"] == pk]
        section(f"{pk} — {desc} ({len(rs)})")
        rows = [[color(m["id"], C.CYAN), sev_label(m["severity"]), m["langs"],
                 m["title"] + (" †" if m["taint"] else ""), ",".join(m["mitre"])] for m in rs]
        table(["ID", "Severity", "Langs", "Title", "ATT&CK"], rows, max_col=52)
    print()
    hint("† = severity depends on request-input taint within ±260 chars of the sink.")
    info(f"{len(meta)} rules total across {len(PACKS)} packs.")

def module_rules() -> None:
    print_header("Rule Browser")
    opts = {str(i): f"{k} — {v}" for i, (k, v) in enumerate(PACKS.items(), 1)}
    opts["A"] = "All packs"
    ch = menu_choice(opts)
    if ch is None:
        return
    render_rules(None if ch == "A" else list(PACKS)[int(ch) - 1])

def module_last() -> None:
    print_header("Last Report")
    rep = _LAST.get("report")
    if not rep:
        err("No scan in this session yet."); return
    render_posture(rep)
    files = flagged_files(rep)
    if not files:
        ok("Last scan had no flagged files."); offer_export(rep); return
    for i, f in enumerate(files[:30], 1):
        print(f"  {color(f'[{i}]', C.GREEN)} {color(str(f['score']).rjust(3), verdict_color(f['verdict']))} "
              f"{f['path']}")
    sel = ask("Show details for # (Enter to skip)")
    if sel.isdigit() and 1 <= int(sel) <= min(30, len(files)):
        render_file_detail(files[int(sel) - 1])
    offer_export(rep)

def module_demo() -> None:
    run_demo(True)

def module_settings() -> None:
    while True:
        print_header("Settings")
        keys = list(_DEFAULT_CONFIG)
        for i, k in enumerate(keys, 1):
            print(f"  {color(f'[{i}]', C.GREEN)}  {k:<18} {color(str(CONFIG[k])[:56], C.CYAN)}")
        print(f"  {color('[R]', C.YELLOW)}  Reset defaults")
        print(f"  {color('[B]', C.RED)}  Back")
        ch = ask("Choose").upper()
        if ch in ("B", ""):
            return
        if ch == "R":
            CONFIG.clear(); CONFIG.update(_DEFAULT_CONFIG)
            save_config(CONFIG); ok("Defaults restored."); continue
        if not ch.isdigit() or not 1 <= int(ch) <= len(keys):
            err("Invalid choice."); continue
        k = keys[int(ch) - 1]
        cur = CONFIG[k]
        if isinstance(cur, bool):
            CONFIG[k] = not cur
            if k == "follow_symlinks" and CONFIG[k]:
                warn("Following symlinks can leave the web root — loops are detected.")
        else:
            v = ask(f"New value for {k}", str(cur))
            try:
                if isinstance(cur, float):
                    nv: Any = float(v)
                    if not 0.01 <= nv <= 512:
                        raise ValueError("value must be 0.01–512")
                elif isinstance(cur, int):
                    nv = int(v)
                    if not 0 <= nv <= 3650:
                        raise ValueError("value must be 0–3650")
                elif k == "min_severity":
                    nv = normalize_sev(v, "")
                    if not nv:
                        raise ValueError("one of " + ", ".join(SEVERITIES))
                elif k == "packs":
                    select_packs(v); nv = v
                else:
                    nv = v
                CONFIG[k] = nv
            except ValueError as e:
                err(f"Invalid value: {e}"); continue
            if k == "save_dir":
                try:
                    Path(CONFIG[k]).expanduser().mkdir(parents=True, exist_ok=True)
                    ok(f"Save dir → {Path(CONFIG[k]).expanduser().resolve()}")
                except OSError as e:
                    err(f"Cannot create directory: {e}")
        if save_config(CONFIG):
            ok(f"{k} = {CONFIG[k]}")

def module_about() -> None:
    print_header("About OWebShell")
    print()
    info(f"Version : {__version__}")
    info(f"Author  : {__author__}")
    info(f"Website : {__website__}")
    info(f"Config  : {_CONFIG_FILE}")
    print()
    section("Scoring model")
    print("  │ Per-file malice score = probabilistic union of rule weights")
    print("  │   " + "  ".join(color(f"{s}:{w}", _SEV_COLOR[s]) for s, w in _SEV_WEIGHT.items()))
    print("  │ Verdicts: " + "  ".join(color(f"{n}≥{t}", verdict_color(n)) for t, n, _ in VERDICTS))
    print("  │ Posture : 100 − (60·malicious + 30·likely + 10·suspicious + 2·review)")
    print()
    hint("Strictly read-only and offline: files are read as bytes, never executed or served.")
    hint("Decode layers are pure data transforms (base64/hex/rot13/zlib) — no eval.")
    hint("Use the allowlist/baseline to silence known-good vendor code.")
