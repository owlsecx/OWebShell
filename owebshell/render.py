from __future__ import annotations

import textwrap
from typing import Any, Dict, List

from .colours import C, color
from .config_store import CONFIG
from .mitre import MITRE
from .packs import LANG_NAMES
from .posture import grade_color
from .scoring import VERDICTS, verdict_color
from .severity import SEVERITIES, _SEV_COLOR, sev_at_least, sev_label
from .ui import err, hint, ok, section, table, terminal_width

def score_bar(score: float, width: int = 20, invert: bool = False) -> str:
    filled = int(width * max(0, min(100, score)) / 100)
    good = score >= 80 if not invert else score < 25
    mid = score >= 60 if not invert else score < 50
    clr = C.GREEN if good else (C.YELLOW if mid else C.RED)
    return color("█" * filled, clr) + color("░" * (width - filled), C.DIM)

def filter_findings(rep: Dict[str, Any], min_sev: str) -> None:
    """Hide findings below min_sev; scores, verdicts and grade stay those of the whole scan."""
    for f in rep.get("files", []):
        f["findings"] = [x for x in f["findings"] if sev_at_least(x["severity"], min_sev)]
    rep["files"].sort(key=lambda r: (-r["score"], r["path"]))
    rep["min_severity"] = min_sev

def flagged_files(rep: Dict[str, Any]) -> List[Dict[str, Any]]:
    return [f for f in rep.get("files", []) if f["findings"]]

def render_posture(rep: Dict[str, Any]) -> None:
    p = rep["posture"]
    section("Site Posture")
    g = p["grade"]
    print(f"  │ Grade   : {color(f' {g} ', grade_color(g) + C.BOLD)}   "
          f"{score_bar(p['score'])} {p['score']}/100")
    v = p["verdicts"]
    print(f"  │ Files   : " + "  ".join(
        color(f"{k}:{v.get(k, 0)}", verdict_color(k)) for _, k, _ in VERDICTS))
    s = p["severities"]
    print(f"  │ Findings: " + "  ".join(
        color(f"{k}:{s.get(k, 0)}", _SEV_COLOR[k]) for k in SEVERITIES))
    for c in p["caps"]:
        print(f"  │ {color('cap', C.RED)}     : {c}")

def render_stats(rep: Dict[str, Any]) -> None:
    st = rep.get("stats", {})
    section("Scan Statistics")
    print(f"  │ Target  : {color(rep['target'], C.CYAN)}")
    print(f"  │ Walked  : {st.get('walked', 0):,}   scanned {st.get('scanned', 0):,}   "
          f"allowlisted {st.get('allowed', 0):,}   skipped {st.get('skipped', 0):,}   "
          f"errors {st.get('errors', 0):,}   ignored {st.get('ignored', 0):,}")
    print(f"  │ Packs   : {', '.join(rep.get('packs', []))}")
    if rep.get("allowlist"):
        print(f"  │ Allow   : {rep['allowlist']}")
    if rep.get("accepted"):
        print(f"  │ Accepted: {sum(len(a['rules']) for a in rep['accepted'])} finding(s) by the allowlist, not counted")
        for a in rep["accepted"][:10]:
            print(color(f"  │   {a['path']}: {', '.join(a['rules'])}", C.DIM))
    print(f"  │ Elapsed : {rep.get('elapsed', 0)}s")

def render_file_table(rep: Dict[str, Any], limit: int = 40) -> None:
    files = flagged_files(rep)
    section(f"Flagged Files ({len(files)})")
    if not files:
        ok("No web shells, backdoors or suspicious code detected.")
        return
    rows = []
    for f in files[:limit]:
        top = f["findings"][0]
        rows.append([
            color(f"{f['score']:>3}", verdict_color(f["verdict"])),
            color(f["verdict"].upper(), verdict_color(f["verdict"])),
            LANG_NAMES.get(f["lang"] or "", "?")[:10],
            f["path"] + (color(f" [{f['change']}]", C.MAGENTA) if f.get("change") else ""),
            str(len(f["findings"])),
            top["rule"],
        ])
    table(["Score", "Verdict", "Lang", "File", "#", "Top rule"], rows, max_col=56)
    if len(files) > limit:
        hint(f"{len(files) - limit} more flagged file(s) — export the report for the full list.")

def render_file_detail(f: Dict[str, Any], show_fix: bool = True) -> None:
    print()
    vc = verdict_color(f["verdict"])
    print(color(f"  ┌─ {f['path']}", C.BOLD + C.WHITE))
    print(f"  │ score {color(str(f['score']), vc)} / 100  ·  {color(f['verdict'].upper(), vc)}  ·  "
          f"{LANG_NAMES.get(f['lang'] or '', '?')}  ·  {f['size']:,} bytes"
          + (f"  ·  entropy {f['metrics'].get('entropy')}" if f['metrics'].get('entropy') else "")
          + (f"  ·  decode layers {f['metrics'].get('layers')}" if f['metrics'].get('layers') else ""))
    if f.get("sha256"):
        print(color(f"  │ sha256 {f['sha256']}", C.DIM))
    if f.get("note"):
        print(color(f"  │ note   {f['note']}", C.DIM))
    shown_fix: set = set()
    for x in f["findings"]:
        loc = f"L{x['line']}" if x["line"] else ("decoded" if x["layer"] else "file")
        print(f"  │ {sev_label(x['severity'])} {color(x['rule'], C.CYAN):<14} "
              f"{color(loc, C.DIM)}  {x['title']}")
        if x["detail"]:
            print(color(f"  │      ↳ {x['detail']}", C.DIM))
        if x["evidence"] and CONFIG.get("show_context", True):
            print(color(f"  │      » {x['evidence']}", C.MAGENTA))
        if x["mitre"]:
            print(color(f"  │      ATT&CK {', '.join(x['mitre'])}", C.BLUE))
    if show_fix:
        fixes = []
        for x in f["findings"]:
            if x["fix"] and x["fix"] not in shown_fix:
                shown_fix.add(x["fix"]); fixes.append(x["fix"])
        if fixes:
            print(color("  │ Remediation:", C.GREEN))
            for fx in fixes[:3]:
                for i, ln in enumerate(textwrap.wrap(fx, max(40, min(terminal_width(), 100) - 12))):
                    print(color(f"  │   {'•' if i == 0 else ' '} {ln}", C.GREEN))
    print(color("  └" + "─" * 40, C.DIM))

def render_mitre(rep: Dict[str, Any]) -> None:
    m = rep["posture"].get("mitre", [])
    if not m:
        return
    section("MITRE ATT&CK Coverage")
    for tid, n in m:
        print(f"  │ {color(tid, C.CYAN):<20} {MITRE.get(tid, ''):<46} {color(str(n), C.YELLOW)}")

def render_report(rep: Dict[str, Any], detail: bool = True, limit: int = 15) -> None:
    if rep.get("error"):
        err(rep["error"]); return
    render_stats(rep)
    render_posture(rep)
    render_file_table(rep)
    if detail:
        for f in flagged_files(rep)[:limit]:
            render_file_detail(f)
    render_mitre(rep)
    if rep.get("errors"):
        section(f"Read errors ({len(rep['errors'])})")
        for e in rep["errors"][:10]:
            print(color(f"  │ {e}", C.DIM))
