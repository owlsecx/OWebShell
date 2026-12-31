from __future__ import annotations

from .html_report import report_to_html
import csv
import hashlib
import io
import json
import os
import re
import textwrap
from pathlib import Path
from typing import Any, Dict, List, Tuple

from .identity import __version__, __website__
from .mitre import MITRE
from .packs import LANG_NAMES
from .render import flagged_files
from .rules import all_rule_meta
from .scoring import VERDICTS
from .severity import _SARIF_LEVEL
from .ui import stamp

def report_to_txt(rep: Dict[str, Any]) -> str:
    out = io.StringIO()
    w = out.write
    p = rep.get("posture", {})
    w("=" * 72 + "\n")
    w(f" OWebShell {__version__} — Web Shell & Backdoor Scan Report\n")
    w(f" {__website__}  ·  generated {stamp()}\n")
    w("=" * 72 + "\n")
    w(f"Target      : {rep.get('target')}\n")
    if rep.get("error"):
        w(f"ERROR       : {rep['error']}\n")
        return out.getvalue()
    st = rep.get("stats", {})
    w(f"Files       : walked {st.get('walked', 0)}, scanned {st.get('scanned', 0)}, "
      f"allowlisted {st.get('allowed', 0)}, skipped {st.get('skipped', 0)}, errors {st.get('errors', 0)}\n")
    w(f"Packs       : {', '.join(rep.get('packs', []))}\n")
    w(f"Posture     : {p.get('grade')}  ({p.get('score')}/100)\n")
    w(f"Verdicts    : {json.dumps(p.get('verdicts', {}))}\n")
    w(f"Severities  : {json.dumps(p.get('severities', {}))}\n")
    for c in p.get("caps", []):
        w(f"Cap         : {c}\n")
    w("\n")
    for a in rep.get("accepted", []):
        w(f"Accepted    : {a['path']}: {', '.join(a['rules'])} (allowlist, not counted)\n")
    for f in flagged_files(rep):
        w("-" * 72 + "\n")
        w(f"[{f['score']:>3}] {f['verdict'].upper():<10} {f['path']}"
          + (f"  ({f['change']})" if f.get("change") else "") + "\n")
        w(f"      lang={f['lang']} size={f['size']} sha256={f.get('sha256')}\n")
        for x in f["findings"]:
            loc = f"L{x['line']}" if x["line"] else ("decoded" if x["layer"] else "file")
            w(f"   - {x['severity'].upper():<8} {x['rule']:<18} {loc:<8} {x['title']}\n")
            if x["detail"]:
                w(f"       detail  : {x['detail']}\n")
            if x["evidence"]:
                w(f"       evidence: {x['evidence']}\n")
            if x["mitre"]:
                w(f"       att&ck  : {', '.join(x['mitre'])}\n")
        fixes = list(dict.fromkeys(x["fix"] for x in f["findings"] if x["fix"]))
        for fx in fixes[:3]:
            w("       fix     : " + "\n                 ".join(textwrap.wrap(fx, 60)) + "\n")
    if not flagged_files(rep):
        w("No web shells, backdoors or suspicious code detected.\n")
    if p.get("mitre"):
        w("\nMITRE ATT&CK\n")
        for tid, n in p["mitre"]:
            w(f"  {tid:<11} {MITRE.get(tid, ''):<46} {n}\n")
    return out.getvalue()

def _md_escape(s: str) -> str:
    return str(s).replace("|", "\\|").replace("`", "'").replace("\n", " ")

def report_to_md(rep: Dict[str, Any]) -> str:
    p = rep.get("posture", {})
    L: List[str] = []
    L.append(f"# OWebShell Scan Report\n")
    L.append(f"*OWebShell {__version__} · {__website__} · generated {stamp()}*\n")
    L.append(f"- **Target:** `{rep.get('target')}`")
    if rep.get("error"):
        L.append(f"- **Error:** {rep['error']}")
        return "\n".join(L) + "\n"
    st = rep.get("stats", {})
    L.append(f"- **Posture grade:** **{p.get('grade')}** ({p.get('score')}/100)")
    L.append(f"- **Files:** walked {st.get('walked')}, scanned {st.get('scanned')}, "
             f"allowlisted {st.get('allowed')}, skipped {st.get('skipped')}")
    L.append(f"- **Packs:** {', '.join(rep.get('packs', []))}")
    for c in p.get("caps", []):
        L.append(f"- ⚠️ {c}")
    for a in rep.get("accepted", []):
        L.append(f"- Accepted, not counted: `{_md_escape(a['path'])}` {', '.join(a['rules'])}")
    L.append("\n## Verdict summary\n")
    L.append("| Verdict | Files |\n|---|---|")
    for _, k, _ in VERDICTS:
        L.append(f"| {k} | {p.get('verdicts', {}).get(k, 0)} |")
    files = flagged_files(rep)
    L.append(f"\n## Flagged files ({len(files)})\n")
    if files:
        L.append("| Score | Verdict | File | Findings | Top rule |\n|---:|---|---|---:|---|")
        for f in files:
            L.append(f"| {f['score']} | {f['verdict']} | `{_md_escape(f['path'])}` | "
                     f"{len(f['findings'])} | {f['findings'][0]['rule']} |")
        L.append("\n## Details\n")
        for f in files:
            L.append(f"### `{_md_escape(f['path'])}` — {f['score']}/100 ({f['verdict']})\n")
            L.append(f"- Language: {LANG_NAMES.get(f['lang'] or '', '?')}, size {f['size']:,} B")
            if f.get("sha256"):
                L.append(f"- SHA-256: `{f['sha256']}`")
            L.append("")
            L.append("| Sev | Rule | Loc | Title | ATT&CK |\n|---|---|---|---|---|")
            for x in f["findings"]:
                loc = f"L{x['line']}" if x["line"] else ("decoded" if x["layer"] else "file")
                L.append(f"| {x['severity']} | {x['rule']} | {loc} | {_md_escape(x['title'])} | "
                         f"{', '.join(x['mitre'])} |")
            ev = [x for x in f["findings"] if x["evidence"]][:5]
            if ev:
                L.append("\n<details><summary>Evidence</summary>\n\n```")
                for x in ev:
                    L.append(f"[{x['rule']}] {x['evidence']}")
                L.append("```\n</details>\n")
            fixes = list(dict.fromkeys(x["fix"] for x in f["findings"] if x["fix"]))
            if fixes:
                L.append("**Remediation**\n")
                for fx in fixes[:3]:
                    L.append(f"- {fx}")
                L.append("")
    else:
        L.append("No web shells, backdoors or suspicious code detected. ✅")
    if p.get("mitre"):
        L.append("\n## MITRE ATT&CK\n\n| Technique | Name | Hits |\n|---|---|---:|")
        for tid, n in p["mitre"]:
            L.append(f"| {tid} | {MITRE.get(tid, '')} | {n} |")
    return "\n".join(L) + "\n"

def report_to_json(rep: Dict[str, Any]) -> str:
    data = dict(rep)
    data["generated"] = stamp()
    return json.dumps(data, indent=2, default=str)

def report_to_csv(rep: Dict[str, Any]) -> str:
    buf = io.StringIO()
    wr = csv.writer(buf)
    wr.writerow(["file", "score", "verdict", "lang", "sha256", "severity", "rule", "pack",
                 "line", "layer", "title", "mitre", "evidence", "detail"])
    for f in rep.get("files", []):
        if not f["findings"]:
            continue
        for x in f["findings"]:
            wr.writerow([f["path"], f["score"], f["verdict"], f["lang"], f.get("sha256") or "",
                         x["severity"], x["rule"], x["pack"], x["line"], x["layer"], x["title"],
                         ";".join(x["mitre"]), x["evidence"], x["detail"]])
    return buf.getvalue()

def report_to_sarif(rep: Dict[str, Any]) -> str:
    meta = {r["id"]: r for r in all_rule_meta()}
    used = sorted({x["rule"] for f in rep.get("files", []) for x in f["findings"]})
    rules = []
    for rid in used:
        m = meta.get(rid, {"title": rid, "severity": "info", "mitre": [], "pack": "?"})
        rules.append({
            "id": rid, "name": re.sub(r"[^A-Za-z0-9]", "", m["title"].title())[:60] or rid,
            "shortDescription": {"text": m["title"]},
            "defaultConfiguration": {"level": _SARIF_LEVEL.get(m["severity"], "note")},
            "properties": {"pack": m["pack"], "tags": ["security", "webshell"] + list(m["mitre"]),
                           "security-severity": {"critical": "9.5", "high": "8.0", "medium": "5.5",
                                                 "low": "3.0", "info": "1.0"}[m["severity"]]},
            "helpUri": "https://attack.mitre.org/techniques/T1505/003/",
        })
    results = []
    for f in rep.get("files", []):
        for x in f["findings"]:
            loc: Dict[str, Any] = {"physicalLocation": {
                "artifactLocation": {"uri": f["path"].replace(os.sep, "/"), "uriBaseId": "SRCROOT"}}}
            if x["line"]:
                loc["physicalLocation"]["region"] = {"startLine": x["line"]}
            results.append({
                "ruleId": x["rule"], "level": _SARIF_LEVEL.get(x["severity"], "note"),
                "message": {"text": f"{x['title']}" + (f" — {x['detail']}" if x["detail"] else "")
                            + (f" | evidence: {x['evidence']}" if x["evidence"] else "")},
                "locations": [loc],
                "partialFingerprints": {"owebshell/v1": hashlib.sha256(
                    f"{f['path']}|{x['rule']}|{x['evidence']}".encode("utf-8", "replace")).hexdigest()[:32]},
                "properties": {"fileScore": f["score"], "verdict": f["verdict"],
                               "severity": x["severity"], "mitre": x["mitre"],
                               "decodeLayer": x["layer"]},
            })
    root_uri = Path(rep.get("target", ".")).expanduser().resolve()
    if root_uri.is_file():
        root_uri = root_uri.parent
    sarif = {
        "$schema": "https://json.schemastore.org/sarif-2.1.0.json",
        "version": "2.1.0",
        "runs": [{
            "tool": {"driver": {"name": "OWebShell", "version": __version__,
                                "informationUri": f"https://{__website__}", "rules": rules}},
            "originalUriBaseIds": {"SRCROOT": {"uri": root_uri.as_uri() + "/"}},
            "results": results,
            "properties": {"posture": rep.get("posture", {}).get("grade"),
                           "postureScore": rep.get("posture", {}).get("score")},
        }],
    }
    return json.dumps(sarif, indent=2)

EXPORTERS: Dict[str, Tuple[Any, str]] = {
    "html":  (report_to_html, ".html"),
    "txt":   (report_to_txt, ".txt"),
    "md":    (report_to_md, ".md"),
    "json":  (report_to_json, ".json"),
    "csv":   (report_to_csv, ".csv"),
    "sarif": (report_to_sarif, ".sarif"),
}

def _safe_name(target: str) -> str:
    n = Path(target).expanduser().name or "root"
    return re.sub(r"[^A-Za-z0-9._-]", "_", n)[:60]
