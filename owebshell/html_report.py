from __future__ import annotations

from typing import Any, Dict, List

from .htmlkit import html_bars, html_chip, html_page, html_search, html_table, html_tiles
from .identity import __author__, __version__, __website__
from .mitre import MITRE
from .render import flagged_files
from .ui import stamp

# ═══════════════════════════════════════════════════════════════
# HTML REPORT
# ═══════════════════════════════════════════════════════════════

_VERDICT_TONE = {"malicious": "critical", "likely": "high", "suspicious": "medium", "review": "low", "clean": "ok"}


def report_to_html(rep: Dict[str, Any]) -> str:
    """Self-contained report page; code from the scanned files is escaped, never run."""
    st, p = rep.get("stats", {}), rep.get("posture", {})
    files = flagged_files(rep)
    verdicts, sev = p.get("verdicts", {}), p.get("severities", {})
    body = html_tiles([("Grade", p.get("grade", "–"), f"{p.get('score', 0)}/100"),
                       ("Malicious", verdicts.get("malicious", 0), "files"),
                       ("Likely", verdicts.get("likely", 0), "files"),
                       ("Suspicious", verdicts.get("suspicious", 0), "files"),
                       ("Scanned", st.get("scanned", 0), f"of {st.get('walked', 0)} files")])
    body += html_bars("Findings by severity", [(s, sev.get(s, 0)) for s in ("critical", "high", "medium", "low", "info")])
    if files:
        body += "<h2>Flagged files</h2>" + html_table(
            ["Score", "Verdict", "File", "Change", "SHA-256"],
            [[(str(f["score"]), "n"), (html_chip(f["verdict"], _VERDICT_TONE.get(f["verdict"], "info")), "n"),
              f["path"], f.get("change", ""), f.get("sha256") or ""] for f in files])
        rows: List[List[Any]] = []
        for f in files:
            for x in f["findings"]:
                place = f":{x['line']}" if x["line"] else (" (decoded)" if x["layer"] else "")
                rows.append([(html_chip(x["severity"], x["severity"]), "n"), x["rule"], f["path"] + place,
                             x["title"] + (f" — {x['detail']}" if x["detail"] else ""), x["evidence"], x["fix"]])
        body += "<h2>Findings</h2>" + html_search("Filter by file, rule, evidence…") + html_table(
            ["Severity", "Rule", "Where", "Finding", "Evidence", "What to do"], rows, find=True)
    else:
        body += "<h2>No web shells, backdoors or suspicious code detected</h2>"
    if rep.get("accepted"):
        body += "<h2>Accepted by the allowlist, not counted</h2>" + html_table(
            ["File", "Rules"], [[a["path"], ", ".join(a["rules"])] for a in rep["accepted"]])
    if rep.get("baseline_diff"):
        d = rep["baseline_diff"]
        body += "<h2>Changes since the baseline</h2>" + html_table(
            ["Change", "File", "Score"], [["new", x["path"], (str(x["score"]), "n")] for x in d["added"]]
            + [["modified", x["path"], (f"{x['old_score']} → {x['score']}", "n")] for x in d["modified"]]
            + [["removed", x, ""] for x in d["removed"]])
    if p.get("mitre"):
        body += "<h2>MITRE ATT&amp;CK</h2>" + html_table(["Technique", "Name", "Hits"],
                                                       [[t, MITRE.get(t, ""), (str(n), "n")] for t, n in p["mitre"]])
    hidden = rep.get("min_severity", "info")
    notes = [f"findings below {hidden} are hidden, the grade counts them"] if hidden != "info" else []
    notes += p.get("caps", []) + rep.get("errors", [])[:20]
    return html_page("OWebShell", __version__, f"{__author__} · {__website__}", "web shell scan",
                     [("Generated", stamp()), ("Target", str(rep.get("target"))), ("Packs", ", ".join(rep.get("packs", [])))],
                     body, "; ".join(notes))
