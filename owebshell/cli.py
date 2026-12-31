from __future__ import annotations

import argparse
import csv
import io
import json
import sys
from pathlib import Path
from typing import List, Optional

from .allowlist import Allowlist, build_allowlist_from_scan
from .baseline import annotate_with_baseline, diff_baseline, load_baseline, save_baseline
from .colours import no_color, set_no_color
from .config_store import CONFIG
from .demo import run_demo
from .exporters import EXPORTERS, _md_escape
from .identity import __version__
from .interactive import render_diff, render_rules
from .packs import PACKS
from .render import filter_findings, render_file_table, render_posture, render_report, render_stats
from .rules import all_rule_meta, select_packs
from .scanner import scan_tree
from .severity import SEVERITIES, normalize_sev, sev_at_least
from .spinner import live_progress

_EPILOG = """examples:
  OWebShell --path /var/www/html                    full scan, human report
  OWebShell -p /var/www -q                          posture + flagged-file table
  OWebShell -p site/ --packs signatures,sinks       only selected packs
  OWebShell -p site/ --packs -heuristics            all packs except heuristics
  OWebShell -p site/ --min-severity medium --fail-on high     CI gate (exit 2)
  OWebShell -p site/ --format sarif -o owebshell.sarif
  OWebShell -p site/ --format md -o report.md
  OWebShell -p site/ --allowlist known-good.json
  OWebShell -p site/ --make-allowlist known-good.json   hash clean files
  OWebShell -p site/ --save-baseline
  OWebShell -p site/ --diff ~/OWebShell/baselines/x.json --fail-on-regression
  OWebShell --list-rules            OWebShell --demo

exit codes: 0 ok · 1 error · 2 --fail-on/--fail-grade tripped · 3 baseline regression
"""

def _emit(text: str, out: Optional[str]) -> int:
    if out:
        try:
            p = Path(out).expanduser()
            p.parent.mkdir(parents=True, exist_ok=True)
            p.write_text(text, encoding="utf-8")
            print(f"[+] written {p} ({p.stat().st_size} bytes)", file=sys.stderr)
        except OSError as e:
            print(f"[ERROR] cannot write {out}: {e}", file=sys.stderr)
            return 1
    else:
        print(text)
    return 0

def _set_no_color() -> None:
    set_no_color(True)
def _rules_as_text(fmt: str) -> str:
    meta = all_rule_meta()
    if fmt == "json":
        return json.dumps(meta, indent=2)
    if fmt == "csv":
        buf = io.StringIO()
        wr = csv.writer(buf)
        wr.writerow(["id", "pack", "severity", "langs", "title", "mitre", "taint"])
        for m in meta:
            wr.writerow([m["id"], m["pack"], m["severity"], m["langs"], m["title"],
                         ";".join(m["mitre"]), m["taint"]])
        return buf.getvalue()
    if fmt == "md":
        L = ["| ID | Pack | Severity | Langs | Title | ATT&CK |", "|---|---|---|---|---|---|"]
        for m in meta:
            L.append(f"| {m['id']} | {m['pack']} | {m['severity']} | {m['langs']} | "
                     f"{_md_escape(m['title'])} | {', '.join(m['mitre'])} |")
        return "\n".join(L)
    return ""

def cli_main(argv: Optional[List[str]] = None) -> int:
    parser = argparse.ArgumentParser(
        prog="OWebShell", epilog=_EPILOG, formatter_class=argparse.RawDescriptionHelpFormatter,
        description="OWebShell — offline, read-only web shell & backdoor detector for web roots "
                    "(PHP / ASP / ASPX / JSP / Perl / Python)")
    g = parser.add_argument_group("target")
    g.add_argument("-p", "--path", help="directory (web root) or single file to scan")
    g.add_argument("--packs", help="signature packs: all | comma list | -pack to exclude "
                                   f"({', '.join(PACKS)})")
    g.add_argument("--exclude", help="extra comma-separated directories/globs to skip")
    g.add_argument("--max-size", type=float, metavar="MB", help="per-file read limit in MiB")
    g.add_argument("--all-ext", action="store_true",
                   help="also inspect non-script files for embedded server code")
    g.add_argument("--follow-symlinks", action="store_true", help="follow symlinks (loop-safe)")
    g.add_argument("--no-decode", action="store_true", help="disable static decode layers")
    g.add_argument("--depth", type=int, help="maximum decode depth (default 3)")
    f = parser.add_argument_group("filtering & gates")
    f.add_argument("--min-severity", metavar="SEV", help="hide findings below SEV, the grade stays "
                   "(critical|high|medium|low|info)")
    f.add_argument("--fail-on", metavar="SEV", help="exit 2 if any finding is ≥ SEV")
    f.add_argument("--fail-grade", metavar="G", help="exit 2 if posture grade is below G")
    f.add_argument("--allowlist", metavar="FILE", help="known-good hashes / globs / rules (JSON or text)")
    f.add_argument("--make-allowlist", metavar="FILE",
                   help="write a hash allowlist of the CLEAN files in this scan")
    b = parser.add_argument_group("baseline")
    b.add_argument("--save-baseline", nargs="?", const="", metavar="FILE",
                   help="save hash snapshot (default ~/OWebShell/baselines)")
    b.add_argument("--diff", metavar="BASELINE", help="report new/modified files vs a baseline")
    b.add_argument("--fail-on-regression", action="store_true",
                   help="exit 3 if a new/modified file scores ≥25")
    o = parser.add_argument_group("output")
    o.add_argument("--format", choices=list(EXPORTERS), help="report format (html|txt|md|json|csv|sarif)")
    o.add_argument("--json", action="store_true", help="shorthand for --format json")
    o.add_argument("-o", "--output", help="write report to file")
    o.add_argument("-q", "--quiet", action="store_true", help="summary only (no per-file detail)")
    o.add_argument("--top", type=int, default=15, help="detailed files to print (default 15)")
    o.add_argument("--no-color", action="store_true", help="disable ANSI colours")
    o.add_argument("--list-rules", action="store_true", help="list all rules and exit")
    o.add_argument("--list-packs", action="store_true", help="list signature packs and exit")
    o.add_argument("--demo", action="store_true",
                   help="self-test: write benign + malicious samples to a temp dir, scan, clean up")
    o.add_argument("--version", action="version", version=f"OWebShell {__version__}")
    args = parser.parse_args(argv)

    if args.no_color:
        _set_no_color()
    fmt = "json" if args.json else (args.format or "txt")

    if args.list_packs:
        for k, v in PACKS.items():
            n = sum(1 for m in all_rule_meta() if m["pack"] == k)
            print(f"{k:<12} {n:>3} rules  {v}")
        return 0
    if args.list_rules:
        if fmt in ("json", "csv", "md"):
            return _emit(_rules_as_text(fmt), args.output)
        render_rules()
        return 0
    if args.demo:
        return run_demo(True)

    if not args.path:
        parser.print_help()
        return 0

    if args.max_size is not None:
        if not 0.01 <= args.max_size <= 512:
            parser.error("--max-size must be between 0.01 and 512 MiB")
        CONFIG["max_file_mb"] = float(args.max_size)
    if args.all_ext:
        CONFIG["scan_all_ext"] = True
    if args.follow_symlinks:
        CONFIG["follow_symlinks"] = True
    if args.no_decode:
        CONFIG["decode_layers"] = False
    if args.depth is not None:
        CONFIG["max_decode_depth"] = max(0, min(8, args.depth))
    if args.exclude:
        CONFIG["exclude_dirs"] = CONFIG.get("exclude_dirs", "") + "," + args.exclude
    try:
        packs = select_packs(args.packs if args.packs is not None else CONFIG.get("packs", "all"))
    except ValueError as e:
        parser.error(str(e))
    min_sev = normalize_sev(args.min_severity or CONFIG.get("min_severity", "low"), "")
    if not min_sev:
        parser.error("--min-severity must be one of " + ", ".join(SEVERITIES))
    fail_on = None
    if args.fail_on:
        fail_on = normalize_sev(args.fail_on, "")
        if not fail_on:
            parser.error("--fail-on must be one of " + ", ".join(SEVERITIES))
    allow = Allowlist()
    if args.allowlist:
        try:
            allow = Allowlist.load(args.allowlist)
        except ValueError as e:
            print(f"[ERROR] {e}", file=sys.stderr); return 1

    target = Path(args.path).expanduser()
    if not target.exists():
        print(f"[ERROR] path not found: {target}", file=sys.stderr)
        return 1
    live = sys.stderr.isatty() and not no_color() and fmt == "txt" and not args.output
    rep = scan_tree(str(target), packs, allow, progress=live_progress(live))
    if rep.get("error"):
        print(f"[ERROR] {rep['error']}", file=sys.stderr)
        return 1
    filter_findings(rep, min_sev)

    rc = 0
    if args.make_allowlist:
        data = build_allowlist_from_scan(rep)
        if _emit(json.dumps(data, indent=2), args.make_allowlist):
            return 1
    if args.save_baseline is not None:
        p = save_baseline(rep, args.save_baseline or None)
        if p:
            print(f"[+] baseline saved: {p}", file=sys.stderr)
    diff = None
    if args.diff:
        base = load_baseline(args.diff)
        if not base:
            return 1
        diff = diff_baseline(base, rep)
        annotate_with_baseline(rep, diff)
        rep["baseline_diff"] = diff

    if fmt != "txt" or args.output:
        rc = _emit(EXPORTERS[fmt][0](rep), args.output)
        if rc:
            return rc
    elif args.quiet:
        render_stats(rep)
        render_posture(rep)
        render_file_table(rep)
        if diff:
            render_diff(diff)
    else:
        render_report(rep, detail=True, limit=max(0, args.top))
        if diff:
            render_diff(diff)

    if fail_on:
        hits = [x for f2 in rep["files"] for x in f2["findings"] if sev_at_least(x["severity"], fail_on)]
        if hits:
            print(f"[FAIL] {len(hits)} finding(s) at or above '{fail_on}'", file=sys.stderr)
            rc = 2
    if args.fail_grade:
        order = ["F", "E", "D", "C", "B", "A", "A+"]
        want = args.fail_grade.upper()
        if want not in order:
            parser.error("--fail-grade must be one of " + ", ".join(order))
        if order.index(rep["posture"]["grade"]) < order.index(want):
            print(f"[FAIL] posture {rep['posture']['grade']} below required {want}", file=sys.stderr)
            rc = 2
    if args.fail_on_regression and diff and diff["regression"]:
        print(f"[FAIL] {len(diff['risky'])} risky new/modified file(s) since baseline", file=sys.stderr)
        rc = 3
    return rc
