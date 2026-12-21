from __future__ import annotations

import sys
import time

from .colours import C, color, no_color
from .identity import __website__
from .interactive import module_about, module_allowlist, module_baseline, module_decode, module_demo, module_entropy, module_file, module_full_scan, module_last, module_quick, module_rules, module_settings, module_snippet
from .ui import banner, clear, err, pause, terminal_width, warn

_MENU_ITEMS = [
    ("1",  C.GREEN,   "Full Scan",           "scan a web root, findings + grade"),
    ("2",  C.GREEN,   "Quick Grade",         "A+…F posture + flagged file table"),
    ("3",  C.CYAN,    "Single File",         "deep analysis of one file"),
    ("4",  C.CYAN,    "Paste Code",          "analyse a snippet offline"),
    ("5",  C.CYAN,    "Decode Layers",       "statically unwrap packed payloads"),
    ("6",  C.CYAN,    "Entropy / Islands",   "heatmap of obfuscated regions"),
    ("7",  C.MAGENTA, "Baseline / Diff",     "snapshot hashes, detect new files"),
    ("8",  C.MAGENTA, "Allowlist",           "known-good hashes / globs / rules"),
    ("9",  C.MAGENTA, "Rule Browser",        "signature packs & ATT&CK tags"),
    ("10", C.BLUE,    "Last Report",         "details & export (TXT/MD/JSON/CSV/SARIF)"),
    ("11", C.BLUE,    "Self-Test Demo",      "benign + malicious samples"),
    ("S",  C.YELLOW,  "Settings",            "size limit, packs, severity ..."),
    ("A",  C.YELLOW,  "About",               "version & scoring model"),
    ("X",  C.RED,     "Exit",                ""),
]

_DISPATCH = {
    "1":  module_full_scan,
    "2":  module_quick,
    "3":  module_file,
    "4":  module_snippet,
    "5":  module_decode,
    "6":  module_entropy,
    "7":  module_baseline,
    "8":  module_allowlist,
    "9":  module_rules,
    "10": module_last,
    "11": module_demo,
    "S":  module_settings,
    "A":  module_about,
}

def main_menu() -> None:
    while True:
        clear(); banner()
        for key, clr, label, desc in _MENU_ITEMS:
            desc_s = color(f"─ {desc}", C.DIM) if desc else ""
            print(f"  {color('['+key+']', clr):<{14 if no_color() else 23}}{color(f'{label:<20}', C.WHITE)} {desc_s}")
        print()
        print(color("─" * min(terminal_width(), 70), C.CYAN))
        try:
            choice = input(color("[»] Select option: ", C.YELLOW)).strip().upper()
        except EOFError:
            print(color(f"\n  [✔] Goodbye! — {__website__}\n", C.GREEN))
            sys.exit(0)
        if choice == "X":
            print(color(f"\n  [✔] Goodbye! — {__website__}\n", C.GREEN))
            sys.exit(0)
        fn = _DISPATCH.get(choice)
        if fn:
            clear()
            try:
                fn()
            except KeyboardInterrupt:
                warn("Operation cancelled.")
            except EOFError:
                print()
            pause()
        else:
            err(f"Unknown option '{choice}'.")
            time.sleep(1)
