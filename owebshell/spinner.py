from __future__ import annotations

import sys
import threading
import time
from typing import Any, Dict, Optional

from .allowlist import Allowlist
from .colours import C, color, no_color
from .scanner import scan_tree
from .ui import info, progress_bar, terminal_width

class Spinner:
    """Context-manager spinner for long operations (TTY only)."""
    FRAMES = "⠋⠙⠹⠸⠼⠴⠦⠧⠇⠏"

    def __init__(self, label: str = "working") -> None:
        self.label = label
        self._stop = threading.Event()
        self._t: Optional[threading.Thread] = None
        self.t0 = time.time()

    def _run(self) -> None:
        i = 0
        while not self._stop.is_set():
            sys.stdout.write(f"\r  {color(self.FRAMES[i % len(self.FRAMES)], C.CYAN)} "
                             f"{color(f'{self.label}… {time.time()-self.t0:4.1f}s', C.DIM)}")
            sys.stdout.flush()
            i += 1
            time.sleep(0.1)

    def __enter__(self) -> "Spinner":
        if not no_color() and sys.stdout.isatty():
            self._t = threading.Thread(target=self._run, daemon=True)
            self._t.start()
        return self

    def __exit__(self, *exc: Any) -> None:
        self._stop.set()
        if self._t:
            self._t.join(0.5)
            sys.stdout.write("\r" + " " * 60 + "\r")
            sys.stdout.flush()

def live_progress(enabled: bool = True):
    """Return a progress callback that redraws a single status line."""
    state = {"last": 0.0}

    def cb(i: int, total: int, rel: str) -> None:
        if not enabled:
            return
        now = time.time()
        if now - state["last"] < 0.05 and i != total:
            return
        state["last"] = now
        label = rel if len(rel) <= 36 else "…" + rel[-35:]
        sys.stderr.write("\r" + progress_bar(i, total, 28, label) + " " * 4)
        sys.stderr.flush()
        if i == total:
            sys.stderr.write("\r" + " " * (terminal_width() - 1) + "\r")
            sys.stderr.flush()
    return cb

def run_scan_interactive(target: str, packs: Optional[set] = None,
                         allow: Optional[Allowlist] = None) -> Dict[str, Any]:
    info(f"Scanning {target} (read-only, offline) ...")
    tty = sys.stderr.isatty() and not no_color()
    rep = scan_tree(target, packs, allow, progress=live_progress(tty))
    return rep
