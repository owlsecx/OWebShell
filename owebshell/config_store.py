from __future__ import annotations

import json
from pathlib import Path
from typing import Any, Dict

from .ui import err

_APP_DIR      = Path.home() / "OWebShell"
_CONFIG_FILE  = _APP_DIR / "config.json"
_BASELINE_DIR = _APP_DIR / "baselines"
_ALLOW_FILE   = _APP_DIR / "allowlist.json"

_DEFAULT_CONFIG: Dict[str, Any] = {
    "max_file_mb":     8.0,
    "min_severity":    "low",
    "packs":           "all",
    "follow_symlinks": False,
    "scan_all_ext":    False,
    "decode_layers":   True,
    "max_decode_depth": 3,
    "recent_days":     7,
    "entropy_threshold": 5.6,
    "show_context":    True,
    "exclude_dirs":    ".git,.svn,.hg,node_modules,vendor/bin,__pycache__",
    "save_dir":        str(_APP_DIR),
    "clipboard":       True,
}

def load_config() -> Dict[str, Any]:
    cfg = dict(_DEFAULT_CONFIG)
    try:
        if _CONFIG_FILE.exists():
            with open(_CONFIG_FILE, "r", encoding="utf-8") as f:
                data = json.load(f)
            if isinstance(data, dict):
                for k, v in data.items():
                    if k in cfg and isinstance(v, type(cfg[k])):
                        cfg[k] = v
                    elif k in cfg and isinstance(cfg[k], float) and isinstance(v, int):
                        cfg[k] = float(v)
    except (OSError, ValueError):
        pass
    return cfg

def save_config(cfg: Dict[str, Any]) -> bool:
    try:
        _APP_DIR.mkdir(parents=True, exist_ok=True)
        with open(_CONFIG_FILE, "w", encoding="utf-8") as f:
            json.dump(cfg, f, indent=2)
        return True
    except OSError as e:
        err(f"Could not save config: {e}")
        return False

CONFIG: Dict[str, Any] = load_config()
