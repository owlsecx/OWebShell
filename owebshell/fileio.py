from __future__ import annotations

import hashlib
import math
import re
import stat
from collections import Counter
from pathlib import Path
from typing import Optional, Tuple

from .config_store import CONFIG

_SHELL_NAMES = re.compile(
    r"^(c99|c100|r57|wso\d*|b374k|shell\d*|sh3ll|cmd\d*|cmdasp|webshell|backdoor|bd|"
    r"up(load)?(er)?\d*|alfa\w*|indoxploit|madspot|mini\w*|priv8|x+|0+|1+|a{2,}|"
    r"wp-(tmp|feed|beta|xmlrpcs?)|idx|ss|xl|leaf\w*|bypass\w*|spy|aspxspy|jspspy|"
    r"browse|404|god|ant|tunnel|reg(eorg)?|conn|k|z|test\d*|tmp\d*|wp-login\d+)\.",
    re.I)

_UPLOAD_DIR_RE = re.compile(
    r"(^|/)(uploads?|upload_files|media|images?|img|files|attachments?|avatars?|"
    r"wp-content/uploads|sites/default/files|tmp|temp|cache|static|assets|public/storage)(/|$)",
    re.I)

def sha256_bytes(data: bytes) -> str:
    return hashlib.sha256(data).hexdigest()

def sha256_file(path: Path, limit: Optional[int] = None) -> Optional[str]:
    h = hashlib.sha256()
    try:
        with open(path, "rb") as fh:
            read = 0
            while True:
                chunk = fh.read(1 << 16)
                if not chunk:
                    break
                h.update(chunk)
                read += len(chunk)
                if limit and read >= limit:
                    break
        return h.hexdigest()
    except OSError:
        return None

def read_file_safe(path: Path, max_bytes: int) -> Tuple[Optional[bytes], str]:
    """Read at most max_bytes from a regular file. Returns (data, note)."""
    try:
        st = path.lstat() if not CONFIG.get("follow_symlinks") else path.stat()
    except OSError as e:
        return None, f"stat failed: {e.strerror or e}"
    if stat.S_ISLNK(st.st_mode):
        return None, "symlink (not followed)"
    if not stat.S_ISREG(st.st_mode):
        return None, "not a regular file"
    note = ""
    try:
        with open(path, "rb") as fh:
            data = fh.read(max_bytes + 1)
    except PermissionError:
        return None, "permission denied"
    except OSError as e:
        return None, f"read error: {e.strerror or e}"
    if len(data) > max_bytes:
        data = data[:max_bytes]
        note = f"truncated at {max_bytes // 1024} KiB"
    return data, note

def shannon(data: bytes) -> float:
    if not data:
        return 0.0
    counts = Counter(data)
    n = len(data)
    return -sum((c / n) * math.log2(c / n) for c in counts.values())

def shannon_str(s: str) -> float:
    if not s:
        return 0.0
    counts = Counter(s)
    n = len(s)
    return -sum((c / n) * math.log2(c / n) for c in counts.values())

def looks_binary(data: bytes) -> bool:
    if not data:
        return False
    sample = data[:8192]
    if b"\x00" in sample:
        return True
    ctrl = sum(1 for b in sample if b < 9 or 13 < b < 32)
    return ctrl / len(sample) > 0.10

def to_text(data: bytes) -> str:
    try:
        return data.decode("utf-8")
    except UnicodeDecodeError:
        return data.decode("latin-1", errors="replace")
