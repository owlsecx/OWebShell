from __future__ import annotations

import base64
import binascii
import codecs
import hashlib
import re
import zlib
from typing import List, Optional, Tuple

_B64_LIT_RE = re.compile(r"['\"]([A-Za-z0-9+/\r\n]{40,}={0,2})['\"]")
_HEX_LIT_RE = re.compile(r"['\"]((?:\\x[0-9a-fA-F]{2}){12,})['\"]")
_HEXRAW_RE  = re.compile(r"['\"]([0-9a-fA-F]{60,})['\"]")
_ROT13_RE   = re.compile(r"str_rot13\s*\(\s*['\"]([^'\"]{12,})['\"]", re.I)
_REV_RE     = re.compile(r"strrev\s*\(\s*['\"]([^'\"]{8,})['\"]", re.I)
_CHR_RE     = re.compile(r"((?:chr|chrw|char)\s*\(\s*\d{1,3}\s*\)\s*[\.\+&]?\s*){4,}", re.I)
_CODE_HINT  = re.compile(
    r"(<\?php|\beval\b|\bassert\b|\bsystem\b|\bexec\b|passthru|shell_exec|base64_decode|"
    r"\$_(GET|POST|REQUEST|COOKIE)|function\s*\(|Runtime|Process|Request|import\s+os|"
    r"gzinflate|str_rot13|cmd\.exe|/bin/sh|\becho\b|\breturn\b|\$\w+\s*=)", re.I)

def _printable_ratio(b: bytes) -> float:
    if not b:
        return 0.0
    good = sum(1 for x in b if 32 <= x < 127 or x in (9, 10, 13))
    return good / len(b)

def _try_inflate(b: bytes) -> Optional[bytes]:
    for wbits in (-15, 15, 31):
        try:
            out = zlib.decompressobj(wbits).decompress(b, 4 * 1024 * 1024)
            if out:
                return out
        except zlib.error:
            continue
    return None

def _accept(decoded: Optional[bytes]) -> Optional[str]:
    if not decoded or len(decoded) < 8:
        return None
    if _printable_ratio(decoded) >= 0.85:
        txt = decoded.decode("latin-1", errors="replace")
        if _CODE_HINT.search(txt):
            return txt
    inflated = _try_inflate(decoded)
    if inflated and _printable_ratio(inflated) >= 0.85:
        txt = inflated.decode("latin-1", errors="replace")
        if _CODE_HINT.search(txt):
            return txt
    return None

def decode_candidates(text: str, limit: int = 24) -> List[Tuple[int, str, str]]:
    """Return (offset, method, decoded_text) for statically decodable payloads."""
    out: List[Tuple[int, str, str]] = []
    seen: set = set()

    def push(off: int, method: str, dec: Optional[str]) -> None:
        if dec is None:
            return
        key = hashlib.md5(dec.encode("utf-8", "replace")).hexdigest()
        if key in seen:
            return
        seen.add(key)
        out.append((off, method, dec))

    for m in _B64_LIT_RE.finditer(text):
        if len(out) >= limit:
            break
        raw = re.sub(r"\s+", "", m.group(1))
        raw += "=" * (-len(raw) % 4)
        try:
            b = base64.b64decode(raw, validate=False)
        except (binascii.Error, ValueError):
            continue
        dec = _accept(b)
        if dec is None:
            # rot13 → base64 combos are common
            try:
                b2 = base64.b64decode(codecs.decode(raw, "rot13") + "=" * 0, validate=False)
                dec = _accept(b2)
                if dec:
                    push(m.start(), "rot13+base64", dec)
                    continue
            except (binascii.Error, ValueError):
                pass
            # reversed base64 (strrev before decode)
            try:
                rr = raw.rstrip("=")[::-1]
                rr += "=" * (-len(rr) % 4)
                dec = _accept(base64.b64decode(rr, validate=False))
                if dec:
                    push(m.start(), "strrev+base64", dec)
                    continue
            except (binascii.Error, ValueError):
                pass
            continue
        push(m.start(), "base64", dec)
    for m in _HEX_LIT_RE.finditer(text):
        if len(out) >= limit:
            break
        try:
            b = bytes(int(h, 16) for h in re.findall(r"\\x([0-9a-fA-F]{2})", m.group(1)))
        except ValueError:
            continue
        push(m.start(), "hex-escape", _accept(b))
    for m in _HEXRAW_RE.finditer(text):
        if len(out) >= limit:
            break
        s = m.group(1)
        if len(s) % 2:
            s = s[:-1]
        try:
            push(m.start(), "hex2bin", _accept(bytes.fromhex(s)))
        except ValueError:
            continue
    for m in _ROT13_RE.finditer(text):
        if len(out) >= limit:
            break
        dec = codecs.decode(m.group(1), "rot13")
        push(m.start(), "rot13", dec if _CODE_HINT.search(dec) else None)
    for m in _REV_RE.finditer(text):
        if len(out) >= limit:
            break
        dec = m.group(1)[::-1]
        push(m.start(), "strrev", dec if _CODE_HINT.search(dec) else None)
    for m in _CHR_RE.finditer(text):
        if len(out) >= limit:
            break
        try:
            dec = "".join(chr(int(n)) for n in re.findall(r"\(\s*(\d{1,3})\s*\)", m.group(0))
                          if int(n) < 256)
        except ValueError:
            continue
        if re.search(r"[a-z_]{4,}", dec, re.I):
            push(m.start(), "chr-chain", dec)
    return out
