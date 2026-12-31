from __future__ import annotations

from pathlib import Path
from typing import Dict, Optional

PACKS: Dict[str, str] = {
    "signatures":  "Known web-shell family signatures",
    "sinks":       "Dangerous execution sinks & taint proximity",
    "obfuscation": "Obfuscation / encoding indicators",
    "uploaders":   "File-upload & dropper patterns",
    "backdoor":    "Generic backdoor & auth-bypass behaviours",
    "config":      "Server config hijack (.htaccess / web.config / .user.ini)",
    "heuristics":  "Entropy, islands, masquerade & anomaly heuristics",
}

# ═══════════════════════════════════════════════════════════════
# LANGUAGE MAP
# ═══════════════════════════════════════════════════════════════

LANG_EXT: Dict[str, str] = {
    ".php": "php", ".php3": "php", ".php4": "php", ".php5": "php", ".php7": "php",
    ".php8": "php", ".phtml": "php", ".pht": "php", ".phps": "php", ".phar": "php",
    ".inc": "php", ".module": "php", ".tpl": "php", ".ctp": "php",
    ".asp": "asp", ".asa": "asp", ".cer": "asp", ".cdx": "asp",
    ".aspx": "aspx", ".ashx": "aspx", ".asmx": "aspx", ".ascx": "aspx",
    ".axd": "aspx", ".cshtml": "aspx", ".vbhtml": "aspx", ".svc": "aspx",
    ".jsp": "jsp", ".jspx": "jsp", ".jspf": "jsp", ".jsw": "jsp", ".jsv": "jsp",
    ".pl": "perl", ".pm": "perl", ".cgi": "perl",
    ".py": "py", ".wsgi": "py",
}

CONFIG_NAMES: Dict[str, str] = {
    ".htaccess": "config", "web.config": "config", ".user.ini": "config",
    "php.ini": "config", "httpd.conf": "config", ".htpasswd": "config",
}

# Extensions frequently abused as carriers for embedded server code (polyglots)
CARRIER_EXT = {".jpg", ".jpeg", ".png", ".gif", ".bmp", ".ico", ".svg", ".webp",
               ".txt", ".log", ".css", ".js", ".html", ".htm", ".xml", ".json",
               ".zip", ".pdf", ".bak", ".old", ".swp", ".tmp", ".dat"}

SCRIPT_LANGS = {"php", "asp", "aspx", "jsp", "perl", "py"}

LANG_NAMES: Dict[str, str] = {
    "php": "PHP", "asp": "Classic ASP", "aspx": "ASP.NET", "jsp": "Java/JSP",
    "perl": "Perl/CGI", "py": "Python", "config": "Server config", "carrier": "Carrier file",
}

def detect_lang(path: Path) -> Optional[str]:
    name = path.name.lower()
    if name in CONFIG_NAMES:
        return CONFIG_NAMES[name]
    ext = path.suffix.lower()
    if ext in LANG_EXT:
        return LANG_EXT[ext]
    if ext in CARRIER_EXT:
        return "carrier"
    return None
