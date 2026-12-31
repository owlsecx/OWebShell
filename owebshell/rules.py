from __future__ import annotations

import re
import sys
from typing import Any, Dict, List, Tuple

from .packs import PACKS, SCRIPT_LANGS

_TAINT_RE = re.compile(
    r"(\$_(GET|POST|REQUEST|COOKIE|SERVER|FILES|ENV)\b|\$HTTP_(GET|POST|COOKIE)_VARS|"
    r"getallheaders\s*\(|php://input|apache_request_headers|"
    r"Request\s*[\.\[\(]|Request\.(Form|QueryString|Item|Params|Headers|Cookies)|"
    r"request\.getParameter|request\.getHeader|request\.getInputStream|getQueryString|"
    r"param\s*\(|\$ENV\{|\$cgi->|CGI->new|QUERY_STRING|"
    r"request\.(args|form|values|data|json|files|GET|POST|META)|flask\.request|os\.environ)",
    re.I)

FIX_REMOVE = ("Quarantine the file offline (copy to evidence storage, then remove it from the "
              "web root), rotate all credentials reachable by the web user, review access logs "
              "for requests to this path, and rebuild from a known-good source.")
FIX_SINK = ("Never pass request data to code/command execution functions. Use allow-listed "
            "arguments, escapeshellarg()/ProcessBuilder argument arrays, and disable dangerous "
            "functions (disable_functions) where the application does not need them.")
FIX_OBF = ("Legitimate application code is rarely packed. Decode the payload offline, compare "
           "the file to the vendor release (hash) and treat unexplained obfuscation as compromise.")
FIX_UPLOAD = ("Restrict uploads to an allow-list of extensions and MIME types, store uploads "
              "outside the web root or in a directory with script execution disabled, and "
              "rename files to random server-side names.")
FIX_CONFIG = ("Revert the server configuration to version-controlled state; deny script handlers "
              "in upload/static directories and alert on config file changes (FIM).")

RULE_SPECS: List[Tuple[str, str, str, str, str, str, List[str], str, bool]] = [
    # ── signatures: known families ─────────────────────────────
    ("SIG-C99-01", "signatures", "critical", "php", "c99 shell family marker",
     r"c99sh_|c99shell|c99_buff_prepare|c99_sess_put|\$c99sh_|!C99Shell|c99ftpbrutecheck",
     ["T1505.003"], FIX_REMOVE, False),
    ("SIG-R57-01", "signatures", "critical", "php", "r57 shell family marker",
     r"r57shell|r57_pwd_hash|\br57\s*shell|ru24_post_sv|\$r57_|r57 Shell Version",
     ["T1505.003"], FIX_REMOVE, False),
    ("SIG-WSO-01", "signatures", "critical", "php", "WSO (Web Shell by oRb) marker",
     r"WSOsetcookie|wsoEx\s*\(|wsoLogin|wsoHeader|wsoFooter|Web Shell by oRb|\bWSO\s+[0-9]\.[0-9]|wso_version",
     ["T1505.003"], FIX_REMOVE, False),
    ("SIG-B374K-01", "signatures", "critical", "php", "b374k shell marker",
     r"b374k|\$GLOBALS\['module_to_load'\]|b374k_config|showcode\(\$s_",
     ["T1505.003"], FIX_REMOVE, False),
    ("SIG-WEEVELY-01", "signatures", "critical", "php", "weevely agent structure",
     r"\$kh\s*=\s*[\"'][0-9a-f]{8}[\"'];\s*\$kf\s*=\s*[\"'][0-9a-f]{8}[\"']|"
     r"str_replace\(\s*[\"'][a-zA-Z]{1,6}[\"']\s*,\s*[\"'][\"']\s*,\s*[\"']\w*cr[\w]*e[\w]*a[\w]*t",
     ["T1505.003", "T1027"], FIX_REMOVE, False),
    ("SIG-CHOPPER-PHP", "signatures", "critical", "php", "China Chopper one-liner (PHP)",
     r"@?eval\s*\(\s*\$_(POST|GET|REQUEST|COOKIE)\s*\[\s*['\"]?[\w-]{1,32}['\"]?\s*\]\s*\)",
     ["T1505.003", "T1059"], FIX_REMOVE, False),
    ("SIG-CHOPPER-ASP", "signatures", "critical", "asp,aspx", "China Chopper one-liner (ASP/ASPX)",
     r"eval\s*\(?\s*Request\s*(\.Item)?\s*[\[\(]\s*\"?\w{1,32}\"?\s*[\]\)]\s*(,\s*\"unsafe\")?|"
     r"Execute\s*\(?\s*Request\s*[\.\(\[]",
     ["T1505.003", "T1059"], FIX_REMOVE, False),
    ("SIG-CHOPPER-JSP", "signatures", "critical", "jsp", "China Chopper / Cknife JSP stub",
     r"Runtime\.getRuntime\(\)\.exec\s*\(\s*request\.getParameter|"
     r"new\s+java\.io\.FileOutputStream\s*\(\s*request\.getParameter",
     ["T1505.003", "T1059"], FIX_REMOVE, False),
    ("SIG-GODZILLA-01", "signatures", "critical", "php,aspx,jsp", "Godzilla shell (AES/XOR session payload)",
     r"\$_SESSION\s*\[\s*\$payloadName\s*\]|payloadName|"
     r"xc\s*=\s*\"[0-9a-f]{16}\"\s*;|String\s+xc\s*=\s*\"[0-9a-f]{16}\"",
     ["T1505.003", "T1573"], FIX_REMOVE, False),
    ("SIG-BEHINDER-01", "signatures", "critical", "php,aspx,jsp", "Behinder (Rebeyond) AES loader",
     r"\$key\s*=\s*[\"'][0-9a-f]{16}[\"'];\s*\$_SESSION\s*\[\s*['\"]k['\"]\s*\]|"
     r"session\.putValue\(\s*\"u\"|defineClass\s*\(\s*\w+\s*,\s*0\s*,|"
     r"System\.Reflection\.Assembly\.Load\s*\(\s*\w*\.TransformFinalBlock",
     ["T1505.003", "T1573", "T1140"], FIX_REMOVE, False),
    ("SIG-ANTSWORD-01", "signatures", "critical", "php,asp,aspx,jsp", "AntSword connector stub",
     r"ant(sword)?_?[a-z]*\s*=\s*\$_POST|@ini_set\(\s*[\"']display_errors[\"']\s*,\s*[\"']0[\"']\s*\);\s*@set_time_limit\(0\);.{0,80}base64_decode",
     ["T1505.003"], FIX_REMOVE, False),
    ("SIG-P0WNY-01", "signatures", "critical", "php", "p0wny@shell marker",
     r"p0wny@shell|featureShell\s*\(|featureHint\s*\(|featurePwd\s*\(",
     ["T1505.003", "T1059.004"], FIX_REMOVE, False),
    ("SIG-ALFA-01", "signatures", "critical", "php", "ALFA TEaM shell marker",
     r"ALFA_TEaM|AlfaShell|alfacgiapi|ALFA_DATA|solevisible",
     ["T1505.003"], FIX_REMOVE, False),
    ("SIG-INDOX-01", "signatures", "critical", "php", "IndoXploit / Bypass shell marker",
     r"IndoXploit|Sh3ll Backd00r|0x1999|Mr\.Combet|Con7ext|Sakti|\bN3XT\b",
     ["T1505.003"], FIX_REMOVE, False),
    ("SIG-MINI-01", "signatures", "high", "php", "Generic 'mini shell' / 'uploader' banner",
     r"Mini\s*Shell|Uploader\s+By|Shell\s+By\s+\w+|Priv8\s+(Shell|Uploader)|Hacked\s+By|"
     r"Bypass\s+Shell|Safe_Mode\s*Bypass|\bFilesMan\b",
     ["T1505.003"], FIX_REMOVE, False),
    ("SIG-ASPXSPY-01", "signatures", "critical", "aspx", "ASPXSpy / ASPX shell marker",
     r"ASPXSpy|Bin_ExecSql|Bin_List_Exec|ASPXspy2|zcg_|PortScan_Click|Bin_Button_KillMe",
     ["T1505.003"], FIX_REMOVE, False),
    ("SIG-JSPSPY-01", "signatures", "critical", "jsp", "JspSpy / JSP file manager shell",
     r"JspSpy|Jsp\s*File\s*Manager|ninty|\bJFolder\b|cmd\.jsp|jspspyweb|pwd\s*=\s*\"admin\".{0,40}session\.setAttribute",
     ["T1505.003"], FIX_REMOVE, False),
    ("SIG-PERLCMD-01", "signatures", "high", "perl", "Perl CGI command shell",
     r"perl-cgi-shell|perlcmd\.(?:cgi|pl)|CGI-Telnet|cgitelnet|\$WinNT\s*=\s*0;.{0,200}\$ShowDynamicOutput",
     ["T1505.003", "T1059"], FIX_REMOVE, False),
    ("SIG-SYMLINK-01", "signatures", "high", "php,perl", "Symlink / config-grabber kit",
     r"symlink\s*\(\s*['\"]/['\"]|Symlink\s+Sa|config\s*grabber|/etc/named\.conf.{0,60}symlink|"
     r"wp-config\.php.{0,40}symlink",
     ["T1505.003", "T1005"], FIX_REMOVE, False),
    ("SIG-DEFACE-01", "signatures", "medium", "*", "Defacement / mass-deface tooling",
     r"mass\s*deface|Defaced\s+By|deface\s*page|index\.php\s*Defacer",
     ["T1505.003"], FIX_REMOVE, False),
    ("SIG-SPAM-01", "signatures", "medium", "php", "PHP mailer / spam kit (Leaf, PHPMailer abuse)",
     r"Leaf\s*PHPMailer|leafmailer|\$_POST\[['\"]emailList['\"]\]|Owl\s*PHPMailer|bulk\s*mailer",
     ["T1505.003", "T1071.001"], FIX_REMOVE, False),
    ("SIG-PYSHELL-01", "signatures", "high", "py", "Python web command shell",
     r"subprocess\.(check_output|Popen|run|call)\s*\(\s*request\.(args|form|values)|"
     r"os\.popen\s*\(\s*request\.(args|form|values)",
     ["T1505.003", "T1059.006"], FIX_REMOVE, False),
    ("SIG-REGEORG-01", "signatures", "critical", "php,aspx,jsp", "reGeorg / Neo-reGeorg tunnel",
     r"X-CMD|X-STATUS|X-ERROR.{0,200}(CONNECT|DISCONNECT|READ|FORWARD)|Georg says, 'All seems fine'|"
     r"neoreg|tunnel\.nosocket",
     ["T1090", "T1505.003"], FIX_REMOVE, False),

    # ── sinks ─────────────────────────────────────────────────
    ("SNK-PHP-EVAL", "sinks", "high", "php", "eval() on user-controlled input",
     r"\beval\s*\(", ["T1059", "T1505.003"], FIX_SINK, True),
    ("SNK-PHP-ASSERT", "sinks", "high", "php", "assert() used as code-exec sink",
     r"\bassert\s*\(\s*(\$|@|base64|str_rot13|gz|stripslashes|trim)", ["T1059", "T1505.003"], FIX_SINK, False),
    ("SNK-PHP-CMD", "sinks", "high", "php", "OS command execution with user input",
     r"\b(system|exec|passthru|shell_exec|popen|proc_open|pcntl_exec|expect_popen)\s*\(",
     ["T1059.004", "T1505.003"], FIX_SINK, True),
    ("SNK-PHP-BACKTICK", "sinks", "high", "php", "Backtick shell operator with variable",
     r"`[^`\n]{0,80}\$[A-Za-z_\{][^`\n]{0,80}`", ["T1059.004"], FIX_SINK, False),
    ("SNK-PHP-PREGE", "sinks", "critical", "php", "preg_replace() with /e modifier (code exec)",
     r"preg_replace\s*\(\s*(['\"])(.).{0,200}?\2[imsxuADSUXJ]*e[imsxuADSUXJ]*\1",
     ["T1059", "T1027"], FIX_SINK, False),
    ("SNK-PHP-CREATEFN", "sinks", "high", "php", "create_function() dynamic code",
     r"\bcreate_function\s*\(", ["T1059"], FIX_SINK, False),
    ("SNK-PHP-CALLBACK", "sinks", "high", "php", "Callback dispatch on user input",
     r"\b(call_user_func(_array)?|array_map|array_filter|array_walk|usort|uasort|uksort|"
     r"register_shutdown_function|register_tick_function|forward_static_call(_array)?|"
     r"iterator_apply|ob_start)\s*\(\s*\$_(GET|POST|REQUEST|COOKIE|SERVER)",
     ["T1059", "T1505.003"], FIX_SINK, False),
    ("SNK-PHP-INCLUDE", "sinks", "high", "php", "Dynamic include/require of request data (LFI/RFI)",
     r"\b(include|require)(_once)?\s*\(?\s*\$_(GET|POST|REQUEST|COOKIE)",
     ["T1190", "T1505.003"], FIX_SINK, False),
    ("SNK-PHP-WRAPPER", "sinks", "high", "php", "Code loaded from php://input / data:// wrapper",
     r"(include|require|file_get_contents|eval)[^;]{0,40}(php://input|data://text/plain;base64)",
     ["T1059", "T1505.003"], FIX_SINK, False),
    ("SNK-PHP-VARFUNC", "sinks", "critical", "php", "Variable function called with request data",
     r"\$_(GET|POST|REQUEST|COOKIE)\s*\[[^\]]{1,40}\]\s*\(\s*\$_(GET|POST|REQUEST|COOKIE)",
     ["T1059", "T1027"], FIX_SINK, False),
    ("SNK-PHP-VARFUNC2", "sinks", "high", "php", "Request value used as callable",
     r"\$\w+\s*=\s*\$_(GET|POST|REQUEST|COOKIE)\s*\[[^\]]+\]\s*;\s*\$\w+\s*\(",
     ["T1059", "T1027"], FIX_SINK, False),
    ("SNK-PHP-MAILHDR", "sinks", "medium", "php", "mail() 5th parameter with request data",
     r"\bmail\s*\([^;]{0,200},[^;]{0,80}\$_(GET|POST|REQUEST)[^;]*\)\s*;",
     ["T1059"], FIX_SINK, False),
    ("SNK-PHP-UNSER", "sinks", "medium", "php", "unserialize() on request data",
     r"\bunserialize\s*\(\s*(base64_decode\s*\()?\s*\$_(GET|POST|REQUEST|COOKIE)",
     ["T1190"], FIX_SINK, False),
    ("SNK-PHP-FFI", "sinks", "high", "php", "PHP FFI / dl() native code loading",
     r"\bFFI::cdef\s*\(|\bdl\s*\(\s*['\"$]", ["T1059", "T1068"], FIX_SINK, False),
    ("SNK-PHP-MBREG", "sinks", "high", "php", "mb_ereg_replace / ereg with eval modifier",
     r"mb_ereg_replace\s*\([^;]{0,200},\s*['\"]e['\"]\s*\)", ["T1059"], FIX_SINK, False),
    ("SNK-ASP-EXEC", "sinks", "high", "asp", "VBScript Execute/Eval sink",
     r"\b(Execute|ExecuteGlobal|Eval)\s*[\(\s]", ["T1059", "T1505.003"], FIX_SINK, True),
    ("SNK-ASP-WSCRIPT", "sinks", "high", "asp,aspx", "WScript.Shell / Shell.Application object",
     r"WScript\.Shell|Shell\.Application|wscript\.network|\.ShellExecute\s*\(",
     ["T1059.003", "T1505.003"], FIX_SINK, False),
    ("SNK-ASPX-PROCESS", "sinks", "high", "aspx", "Process.Start / cmd.exe from ASP.NET",
     r"Process\.Start\s*\(|ProcessStartInfo\s*\(|\"cmd(\.exe)?\"\s*,|FileName\s*=\s*\"cmd",
     ["T1059.003", "T1505.003"], FIX_SINK, True),
    ("SNK-ASPX-ASMLOAD", "sinks", "critical", "aspx", "Assembly.Load of in-memory bytes",
     r"Assembly\.Load\s*\(\s*(Convert\.FromBase64String|Request|\w+\.TransformFinalBlock|\w+\.ToArray)",
     ["T1059", "T1140"], FIX_SINK, False),
    ("SNK-ASPX-JSEVAL", "sinks", "critical", "aspx", "JScript.NET eval with Request",
     r"Page\s+Language\s*=\s*\"?Jscript\"?.{0,400}eval\s*\(", ["T1059"], FIX_SINK, False),
    ("SNK-JSP-RUNTIME", "sinks", "high", "jsp", "Runtime.exec / ProcessBuilder",
     r"Runtime\.getRuntime\(\)\.exec\s*\(|new\s+ProcessBuilder\s*\(", ["T1059.004", "T1505.003"], FIX_SINK, True),
    ("SNK-JSP-CLASSLOAD", "sinks", "critical", "jsp", "Custom ClassLoader defining classes from request",
     r"extends\s+ClassLoader|defineClass\s*\(|URLClassLoader\s*\(.{0,80}request",
     ["T1059", "T1140"], FIX_SINK, False),
    ("SNK-JSP-SCRIPT", "sinks", "high", "jsp", "ScriptEngine eval (Nashorn/JS) in JSP",
     r"ScriptEngineManager\s*\(\).{0,120}\.eval\s*\(|getEngineByName\s*\(\s*\"(js|javascript|nashorn)\"",
     ["T1059"], FIX_SINK, False),
    ("SNK-JSP-EL", "sinks", "high", "jsp", "Expression-language / OGNL injection helper",
     r"ELProcessor\s*\(\)|ExpressionFactory.{0,60}createValueExpression\s*\(.{0,40}request|OgnlUtil|ognl\.Ognl",
     ["T1059", "T1190"], FIX_SINK, False),
    ("SNK-PERL-EXEC", "sinks", "high", "perl", "Perl command execution",
     r"\b(system|exec|qx)\s*[\(\{\/]|(?:(?<=[=(,;{}\s])|^)`[^`]*\$[^`]*`|open\s*\(\s*\w+\s*,\s*['\"]\s*\|",
     ["T1059.004"], FIX_SINK, True),
    ("SNK-PERL-EVAL", "sinks", "high", "perl", "Perl string eval",
     r"\beval\s*\(?\s*\$", ["T1059"], FIX_SINK, True),
    ("SNK-PY-EXEC", "sinks", "high", "py", "Python exec/eval/os.system",
     r"(?:(?<=builtins\.)|(?<![\w.])(?<!def ))(exec|eval|compile)\s*\(|os\.(system|popen|exec[lvpe]+)\s*\(|subprocess\.\w+\s*\(.{0,80}shell\s*=\s*True",
     ["T1059.006"], FIX_SINK, True),
    ("SNK-PY-PICKLE", "sinks", "high", "py", "pickle / marshal loads of request data",
     r"(pickle|cPickle|marshal|dill)\.loads?\s*\(.{0,60}request", ["T1059.006", "T1190"], FIX_SINK, False),

    # ── obfuscation ───────────────────────────────────────────
    ("OBF-B64EVAL", "obfuscation", "critical", "php", "eval(base64_decode(...)) chain",
     r"(eval|assert)\s*\(\s*(@?\s*(gzinflate|gzuncompress|gzdecode|str_rot13|strrev|stripslashes|"
     r"urldecode|rawurldecode|convert_uudecode|hex2bin)\s*\(\s*)*@?\s*base64_decode\s*\(",
     ["T1027", "T1140", "T1059"], FIX_OBF, False),
    ("OBF-GZCHAIN", "obfuscation", "high", "php", "Compression/encoding chain (gzinflate/str_rot13/...)",
     r"(gzinflate|gzuncompress|gzdecode|str_rot13|strrev|convert_uudecode|hex2bin)\s*\(\s*"
     r"(gzinflate|gzuncompress|gzdecode|str_rot13|strrev|base64_decode|convert_uudecode|hex2bin)\s*\(",
     ["T1027", "T1140"], FIX_OBF, False),
    ("OBF-HEXSTR", "obfuscation", "medium", "*", "Long hex-escaped string literal",
     r"(\\x[0-9a-fA-F]{2}){24,}", ["T1027"], FIX_OBF, False),
    ("OBF-OCTSTR", "obfuscation", "medium", "*", "Long octal-escaped string literal",
     r"(\\[0-7]{3}){24,}", ["T1027"], FIX_OBF, False),
    ("OBF-CHRCHAIN", "obfuscation", "high", "php,asp,aspx,perl,py", "chr()/char() concatenation chain",
     r"((chr|chrw|char)\s*\(\s*\d{1,3}\s*\)\s*[\.\+&]\s*){6,}", ["T1027", "T1027.010"], FIX_OBF, False),
    ("OBF-FNSPLIT", "obfuscation", "high", "php", "Function name assembled from string fragments",
     r"\$\w+\s*=\s*['\"](ev|as|sy|ba|ex|pa|sh|cr|gz|st)['\"]\s*\.\s*['\"][a-z_]{1,10}['\"](\s*\.\s*['\"][a-z_0-9]{1,10}['\"])*\s*;",
     ["T1027.010"], FIX_OBF, False),
    ("OBF-VARVAR", "obfuscation", "high", "php", "Variable-variable / dynamic callback invocation",
     r"\$\{\s*['\"]\w+['\"]\s*\}\s*\[|\$\$\w+\s*\(|\$\{\$\w+\}\s*\(|\$\w+\s*\[\s*\d+\s*\]\s*\(\s*\$\w+\s*\[\s*\d+\s*\]",
     ["T1027", "T1059"], FIX_OBF, False),
    ("OBF-GLOBALSIDX", "obfuscation", "high", "php", "$GLOBALS indexed callback (obfuscator output)",
     r"\$GLOBALS\s*\[\s*['\"][\w\\x]+['\"]\s*\]\s*\[\s*\d+\s*\]\s*\(|\$GLOBALS\s*\{\s*['\"]",
     ["T1027"], FIX_OBF, False),
    ("OBF-STRREPLACE", "obfuscation", "medium", "php", "str_replace() used to un-poison a function name",
     r"\$\w+\s*=\s*str_replace\s*\(\s*['\"][^'\"]{1,8}['\"]\s*,\s*['\"]['\"]\s*,\s*['\"][a-z_]*[^a-z_'\"][^'\"]{4,40}['\"]\s*\)",
     ["T1027.010"], FIX_OBF, False),
    ("OBF-B64BLOB", "obfuscation", "medium", "*", "Large base64 blob embedded in code",
     r"['\"][A-Za-z0-9+/]{400,}={0,2}['\"]", ["T1027"], FIX_OBF, False),
    ("OBF-PACKED-ASP", "obfuscation", "high", "asp", "VBScript.Encode / #@~^ encoded script",
     r"#@~\^[A-Za-z0-9+/]{6}==|Language\s*=\s*\"?VBScript\.Encode", ["T1027"], FIX_OBF, False),
    ("OBF-PERL-PACK", "obfuscation", "high", "perl", "Perl unpack/pack + eval obfuscation",
     r"eval\s*\(?\s*(unpack\b|pack\b|decode_base64|MIME::Base64)", ["T1027", "T1140"], FIX_OBF, False),
    ("OBF-PY-B64EXEC", "obfuscation", "critical", "py", "exec(base64/zlib/marshal) loader",
     r"exec\s*\(\s*(base64\.b64decode|zlib\.decompress|marshal\.loads|codecs\.decode|bytes\.fromhex)",
     ["T1027", "T1140", "T1059.006"], FIX_OBF, False),
    ("OBF-JSP-B64", "obfuscation", "high", "jsp", "Base64-decoded class bytes in JSP",
     r"(BASE64Decoder\(\)\.decodeBuffer|Base64\.getDecoder\(\)\.decode)\s*\(.{0,120}(defineClass|newInstance|Cipher)",
     ["T1027", "T1140"], FIX_OBF, False),
    ("OBF-ASPX-B64", "obfuscation", "high", "aspx", "FromBase64String feeding execution",
     r"Convert\.FromBase64String\s*\(.{0,160}(Assembly|Invoke|Process|eval|CreateInstance)",
     ["T1027", "T1140"], FIX_OBF, False),
    ("OBF-ERRSUPP", "obfuscation", "low", "php", "Error suppression + time limit removal (shell preamble)",
     r"(@?error_reporting\s*\(\s*0\s*\)|@?ini_set\s*\(\s*['\"]display_errors['\"]\s*,\s*['\"]?(0|off))"
     r"[\s\S]{0,120}(@?set_time_limit\s*\(\s*0\s*\)|ignore_user_abort\s*\(\s*(1|true))",
     ["T1027", "T1505.003"], FIX_OBF, False),
    ("OBF-XORLOOP", "obfuscation", "high", "php", "XOR-decoding loop over payload",
     r"for\s*\(.{0,80}\)\s*\{?\s*\$\w+(\[\$\w+\])?\s*(\.=|=)\s*.{0,40}\^\s*\$\w+\s*\[",
     ["T1027", "T1140"], FIX_OBF, False),
    ("OBF-PACKER", "obfuscation", "high", "php", "Known PHP packer/obfuscator footprint (FOPO, IonCube-like stubs)",
     r"Obfuscation provided by FOPO|\$OOO0O0O00|\$O00OO0|\$_0x[0-9a-f]{4,}|__halt_compiler\(\)\s*;\s*[A-Za-z0-9+/]{100,}",
     ["T1027"], FIX_OBF, False),

    # ── uploaders ─────────────────────────────────────────────
    ("UPL-MOVE-RAW", "uploaders", "high", "php", "Unrestricted move_uploaded_file to client-supplied name",
     r"move_uploaded_file\s*\(\s*\$_FILES\s*\[[^\]]+\]\s*\[\s*['\"]tmp_name['\"]\s*\]\s*,\s*[^;]{0,80}"
     r"\$_FILES\s*\[[^\]]+\]\s*\[\s*['\"]name['\"]\s*\]",
     ["T1105", "T1505.003"], FIX_UPLOAD, False),
    ("UPL-COPY", "uploaders", "high", "php", "copy()/file_put_contents of upload to request-controlled path",
     r"(copy|file_put_contents|fwrite)\s*\([^;]{0,60}\$_(GET|POST|REQUEST)\s*\[[^;]{0,120}\$_(FILES|POST|GET|REQUEST)",
     ["T1105", "T1505.003"], FIX_UPLOAD, False),
    ("UPL-FETCHDROP", "uploaders", "high", "php", "Remote payload fetch-and-write (dropper)",
     r"file_put_contents\s*\([^;]{0,120}(file_get_contents|curl_exec)\s*\(\s*['\"]?(https?|ftp)://",
     ["T1105"], FIX_UPLOAD, False),
    ("UPL-ASP-SAVE", "uploaders", "high", "asp,aspx", "SaveAs/ADODB.Stream writing request-named file",
     r"(\.SaveAs\s*\(.{0,80}(Request|FileName)|ADODB\.Stream.{0,300}SaveToFile)",
     ["T1105", "T1505.003"], FIX_UPLOAD, False),
    ("UPL-JSP-WRITE", "uploaders", "high", "jsp", "FileOutputStream to request-controlled path",
     r"FileOutputStream\s*\(\s*(request\.getParameter|application\.getRealPath\s*\(\s*request)|"
     r"getRealPath\s*\(.{0,40}\).{0,80}request\.getParameter",
     ["T1105", "T1505.003"], FIX_UPLOAD, False),
    ("UPL-FORM", "uploaders", "low", "php,asp,aspx,jsp,perl", "Bare upload form with no validation",
     r"<input[^>]+type\s*=\s*['\"]?file['\"]?[^>]*>", ["T1105"], FIX_UPLOAD, False),
    ("UPL-PERL", "uploaders", "high", "perl", "Perl CGI uploader writing to client filename",
     r"upload\s*\(\s*['\"]\w+['\"]\s*\).{0,200}open\s*\(.{0,40}>.{0,40}param\s*\(",
     ["T1105"], FIX_UPLOAD, False),
    ("UPL-PY", "uploaders", "high", "py", "Flask/Django upload saved under client filename",
     r"\.save\s*\(\s*(os\.path\.join\s*\([^)]*)?\w*\.filename\s*\)|request\.files\[[^\]]+\]\.save\s*\(",
     ["T1105"], FIX_UPLOAD, False),

    # ── backdoor behaviours ───────────────────────────────────
    ("BDR-AUTHBYPASS", "backdoor", "high", "php", "Hard-coded magic auth / password gate",
     r"(md5|sha1|crc32|hash)\s*\(\s*\$_(GET|POST|REQUEST|COOKIE|SERVER)\s*\[[^\]]+\]\s*\)\s*===?\s*['\"][0-9a-f]{8,64}['\"]",
     ["T1556", "T1505.003"], FIX_REMOVE, False),
    ("BDR-COOKIE-CMD", "backdoor", "high", "php", "Command smuggled in cookie / header",
     r"\$_COOKIE\s*\[[^\]]+\]\s*\)?\s*\)?\s*;?.{0,40}(eval|assert|system|exec|passthru|base64_decode)|"
     r"\$_SERVER\s*\[\s*['\"]HTTP_[A-Z_]+['\"]\s*\].{0,40}(eval|assert|system|exec|base64_decode)",
     ["T1505.003", "T1071.001"], FIX_REMOVE, False),
    ("BDR-REVSHELL", "backdoor", "critical", "*", "Reverse shell construction",
     r"fsockopen\s*\(.{0,120}(proc_open|shell_exec|/bin/sh|cmd\.exe)|/bin/(ba)?sh\s+-i|"
     r"socket\.socket\s*\(.{0,200}(dup2|pty\.spawn)|new\s+Socket\s*\(.{0,200}(/bin/sh|cmd\.exe)|"
     r"TCPClient\s*\(.{0,200}(cmd\.exe|powershell)",
     ["T1059", "T1071.001"], FIX_REMOVE, False),
    ("BDR-BINDSHELL", "backdoor", "critical", "*", "Bind shell / listening socket",
     r"socket_bind\s*\(.{0,200}socket_listen|stream_socket_server\s*\(\s*['\"]tcp://0\.0\.0\.0|"
     r"ServerSocket\s*\(\s*\d+\s*\).{0,200}exec",
     ["T1059", "T1090"], FIX_REMOVE, False),
    ("BDR-DISABLEFN", "backdoor", "medium", "php", "Enumerates disable_functions / safe_mode (shell recon)",
     r"ini_get\s*\(\s*['\"](disable_functions|safe_mode|open_basedir)['\"]\s*\)",
     ["T1083", "T1505.003"], FIX_REMOVE, False),
    ("BDR-SYSRECON", "backdoor", "medium", "*", "System reconnaissance commands in web code",
     r"['\"](uname\s+-a|id;|cat\s+/etc/passwd|whoami|net\s+user|ipconfig\s*/all|netstat\s+-an|ps\s+aux)['\"]",
     ["T1083", "T1059"], FIX_REMOVE, False),
    ("BDR-DBDUMP", "backdoor", "medium", "php,aspx,jsp", "Generic SQL console with request-supplied query",
     r"(mysql_query|mysqli_query|pg_query|->query|ExecuteReader|executeQuery)\s*\(\s*(\$\w+\s*,\s*)?(\$_(POST|GET|REQUEST)|Request|request\.getParameter)",
     ["T1213", "T1505.003"], FIX_SINK, False),
    ("BDR-FILEMGR", "backdoor", "medium", "php", "File-manager primitives driven by request data",
     r"(unlink|rmdir|rename|chmod|touch|file_get_contents|readfile|scandir|opendir)\s*\(\s*\$_(GET|POST|REQUEST)",
     ["T1083", "T1005"], FIX_SINK, False),
    ("BDR-TIMESTOMP", "backdoor", "high", "php", "touch() with timestamp copied from another file",
     r"touch\s*\([^;]{0,120}filemtime\s*\(", ["T1070.006"], FIX_REMOVE, False),
    ("BDR-HIDE-UA", "backdoor", "medium", "php", "Response cloaking based on bot user-agent / referer",
     r"(HTTP_USER_AGENT|HTTP_REFERER)['\"]\s*\].{0,80}(googlebot|bingbot|yandex|baidu|google\.)",
     ["T1036", "T1505.003"], FIX_REMOVE, False),
    ("BDR-404PAGE", "backdoor", "high", "php", "Fake 404 page hiding a login form",
     r"(header\s*\(\s*['\"]HTTP/1\.[01]\s+404|http_response_code\s*\(\s*404).{0,400}(\$_POST|<form|<input)",
     ["T1036", "T1505.003"], FIX_REMOVE, False),
    ("BDR-ADMINADD", "backdoor", "high", "php", "Rogue CMS admin creation (WordPress/Joomla)",
     r"wp_create_user\s*\(.{0,200}set_role\s*\(\s*['\"]administrator|INSERT\s+INTO\s+\S*users.{0,200}administrator",
     ["T1556", "T1505.003"], FIX_REMOVE, False),
    ("BDR-ENVDUMP", "backdoor", "low", "*", "Environment / phpinfo disclosure helper",
     r"\bphpinfo\s*\(\s*\)|\bprint_r\s*\(\s*\$_SERVER|getenv\s*\(\s*\)", ["T1083"],
     "Remove diagnostic pages from production web roots.", False),

    # ── server configuration hijack ───────────────────────────
    ("CFG-HT-ADDTYPE", "config", "high", "config", ".htaccess maps non-script extension to PHP/CGI",
     r"(AddType|AddHandler|SetHandler)\s+application/x-httpd-php[^\n]*\.(jpg|jpeg|png|gif|txt|ico|bmp|css|js|html?)\b|"
     r"AddHandler\s+(php\d?-script|cgi-script)\s+\.(jpg|jpeg|png|gif|txt|ico|html?)",
     ["T1505.003", "T1036.008"], FIX_CONFIG, False),
    ("CFG-HT-SETHANDLER", "config", "high", "config", "SetHandler forces script execution on matching files",
     r"<Files(Match)?[^>]*>\s*SetHandler\s+(application/x-httpd-php|cgi-script|php\d?-script)",
     ["T1505.003"], FIX_CONFIG, False),
    ("CFG-HT-AUTOPREPEND", "config", "critical", "config", "auto_prepend_file / auto_append_file injection",
     r"(php_value\s+)?auto_(prepend|append)_file\s*=?\s*\S+", ["T1505.003", "T1546"], FIX_CONFIG, False),
    ("CFG-HT-ENGINEON", "config", "medium", "config", "php engine / CGI enabled in directory override",
     r"php_flag\s+engine\s+on|Options\s+\+ExecCGI", ["T1505.003"], FIX_CONFIG, False),
    ("CFG-WEBCONF-HANDLER", "config", "high", "config", "web.config registers script handler / inline code",
     r"<add\s+name=\"[^\"]*\"\s+path=\"\*\.(config|jpg|png|txt|gif)\"[^>]*verb|"
     r"<%[\s\S]{0,200}(Response\.Write|eval|Execute)|allowOverride=\"true\"[\s\S]{0,200}handlers",
     ["T1505.003"], FIX_CONFIG, False),
    ("CFG-HT-REDIRECT", "config", "medium", "config", "Conditional SEO-spam redirect by referer / UA",
     r"RewriteCond\s+%\{HTTP_(REFERER|USER_AGENT)\}\s+.{0,40}(google|bing|yahoo|baidu|yandex).{0,200}RewriteRule\s+\S+\s+https?://",
     ["T1036"], FIX_CONFIG, False),
]

_LANG_ALIASES = {"*": SCRIPT_LANGS | {"carrier"}}

def compile_rules(specs: List[Tuple[Any, ...]]) -> List[Dict[str, Any]]:
    rules: List[Dict[str, Any]] = []
    for spec in specs:
        rid, pack, sev, langs, title, pat, mitre, fix, taint = spec
        lang_set: set = set()
        for l in langs.split(","):
            l = l.strip()
            lang_set |= _LANG_ALIASES.get(l, {l})
        try:
            rx = re.compile(pat, re.I | re.S)
        except re.error as e:  # pragma: no cover — guarded so a bad rule never kills the tool
            sys.stderr.write(f"[rule {rid}] regex error: {e}\n")
            continue
        rules.append({
            "id": rid, "pack": pack, "severity": sev, "langs": lang_set,
            "langs_raw": langs, "title": title, "rx": rx, "mitre": mitre,
            "fix": fix, "need_taint": taint,
        })
    return rules

RULES: List[Dict[str, Any]] = compile_rules(RULE_SPECS)

# Heuristic rule metadata (non-regex detectors implemented in the engine)
HEURISTIC_RULES: List[Tuple[str, str, str, str, List[str]]] = [
    ("HEU-ENTROPY",    "medium", "High Shannon entropy for a script file",                 "heuristics", ["T1027"]),
    ("HEU-ISLAND",     "high",   "Island of obfuscation inside otherwise normal code",    "heuristics", ["T1027"]),
    ("HEU-LONGLINE",   "medium", "Extremely long single line in script",                  "heuristics", ["T1027"]),
    ("HEU-POLYGLOT",   "critical", "Server-side code embedded in image/static carrier",   "heuristics", ["T1036.008", "T1505.003"]),
    ("HEU-DOUBLEEXT",  "high",   "Double extension masquerade (e.g. shell.php.jpg)",      "heuristics", ["T1036.008"]),
    ("HEU-UPLOADDIR",  "high",   "Executable script inside an upload / media directory",  "heuristics", ["T1505.003", "T1105"]),
    ("HEU-HIDDEN",     "medium", "Hidden script file or dot-directory in web root",       "heuristics", ["T1564.001"]),
    ("HEU-RECENT",     "low",    "Script modified recently relative to its neighbours",  "heuristics", ["T1505.003"]),
    ("HEU-TIMESTOMP",  "medium", "Timestamp anomaly (ctime much newer than mtime)",       "heuristics", ["T1070.006"]),
    ("HEU-PERMS",      "low",    "World-writable script file",                            "heuristics", ["T1505.003"]),
    ("HEU-TINY",       "medium", "Tiny script dominated by an execution sink",            "heuristics", ["T1505.003"]),
    ("HEU-DECODED",    "high",   "Hidden sink revealed after static decode layer",        "heuristics", ["T1140", "T1027"]),
    ("HEU-NAME",       "medium", "File name matches common web-shell naming",             "heuristics", ["T1505.003", "T1036"]),
    ("HEU-NONPRINT",   "low",    "Unusual density of non-printable bytes in script",      "heuristics", ["T1027"]),
    ("HEU-COMBO",      "high",   "Multiple shell capabilities combined in one file",     "heuristics", ["T1505.003"]),
]

def all_rule_meta() -> List[Dict[str, Any]]:
    out = []
    for r in RULES:
        out.append({"id": r["id"], "pack": r["pack"], "severity": r["severity"],
                    "langs": r["langs_raw"], "title": r["title"], "mitre": r["mitre"],
                    "taint": r["need_taint"]})
    for rid, sev, title, pack, mitre in HEURISTIC_RULES:
        out.append({"id": rid, "pack": pack, "severity": sev, "langs": "*",
                    "title": title, "mitre": mitre, "taint": False})
    return out

def select_packs(spec: str) -> set:
    spec = (spec or "all").strip().lower()
    if spec in ("", "all", "*"):
        return set(PACKS)
    chosen, excluded = set(), set()
    for p in re.split(r"[,\s]+", spec):
        if not p:
            continue
        if p.startswith("-") or p.startswith("!"):
            excluded.add(p[1:])
        else:
            chosen.add(p)
    base = chosen if chosen else set(PACKS)
    unknown = (base | excluded) - set(PACKS)
    if unknown:
        raise ValueError(f"unknown pack(s): {', '.join(sorted(unknown))} "
                         f"(valid: {', '.join(PACKS)})")
    return base - excluded
