from __future__ import annotations

from typing import Dict

MITRE: Dict[str, str] = {
    "T1505.003": "Server Software Component: Web Shell",
    "T1505":     "Server Software Component",
    "T1027":     "Obfuscated Files or Information",
    "T1027.010": "Command Obfuscation",
    "T1140":     "Deobfuscate/Decode Files or Information",
    "T1059":     "Command and Scripting Interpreter",
    "T1059.004": "Unix Shell",
    "T1059.003": "Windows Command Shell",
    "T1059.006": "Python",
    "T1105":     "Ingress Tool Transfer",
    "T1190":     "Exploit Public-Facing Application",
    "T1071.001": "Application Layer Protocol: Web Protocols",
    "T1083":     "File and Directory Discovery",
    "T1005":     "Data from Local System",
    "T1041":     "Exfiltration Over C2 Channel",
    "T1070.006": "Indicator Removal: Timestomp",
    "T1036":     "Masquerading",
    "T1036.008": "Masquerade File Type",
    "T1564.001": "Hide Artifacts: Hidden Files and Directories",
    "T1546":     "Event Triggered Execution",
    "T1556":     "Modify Authentication Process",
    "T1110":     "Brute Force",
    "T1213":     "Data from Information Repositories",
    "T1090":     "Proxy",
    "T1573":     "Encrypted Channel",
    "T1068":     "Exploitation for Privilege Escalation",
}
