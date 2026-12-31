<h1 align="center">🦉 OWebShell</h1>

<p align="center"><b>Web Shell &amp; Backdoor Detector</b><br/>
signatures · sinks · obfuscation · uploaders · entropy · islands · score · grade · baseline · SARIF</p>

<p align="center">
  <img src="https://img.shields.io/badge/Platform-Linux-0a0a0a?style=flat-square&labelColor=b30000"/>
  <img src="https://img.shields.io/badge/Category-OForensics-0a0a0a?style=flat-square&labelColor=b30000"/>
  <img src="https://img.shields.io/badge/License-GPL--3.0--only-0a0a0a?style=flat-square&labelColor=b30000"/>
  <img src="https://img.shields.io/badge/Python-3.8%2B-0a0a0a?style=flat-square&labelColor=b30000"/>
  <img src="https://img.shields.io/badge/OwlSec-Toolkit-0a0a0a?style=flat-square&labelColor=b30000" alt="OwlSec Toolkit"/>
  <img src="https://img.shields.io/badge/Version-2.0.0-0a0a0a?style=flat-square&labelColor=b30000"/>
</p>

<p align="center">
  <a href="https://github.com/owlsecx/OWebShell/releases/tag/v2.0.0"><b>⬇️ Download v2.0.0</b></a> ·
  <a href="https://owlsec.org"><b>owlsec.org</b></a>
</p>

---

> ⚠️ **OFFLINE &amp; STRICTLY READ-ONLY.** OWebShell never modifies, quarantines
> or executes the files it scans and makes **no network calls**. Scan only
> content roots you are authorised to assess.

> ⚠️ **AUTHORISED USE ONLY** — Use only on systems and data you own or have
> explicit written permission to assess. Unauthorised use is illegal.

## 📌 Overview

OWebShell is an offline scanner that finds **web shells and backdoors** planted
in web content roots — PHP, ASP/ASPX, JSP/JSPX, Perl, Python and polyglot
carrier files (an image or document with code appended). It reads bytes only:
nothing is modified, moved or run.

Detection stacks several independent signals. **Signature rules** (organised
into packs) match known shell and sink patterns; a **sink** engine flags
dangerous calls (`eval`, `system`, `passthru`, deserialisation, …); an
**obfuscation / decode** engine walks layered `base64` / hex / rot13 / reverse /
`chr()` encodings and re-scans what it recovers; **uploader** and **path**
heuristics catch suspicious names and write-paths; **Shannon entropy** and
code-**island** analysis spot packed or hidden payloads.

Each file gets a weighted **malice score**, a **verdict** and the whole tree a
**letter grade** and security **posture**. Findings carry **MITRE ATT&CK** tags
(T1505.003, T1027, T1059 …) and remediation, support an **allowlist** and
**baseline diffing** (to show only what changed since a known-good snapshot), and
export to **TXT**, **Markdown**, **JSON**, **CSV** and **SARIF**.

## 💭 Why I built this

When a server gets popped, the web shell is usually one file in thousands, and it
is often obfuscated specifically so a grep won't find it. I wanted a scanner I
could point at a web root on a compromised box — read-only, no agent, no network
— that decodes the obfuscation instead of giving up on it, scores each file so I
know where to look first, and tells me in ATT&CK terms what each hit is, with a
baseline mode so a second run only surfaces what's new.

## ✨ Features

- **Languages** — PHP, ASP/ASPX, JSP/JSPX, Perl, Python + polyglot carriers
- **Rule packs** — signatures, dangerous sinks, uploaders, config tampering
- **Decode layers** — base64 / hex / rot13 / reverse / chr(), recursively re-scanned
- **Heuristics** — entropy, code islands, path & uploader, carrier/embedded detection
- **Scoring** — per-file malice score + verdict, tree-wide grade & posture
- **Baseline** — snapshot & diff to surface only new or changed findings
- **Allowlist** — known-good hashes, paths and rules; what it accepts stays listed
- **MITRE ATT&CK** — technique tags + remediation on every finding
- **Exports** — HTML, TXT, Markdown, JSON, CSV, SARIF
- **Read-only** — never writes, quarantines or executes; fully offline
- Interactive menu and full CLI, with a built-in demo corpus
- **Clear results** — nothing scanned is an error, never a good grade; hidden findings still count in the grade

## ⚙️ Requirements

- **OS:** Linux (Debian / Owl OS / Ubuntu / Kali / Arch)
- **Python:** 3.8+
- **Dependencies:** Python standard library only (no external pip packages required)

## 📥 Install

```bash
git clone https://github.com/owlsecx/OWebShell.git
cd OWebShell
pip install .           # installs the `OWebShell` command
# or: python3 -m owebshell
```

Pure standard library — no third-party dependencies.

## 🚀 Usage

```bash
OWebShell                               # interactive menu
OWebShell --path /var/www/html                  # scan a web root
OWebShell --path /var/www/html --format sarif -o report.sarif
OWebShell --path /var/www/html --min-severity high
OWebShell --demo                         # run against the built-in demo corpus
OWebShell --version
OWebShell --path /var/www/html --format html -o report.html
OWebShell --path /var/www/html --allowlist known-good.json
OWebShell --path /var/www/html --save-baseline before.json
OWebShell --path /var/www/html --diff before.json --fail-on-regression
```

## 🗂️ Project layout

A Python package (`owebshell/`): `identity`, `colours`, `ui`, `config_store`,
`severity`, `mitre`, `packs`, `rules`, `fileio`, `evidence`, `decode`,
`matching`, `heuristics`, `htmlkit`, `html_report`, `interrupt`, `allowlist`, `scoring`, `scanner`, `posture`,
`baseline`, `spinner`, `render`, `exporters`, `output`, `demo`, `interactive`,
`menu`, `cli` and `entry_point`.

---

## 🤝 Feedback and security

Report suspected vulnerabilities privately to **team@owlsec.org**. See the [security policy](https://github.com/owlsecx/owl-os/blob/main/SECURITY.md).

For non-security bugs and suggestions, [open an issue](https://github.com/owlsecx/OWebShell/issues). Pull requests are welcome.

---

## 📦 Part of OwlSec Toolkit

This tool is part of the [OwlSec collection](https://github.com/owlsecx/owl-os#tools) of 313 open-source tools. [Owl OS 1.0 Security Core](https://owlsec.org) includes 275+ original tools and 100+ industry-standard tools.

🔗 [owlsec.org](https://owlsec.org)

---

## ©️ License

© 2026 Khaled.s.Haddad / Owlsec LLC

Released under the [GNU General Public License v3.0 only](LICENSE) (SPDX: `GPL-3.0-only`).
