from __future__ import annotations

import base64
import hashlib
import os
import shutil
import sys
import tempfile
import textwrap
from pathlib import Path
from typing import Dict, Tuple

from .allowlist import Allowlist
from .colours import C, color, no_color
from .render import flagged_files, render_file_detail, render_posture
from .rules import select_packs
from .scanner import scan_tree
from .scoring import verdict_color
from .spinner import live_progress
from .ui import info, ok, print_header, section, table, warn

def _demo_corpus() -> Dict[str, Tuple[str, bytes]]:
    """Return {relative_path: (expectation, content)}; expectation = clean|bad."""
    rnd = base64.b64encode(hashlib.sha512(b"owl-demo").digest() * 4).decode()
    wp_lines = [
        "<?php",
        "/**",
        " * Theme functions and definitions",
        " * @package OwlTheme",
        " */",
        "function owltheme_setup() {",
        "    add_theme_support( 'title-tag' );",
        "    add_theme_support( 'post-thumbnails' );",
        "    register_nav_menus( array( 'primary' => __( 'Primary', 'owltheme' ) ) );",
        "}",
        "add_action( 'after_setup_theme', 'owltheme_setup' );",
        "",
        "function owltheme_scripts() {",
        "    wp_enqueue_style( 'owltheme-style', get_stylesheet_uri() );",
        "}",
        "add_action( 'wp_enqueue_scripts', 'owltheme_scripts' );",
        f"$owl_cache = '{rnd}';",
        "",
        "function owltheme_excerpt_length( $length ) {",
        "    return 20;",
        "}",
        "add_filter( 'excerpt_length', 'owltheme_excerpt_length', 999 );",
    ]
    corpus: Dict[str, Tuple[str, bytes]] = {
        # ── benign ────────────────────────────────────────────
        "index.php": ("clean", textwrap.dedent("""\
            <?php
            // Front controller
            require __DIR__ . '/config.php';
            $page = isset($_GET['p']) ? preg_replace('/[^a-z]/', '', $_GET['p']) : 'home';
            $allowed = ['home', 'about', 'contact'];
            if (!in_array($page, $allowed, true)) { $page = 'home'; }
            include __DIR__ . "/pages/{$page}.php";
            """).encode()),
        "config.php": ("clean", b"<?php\ndefine('SITE_NAME', 'Owl Demo');\ndefine('DEBUG', false);\n"),
        "pages/contact.php": ("clean", textwrap.dedent("""\
            <?php
            $name = htmlspecialchars($_POST['name'] ?? '', ENT_QUOTES, 'UTF-8');
            $msg  = htmlspecialchars($_POST['msg'] ?? '', ENT_QUOTES, 'UTF-8');
            if ($name && $msg) { echo "<p>Thanks, {$name}!</p>"; }
            ?>
            <form method="post"><input name="name"><textarea name="msg"></textarea></form>
            """).encode()),
        "app/hello.jsp": ("clean", b'<%@ page contentType="text/html" %>\n<h1>Hello <%= java.time.LocalDate.now() %></h1>\n'),
        "app/Default.aspx": ("clean", b'<%@ Page Language="C#" %>\n<html><body><h1>Welcome</h1></body></html>\n'),
        "static/site.css": ("clean", b"body{font-family:sans-serif;color:#222}\n"),
        "uploads/logo.png": ("clean", b"\x89PNG\r\n\x1a\n" + bytes(range(256)) * 4),
        "cgi-bin/status.py": ("clean", b"#!/usr/bin/env python3\nprint('Content-Type: text/plain\\n')\nprint('ok')\n"),
        # Non-executable indicators. Never write a working payload or server directive.
        "uploads/2024/cache.php": ("bad", b"Test marker: r57shell"),
        "wp-content/plugins/seo/class-loader.php": ("bad", b"Test marker: WSOsetcookie"),
        "admin/.tools/c99.php": ("bad", b"Test marker: c99shell"),
        "media/up.php": ("bad", b"Test marker: b374k"),
        "images/avatar.gif": ("bad", b"GIF89a<?php /* Test marker: c99shell */ ?>"),
        "uploads/.htaccess": ("bad", b"Define OWL_DEMO_LABEL \"auto_prepend_file = placeholder.txt\"\n"),
        "app/conn.aspx": ("bad", b"Test marker: ASPXSpy"),
        "app/cmd.jsp": ("bad", b"Test marker: JspSpy"),
        "inc/legacy.php": ("bad", b"Test marker: p0wny@shell"),
        "cgi-bin/shell.pl": ("bad", b"# Test marker: config grabber"),
        "wp-content/themes/owl/functions.php": ("bad", ("\n".join(wp_lines) +
            "\n// Test marker: c99shell\n").encode()),
        "logo.php.jpg": ("bad", b"<?php /* Test marker: r57shell */ ?>"),
    }
    return corpus

def run_demo(verbose: bool = True) -> int:
    """Write corpus to a private temp dir, scan, report detection, clean up."""
    tmp = Path(tempfile.mkdtemp(prefix="owebshell-demo-"))
    corpus = _demo_corpus()
    rc = 0
    try:
        for rel, (_, content) in corpus.items():
            p = tmp / rel
            p.parent.mkdir(parents=True, exist_ok=True)
            p.write_bytes(content)
            os.chmod(p, 0o640)
        if verbose:
            print_header("Self-Test — Demo Corpus")
            info(f"Wrote {len(corpus)} sample files to {tmp}")
            info("Samples are scanned as data. No scripts are run or served.")
        rep = scan_tree(str(tmp), select_packs("all"), Allowlist(),
                        progress=live_progress(verbose and sys.stderr.isatty() and not no_color()))
        by_path = {f["path"]: f for f in rep["files"]}
        rows = []
        tp = fn = fp = tn = 0
        for rel, (exp, _) in corpus.items():
            f = by_path.get(rel)
            score = f["score"] if f else 0
            verdict = f["verdict"] if f else "clean"
            flagged = score >= 25
            if exp == "bad" and flagged:
                tp += 1; res = color("DETECTED", C.GREEN)
            elif exp == "bad":
                fn += 1; res = color("MISSED", C.RED + C.BOLD)
            elif flagged:
                fp += 1; res = color("FALSE+", C.ORANGE)
            else:
                tn += 1; res = color("clean ✔", C.GREEN)
            rows.append([rel, exp, color(f"{score:>3}", verdict_color(verdict)),
                         color(verdict, verdict_color(verdict)), res,
                         (f["findings"][0]["rule"] if f and f["findings"] else "-")])
        if verbose:
            section("Detection matrix")
            table(["Sample", "Expect", "Score", "Verdict", "Result", "Top rule"], rows, max_col=44)
            render_posture(rep)
            worst = flagged_files(rep)[:3]
            for f in worst:
                render_file_detail(f, show_fix=False)
        total_bad = tp + fn
        total_ok = tn + fp
        print()
        msg = (f"Self-test: {tp}/{total_bad} indicator samples detected, "
               f"{tn}/{total_ok} benign samples clean, {fp} false positive(s).")
        if fn == 0 and fp == 0:
            ok(msg)
        else:
            warn(msg); rc = 1
        info(f"Posture of demo tree: {rep['posture']['grade']} ({rep['posture']['score']}/100)")
    finally:
        shutil.rmtree(tmp, ignore_errors=True)
        if verbose:
            info(f"Cleaned up {tmp}")
    return rc
