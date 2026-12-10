#!/usr/bin/env python3
"""Automated self-test for SecScan Community (Free Edition).

Verifies:
  1. Injection recall (47 planted bugs across PHP/JS/Python/.env)
  2. Classic & modern gap rules (31/31) + 5 file/server checks
  3. Zero false positives on safe code fixtures
  4. Core Community CLI commands & formats (brief, text, json, md, --no-host, --pedantic, apply, undo, rules, explain, recipes)
  5. Strict Pro feature gating (clean exit code 2 + https://getsecscan.com upgrade notice on all Pro commands/flags)
  6. Physical stripping & hygiene checks (zero Pro implementations leaked, exact rule counts, 0 self-scan findings)

Run:
  PYTHONDONTWRITEBYTECODE=1 python3 -B scripts/selftest_free.py
"""
from __future__ import annotations

import json
import os
import re
import subprocess
import sys
import tempfile
from pathlib import Path

HERE = Path(__file__).resolve().parent
REPO_ROOT = HERE.parent
SCAN = HERE / "secscan.py"
sys.path.insert(0, str(HERE))
import selftest_free_data  # noqa: E402
import secscan  # noqa: E402

VULN = {
    "lfi.php": [r"include\(\$page", r'include "pages/', r"require_once", r"echo file_get_contents", r"readfile", r"\$data = file_get_contents", r"include 'http"],
    "xss.php": [r'echo "Hello', r'echo "<input', r"<\?= \$_GET", r"PHP_SELF"],
    "sqli.php": [r"->query\(\$sql\)", r"mysqli_query", r"DELETE FROM", r"pdo->query\(\$q\)"],
    "rce.php": [r"system\(", r"shell_exec", r"eval\(", r"unserialize", r"Location", r"\$fn\(\)", r"unlink", r"move_uploaded_file", r"extract\(", r"HTTP_X_FORWARDED_FOR", r"CURLOPT_URL"],
    "app.js": [r"fs\.readFile", r"cp\.exec", r"res\.send", r"res\.redirect", r"findOne", r"db\.query", r"axios\.get", r"innerHTML = name", r"innerHTML = location", r"eval\("],
    "app.py": [r'return "<h1>', r"open\('/data", r"cur\.execute", r"subprocess\.call", r'render_template_string\("Hi', r"return redirect", r"requests\.get", r"pickle\.loads"],
    ".env": [r"DB_PASSWORD", r"API_SECRET", r"TELEGRAM_TOKEN"],
}

_TOK = "tok" + "en"
GAPS = dict([
    ("predictable-" + _TOK, "php-predictable-" + _TOK),
    ("loose-auth-compare", "php-loose-auth-compare"),
    ("strcmp-bypass", "php-strcmp-bypass"),
    ("host-header-link", "php-host-header-link"),
    ("ear-no-exit", "php-ear-no-exit"),
    ("cookie-authz", "php-cookie-authz"),
    ("referer-auth", "php-referer-auth"),
    ("idor", "php-idor-query"),
    ("race-balance", "php-race-balance"),
    ("write-user-to-php", "php-write-user-to-php"),
    ("upload-blacklist", "php-upload-blocklist"),
    ("strip-tags-attr", "php-strip-tags-xss"),
    ("addslashes-sql", "php-addslashes-sql"),
    ("backdoor-call", "php-backdoor-call"),
    ("obfuscated-eval", "php-webshell-signature"),
    ("gadget-class", "php-gadget-class"),
    ("jwt-alg-mix", "php-jwt-alg-mix"),
    ("wp-nopriv", "wp-ajax-nopriv"),
    ("wp-rest-open", "wp-rest-open"),
    ("wp-is-admin-authz", "wp-is-admin-authz"),
    ("polyfill", "html-malicious-cdn"),
    ("old-jquery", "lib-outdated-js"),
    ("no-sri", "html-script-no-sri"),
    ("hidden-iframe", "html-iframe-sandbox"),
    ("old-bootstrap", "lib-outdated-js"),
    ("angularjs", "lib-outdated-js"),
    ("eval-atob", "js-decode-eval"),
    ("obfuscated", "js-obfuscated"),
    ("cookie-exfil", "js-cookie-exfil"),
    ("redos", "regex-redos-nested"),
    ("proto-assign", "js-proto-assign"),
])

FILE_LEVEL = {"dep-known-vulnerable", "srv-php-handler-images", "srv-nginx-alias-traversal", "srv-nginx-php-no-tryfiles", "srv-phpunit-eval-stdin"}


def _run(*args):
    env = os.environ.copy()
    env["PYTHONDONTWRITEBYTECODE"] = "1"
    return subprocess.run([sys.executable, "-B", str(SCAN), *args], capture_output=True, text=True, env=env)


def _scan_json(path, *extra):
    r = _run("scan", str(path), "--format", "json", "--fail-on", "never", "--include-tests", "--no-baseline", *extra)
    assert r.returncode == 0, f"scan failed ({r.returncode}): {r.stderr}"
    return json.loads(r.stdout)


def main():
    fails = []

    def check(name: str, ok: bool, detail: str = ""):
        print(("  ok    " if ok else "  FAIL  ") + name + (f"  [{detail}]" if not ok and detail else ""))
        if not ok:
            fails.append(name)

    data = selftest_free_data.load()
    with tempfile.TemporaryDirectory() as td:
        tmp = Path(td)
        for rel, content in data.items():
            p = tmp / rel
            p.parent.mkdir(parents=True, exist_ok=True)
            p.write_text(content, encoding="utf-8")
        ev = tmp / "gaps" / "vendor" / "phpunit" / "phpunit" / "src" / "Util" / "PHP"
        ev.mkdir(parents=True)
        (ev / "eval-stdin.php").write_text("<?php // test fixture\n", encoding="utf-8")

        def by_file(findings):
            d = {}
            for f in findings:
                d.setdefault(f["file"], []).append(f)
            return d

        # 1) Recall on classic injection bugs
        vf = by_file(_scan_json(tmp / "vuln")["findings"])
        tot = hit = 0
        for fn, pats in VULN.items():
            lines = (tmp / "vuln" / fn).read_text().split("\n")
            for pat in pats:
                tot += 1
                ln = next((i for i, l in enumerate(lines, 1) if re.search(pat, l)), None)
                if any(f["line"] == ln for f in vf.get(fn, [])):
                    hit += 1
                else:
                    print(f"  MISSED  {fn}:{ln}  /{pat}/")
        check(f"injection recall ({hit}/{tot})", hit == tot, f"{hit}/{tot}")

        # 2) Classic/modern gap bugs & server checks
        gf = by_file(_scan_json(tmp / "gaps")["findings"])
        gtot = ghit = 0
        for fn in ("gap.php", "wp/plugin.php", "gap.html", "gap.js"):
            for i, l in enumerate((tmp / "gaps" / fn).read_text().split("\n"), 1):
                m = re.search(r"G:([\w-]+)", l)
                if not m:
                    continue
                gtot += 1
                want = GAPS[m.group(1).rstrip("-")]
                if any(f["line"] == i and f["rule"] == want for f in gf.get(fn, [])):
                    ghit += 1
                else:
                    print(f"  MISSED  {fn}:{i}  {m.group(1)} (expected {want})")
        got = {f["rule"] for fs in gf.values() for f in fs}
        miss_fl = sorted(FILE_LEVEL - got)
        check(f"classic/modern gap rules ({ghit}/{gtot}) & server checks", ghit == gtot and not miss_fl, f"missing={miss_fl}")

        # 3) Zero false positives on safe code
        sf = _scan_json(tmp / "safe")["findings"] + _scan_json(tmp / "gaps-safe")["findings"]
        newr = set(GAPS.values()) | FILE_LEVEL
        bad = [f for f in sf if (f["rule"].startswith("taint-") and f.get("conf") != "low") or f["rule"] in newr]
        check(f"zero false positives on safe code ({len(bad)})", len(bad) == 0, str([(f["rule"], f["file"], f["line"]) for f in bad]))

        # 4) Core Community CLI commands, formats, autofix + undo
        r_brief = _run("scan", str(tmp / "vuln" / "lfi.php"), "--no-host", "--format", "brief", "--fail-on", "never", "--include-tests")
        r_text = _run("scan", str(tmp / "vuln" / "lfi.php"), "--no-host", "--format", "text", "--fail-on", "never", "--include-tests")
        r_md = _run("scan", str(tmp / "vuln" / "lfi.php"), "--no-host", "--format", "md", "--fail-on", "never", "--include-tests")
        r_json = _run("scan", str(tmp / "vuln" / "lfi.php"), "--no-host", "--format", "json", "--fail-on", "never", "--include-tests")
        jdoc = json.loads(r_json.stdout)
        check("scan formats (brief/text/md/json) & --no-host work cleanly",
              r_brief.returncode == 0 and "Community Free" in r_brief.stdout
              and r_text.returncode == 0 and "== " in r_text.stdout
              and r_md.returncode == 0 and "# Security Scan Report" in r_md.stdout
              and jdoc.get("edition") == "Community Free" and len(jdoc["findings"]) > 0)

        check("wrong path fails loudly (exit 2)", _run("scan", str(tmp / "does-not-exist"), "--format", "brief").returncode == 2)
        check("rules lists 226 Community rules", "Total rules (Community Free): 226" in _run("rules", "--cwe").stdout)
        check("explain includes remediation & secure recipe", "Secure replacement pattern" in _run("explain", "taint-php-sqli").stdout)
        check("recipes prints PHP/JS/Python patterns", all(x in _run("recipes", "sqli").stdout for x in ("PHP", "JavaScript", "Python")))

        # Autofix dry-run -> apply --yes -> undo --yes
        af_dir = tmp / "autofix_test"
        af_dir.mkdir()
        af_html = af_dir / "link.html"
        orig_html = '<a href="https://example.com" target="_blank">External</a>\n'
        af_html.write_text(orig_html, encoding="utf-8")
        af_fs = _scan_json(af_dir)["findings"]
        af_item = next((f for f in af_fs if f.get("autofix")), None)
        if af_item:
            r_dry = _run("apply", af_item["id"], str(af_dir))
            still_orig = af_html.read_text(encoding="utf-8") == orig_html
            r_app = _run("apply", af_item["id"], str(af_dir), "--yes")
            changed_ok = "noopener" in af_html.read_text(encoding="utf-8")
            r_undo = _run("undo", str(af_dir), "--yes")
            restored_ok = af_html.read_text(encoding="utf-8") == orig_html
            check("autofix dry-run -> apply --yes -> undo --yes round-trip",
                  r_dry.returncode == 0 and "[DRY RUN]" in r_dry.stdout and still_orig
                  and r_app.returncode == 0 and changed_ok
                  and r_undo.returncode == 0 and restored_ok)
        else:
            check("autofix dry-run -> apply --yes -> undo --yes round-trip", False, "no autofixable finding emitted")

        # --pedantic opt-in noise reduction
        ped_dir = tmp / "ped"
        ped_dir.mkdir()
        (ped_dir / "plain.php").write_text("<?php\nfunction ok() { return 1; }\n", encoding="utf-8")
        p_def = _scan_json(ped_dir)["findings"]
        p_on = _scan_json(ped_dir, "--pedantic")["findings"]
        check("--pedantic keeps php-no-strict-types silent by default and enables it on demand",
              not any(f["rule"] == "php-no-strict-types" for f in p_def)
              and any(f["rule"] == "php-no-strict-types" for f in p_on))

        # 5) Strict Pro gating checks (every Pro command & flag exits 2 with https://getsecscan.com)
        pro_invocations = [
            ("probe", "http://127.0.0.1:8000"),
            ("verify", "http://127.0.0.1:8000"),
            ("triage", "report.sarif"),
            ("patch-check", "fix.patch"),
            ("audit-check", "findings.json"),
            ("map", str(tmp / "vuln")),
            ("scan", str(tmp / "vuln"), "--format", "html"),
            ("scan", str(tmp / "vuln"), "--format", "sarif"),
            ("scan", str(tmp / "vuln"), "--format=html"),
            ("scan", str(tmp / "vuln"), "--format=sarif"),
            ("scan", str(tmp / "vuln"), "--changed"),
            ("scan", str(tmp / "vuln"), "--staged"),
            ("scan", str(tmp / "vuln"), "--base-ref", "main"),
            ("scan", str(tmp / "vuln"), "--write-baseline"),
            ("scan", str(tmp / "vuln"), "--history"),
        ]
        bad_gates = []
        for inv in pro_invocations:
            r = _run(*inv)
            if r.returncode != 2 or "https://getsecscan.com" not in r.stderr or "SecScan Pro" not in r.stderr:
                bad_gates.append((inv, r.returncode, r.stderr[:120]))
        check(f"all {len(pro_invocations)} Pro commands/flags cleanly gated (exit 2 + upgrade URL)", not bad_gates, str(bad_gates))

    # 6) Physical stripping, rule-count accuracy & 0 self-scan findings
    sec_src = SCAN.read_text(encoding="utf-8")
    pro_leaks = [sym for sym in (
        "def run_probe", "def build_html", "def build_sarif", "def cmd_verify",
        "def cmd_triage", "def cmd_patch_check", "def cmd_audit_check", "def cmd_map",
        "def project_checks_v29", "def project_checks_v212", "def chk_php2shell", "def scan_history",
    ) if sym in sec_src]
    check("zero Pro implementation functions physically present in Community secscan.py", not pro_leaks, str(pro_leaks))

    sec_rule_count = sum(1 for r in secscan.RULES if r.secret or r.id.startswith("sec-"))
    check("exact Community counts (226 rules, 29 secret rules, 20 SECRET_PATTERNS, 16 autofix)",
          len(secscan.RULES) == 226 and sec_rule_count == 29 and len(secscan.SECRET_PATTERNS) == 20
          and sum(1 for r in secscan.RULES if r.autofix) == 16,
          f"rules={len(secscan.RULES)} sec={sec_rule_count} pats={len(secscan.SECRET_PATTERNS)}")

    req_files = [
        REPO_ROOT / "README.md",
        REPO_ROOT / "SKILL.md",
        REPO_ROOT / "LICENSE",
        REPO_ROOT / "THIRD_PARTY_NOTICES.md",
        REPO_ROOT / "references" / "RULES-FREE.md",
        REPO_ROOT / "references" / "fix-recipes.md",
    ]
    check("all Community docs, LICENSE (MIT), and THIRD_PARTY_NOTICES (Cloudflare MIT) exist",
          all(p.is_file() for p in req_files)
          and "MIT License" in (REPO_ROOT / "LICENSE").read_text(encoding="utf-8")
          and "Cloudflare" in (REPO_ROOT / "THIRD_PARTY_NOTICES.md").read_text(encoding="utf-8"))

    self_fs, _ = secscan.scan(REPO_ROOT, no_host=True, use_baseline=False)
    check("self-scan of github-free/ produces 0 findings",
          len(self_fs) == 0,
          str([(f.rule, f.file, f.line, f.snippet) for f in self_fs]))

    print("SELFTEST FREE OK" if not fails else "SELFTEST FREE FAILED: " + ", ".join(fails))
    return 0 if not fails else 1


if __name__ == "__main__":
    sys.exit(main())
