#!/usr/bin/env python3
"""
SecScan Community (Free Edition) — Zero-dependency static security scanner & autofix engine.

Built by DimaJahiz S.A.R.L. (https://getsecscan.com).

Included in Community (Free):
  * Core Static SAST (PHP, JavaScript/TypeScript, Python, HTML/Templates, Shell, Docker, Nginx/Apache, WordPress basics)
  * 3-Language Sanitizer-Aware Taint Engine (PHP, JavaScript/TypeScript, Python)
  * Core Secrets Engine (essential provider tokens + Shannon entropy & .env detection, strictly redacted)
  * Safe single-line autofixes with automatic backup & syntax verification (`apply`, `undo`, `fix`)
  * Output formats: brief, text, json, md

Need 971 rules, 63 secret signatures, Native Offline MCP Server (`mcp serve`), Enterprise Server Guardian (server-audit CIS/ISO/SOC2/PCI), 6-language taint + cross-file taint, Offline SBOM,
Weak Crypto + Post-Quantum (--pqc) Crypto-BOM, 2026 KEV/0-day threat packs, Engine 2 (`secscan graph` offline
codebase knowledge & attack-surface graph), live HTTP/TLS surface probing (`probe`), Executive HTML & GitHub
Code Scanning SARIF 2.1.0 reports, PR git-diff scanning (`--changed`/`--staged`), SARIF `triage`, 3-gate
`patch-check`, 3 Pro AI skills (`scan-audit-fix`, `surface-pentest-harden`, `secure-fullstack-architect`),
Local `127.0.0.1` Web Console & weekly threat updates?
  -> SecScan Pro (Founder's Edition): https://getsecscan.com

Usage:
  python3 secscan.py scan [PATH] [--format brief|text|json|md] [--min-severity low|med|high] [--no-host]
  python3 secscan.py apply ID [PATH] [--yes]
  python3 secscan.py undo [PATH] [--yes]
  python3 secscan.py fix [PATH]
  python3 secscan.py rules [--cwe]
  python3 secscan.py explain RULE_ID
  python3 secscan.py recipes [TOPIC]
"""
from __future__ import annotations

import argparse
import dataclasses
import hashlib
import json
import math
import os
import re
import shutil
import subprocess
import sys
import time
from pathlib import Path
from typing import Callable, Optional

VERSION = "2.45.0"
EDITION = "Community Free"
PRO_URL = "https://getsecscan.com"
SEV_ORDER = {"HIGH": 3, "MED": 2, "LOW": 1}
_PEDANTIC_RULES = {"php-no-strict-types"}
MAX_FILE = 4_000_000
MAX_LINE = 5000

def _cfg_bool(val, default: bool = False) -> bool:
    if isinstance(val, bool):
        return val
    if isinstance(val, (int, float)):
        return bool(val)
    if isinstance(val, str):
        low = val.strip().lower()
        if low in ("1", "true", "yes", "on"):
            return True
        if low in ("0", "false", "no", "off", ""):
            return False
    return default


def _strip_rel_prefix(path_str: str) -> str:
    """Normalize slashes and remove leading './' prefixes without corrupting dotfiles (.env, .github/...)."""
    s = str(path_str or "").replace("\\", "/")
    while s.startswith("./"):
        s = s[2:]
    return s

EXCLUDE_DIRS = {
    ".git", ".hg", ".svn", "node_modules", "vendor", "bower_components",
    ".idea", ".vscode", "__pycache__", ".venv", "venv", "dist", "build",
    ".next", ".nuxt", "coverage", ".secscan", ".agents", ".agent", ".cache",
    ".turbo", ".serverless", "storage/framework", "var/cache"
}

SKIP_FILES = re.compile(
    r"(?i)(package-lock\.json|composer\.lock|yarn\.lock|pnpm-lock\.yaml|"
    r"\.min\.(js|css)|\.bundle\.(js|css)|\.map|\.svg|\.woff2?|\.ttf|\.eot)$"
)

TEST_PATH = re.compile(
    r"(?i)(^|/)(tests?|spec|specs|__tests__|fixtures|mocks|testdata)(/|$)|\.(test|spec)\.[a-z]+$"
)

WEBROOT_NAMES = {
    "public", "public_html", "www", "htdocs", "html", "web", "wwwroot", "httpdocs"
}

# File extensions by category
PHP = {".php", ".phtml", ".inc", ".php5", ".php7", ".php8", ".phps"}
JS = {".js", ".mjs", ".cjs", ".jsx", ".ts", ".tsx", ".vue", ".svelte", ".astro"}
HTML = {".html", ".htm", ".phtml", ".php", ".vue", ".svelte", ".twig", ".tpl", ".blade.php"}
PY = {".py", ".pyw"}
GO = {".go"}
JAVA = {".java", ".kt", ".scala"}
RUBY = {".rb", ".erb", ".rake"}
CSHARP = {".cs"}
RUST = {".rs"}
SWIFT = {".swift", ".m", ".mm"}
CPP = {".c", ".cc", ".cpp", ".cxx", ".h", ".hpp"}
TF = {".tf", ".tfvars"}
K8S = {".yml", ".yaml"}
GQL = {".graphql", ".gql"}
SHELL = {".sh", ".bash", ".zsh"}
DOCKER = {"dockerfile", "containerfile"}
CFG = {
    ".env", ".ini", ".yml", ".yaml", ".json", ".conf", ".cfg", ".toml",
    ".properties", ".xml", ".htaccess", ".conf"
}
WEB = JS | HTML | PHP


# ----------------------------------------------------------------------------------------------
# Data Model
# ----------------------------------------------------------------------------------------------

@dataclasses.dataclass
class Rule:
    id: str
    sev: str
    title: str
    rx: Optional[re.Pattern]
    exts: Optional[set]
    why: str
    fix: str
    cwe: str = ""
    owasp: str = ""
    keep: Optional[Callable[[str, re.Match], bool]] = None
    autofix: Optional[Callable[[str], Optional[str]]] = None
    comments: bool = False
    secret: bool = False
    file_check: Optional[Callable] = None
    skip_path: Optional[re.Pattern] = None
    conf: str = "med"


@dataclasses.dataclass
class Finding:
    id: str
    rule: str
    sev: str
    title: str
    file: str
    line: int
    snippet: str
    why: str
    fix: str
    cwe: str
    owasp: str
    autofix: bool
    preview: Optional[dict] = None
    conf: str = "med"


RULES: list[Rule] = []


def R(
    id: str,
    sev: str,
    title: str,
    pat: Optional[str],
    exts: Optional[set],
    why: str,
    fix: str,
    cwe: str = "",
    owasp: str = "A01:2021",
    flags: int = 0,
    keep: Optional[Callable] = None,
    autofix: Optional[Callable] = None,
    comments: bool = False,
    secret: bool = False,
    file_check: Optional[Callable] = None,
    skip_path: Optional[str] = None,
    conf: str = "med"
):
    compiled_rx = re.compile(pat, flags) if pat else None
    compiled_skip = re.compile(skip_path) if skip_path else None
    RULES.append(Rule(
        id=id, sev=sev, title=title, rx=compiled_rx, exts=exts, why=why, fix=fix,
        cwe=cwe, owasp=owasp, keep=keep, autofix=autofix, comments=comments,
        secret=secret, file_check=file_check, skip_path=compiled_skip, conf=conf
    ))


def sub_fix(pattern: str, repl: str, flags: int = 0, guard: Optional[Callable] = None):
    rx = re.compile(pattern, flags)
    def f(line: str) -> Optional[str]:
        if guard and not guard(line):
            return None
        new = rx.sub(repl, line)
        return new if new != line else None
    return f


def multi_fix(*fixes):
    def f(line: str) -> Optional[str]:
        cur = line
        for fx in fixes:
            n = fx(cur)
            if n:
                cur = n
        return cur if cur != line else None
    return f


def entropy(s: str) -> float:
    if not s:
        return 0.0
    freq = {c: s.count(c) for c in set(s)}
    return -sum((n / len(s)) * math.log2(n / len(s)) for n in freq.values())


PLACEHOLDER = re.compile(
    r"(?i)(your[_\-]|xxx|example|changeme|change_me|placeholder|dummy|sample|<[^>]+>|\{\{|\$\{|%\(|\*{3,}|todo|insert|^\$|^env\(|test_token|fake)"
)

ESCAPERS = re.compile(
    r"htmlspecialchars|htmlentities|\be\(|Html::e|esc_\w*|esc_html|esc_attr|sec_str|"
    r"\(int\)|\(float\)|intval|floatval|json_encode|js_str|filter_var|absint|number_format|"
    r"DOMPurify\.sanitize|sanitizeHtml|escapeHtml|he\.encode|encodeURIComponent"
)



# ----------------------------------------------------------------------------------------------
# 1. Core Secrets & Credentials Engine (Community Edition — 20 provider signatures + entropy)
# ----------------------------------------------------------------------------------------------

SECRET_PATTERNS = {
    # Payment gateways
    "sec-stripe-live": (r"\b(?:sk|rk)_live_[0-9A-Za-z]{16,}\b", "HIGH", "Stripe LIVE secret key in source", "CWE-798"),
    "sec-stripe-webhook": (r"\bwhsec_[0-9A-Za-z]{16,}\b", "HIGH", "Stripe webhook signing secret in source", "CWE-798"),
    "sec-stripe-test": (r"\bsk_test_[0-9A-Za-z]{16,}\b", "MED", "Stripe test secret key in source", "CWE-798"),

    # Cloud providers
    "sec-aws-access-key": (r"\b(?:AKIA|ASIA|AROA|AIDA)[0-9A-Z]{16}\b", "HIGH", "AWS access key id in source", "CWE-798"),
    "sec-aws-secret-key": (r"""(?i)aws[_\-]?secret[_\-]?(?:access)?[_\-]?key['"\s:=]+['"]?([A-Za-z0-9/+=]{40})['"]?""", "HIGH", "AWS secret access key in source", "CWE-798"),
    "sec-google-api": (r"\bAIza[0-9A-Za-z_\-]{35}\b", "HIGH", "Google API key in source", "CWE-798"),
    "sec-google-oauth": (r"\b[0-9]+-[0-9A-Za-z_]{32}\.apps\.googleusercontent\.com\b", "MED", "Google OAuth client ID in source", "CWE-798"),
    "sec-gcp-service-account": (r'"type":\s*"service_account"', "HIGH", "GCP service account JSON credentials in source", "CWE-798"),

    # VCS & Developer tokens
    "sec-github-token": (r"\b(?:ghp|gho|ghu|ghs|ghr)_[A-Za-z0-9]{30,}\b", "HIGH", "GitHub token in source", "CWE-798"),
    "sec-gitlab-token": (r"\bglpat-[0-9a-zA-Z_-]{20,}\b", "HIGH", "GitLab personal access token in source", "CWE-798"),

    # AI providers
    "sec-openai-key": (r"\bsk-(?:proj-|svcacct-)?[A-Za-z0-9_-]{32,}\b", "HIGH", "OpenAI secret API key in source", "CWE-798"),
    "sec-anthropic-key": (r"\bsk-ant-[A-Za-z0-9_-]{32,}\b", "HIGH", "Anthropic Claude API key in source", "CWE-798"),

    # Messaging & Email
    "sec-slack-token": (r"\bxox[abprs]-[0-9A-Za-z\-]{10,}\b", "HIGH", "Slack token in source", "CWE-798"),
    "sec-slack-webhook": (r"https://hooks\.slack\.com/services/T[0-9A-Z]{8}/B[0-9A-Z]{8}/[0-9A-Za-z]{24}", "HIGH", "Slack Incoming Webhook URL in source", "CWE-798"),
    "sec-discord-webhook": (r"https://(?:ptb\.|canary\.)?discord(?:app)?\.com/api/webhooks/[0-9]{17,19}/[A-Za-z0-9_-]{60,}", "HIGH", "Discord Webhook URL in source", "CWE-798"),
    "sec-telegram-bot": (r"\b[0-9]{9,10}:AA[0-9A-Za-z_-]{33}\b", "HIGH", "Telegram Bot token in source", "CWE-798"),
    "sec-sendgrid-key": (r"\bSG\.[0-9A-Za-z_-]{22}\.[0-9A-Za-z_-]{43}\b", "HIGH", "SendGrid API key in source", "CWE-798"),
    "sec-mailgun-key": (r"\bkey-[0-9a-zA-Z]{32}\b", "HIGH", "Mailgun API key in source", "CWE-798"),

    # Cryptography & Tokens
    "sec-private-key": (r"-----BEGIN (?:RSA |EC |DSA |OPENSSH |PGP )?PRIVATE KEY", "HIGH", "Private key file/content in source", "CWE-798"),
    "sec-jwt": (r"\beyJ[A-Za-z0-9_\-]{10,}\.eyJ[A-Za-z0-9_\-]{10,}\.[A-Za-z0-9_\-]{10,}\b", "MED", "Hardcoded JSON Web Token (JWT) in source", "CWE-798"),
}

for _id, (_pat, _sev, _title, _cwe) in SECRET_PATTERNS.items():
    R(
        _id, _sev, _title, _pat, None,
        "Committed credentials leak through git history, logs, forks and backups; compromise allows account takeover.",
        "Revoke/rotate the secret IMMEDIATELY, move it to environment variables (.env gitignored) or secrets vault.",
        cwe=_cwe, owasp="A07:2021", comments=True, secret=True
    )

GENERIC_SECRET = re.compile(
    r"""(?ix)
    (?P<name>\b[\w.\-]{0,40}(?:secret|token|passw(?:or)?d|passwd|pwd|(?<![a-z])pass(?![a-z])|api[_\-]?key|apikey|private[_\-]?key|auth[_\-]?key|access[_\-]?key)[\w.\-]{0,40})
    ['"\]]?\s*(?:=>|[:=,(])\s*['"](?P<val>[^'"\s]{8,})['"]"""
)


def _generic_keep(line: str, m: re.Match) -> bool:
    v = m.group("val")
    if PLACEHOLDER.search(v) or v.startswith(("http://", "https://", "/", "./", "$", "@", "{{")):
        return False
    if re.fullmatch(r"[A-Za-z_]+", v) and len(set(v)) < 7:
        return False
    return entropy(v) >= 2.8 and len(set(v)) >= 6


R(
    "sec-hardcoded-secret", "HIGH", "Hard-coded password/token/API key literal", None, None,
    "Hardcoded credential literals in source files leak into VCS and error reports.",
    "Store in environment variables (.env) or dedicated secret management service. Rotate exposed secret.",
    cwe="CWE-798", owasp="A07:2021", keep=_generic_keep, comments=False, secret=True
)
RULES[-1].rx = GENERIC_SECRET

R(
    "sec-db-url-creds", "HIGH", "Database connection string with embedded password",
    r"\b[a-z][a-z0-9+.\-]*://[^\s:/@'\"]+:([^\s@'\"/]{3,})@[^\s'\"/]+", None,
    "Credentials inside database connection URLs leak via error pages, process lists and logs.",
    "Inject credentials via separate env vars (DB_USER, DB_PASS) and construct connection dynamically.",
    cwe="CWE-798", owasp="A07:2021",
    keep=lambda l, m: not PLACEHOLDER.search(m.group(1)) and m.group(1).lower() not in {"password", "pass", "secret"},
    secret=True
)


# ----------------------------------------------------------------------------------------------
# 2. PHP Security Rules (Comprehensive LFI, RFI, SQLi, XSS, SSRF, Uploads, RCE, Deserialization)
# ----------------------------------------------------------------------------------------------

NOT_METHOD = r"(?<![\w$>:])"

# Local & Remote File Inclusion (LFI / RFI)
R(
    "php-lfi-include-var", "HIGH", "Dynamic include/require with variable path (LFI / RFI)",
    r"\b(?:include|require)(?:_once)?\s*\(?\s*\$(?!this->)\w+", PHP,
    "User-manipulated variables in include/require statements allow Local/Remote File Inclusion and code execution.",
    "Use a strict allow-list map ($routes = ['home' => 'home.php']), or only include static relative paths.",
    cwe="CWE-98", owasp="A03:2021"
)

R(
    "php-lfi-file-get", "HIGH", "file_get_contents / readfile with direct user input (Path Traversal / LFI)",
    NOT_METHOD + r"(?:file_get_contents|readfile|file|fopen|readlink)\s*\(\s*(?:\$_|\$[a-zA-Z0-9_]*path|\$[a-zA-Z0-9_]*file)[^)]*\)", PHP,
    "Reading file paths controlled by user input enables arbitrary file disclosure (/etc/passwd, .env, DB dumps).",
    "Use basename(), realpath() with strict base directory validation (str_starts_with), and check against allowlist.",
    cwe="CWE-22", owasp="A01:2021",
    keep=lambda l, m: not ESCAPERS.search(l) and "dirname(" not in l and "__DIR__" not in l
)

R(
    "php-path-traversal-delete", "HIGH", "unlink / unlink_recursive with variable path (Arbitrary File Deletion)",
    NOT_METHOD + r"(?:unlink|rmdir)\s*\(\s*\$_(?:GET|POST|REQUEST|COOKIE)", PHP,
    "Passing unvalidated user input to unlink allows attackers to delete critical system or app files.",
    "Validate path using realpath() and ensure target starts strictly inside expected upload/temp directory.",
    cwe="CWE-73", owasp="A01:2021"
)

# SQL Injection (PDO, MySQLi, PostgreSQL)
R(
    "php-sqli-interp", "HIGH", "SQL query built with string interpolation or concatenation",
    r"""->(?:query|exec|prepare)\s*\(\s*(?:"[^"]*(?<!\\)\$\w|'[^']*'\s*\.\s*\$|"[^"]*"\s*\.\s*\$)|mysqli_query\s*\([^,]+,\s*(?:"[^"]*\$|'[^']*\.\s*\$)""", PHP,
    "Concatenating or interpolating variables into SQL queries causes SQL Injection.",
    "Use PDO or MySQLi prepared statements with bound parameters (? or :named). Validate identifiers with allow-lists.",
    cwe="CWE-89", owasp="A03:2021"
)

R(
    "php-sqli-superglobal", "HIGH", "Direct superglobal variable ($ _GET / $ _POST) inside SQL method call",
    r"->(?:query|exec|prepare)\s*\([^;]*\$_(?:GET|POST|REQUEST|COOKIE)", PHP,
    "Direct injection of raw user HTTP input into database queries guarantees critical SQL injection.",
    "Never pass superglobals directly into SQL queries. Prepare query first and bind variables.",
    cwe="CWE-89", owasp="A03:2021"
)

R(
    "php-mysql-legacy", "HIGH", "Deprecated & vulnerable mysql_* extension function",
    r"\bmysql_(?:query|connect|fetch_\w+|real_escape_string|select_db|num_rows)\s*\(", PHP,
    "The old ext/mysql API was removed in PHP 7.0 and does not support parameterized prepared statements.",
    "Migrate to PDO (PHP Data Objects) with prepared statements: $pdo->prepare(...)->execute(...).",
    cwe="CWE-89", owasp="A03:2021"
)

# Remote Code Execution (RCE) & Command Injection
R(
    "php-eval", "HIGH", "eval() or create_function() — arbitrary code execution",
    r"\b(?:eval|create_function)\s*\(", PHP,
    "Any untrusted string supplied to eval() executes arbitrary PHP code with full server permissions.",
    "Eliminate eval completely. Use lookup maps, match expressions, or native data structures.",
    cwe="CWE-95", owasp="A03:2021"
)

R(
    "php-assert-string", "HIGH", "assert() with string argument (eval alias in older PHP)",
    r"\bassert\s*\(\s*['\"\$]", PHP,
    "Calling assert() with string expressions invokes eval() in PHP <= 7.1, permitting RCE.",
    "Pass boolean expressions only or use proper unit test assertions.",
    cwe="CWE-95", owasp="A03:2021"
)

R(
    "php-shell", "HIGH", "System command execution function (Command Injection)",
    NOT_METHOD + r"(?:shell_exec|exec|system|passthru|proc_open|popen|pcntl_exec)\s*\(|`[^`]*\$[^`]*`", PHP,
    "Shell execution functions accept untrusted user inputs leading to Remote Command Execution (RCE).",
    "Avoid system shell entirely. If mandatory, pass fixed binary, validate arguments with regex and use escapeshellarg().",
    cwe="CWE-78", owasp="A03:2021"
)

R(
    "php-preg-replace-e", "HIGH", "preg_replace with /e modifier (eval flag)",
    r"""preg_replace\s*\(\s*['"][^'"]*\/[a-z]*e[a-z]*['"]""", PHP,
    "The /e (eval) modifier evaluates replacement strings as PHP code, leading to arbitrary code execution.",
    "Replace with preg_replace_callback() and a safe closure callback function.",
    cwe="CWE-95", owasp="A03:2021"
)

# Insecure Deserialization (PHP Object Injection)
R(
    "php-unserialize", "HIGH", "unserialize() without allowed_classes => false",
    NOT_METHOD + r"unserialize\s*\((?![^;]*['\"]allowed_classes['\"]\s*=>\s*false)", PHP,
    "Unserializing untrusted input triggers magic methods (__destruct, __wakeup) allowing POP gadget RCE.",
    "Use json_decode() for data exchange. If unserialize is required, set ['allowed_classes' => false].",
    cwe="CWE-502", owasp="A08:2021"
)

# Cross-Site Scripting (XSS)
R(
    "php-echo-superglobal", "HIGH", "Direct unescaped superglobal output (Reflected XSS)",
    r"(?:\becho\b|\bprint\b|<\?=)\s*[^;\n]*\$_(?:GET|POST|REQUEST|COOKIE|SERVER)\b", PHP,
    "Directly rendering request parameters allows attackers to execute malicious JavaScript in victims' browsers.",
    "Wrap output in htmlspecialchars($var, ENT_QUOTES | ENT_SUBSTITUTE, 'UTF-8') or a trusted e() helper.",
    cwe="CWE-79", owasp="A03:2021",
    keep=lambda l, m: not ESCAPERS.search(l)
)

R(
    "php-echo-row", "MED", "Direct unescaped database row output (Potential Stored XSS)",
    r"(?:\becho\b|\bprint\b|<\?=)\s*[^;\n]*\$(?:row|user|item|data|post|record)\[['\"][a-zA-Z0-9_-]+['\"]\]", PHP,
    "Displaying database contents in HTML without escaping leads to Stored XSS if data originated from user input.",
    "Escape with htmlspecialchars($row['field'], ENT_QUOTES | ENT_SUBSTITUTE, 'UTF-8').",
    cwe="CWE-79", owasp="A03:2021",
    keep=lambda l, m: not ESCAPERS.search(l)
)

# Server-Side Request Forgery (SSRF)
R(
    "php-ssrf-superglobal", "HIGH", "Outbound HTTP request with user-supplied URL (SSRF)",
    NOT_METHOD + r"(?:file_get_contents|curl_init|fopen|get_headers|readfile|simplexml_load_file)\s*\(\s*\$_(?:GET|POST|REQUEST)", PHP,
    "Allowing users to specify target URLs lets attackers probe internal network services, cloud metadata (169.254.169.254) and localhost.",
    "Enforce strict host allowlist, validate IP is not private/reserved (filter_var with FILTER_FLAG_NO_PRIV_RANGE), disable redirects.",
    cwe="CWE-918", owasp="A10:2021"
)

# XML External Entity (XXE)
R(
    "php-xxe", "HIGH", "XML parsing without disabling external entity resolution (XXE)",
    r"(?:simplexml_load_string|simplexml_load_file|DOMDocument::loadXML)\s*\((?![^)]*LIBXML_NONET)", PHP,
    "Parsing XML with external entities enabled allows file reading (/etc/passwd), SSRF and denial of service.",
    "Disable entity loading with libxml_disable_entity_loader(true) or pass LIBXML_NONET flag.",
    cwe="CWE-611", owasp="A05:2021"
)

# Insecure File Uploads
R(
    "php-upload-name", "HIGH", "Uploaded file saved using client-supplied name",
    r"move_uploaded_file\s*\([^)]*\$_FILES\[[^\]]*\]\[\s*['\"]name['\"]\s*\]", PHP,
    "Preserving client-provided filename enables directory traversal and uploading executable webshells (.php).",
    "Generate random filename (bin2hex(random_bytes(16))), strictly validate extension against allowlist, store outside webroot.",
    cwe="CWE-434", owasp="A01:2021"
)

# Open Redirect & Header Injection
R(
    "php-open-redirect", "HIGH", "HTTP Location redirect header with user-controlled input",
    r"""header\s*\(\s*["']Location:[^)]*\$_(?:GET|POST|REQUEST)""", PHP,
    "Unvalidated redirect targets enable attackers to craft phishing links on your trusted domain.",
    "Restrict redirects to local relative paths (starting with '/') or validate host against fixed whitelist.",
    cwe="CWE-601", owasp="A01:2021"
)

# TLS & Cryptography
R(
    "php-curl-noverify", "HIGH", "cURL SSL certificate verification disabled",
    r"CURLOPT_SSL_VERIFY(?:PEER|HOST)\s*,\s*(?:false|0|1)\b", PHP,
    "Disabling SSL verification leaves connections vulnerable to Man-in-the-Middle (MITM) attacks and credential theft.",
    "Enable CURLOPT_SSL_VERIFYPEER = true and CURLOPT_SSL_VERIFYHOST = 2.",
    cwe="CWE-295", owasp="A02:2021",
    autofix=multi_fix(
        sub_fix(r"(CURLOPT_SSL_VERIFYPEER\s*,\s*)(?:false|0)\b", r"\g<1>true"),
        sub_fix(r"(CURLOPT_SSL_VERIFYHOST\s*,\s*)(?:false|0|1)\b", r"\g<1>2")
    )
)

R(
    "php-weak-hash", "MED", "Insecure hashing algorithm (md5 / sha1) for sensitive data",
    NOT_METHOD + r"(?:md5|sha1)\s*\(", PHP,
    "MD5 and SHA1 are cryptographically broken and vulnerable to fast collision & dictionary attacks.",
    "For passwords use password_hash(..., PASSWORD_ARGON2ID). For tokens or signatures use hash_hmac('sha256', ...).",
    cwe="CWE-328", owasp="A02:2021",
    keep=lambda l, m: "cache" not in l.lower() and "etag" not in l.lower()
)

R(
    "php-weak-rand", "MED", "Insecure pseudo-random generator for security tokens",
    NOT_METHOD + r"(?:rand|mt_rand|uniqid|lcg_value|mt_srand|srand)\s*\(", PHP,
    "mt_rand and uniqid are predictable; attackers can deduce reset tokens, session IDs or CSRF tokens.",
    "Use cryptographically secure random_int() or random_bytes().",
    cwe="CWE-338", owasp="A02:2021",
    autofix=sub_fix(
        NOT_METHOD + r"(?:mt_)?rand\s*\(\s*([^(),]+?)\s*,\s*([^(),]+?)\s*\)",
        r"random_int(\1, \2)",
        guard=lambda l: "random_int" not in l
    )
)

R(
    "php-token-compare", "MED", "Loose string comparison on tokens or signatures (Timing Attack)",
    r"\$\w*(?:hmac|hash|token|signature|sig|secret)\w*\s*(?:===?|!==?)\s*\$" r"|\$\w+\s*(?:===?|!==?)\s*\$\w*(?:hmac|token|signature)\w*" r"|\$\w+\[\s*['\"][^'\"]*(?:hmac|hash|token|signature|sig|secret)[^'\"]*['\"]\s*\]\s*(?:===?|!==?)\s*\$" r"|\$\w+\s*(?:===?|!==?)\s*\$\w+\[\s*['\"][^'\"]*(?:hmac|hash|token|signature|sig|secret)[^'\"]*['\"]\s*\]", PHP,
    "Standard equality comparisons leak timing information proportional to matching character count.",
    "Use hash_equals($expected, $actual) for constant-time comparison.",
    cwe="CWE-208", owasp="A02:2021",
    keep=lambda l, m: "hash_equals" not in l
)

# Variable Pollution & Superglobals
R(
    "php-extract", "HIGH", "extract() on untrusted user array (Variable Overwriting)",
    NOT_METHOD + r"extract\s*\(\s*(?:\$_(?:GET|POST|REQUEST|COOKIE)|\$params|\$data)", PHP,
    "extract() creates or overwrites local variables, enabling authentication bypass ($isAdmin = true).",
    "Access array keys explicitly ($data['key']) without using extract.",
    cwe="CWE-621", owasp="A01:2021"
)

R(
    "php-parse-str-single", "MED", "parse_str() called without second result array argument",
    r"\bparse_str\s*\(\s*[^,)]+\)", PHP,
    "parse_str without a second parameter registers variables in global scope, creating variable poisoning flaws.",
    "Always provide a target array: parse_str($query, $outputArray).",
    cwe="CWE-621", owasp="A01:2021"
)

R(
    "php-phpinfo", "HIGH", "phpinfo() exposed in code",
    r"\bphpinfo\s*\(", PHP,
    "phpinfo() leaks complete PHP environment variables, module versions, server configuration and credentials.",
    "Remove phpinfo() call completely before deploying to any environment.",
    cwe="CWE-200", owasp="A05:2021"
)

R(
    "php-display-errors", "MED", "display_errors explicitly enabled",
    r"display_errors['\"\s,=]+(?:1|on|true|stderr)\b", PHP,
    "Enabling display_errors exposes sensitive database schemas, file paths and backtraces to users.",
    "Set display_errors = 0 / 'Off' and log errors internally via error_log.",
    cwe="CWE-209", owasp="A05:2021", flags=re.I,
    autofix=multi_fix(
        sub_fix(r"(display_errors['\"]?\s*,\s*['\"]?)(?:1|On|on|true|TRUE)(['\"]?)", r"\g<1>0\g<2>"),
        sub_fix(r"(display_errors\s*=\s*)(?:On|on|1|true)", r"\g<1>Off")
    )
)

R(
    "php-webshell-signature", "HIGH", "Webshell / Backdoor signature pattern detected",
    r"(?:eval|assert)\s*\(\s*(?:base64_decode|gzinflate|str_rot13|gzuncompress|hex2bin)\s*\(", PHP,
    "Obfuscated eval/assert calls are characteristic signatures of PHP webshells and backdoors.",
    "Verify file authenticity; delete malicious backdoor immediately and audit server access logs.",
    cwe="CWE-506", owasp="A06:2021"
)

R(
    "php-cookie-flags", "MED", "setcookie() missing Secure, HttpOnly or SameSite flags",
    r"\bsetcookie\s*\(", PHP,
    "Cookies without HttpOnly can be stolen via XSS; without Secure they transmit over plaintext HTTP.",
    "Pass options array: setcookie($name, $val, ['secure' => true, 'httponly' => true, 'samesite' => 'Lax']).",
    cwe="CWE-1004", owasp="A05:2021",
    keep=lambda l, m: "httponly" not in l.lower()
)


# Multi-line PHP File-level checks
def chk_php_strict(path: Path, rel: str, text: str):
    if not text.lstrip("\ufeff \t\r\n").startswith("<?php"):
        return []
    if re.search(r"(^|/)(templates?|views?|tpl)/", rel) or re.sub(r"\s", "", text).find("declare(strict_types=1)") != -1:
        return []
    return [(1, "<?php  (missing declare(strict_types=1))")]


def _first_line(text: str, needle_rx: str):
    for i, ln in enumerate(text.split("\n"), 1):
        if re.search(needle_rx, ln):
            return i, ln.strip()
    return 1, ""


def chk_php_csrf(path: Path, rel: str, text: str):
    if "$_POST" not in text:
        return []
    low = text.lower()
    if re.search(r"csrf|xsrf|_token|nonce", low):
        return []
    if re.search(r"(?i)(ipn|webhook|callback|postback|notify|api)", Path(rel).name) or re.search(r"http_x_\w*sig|stripe-signature", low):
        return []
    return [_first_line(text, r"\$_POST")]


def chk_php_session(path: Path, rel: str, text: str):
    if re.search(r"session_start\s*\(", text) and not re.search(r"session_set_cookie_params|sec_session_start|Session::start|cookie_httponly|use_strict_mode", text):
        return [_first_line(text, r"session_start\s*\(")]
    return []


R("php-no-strict-types", "LOW", "PHP file missing declare(strict_types=1)", None, PHP,
  "Implicit type juggling can allow authentication bypasses and unexpected comparison bugs.",
  "Add declare(strict_types=1); as the first statement.", "CWE-704", "A04:2021", file_check=chk_php_strict)

R("php-post-no-csrf", "MED", "POST handler without detected CSRF token validation", None, PHP,
  "State-changing POST handlers without CSRF verification let malicious sites execute actions on behalf of authenticated users.",
  "Implement anti-CSRF token verification using hash_equals($_SESSION['csrf_token'], $_POST['csrf_token']).", "CWE-352", "A01:2021", file_check=chk_php_csrf)

R("php-session-unhardened", "MED", "session_start() called without hardened cookie parameters", None, PHP,
  "Default session cookies are vulnerable to XSS theft and session fixation.",
  "Call session_set_cookie_params(['secure' => true, 'httponly' => true, 'samesite' => 'Lax']) before session_start().", "CWE-614", "A05:2021", file_check=chk_php_session)


# ----------------------------------------------------------------------------------------------
# 3. JavaScript / TypeScript / Node / Frontend Security Rules
# ----------------------------------------------------------------------------------------------

def fix_innerhtml(line: str) -> Optional[str]:
    if "=" not in line or "<" in line.split("=", 1)[1]:
        return None
    new = re.sub(r"\.innerHTML(\s*)(\+?=)(?!=)", r".textContent\1\2", line)
    return new if new != line else None


R("js-innerhtml", "HIGH", "innerHTML/outerHTML assignment (DOM XSS)", r"\.(?:innerHTML|outerHTML)\s*\+?=(?!=)", WEB,
  "Writing unsanitized strings to innerHTML/outerHTML directly executes attacker-controlled JavaScript in victim browsers.",
  "Use .textContent, safe DOM APIs (document.createElement), or sanitize with DOMPurify.sanitize().", "CWE-79", "A03:2021",
  autofix=fix_innerhtml)

R("js-document-write", "HIGH", "document.write() or document.writeln() (DOM XSS)", r"document\.write(?:ln)?\s*\(", WEB,
  "document.write injects unescaped markup directly into the page and is a legacy XSS vector.",
  "Use modern DOM methods like appendChild(), textContent, or template elements.", "CWE-79", "A03:2021")

R("js-insertadjacent", "HIGH", "insertAdjacentHTML() with potentially dynamic input (DOM XSS)", r"insertAdjacentHTML\s*\(", WEB,
  "insertAdjacentHTML parses raw markup strings into the DOM without default escaping.",
  "Use insertAdjacentElement() with safe DOM nodes or sanitize input with DOMPurify.", "CWE-79", "A03:2021")

R("js-eval", "HIGH", "eval() or new Function() usage (Arbitrary Code Execution)", r"(?<![\w.$])eval\s*\(|new\s+Function\s*\(", (JS | HTML) - PHP,
  "Evaluating dynamic strings executes arbitrary code with the privileges of the application.",
  "Use JSON.parse() for structured data or map string identifiers to a static function dictionary.", "CWE-95", "A03:2021")

R("js-react-dangerous", "HIGH", "dangerouslySetInnerHTML / v-html (Framework XSS Bypass)", r"dangerouslySetInnerHTML|\bv-html\s*=", WEB,
  "Explicitly bypassing framework XSS escaping allows HTML injection if input contains user content.",
  "Render standard children components or clean with DOMPurify.sanitize() before assigning.", "CWE-79", "A03:2021")

R("js-exec-shell", "HIGH", "child_process.exec / execSync with variable (Command Injection)",
  r"(?:(?<![\w.$])|(?<=child_process\.)|(?<=childProcess\.)|(?<=cp\.))(?:exec|execSync)\s*\(\s*(?:`[^`]*\$\{|['\"][^'\"]*['\"]\s*\+|\w+)", JS,
  "Passing strings directly to child_process.exec spawns a shell and enables Remote Command Execution.",
  "Use child_process.execFile() or spawn() passing arguments as an array with shell: false.", "CWE-78", "A03:2021")

R("js-sql-template", "HIGH", "SQL query built with template literal interpolation",
  r"\.(?:query|execute|raw)\s*\(\s*`[^`]*\$\{", JS,
  "Template literal interpolation inside SQL database queries bypasses parameterized safeguards.",
  "Use parameterized queries with placeholder syntax: query('SELECT * FROM t WHERE id = $1', [id]).", "CWE-89", "A03:2021")

R("js-nosql-injection", "HIGH", "MongoDB / NoSQL query with unvalidated input (NoSQL Injection)",
  r"\.(?:find|findOne|update|delete|count)\s*\(\s*\{\s*['\"]?\$where['\"]?\s*:", JS,
  "MongoDB $where clauses execute arbitrary JavaScript expressions in the database context.",
  "Avoid $where clauses completely; use standard BSON query operators with type validation.", "CWE-943", "A03:2021")

R("js-idor-findbyid", "MED", "ORM record fetched/changed by a request-supplied id with no ownership filter (possible IDOR)",
  r"""(?i)\.(?:findById|findByIdAndDelete|findByIdAndRemove|findByIdAndUpdate|findByPk)\s*\(\s*req\.(?:params|query|body)\.\w+""", JS,
  "Mongoose/Sequelize findById()/findByPk() (and their AndDelete/AndUpdate variants) return or mutate the row for ANY id the client sends; nothing here compares an owner field to the logged-in user (BOLA, OWASP API Security #1).",
  "Filter by owner in the same query, e.g. Model.findOne({ _id: req.params.id, userId: req.user.id }) or a where clause with the user's id, and return 404 (not the object) when it doesn't match.",
  "CWE-639", "A01:2021",
  keep=lambda line, m: not re.search(r"(?i)userid|user_id|owner|tenant|req\.user|session|account_id", line), conf="low")
R("js-idor-query-object", "MED", "find()/findOne() query object keyed by a request-supplied id with no owner field (possible IDOR)",
  r"""(?i)\.find(?:One)?(?:AndDelete|AndUpdate)?\s*\(\s*\{[^}]*\b_?id\s*:\s*req\.(?:params|query|body)\.\w+[^}]*\}""", JS,
  "The query object selects a row by id/_id taken from the request but has no owner/tenant field alongside it, so any authenticated user can read or change another user's record by changing the id.",
  "Add the owner to the same query object (e.g. { _id: req.params.id, userId: req.user.id }) instead of checking ownership after the fact.",
  "CWE-639", "A01:2021",
  keep=lambda line, m: not re.search(r"(?i)userid|user_id|owner|tenant|accountid", m.group(0)), conf="low")
R("js-idor-prisma-findunique", "MED", "Prisma findUnique()/findFirst() where-clause keyed by a request-supplied id with no owner field (possible IDOR)",
  r"""(?i)\.find(?:Unique|First)\s*\(\s*\{\s*where:\s*\{[^}]*\bid\s*:\s*req\.(?:params|query|body)\.\w+[^}]*\}\s*\}""", JS,
  "The Prisma where clause filters only by id; any logged-in user can read or (combined with an update/delete call using the same filter) change another user's row by sending a different id.",
  "Add the owner field to the same where clause (where: { id, userId: req.user.id }), or use a compound unique key that includes the user, and return 404 when nothing matches.",
  "CWE-639", "A01:2021",
  keep=lambda line, m: not re.search(r"(?i)userid|user_id|owner|tenant|accountid", m.group(0)), conf="low")
R("js-proto-pollution", "HIGH", "Potential Prototype Pollution via __proto__ or constructor",
  r"\[['\"](?:__proto__|constructor|prototype)['\"]\]|Object\.assign\s*\([^,]+,\s*(?:req\.body|data|input)", JS,
  "Merging untrusted objects into global prototypes allows modifying base Object behavior (denial of service / RCE).",
  "Use Object.create(null), freeze Object.prototype, or validate keys against __proto__/constructor.", "CWE-1321", "A03:2021")

R("js-tls-reject", "HIGH", "Node.js TLS certificate validation disabled",
  r"rejectUnauthorized\s*:\s*false|NODE_TLS_REJECT_UNAUTHORIZED\s*=\s*['\"]?0", JS,
  "Disabling TLS certificate rejection allows Man-in-the-Middle attacks on outbound requests.",
  "Set rejectUnauthorized: true and install necessary CA certs in the system store.", "CWE-295", "A02:2021",
  autofix=sub_fix(r"(rejectUnauthorized\s*:\s*)false", r"\1true"))

R("js-jwt-none", "HIGH", "JWT algorithm set to 'none' (Signature Bypass)",
  r"algorithms?\s*:\s*(?:\[[^\]]*)?['\"]none['\"]|\balg['\"]?\s*:\s*['\"]none['\"]", JS,
  "Allowing algorithm 'none' enables attackers to forge valid tokens without knowing the secret key.",
  "Explicitly specify allowed asymmetric or symmetric algorithms (e.g. ['RS256'] or ['HS256']).", "CWE-347", "A02:2021")

R("js-postmessage-star", "MED", "window.postMessage targeting wildcard origin ('*')",
  r"postMessage\s*\([^)]*,\s*['\"]\*['\"]\s*\)", WEB,
  "Sending postMessage to wildcard '*' broadcasts sensitive payload data to any frame listening.",
  "Always designate the exact target origin URL: postMessage(msg, 'https://trusted.example.com').", "CWE-345", "A01:2021")

R("js-cors-star", "MED", "CORS policy allows wildcard origin with credentials",
  r"origin\s*:\s*['\"]\*['\"]|Access-Control-Allow-Origin['\"]?\s*[,:]\s*['\"]\*", JS,
  "Wildcard CORS headers combined with credentials permit third-party websites to extract sensitive API responses.",
  "Validate origin against an explicit server-side allowlist.", "CWE-942", "A01:2021")

R("js-path-traversal", "HIGH", "fs module call with concatenated user path (Path Traversal)",
  r"fs\.(?:readFile|readFileSync|createReadStream|unlink|unlinkSync)\s*\([^)]*(?:req\.|params\.|query\.)", JS,
  "Reading filesystem paths built with raw request parameters enables arbitrary file reading and deletion.",
  "Sanitize with path.basename() and verify that path.resolve() starts with the intended base directory.", "CWE-22", "A01:2021")

R("js-localstorage-token", "MED", "Storing authentication token in localStorage / sessionStorage",
  r"(?:localStorage|sessionStorage)\.setItem\s*\([^)]*(?:token|jwt|session|auth|secret|apikey)", WEB,
  "Tokens stored in localStorage are accessible to any JavaScript running on the origin (XSS token theft).",
  "Store session credentials in secure, HttpOnly, SameSite cookies.", "CWE-922", "A05:2021", flags=re.I)

R("js-math-random-token", "MED", "Math.random() used for security-sensitive token/ID generation",
  r"Math\.random\s*\(\s*\)", WEB,
  "Math.random() uses a predictable PRNG; tokens generated with it can be guessed by attackers.",
  "Use crypto.getRandomValues() or crypto.randomUUID().", "CWE-338", "A02:2021",
  keep=lambda l, m: re.search(r"(?i)token|secret|key|nonce|passw|session|csrf|uuid|\bid\b", l) is not None)


# ----------------------------------------------------------------------------------------------
# 4. HTML & Templates Security Rules
# ----------------------------------------------------------------------------------------------

SRI_EXEMPT = re.compile(
    r"js\.stripe\.com|googletagmanager\.com|google-analytics\.com|maps\.googleapis\.com|"
    r"challenges\.cloudflare\.com|hcaptcha\.com|google\.com/recaptcha|paypal(objects)?\.com|connect\.facebook\.net"
)

R("html-target-blank", "MED", "target=_blank link missing rel=noopener noreferrer (Tabnabbing)",
  r"""<a\b[^>]*target\s*=\s*["']_blank["']""", HTML,
  "Links with target=_blank without rel=noopener allow the destination page to manipulate window.opener.location.",
  'Add rel="noopener noreferrer" to all external links opening in new windows.', "CWE-1022", "A01:2021",
  keep=lambda l, m: "rel=" not in l.lower(),
  autofix=sub_fix(r"""(target\s*=\s*["']_blank["'])""", r'\1 rel="noopener noreferrer"', guard=lambda l: "rel=" not in l.lower()))

R("html-script-no-sri", "MED", "External CDN <script> missing Subresource Integrity (SRI)",
  r"""<script\b[^>]*\bsrc\s*=\s*["'](?:https?:)?//[^"']+["'][^>]*>""", HTML,
  "Loading third-party scripts without integrity hashes allows attackers compromising the CDN to execute code.",
  "Add integrity='sha384-...' and crossorigin='anonymous' or host assets locally.", "CWE-829", "A08:2021",
  keep=lambda l, m: "integrity=" not in l.lower() and not SRI_EXEMPT.search(l))

R("html-mixed-content", "MED", "Insecure HTTP URL for resource, link or form action",
  r"""(?:src|href|action)\s*=\s*["']http://(?!localhost|127\.0\.0\.1)""", HTML,
  "Insecure HTTP resources over an HTTPS page trigger mixed-content blocks and allow traffic interception.",
  "Change URL protocol to https://.", "CWE-319", "A02:2021",
  autofix=sub_fix(r"""((?:src|href|action)\s*=\s*["'])http://(?!localhost|127\.0\.0\.1)""", r"\1https://"))

R("html-js-href", "HIGH", "javascript: pseudoprotocol in href attribute",
  r"""href\s*=\s*["']\s*javascript:""", HTML,
  "javascript: URLs execute inline scripts and frequently act as XSS vehicles.",
  "Use a button element with an event listener instead of a pseudo-link.", "CWE-79", "A03:2021", flags=re.I)

R("html-inline-handler", "MED", "Inline event handler attribute (e.g. onclick, onerror)",
  r"""\son(?:click|load|error|submit|change|mouseover|focus|input|keyup|keydown)\s*=\s*["']""", HTML,
  "Inline event handlers prevent enforcing a strict Content Security Policy (CSP) and increase XSS risk.",
  "Attach event listeners unobtrusively using addEventListener() in external scripts.", "CWE-79", "A05:2021")

R("html-iframe-sandbox", "LOW", "<iframe> tag without sandbox attribute",
  r"<iframe\b(?![^>]*\bsandbox)", HTML,
  "Unsandboxed iframes have full execution rights (script execution, form submission, top navigation).",
  "Add sandbox attribute (e.g. sandbox='allow-scripts allow-same-origin').", "CWE-1021", "A05:2021")


# ----------------------------------------------------------------------------------------------
# 5. Python Security Rules (Django, Flask, FastAPI, Scripts)
# ----------------------------------------------------------------------------------------------

R("py-eval-exec", "HIGH", "eval() or exec() usage in Python (Arbitrary Code Execution)",
  r"(?<![\w.])(?:eval|exec)\s*\(", PY,
  "eval() and exec() execute arbitrary Python code, allowing Remote Code Execution if input is tainted.",
  "Use ast.literal_eval() for safe literal parsing or use structured deserializers.", "CWE-95", "A03:2021")

R("py-pickle", "HIGH", "Insecure deserialization using pickle/marshal/shelve",
  r"\b(?:pickle|cPickle|marshal|shelve)\.loads?\s*\(", PY,
  "Pickle deserialization allows object instantiation gadget chains leading directly to RCE.",
  "Use json or secure serialization formats (protocol buffers, msgpack with validation).", "CWE-502", "A08:2021")

R("py-yaml-load", "HIGH", "yaml.load() without SafeLoader (YAML Deserialization RCE)",
  r"yaml\.load\s*\((?![^)]*SafeLoader)", PY,
  "yaml.load defaults to FullLoader in older PyYAML versions, which can construct arbitrary Python objects.",
  "Use yaml.safe_load() instead.", "CWE-502", "A08:2021",
  autofix=sub_fix(r"yaml\.load\s*\(", "yaml.safe_load(", guard=lambda l: "Loader" not in l))

R("py-shell-true", "HIGH", "subprocess with shell=True or os.system() (Command Injection)",
  r"shell\s*=\s*True|\bos\.(?:system|popen)\s*\(", PY,
  "Executing subprocesses with shell=True or os.system allows command injection via shell metacharacters.",
  "Pass command arguments as a list with shell=False: subprocess.run(['cmd', arg], shell=False).", "CWE-78", "A03:2021")

R("py-sql-format", "HIGH", "SQL query built with string formatting (SQL Injection)",
  r"""\.execute(?:many)?\s*\(\s*(?:f["']|["'][^"']*["']\s*(?:%|\.format|\+))""", PY,
  "String formatting inside database execute() calls bypasses parameterized driver queries.",
  "Pass parameters separately: cursor.execute('SELECT * FROM t WHERE id = %s', (val,)).", "CWE-89", "A03:2021")

R("py-ssti-jinja", "HIGH", "Jinja2 / Flask Server-Side Template Injection (SSTI)",
  r"(?:render_template_string|Template)\s*\([^)]*(?:request\.|f['\"])", PY,
  "Rendering Jinja2 templates built directly from user input allows template escape and code execution.",
  "Pass user variables to render_template() as context parameters, never as the template string itself.", "CWE-1336", "A03:2021")

R("py-verify-false", "HIGH", "requests / urllib TLS certificate verification disabled",
  r"verify\s*=\s*False", PY,
  "verify=False disables SSL/TLS validation, permitting Man-in-the-Middle traffic interception.",
  "Enforce verify=True and install required certificate bundles.", "CWE-295", "A02:2021",
  autofix=sub_fix(r"verify\s*=\s*False", "verify=True"))

R("py-debug-true", "MED", "Flask/Django debug mode enabled in code",
  r"^\s*DEBUG\s*=\s*True|app\.run\([^)]*debug\s*=\s*True", PY,
  "Enabling debug mode in production exposes interactive debuggers (Werkzeug PIN bypass) and stack traces.",
  "Set DEBUG = False and control debugging via environment variables.", "CWE-489", "A05:2021",
  autofix=sub_fix(r"(DEBUG\s*=\s*|debug\s*=\s*)True", r"\1False"))

R("py-xxe", "HIGH", "XML parsing without entity expansion protection (XXE)",
  r"(?<![\w.])(?:etree|ET|ElementTree|minidom|sax|pulldom)\.(?:parse|fromstring|XML|parseString|iterparse)\s*\(|\b(?:xml\.etree|xml\.dom|xml\.sax|lxml)\b.*\.(?:parse|fromstring|XML|parseString)\s*\(", PY,
  "Standard Python XML parsers expand external entities, leaving services vulnerable to XXE attacks.",
  "Use defusedxml package to parse untrusted XML documents securely.", "CWE-611", "A05:2021",
  keep=lambda l, m: "defused" not in l)

R("py-csrf-exempt", "MED", "@csrf_exempt decorator used on Django view",
  r"@csrf_exempt", PY,
  "Disabling CSRF checks exposes sensitive endpoints to Cross-Site Request Forgery.",
  "Remove @csrf_exempt and validate standard CSRF tokens on state-changing views.", "CWE-352", "A01:2021")


# ----------------------------------------------------------------------------------------------
# 6. Additional Languages: Go, Java, Ruby, C#, Shell
# ----------------------------------------------------------------------------------------------

# Go
R("go-command-injection", "HIGH", "exec.Command invoking shell with dynamic input",
  r"""exec\.Command\s*\(\s*["'](?:sh|bash|cmd|powershell)["']\s*,\s*["']-[c|k]["']\s*,\s*[^)]*\+""", GO,
  "Invoking a shell command with concatenated variables causes Command Injection in Go.",
  "Execute target binary directly without invoking a shell interpreter.", "CWE-78", "A03:2021")

R("go-tls-insecure", "HIGH", "InsecureSkipVerify enabled in tls.Config",
  r"InsecureSkipVerify\s*:\s*true", GO,
  "InsecureSkipVerify disables certificate verification, enabling MITM attacks.",
  "Set InsecureSkipVerify: false and supply a valid root CA pool.", "CWE-295", "A02:2021",
  autofix=sub_fix(r"(InsecureSkipVerify\s*:\s*)true", r"\1false"))

R("go-sqli-format", "HIGH", "SQL query built with fmt.Sprintf (SQL Injection)",
  r"""\.(?:Query|Exec|QueryRow)\s*\(\s*fmt\.Sprintf\s*\(""", GO,
  "Formatting SQL queries with fmt.Sprintf allows SQL Injection.",
  "Use driver placeholders ($1, ?) and pass parameters as separate arguments.", "CWE-89", "A03:2021")

# Java / Kotlin
R("java-command-injection", "HIGH", "Runtime.getRuntime().exec() with concatenated command",
  r"Runtime\.getRuntime\(\)\.exec\s*\([^)]*\+", JAVA,
  "Executing commands built with string concatenation leads to Command Injection in Java.",
  "Use ProcessBuilder with a List<String> of separate command arguments.", "CWE-78", "A03:2021")

R("java-deserialization", "HIGH", "ObjectInputStream.readObject() (Insecure Deserialization)",
  r"new\s+ObjectInputStream\([^)]*\)\.readObject\(", JAVA,
  "Deserializing untrusted Java streams leads to Remote Code Execution via gadget chains.",
  "Use safe serialization formats like JSON/Protobuf or implement ObjectInputFilter.", "CWE-502", "A08:2021")

R("java-sqli", "HIGH", "Statement.executeQuery() with string concatenation (SQLi)",
  r"Statement\s*\.\s*(?:executeQuery|executeUpdate)\s*\([^)]*\+", JAVA,
  "Unparameterized Statement execution leads to SQL Injection.",
  "Use PreparedStatement with setString/setInt parameter bindings.", "CWE-89", "A03:2021")

# Ruby
R("ruby-eval-system", "HIGH", "system / eval / %x execution with variable in Ruby",
  r"(?<![\w.])(?:eval|system|exec)\s*\([^)]*#\{|`[^`]*#\{", RUBY,
  "Interpolating variables into system/eval strings enables command or code injection in Ruby.",
  "Pass command arguments as separate array elements: system('ls', '-l', dir).", "CWE-78", "A03:2021")

R("ruby-marshal-load", "HIGH", "Marshal.load on untrusted input (Object Injection)",
  r"\bMarshal\.(?:load|restore)\s*\(", RUBY,
  "Marshal.load deserializes arbitrary Ruby objects, enabling code execution.",
  "Use JSON.parse() for untrusted data serialization.", "CWE-502", "A08:2021")

# C# / .NET
R("csharp-sqli", "HIGH", "SqlCommand with concatenated query string",
  r"new\s+SqlCommand\s*\(\s*(?:[$@]?\"[^\"]*\"\s*\+|string\.Format)", CSHARP,
  "Concatenating queries in SqlCommand causes SQL Injection in .NET applications.",
  "Use parameterized queries with cmd.Parameters.AddWithValue().", "CWE-89", "A03:2021")

R("csharp-binary-formatter", "HIGH", "BinaryFormatter.Deserialize usage (RCE)",
  r"new\s+BinaryFormatter\(\)\.Deserialize\s*\(", CSHARP,
  "BinaryFormatter is inherently dangerous and deprecated by Microsoft due to RCE risks.",
  "Migrate to System.Text.Json or XmlSerializer.", "CWE-502", "A08:2021")

# Shell Scripts
R("sh-eval-var", "HIGH", "eval on unvalidated shell variable (Command Injection)",
  r"\beval\s+[\"']?\$\w+", SHELL,
  "Running eval on dynamic variables in shell scripts allows execution of arbitrary commands.",
  "Avoid eval; use array indexing or parameter expansion.", "CWE-78", "A03:2021")

R("sh-curl-pipe-sh", "HIGH", "curl or wget piped directly into sh / bash",
  r"(?:curl|wget)\s+[^|]+\|\s*(?:sh|bash|sudo)", SHELL,
  "Piping remote downloads directly into a shell interpreter provides zero integrity or authenticity guarantees.",
  "Download file first, verify SHA-256 checksum or GPG signature, then execute.", "CWE-829", "A08:2021")


# ----------------------------------------------------------------------------------------------
# 7. Infrastructure, Config & Container Checks
# ----------------------------------------------------------------------------------------------

# --- v2.1 additions: SSRF (JS/Python), Python path traversal, Docker hardening ---

R("js-ssrf", "HIGH", "Outbound HTTP request with user-controlled URL (SSRF)",
  r"(?<![\w.$])(?:axios(?:\.\w+)?|fetch|got(?:\.\w+)?|needle(?:\.\w+)?|request|superagent\.\w+|https?\.(?:get|request))\s*\(\s*"
  r"(?:`[^`]*\$\{[^}]*(?:req|request|ctx\.request)\.(?:query|body|params)"
  r"|(?:req|request|ctx\.request)\.(?:query|body|params)\b"
  r"|['\"][^'\"]*['\"]\s*\+\s*(?:req|request)\.(?:query|body|params)"
  r"|\{[^}]*\burl\s*:\s*(?:req|request)\.(?:query|body|params))", JS,
  "Letting users choose the target URL lets attackers reach internal services and cloud metadata (169.254.169.254).",
  "Validate against a strict host allowlist, resolve and reject private/loopback IPs, and disable redirects.", "CWE-918", "A10:2021")

R("py-ssrf", "HIGH", "Outbound HTTP request with user-controlled URL (SSRF)",
  r"\b(?:requests|httpx|session|urllib\.request|urlopen)\.?(?:get|post|put|delete|head|patch|request|urlopen)?\s*\(\s*"
  r"(?:f?['\"][^'\"]*['\"]\s*[+%]\s*)?"
  r"(?:request\.(?:args|form|GET|POST|values|json|data|query_params)\b|f['\"][^'\"]*\{\s*request\.)", PY,
  "Letting users choose the target URL lets attackers reach internal services and cloud metadata (169.254.169.254).",
  "Validate against a strict host allowlist, resolve and reject private/loopback IPs, and disable redirects.", "CWE-918", "A10:2021")

R("py-path-traversal", "HIGH", "File access built from request input (Path Traversal)",
  r"(?<![\w.])(?:open|send_file|send_from_directory|os\.remove|os\.unlink|shutil\.rmtree)\s*\([^)]*\brequest\.(?:args|form|GET|POST|values|json|files)", PY,
  "Paths built from request parameters allow reading or deleting arbitrary files with ../ sequences.",
  "Use werkzeug.utils.secure_filename / os.path.basename and verify the resolved path stays inside the intended base directory.", "CWE-22", "A01:2021")

R("docker-curl-pipe-sh", "HIGH", "curl or wget piped into a shell inside a Dockerfile RUN",
  r"(?i)^\s*RUN\b.*(?:curl|wget)\s+[^|]*\|\s*(?:sudo\s+)?(?:sh|bash)\b", DOCKER,
  "Piping remote downloads into a shell provides no integrity or authenticity guarantees.",
  "Download the file, verify its SHA-256 checksum or signature, then execute it.", "CWE-829", "A08:2021", flags=re.M)

def chk_docker_user(p, rel, text):
    """Final build stage without a non-root USER instruction runs as root."""
    last_from = None
    user = None
    scratch = False
    for ln, line in enumerate(text.split("\n"), 1):
        st = line.strip()
        if re.match(r"(?i)^FROM\s", st):
            last_from, user = (ln, st), None
            scratch = bool(re.match(r"(?i)^FROM\s+scratch\b", st))
        elif re.match(r"(?i)^USER\s", st):
            user = st.split(None, 1)[1].strip().lower()
    if last_from and not scratch and (user is None or user.split(":")[0] in ("root", "0")):
        if user is None:
            return [(last_from[0], last_from[1] + "  (no USER instruction)")]
    return []

R("docker-no-user", "MED", "Dockerfile final stage has no USER instruction (runs as root)",
  None, DOCKER,
  "Without a USER instruction the container process runs as root, increasing blast radius on container escape.",
  "Create an unprivileged user (RUN adduser ...) and add a USER <name> directive before CMD/ENTRYPOINT.", "CWE-250", "A05:2021",
  file_check=chk_docker_user)


R("docker-root-user", "MED", "Dockerfile running as default root user",
  r"^USER\s+root\b", DOCKER,
  "Running containerized processes as root increases blast radius upon container escape.",
  "Create a dedicated unprivileged user and add USER <name> directive.", "CWE-250", "A05:2021", flags=re.M)

R("docker-add-remote", "LOW", "ADD directive with remote URL instead of COPY",
  r"^ADD\s+https?://", DOCKER,
  "Using ADD with remote URLs lacks checksum verification and cache predictability.",
  "Use curl/wget inside a RUN instruction with explicit checksum validation.", "CWE-829", "A05:2021", flags=re.M)

R("cfg-debug-on", "MED", "Debug flag explicitly enabled in environment/config file",
  r"(?i)^\s*(?:APP_DEBUG|DEBUG)\s*[=:]\s*(?:true|1|on)\b", CFG,
  "Debug flags in production configs leak stack traces, database credentials and system information.",
  "Set DEBUG=false or 0 in production configuration.", "CWE-489", "A05:2021")

R("cfg-dir-listing", "MED", "Directory listing (+Indexes) enabled in server config",
  r"(?i)Options\s+\+?Indexes", {".htaccess", ".conf"},
  "Directory listing allows attackers to browse and download internal project files and backups.",
  "Change to Options -Indexes in web server configuration.", "CWE-548", "A05:2021")


# ----------------------------------------------------------------------------------------------
# 8. Project-Level Hygiene & Web-Root Checks
# ----------------------------------------------------------------------------------------------

SENSITIVE_NAMES = [
    (re.compile(r"(?i)^(?:error\.txt|error_log|php_errors?\.log|debug\.log|npm-debug\.log|phpinfo\.php|info\.php|adminer\.php|\.ds_store|thumbs\.db)$"), "Debug/log/info file", "debug"),
    (re.compile(r"(?i)(?:\.(?:sql|sql\.gz|dump|bak|backup|old|orig|swp|save)|~)$"), "Backup or database dump", "debug"),
    (re.compile(r"(?i)^\.env(?!\.(?:example|sample|dist|template)$).*"), ".env credentials file", "secret"),
    (re.compile(r"(?i)^(?:id_rsa|id_dsa|id_ecdsa|id_ed25519|\.htpasswd|\.npmrc|\.pypirc|\.netrc|credentials(?:\.json)?|service[-_]?account.*\.json|wp-config\.php\.\w+)$|\.(?:pem|key|p12|pfx|jks|keystore|ppk)$"), "Credential or key file", "secret"),
]

BUILD_FILES = re.compile(
    r"(?i)^(?:composer\.(?:json|lock)|package(?:-lock)?\.json|yarn\.lock|dockerfile|docker-compose\.ya?ml|makefile|\.gitignore)$"
)


# ----------------------------------------------------------------------------------------------
# v2 · TAINT-LITE ENGINE  (source -> propagation -> sink, per file, sanitizer-aware)
#
#   Follows request data (superglobals, req.*, request.*, location.*, ...) through assignments,
#   string building, loops and destructuring inside one file, and reports it when it reaches a
#   dangerous sink (include, SQL, shell, file API, innerHTML, SSRF, redirect, deserialization...)
#   without a matching sanitizer on the way. Statements spanning several lines are joined first.
#   It is deliberately conservative: validated variables (in_array, ctype_digit, is_numeric, ...)
#   are treated as clean, so fewer false positives than plain grep rules.
# ----------------------------------------------------------------------------------------------
ALL_CLS = frozenset({"html", "sql", "path", "cmd", "code", "url", "deser", "nosql", "ssti", "xml", "misc"})
NO_CLS = frozenset()
MAX_TAINT_FILE = 2_000_000


def _san(table):
    d = {}
    for names, cls in table:
        for n in names.split():
            d[n] = d.get(n, NO_CLS) | frozenset(cls)
    return d


PHP_SAN = _san([
    ("intval floatval doubleval boolval absint abs round floor ceil count sizeof strlen mb_strlen md5 sha1 crc32 hash hash_hmac "
     "password_hash crypt base_convert bin2hex dechex hexdec octdec uniqid random_int random_bytes date strtotime time mktime "
     "checkdate filesize max min array_sum is_numeric is_int is_string is_array is_null isset empty ctype_digit ctype_alnum "
     "ctype_alpha ctype_xdigit filter_var in_array array_key_exists", ALL_CLS),
    ("htmlspecialchars htmlentities esc_html esc_attr esc_textarea esc_js wp_kses wp_kses_post strip_tags e h escape sec_str js_str json_encode", ("html", "xml")),
    ("urlencode rawurlencode base64_encode http_build_query", ("html", "sql", "cmd", "xml", "misc", "url")),
    ("esc_url esc_url_raw wp_validate_redirect", ("html", "url")),
    ("mysqli_real_escape_string real_escape_string escape_string esc_sql pg_escape_string pg_escape_literal pg_escape_identifier "
     "sqlite_escape_string addslashes quote", ("sql",)),
    ("basename realpath pathinfo sanitize_file_name sanitize_title wp_basename slugify", ("path",)),
    ("escapeshellarg escapeshellcmd", ("cmd",)),
    ("file_get_contents fread fgets fgetc stream_get_contents readfile file_exists is_file is_dir is_readable filemtime", ALL_CLS - {"path"}),
])
JS_SAN = _san([
    ("parseInt parseFloat Number Boolean isNaN isInteger isFinite uuid uuidv4 randomUUID randomBytes randomInt", ALL_CLS),
    ("escapeHtml escapeHTML sanitize sanitizeHtml xss filterXSS sanitizeUrl encode", ("html",)),
    ("encodeURIComponent encodeURI", ("html", "url", "path")),
    ("escape", ("html", "sql", "url", "path")),
    ("basename sanitizeFilename slugify", ("path",)),
    ("shellescape shellEscape quote shellQuote", ("cmd",)),
    ("escapeId escapeLiteral escapeValue", ("sql",)),
    ("String ObjectId mongoSanitize sanitizeFilter", ("nosql",)),
])
PY_SAN = _san([
    ("int float bool len abs round hash ord chr uuid4 uuid1 UUID token_hex token_urlsafe randint", ALL_CLS),
    ("escape html_escape clean linkify conditional_escape format_html strip_tags", ("html", "xml")),
    ("quote quote_plus urlencode", ("html", "url", "path", "misc", "cmd")),
    ("escape_string quote_ident Identifier Literal", ("sql",)),
    ("secure_filename basename safe_join slugify get_valid_filename", ("path",)),
    ("url_for reverse url_has_allowed_host_and_scheme is_safe_url resolve_url", ("url",)),
])

# ---------------------------------------------------------------------------------- statements
# Linear-time unrolled-loop string regex (immune to catastrophic backtracking / ReDoS on long regex lines)
_STR_RX = re.compile(r'"[^"\\]*(?:\\.[^"\\]*)*"|\'[^\'\\]*(?:\\.[^\'\\]*)*\'|`[^`\\]*(?:\\.[^`\\]*)*`')


def _depth(t):
    t = _STR_RX.sub('""', t)
    return t.count("(") + t.count("[") - t.count(")") - t.count("]")


def _logical(lines, lang):
    """Yield (first_line_no, last_line_no, joined_statement) skipping comment-only lines."""
    n = len(lines)
    i = 0
    hash_comment = lang in ("py", "php")
    while i < n:
        t = lines[i].strip()
        if not t or t.startswith(("//", "/*", "*", "#!", "<!--")) or (hash_comment and t.startswith("#")):
            i += 1
            continue
        buf = [t]
        depth = _depth(t)
        j = i + 1
        while j < n and (j - i) < 25:
            if buf[-1].endswith("{") and (lang == "php" or re.search(r"=>|\bfunction\b|\b(?:if|for|foreach|while|else|elseif|try|catch|switch|do)\b", buf[-1])):
                break
            nxt = lines[j].strip()
            cont = depth > 0
            if not cont and lang == "py" and buf[-1].endswith("\\"):
                cont = True
            if not cont and lang != "py" and nxt and re.match(r"(?:\.[^.\d]|->|\?[^>]|&&|\|\||\+[^+])", nxt) and not nxt.startswith(("//", "/*")):
                cont = True
            if not cont and lang != "py" and re.search(r"(?:[=+\-*/%&|.?]|=>)$", buf[-1]) and not buf[-1].endswith(("++", "--", "*/", "?>")):
                cont = True
            if not cont:
                break
            if nxt and not nxt.startswith(("//", "#")):
                buf.append(nxt)
                depth += _depth(nxt)
            j += 1
        yield i + 1, j, " ".join(buf)
        i = j


def _split_semicolons(stmt):
    parts, cur, depth, q, i, n = [], [], 0, None, 0, len(stmt)
    while i < n:
        ch = stmt[i]
        if q:
            cur.append(ch)
            if ch == "\\" and i + 1 < n:
                cur.append(stmt[i + 1])
                i += 2
                continue
            if ch == q:
                q = None
        elif ch in "\"'`":
            q = ch
            cur.append(ch)
        elif ch in "([{":
            depth += 1
            cur.append(ch)
        elif ch in ")]}":
            depth -= 1
            cur.append(ch)
        elif ch == ";" and depth <= 0:
            part = "".join(cur).strip()
            if part:
                parts.append(part)
            cur = []
        else:
            cur.append(ch)
        i += 1
    part = "".join(cur).strip()
    if part:
        parts.append(part)
    return parts or [stmt]


def _call_args(s, open_idx):
    args, cur, depth, q = [], [], 0, None
    i, n = open_idx, len(s)
    while i < n:
        ch = s[i]
        if q:
            cur.append(ch)
            if ch == "\\" and i + 1 < n:
                cur.append(s[i + 1])
                i += 2
                continue
            if ch == q:
                q = None
        elif ch in "\"'`":
            q = ch
            cur.append(ch)
        elif ch in "([{":
            depth += 1
            if depth > 1:
                cur.append(ch)
        elif ch in ")]}":
            depth -= 1
            if depth == 0:
                args.append("".join(cur))
                return args
            cur.append(ch)
        elif ch == "," and depth == 1:
            args.append("".join(cur))
            cur = []
        else:
            cur.append(ch)
        i += 1
    args.append("".join(cur))
    return args


def _enclosing(expr, pos):
    names, depth, i = [], 0, pos - 1
    while i >= 0:
        ch = expr[i]
        if ch == ")":
            depth += 1
        elif ch == "(":
            if depth == 0:
                m = re.search(r"([\w$\\:>.\-]+)\s*$", expr[:i])
                names.append(m.group(1) if m else "")
            else:
                depth -= 1
        i -= 1
    return names


_CAST_RX = re.compile(r"\(\s*(?:int|integer|float|double|bool|boolean)\s*\)\s*$")


def _removed(expr, pos, spec):
    if spec["cast"] is not None and spec["cast"].search(expr[:pos]):
        return ALL_CLS
    rem = NO_CLS
    for nm in _enclosing(expr, pos):
        base = re.split(r"->|::|\.|\\", nm)[-1] if nm else ""
        rem = rem | spec["san"].get(base, NO_CLS)
    return rem


def _in_clean_index(expr, pos, env):
    depth, i = 0, pos - 1
    while i >= 0:
        ch = expr[i]
        if ch == "]":
            depth += 1
        elif ch == "[":
            if depth == 0:
                m = re.search(r"([\$]?[A-Za-z_][\w]*)\s*(?:\[[^\]]*\]\s*)*$", expr[:i])
                if not m:
                    return False
                base = m.group(1).lstrip("$")
                return base not in env and not base.startswith("_") and base not in ("GET", "POST", "REQUEST", "COOKIE", "SERVER", "FILES")
            depth -= 1
        i -= 1
    return False


def _occ(expr, env, spec):
    """Tainted occurrences in expr -> list of (kind, classes_after_sanitizers, direct)."""
    out = []
    for m in spec["src"].finditer(expr):
        cl = ALL_CLS - _removed(expr, m.start(), spec)
        if cl and not _in_clean_index(expr, m.start(), env):
            out.append(("req", cl, True, m.start()))
    if spec["dbsrc"] is not None:
        for m in spec["dbsrc"].finditer(expr):
            cl = frozenset({"html"}) - _removed(expr, m.start(), spec)
            if cl:
                out.append(("db", cl, False, m.start()))
    if env:
        for m in spec["ident"].finditer(expr):
            v = env.get(m.group(1))
            if v is None:
                continue
            if spec["kw"] and re.match(r"\s*=(?!=)", expr[m.end():]):
                continue
            cl = v[1] - _removed(expr, m.start(), spec)
            if cl and not _in_clean_index(expr, m.start(), env):
                out.append((v[0], cl, False, m.start()))
    return out


_PASS_FUNCS = {"trim", "ltrim", "rtrim", "strtolower", "strtoupper", "ucfirst", "ucwords", "sprintf", "implode", "join", "nl2br", "str_replace", "substr", "mb_substr", "format", "str", "strip", "lower", "upper", "title", "stripslashes", "html_entity_decode", "urldecode", "decodeURI", "decodeURIComponent"}


def _dirty(expr, env, spec, cls, top_only=False):
    best = None
    for kind, cl, direct, pos in _occ(expr, env, spec):
        if cls not in cl:
            continue
        if top_only and any(re.split(r"->|::|\.|\\", nm)[-1] not in _PASS_FUNCS for nm in _enclosing(expr, pos) if nm):
            continue
        cand = (kind, direct)
        if best is None or (cand[0] == "req", cand[1]) > (best[0] == "req", best[1]):
            best = cand
    return best


# ---------------------------------------------------------------------------------- languages
_PHP_SRC = re.compile(
    r"""\$_(?:GET|POST|REQUEST|COOKIE)\b|\$_FILES\s*\[[^\]]*\]\s*\[\s*['"](?:name|type)['"]\s*\]"""
    r"""|\$_SERVER\s*\[\s*['"](?:HTTP_[A-Z_]+|REQUEST_URI|QUERY_STRING|PHP_SELF|PATH_INFO|PATH_TRANSLATED|ORIG_PATH_INFO|argv)['"]\s*\]"""
    r"""|\$HTTP_(?:GET|POST|COOKIE)_VARS\b|(?:file_get_contents|stream_get_contents)\s*\(\s*['"]php://input['"]\s*\)|\bgetallheaders\s*\(|\bapache_request_headers\s*\("""
    r"""|\bfilter_input(?:_array)?\s*\(\s*INPUT_(?:GET|POST|COOKIE|SERVER|REQUEST)"""
    r"""|\$(?:request|req)->(?:input|get|query|post|all|cookie|header|route|param)\s*\(|\$this->input->(?:get|post|cookie|server|get_post)\s*\("""
    r"""|\bInput::(?:get|all|only|query)\s*\(|(?<![\w$>:])request\s*\(\s*['"]\w+['"]\s*\)""")
_PHP_DB = re.compile(
    r"""->\s*(?:fetch_assoc|fetch_array|fetch_row|fetch_object|fetchAll|fetch|fetchColumn|fetch_all|get_results|get_row|get_var|get_col|result_array|row_array)\s*\("""
    r"""|\bmysqli?_fetch_\w+\s*\(|\bpg_fetch_\w+\s*\(|\bsqlite_fetch_\w+\s*\(""")
_PHP_ASSIGN = re.compile(r"^\$(\w+)((?:\s*\[[^\]]*\])*)\s*(\.|\+|\?\?)?=(?!=)\s*(.+?)\s*;?\s*$", re.S)
_PHP_FOREACH = re.compile(r"^foreach\s*\(\s*(.+?)\s+as\s+(?:\$(\w+)\s*=>\s*)?&?\$(\w+)\s*\)", re.S)
_PHP_WHILE = re.compile(r"^while\s*\(\s*\$(\w+)\s*=(?!=)\s*(.+)\)\s*[{:]?\s*$", re.S)
_PHP_LIST = re.compile(r"^(?:list\s*\(|\[)\s*([^)\]]*)[)\]]\s*=(?!=)\s*(.+?)\s*;?\s*$", re.S)


def _php_assigns(stmt):
    m = _PHP_FOREACH.match(stmt)
    if m:
        return [([n for n in (m.group(2), m.group(3)) if n], m.group(1), "set")]
    m = _PHP_WHILE.match(stmt)
    if m:
        return [([m.group(1)], m.group(2), "set")]
    m = _PHP_LIST.match(stmt)
    if m:
        return [(re.findall(r"\$(\w+)", m.group(1)), m.group(2), "set")]
    m = _PHP_ASSIGN.match(stmt)
    if m:
        return [([m.group(1)], m.group(4), "cat" if (m.group(3) or m.group(2)) else "set")]
    return []


def _php_validated(text):
    names = set()
    for rx in (r"\b(?:in_array|array_key_exists|ctype_\w+|is_numeric|is_int|filter_var|preg_match(?:_all)?)\s*\(\s*\$(\w+)\b",
               r"\b(?:in_array|array_key_exists|preg_match(?:_all)?)\s*\(\s*[^,()]*,\s*\$(\w+)\b",
               r"\b(?:switch|match)\s*\(\s*\$(\w+)\s*\)",
               r"\bstrtolower\s*\(\s*\$(\w+)\s*\)\s*(?:===?|!==?)\s*['\"]",
               r"(?<![\w$>])\$(\w+)\s*(?:===?|!==?)\s*['\"][\w.\-]+['\"]",
               r"\bin_array\s*\(\s*(?:strtolower|strtoupper|trim)\s*\(\s*\$(\w+)"):
        names.update(m.group(1) for m in re.finditer(rx, text))
    return names


_JS_SRC = re.compile(
    r"""\b(?:req|request)\.(?:query|body|params|headers|cookies|url|originalUrl|files?|path|hostname|host|payload)\b"""
    r"""|\bctx\.(?:query|params|request\.body|request\.query)\b|\bevent\.(?:queryStringParameters|body|pathParameters|headers)\b"""
    r"""|\b(?:window\.|document\.)?location\.(?:search|hash|href|pathname)\b(?!\s*=(?!=))|\bdocument\.(?:URL|documentURI|baseURI|referrer|cookie)\b(?!\s*=(?!=))"""
    r"""|\bwindow\.name\b|\b(?:searchParams|urlParams|URLSearchParams\s*\([^)]*\)|params)\.get\s*\("""
    r"""|\b(?:event|evt|ev|msg|message)\.data\b|\bprocess\.argv\b|\b(?:router|route|\$route)\.(?:query|params)\b""")
_JS_ASSIGN = re.compile(r"^(?:export\s+)?(?:(?:const|let|var)\s+)?([A-Za-z_$][\w$]*)\s*(\+|\|\||&&|\?\?)?=(?![=>])\s*(.+?)\s*;?\s*$", re.S)
_JS_DESTR = re.compile(r"^(?:export\s+)?(?:const|let|var)\s*[\{\[]([^}\]]*)[\}\]]\s*=(?!=)\s*(.+?)\s*;?\s*$", re.S)
_JS_FOR = re.compile(r"^for\s*(?:await\s*)?\(\s*(?:const|let|var)\s+([A-Za-z_$][\w$]*)\s+(?:of|in)\s+(.+?)\)\s*\{?\s*$", re.S)


def _js_assigns(stmt):
    m = _JS_FOR.match(stmt)
    if m:
        return [([m.group(1)], m.group(2), "set")]
    m = _JS_DESTR.match(stmt)
    if m:
        names = []
        for part in m.group(1).split(","):
            part = part.strip().lstrip(".")
            if ":" in part:
                part = part.split(":")[-1]
            part = part.split("=")[0].strip()
            if re.fullmatch(r"[A-Za-z_$][\w$]*", part):
                names.append(part)
        return [(names, m.group(2), "set")]
    m = _JS_ASSIGN.match(stmt)
    if m:
        return [([m.group(1)], m.group(3), "cat" if m.group(2) in ("+",) else "set")]
    return []


def _js_validated(text):
    names = set()
    for rx in (r"\bNumber\.isInteger\s*\(\s*([A-Za-z_$][\w$]*)", r"\bvalidator\.is\w+\s*\(\s*([A-Za-z_$][\w$]*)",
               r"\b(?:allowed|whitelist|allowlist|ALLOWED|WHITELIST|ALLOWLIST)\w*\.(?:has|includes)\s*\(\s*([A-Za-z_$][\w$]*)",
               r"\bisNaN\s*\(\s*([A-Za-z_$][\w$]*)", r"/[^/\n]{2,}/\.test\s*\(\s*([A-Za-z_$][\w$]*)"):
        names.update(m.group(1) for m in re.finditer(rx, text))
    return names


def _js_ctx(text):
    return {"server": bool(re.search(r"require\s*\(|\bimport\b[^\n]*from\s+['\"](?:express|http|https|fastify|koa|next|hono|node:|fs|path|child_process)|process\.env|\bexpress\b", text))}


_PY_SRC = re.compile(
    r"""\b(?:flask\.)?request\.(?:args|form|values|json|data|cookies|headers|files|GET|POST|REQUEST|COOKIES|FILES|META|body|query_params|path_params|get_json|get_data|environ|stream|host|url|path|full_path|query_string)\b"""
    r"""|\bself\.(?:get_argument|get_query_argument|get_body_argument|get_arguments|get_cookie)\s*\(|(?<![\w.])input\s*\("""
    r"""|\bsys\.argv\b|\bevent\s*\[\s*['"](?:queryStringParameters|body|pathParameters|headers|multiValueQueryStringParameters)['"]\s*\]"""
    r"""|\bwebsocket\.(?:receive|recv)\w*\s*\(|\bbottle\.request\.\w+|\bcherrypy\.request\.\w+""")
_PY_ASSIGN = re.compile(r"^([A-Za-z_]\w*)\s*(?::\s*[^=]+?)?\s*(\+)?=(?!=)\s*(.+)$", re.S)
_PY_TUPLE = re.compile(r"^([A-Za-z_]\w*(?:\s*,\s*[A-Za-z_]\w*)+)\s*=(?!=)\s*(.+)$", re.S)
_PY_FOR = re.compile(r"^(?:async\s+)?for\s+([A-Za-z_]\w*(?:\s*,\s*[A-Za-z_]\w*)*)\s+in\s+(.+?)\s*:\s*$", re.S)
_PY_ROUTE = re.compile(r"^@\s*(?:\w+\.)*(?:route|get|post|put|delete|patch|head|options|api_route|websocket)\s*\(")
_PY_DEF = re.compile(r"^(?:async\s+)?def\s+\w+\s*\((.*)\)\s*(?:->\s*[^:]+)?:\s*$", re.S)
_PY_SKIP_PARAMS = {"self", "cls", "request", "response", "req", "res", "db", "session", "background_tasks", "current_user", "user", "args", "kwargs"}


def _py_assigns(stmt):
    m = _PY_FOR.match(stmt)
    if m:
        return [([x.strip() for x in m.group(1).split(",")], m.group(2), "set")]
    m = _PY_TUPLE.match(stmt)
    if m:
        return [([x.strip() for x in m.group(1).split(",")], m.group(2), "set")]
    m = _PY_ASSIGN.match(stmt)
    if m:
        return [([m.group(1)], m.group(3), "cat" if m.group(2) else "set")]
    return []


def _py_validated(text):
    names = set()
    for rx in (r"\b(\w+)\.isdigit\s*\(\)", r"\b(\w+)\.isalnum\s*\(\)", r"\bif\s+(\w+)\s+(?:not\s+)?in\s+(?:ALLOWED|allowed|WHITELIST|whitelist|ALLOWLIST|allowlist)\w*",
               r"\bre\.(?:fullmatch|match)\s*\([^,]+,\s*(\w+)\)", r"\b(?:is_safe_url|url_has_allowed_host_and_scheme)\s*\(\s*(\w+)"):
        names.update(m.group(1) for m in re.finditer(rx, text))
    return names


def _py_ctx(text):
    return {"defused": "defusedxml" in text}


TSPEC = {
    "php": {"src": _PHP_SRC, "dbsrc": _PHP_DB, "ident": re.compile(r"\$(\w+)"), "assigns": _php_assigns, "san": PHP_SAN,
            "cast": _CAST_RX, "kw": False, "validated": _php_validated, "ctx": lambda t: {}},
    "js": {"src": _JS_SRC, "dbsrc": None, "ident": re.compile(r"(?<![\w$.])([A-Za-z_$][\w$]*)"), "assigns": _js_assigns, "san": JS_SAN,
           "cast": None, "kw": False, "validated": _js_validated, "ctx": _js_ctx},
    "py": {"src": _PY_SRC, "dbsrc": None, "ident": re.compile(r"(?<![\w.])([A-Za-z_]\w*)"), "assigns": _py_assigns, "san": PY_SAN,
           "cast": None, "kw": True, "validated": _py_validated, "ctx": _py_ctx},
}
TAINT_EXTS = {"php": PHP, "js": JS | {".html", ".htm", ".phtml", ".php"}, "py": PY}
TAINT_SINKS: dict = {"php": [], "js": [], "py": []}
_TAINT_CACHE: dict = {}



def _run_sink(sk, stmt, env, spec, ctx):
    ms = list(sk["rx"].finditer(stmt))
    for k, m in enumerate(ms):
        if sk.get("var"):
            v = env.get(m.group(sk["var"]))
            if v and sk["cls"] in v[1]:
                return (v[0], False)
            continue
        args = rest = None
        if sk["args"] == "rest":
            end = ms[k + 1].start() if k + 1 < len(ms) else len(stmt)
            cut = stmt.find("?>", m.end())
            if cut != -1 and cut < end:
                end = cut
            rest = stmt[m.end():end]
            exprs = [rest]
        else:
            if stmt[m.end() - 1:m.end()] != "(":
                continue
            args = _call_args(stmt, m.end() - 1)
            mode = sk["args"]
            idxs = mode(m, args) if callable(mode) else (range(len(args)) if mode == "all" else mode)
            exprs = [args[i] for i in idxs if i < len(args)]
        if sk.get("when") and not sk["when"](stmt, args, rest, ctx, env):
            continue
        for e in exprs:
            d = _dirty(e, env, spec, sk["cls"], sk.get("top_only", False))
            if d:
                return d
    return None


_PY_ROUTE_ANY = re.compile(r"(?m)^\s*@\s*(?:\w+\.)*(?:route|get|post|put|delete|patch|head|options|api_route|websocket)\s*\(")
_PY_REQ_DEF = re.compile(r"(?m)^\s*(?:async\s+)?def\s+\w+\s*\(\s*request\b")


def _taint_run(rel, text, lang):
    key = (lang, rel, len(text), hash(text))
    hit = _TAINT_CACHE.get(key)
    if hit is not None:
        return hit
    if len(_TAINT_CACHE) > 64:
        _TAINT_CACHE.clear()
    spec = TSPEC[lang]
    has_src = bool(spec["src"].search(text)) or bool(spec["dbsrc"] and spec["dbsrc"].search(text))
    if not has_src and lang == "py":
        has_src = bool(_PY_ROUTE_ANY.search(text)) or bool(_PY_REQ_DEF.search(text))
    if not has_src:
        _TAINT_CACHE[key] = []
        return []
    lines = text.split("\n")
    env: dict = {}
    ctx = spec["ctx"](text)
    validated = spec["validated"](text)
    results = []
    route_pending = None
    def _stmts():
        for ln0, end0, st0 in _logical(lines, lang):
            for part in (_split_semicolons(st0) if lang != "py" else [st0]):
                if len(part) <= 6000:   # generated/minified one-liners would make occurrence scanning quadratic
                    yield ln0, end0, part

    for ln, end, stmt in _stmts():
        ignored = any(("secscan-ignore" in l or "audit-ok" in l) for l in lines[ln - 1:end]) or (ln >= 2 and "secscan-ignore-next" in lines[ln - 2])
        if lang == "py":
            if _PY_ROUTE.match(stmt):
                route_pending = {m.group(2): (m.group(1) or "") for m in re.finditer(r"<(?:(\w+):)?(\w+)>", stmt)}
                continue
            dm = _PY_DEF.match(stmt)
            is_view = bool(dm) and (route_pending is not None or re.match(r"\s*request\b", dm.group(1)))
            if dm and is_view:
                for part in _call_args("(" + dm.group(1) + ")", 0):
                    part = part.strip().lstrip("*")
                    nm = re.match(r"([A-Za-z_]\w*)", part)
                    if not nm or nm.group(1) in _PY_SKIP_PARAMS:
                        continue
                    ann = re.search(r":\s*(?:Optional\[)?(int|float|bool|UUID|date|datetime|Decimal)\b", part)
                    conv = (route_pending or {}).get(nm.group(1), "")
                    if ann or conv in ("int", "float", "uuid", "path_int") or "Depends(" in part or "Security(" in part:
                        continue
                    env[nm.group(1)] = ("req", ALL_CLS)
            if not stmt.startswith("@"):
                route_pending = None
        if not ignored:
            for sk in TAINT_SINKS[lang]:
                d = _run_sink(sk, stmt, env, spec, ctx)
                if not d:
                    continue
                kind, direct = d
                sev, title, conf = sk["sev"], sk["title"], ("high" if direct else "med")
                if kind == "db" and sk.get("db"):
                    sev, title, conf = sk["db"]
                elif not ctx.get("server", True) and sk.get("client"):
                    sev, title, conf = sk["client"]
                if sk.get("cap") == "med" and conf == "high":
                    conf = "med"
                results.append((sk["id"], ln, stmt, sev, title, conf))
        for names, rhs, op in spec["assigns"](stmt):
            kind, classes = None, set()
            for k, cl, _direct, _pos in _occ(rhs, env, spec):
                classes |= cl
                if k == "req" or kind is None:
                    kind = k
            for nm in names:
                if nm in validated:
                    continue
                if op == "set":
                    if classes:
                        env[nm] = (kind, frozenset(classes))
                    else:
                        env.pop(nm, None)
                elif classes:
                    old = env.get(nm)
                    env[nm] = (("req" if "req" in (kind, old[0] if old else None) else kind), frozenset(classes) | (old[1] if old else NO_CLS))
    _TAINT_CACHE[key] = results
    return results


def _make_fc(lang, rid):
    def fc(path, rel, text):
        if len(text) > MAX_TAINT_FILE:
            return []
        return [(ln, snip, sev, title, conf) for (r, ln, snip, sev, title, conf) in _taint_run(rel, text, lang) if r == rid]
    return fc


def sink(lang, rid, sev, title, rx, cls, args, why, fix, cwe, var=None, when=None, db=None, client=None, flags=0, conf="high", cap=None, top_only=False):
    TAINT_SINKS[lang].append({"id": rid, "sev": sev, "title": title, "rx": re.compile(rx, flags), "cls": cls, "args": args,
                              "var": var, "when": when, "db": db, "client": client, "cap": cap, "top_only": top_only})
    if not any(r.id == rid for r in RULES):
        owasp = "A10:2021" if "ssrf" in rid else "A08:2021" if "deser" in rid else "A01:2021" if cls in ("path", "url") else "A03:2021"
        R(rid, sev, title, None, TAINT_EXTS[lang], why, fix, cwe, owasp=owasp, file_check=_make_fc(lang, rid), conf=conf)


def _pick_by_name(table, default=(0,)):
    def f(m, args):
        nm = re.sub(r"\s*\($", "", m.group(0)).strip()
        base = re.split(r"->|::|\.|\\", nm)[-1].replace("new ", "").strip()
        for rx, idx in table:
            if re.search(rx, base):
                return idx
        return default
    return f


def _sql_pick(m, args):
    nm = m.group(0).strip()
    if re.match(r"mysqli_(?:query|multi_query|real_query)", nm):
        return (1,) if len(args) > 1 else (0,)
    if re.match(r"(?:pg|mysql|sqlsrv|mssql|odbc|sqlite)_", nm):
        return tuple(range(len(args)))
    return (0,)


# ---------------------------------------------------------------------------------- shared texts
W_PATH = "User input picks which file is read, written, deleted or included: ../ sequences, absolute paths and wrappers (php://filter, phar://, http://) leak source code and secrets or run attacker code."
F_PATH = "Map the user's choice to a fixed allow-list (key -> file). Otherwise basename() + realpath() and verify the result starts with the intended base directory; never allow URL wrappers."
W_SQL = "User input concatenated into SQL lets an attacker read, change or delete the whole database (and often take over the server)."
F_SQL = "Prepared statements with ? / :name placeholders and bound values. Identifiers (ORDER BY column, table) only from a hard-coded allow-list."
W_CMD = "User input reaching a shell or process API gives the attacker remote command execution."
F_CMD = "Avoid shells. Use a library/API; if unavoidable: fixed binary, argument array (no shell), allow-listed values, escapeshellarg()/shlex.quote()."
W_XSS = "Attacker-controlled data is written into a page without escaping, so script runs in the victim's session (cookies, tokens, admin actions)."
F_XSS = "Escape for the output context: htmlspecialchars($v, ENT_QUOTES|ENT_SUBSTITUTE, 'UTF-8') / textContent / template auto-escaping; sanitize with an allow-list sanitizer if HTML is required."
W_SSRF = "The server fetches a URL the attacker chooses: internal services, cloud metadata (169.254.169.254) and local files become reachable."
F_SSRF = "Fixed hosts only; if dynamic: https only, allow-list of hosts, resolve DNS and block private/loopback/link-local ranges, no redirects."
W_REDIR = "Attackers send victims a link on your trusted domain that bounces to a phishing site."
F_REDIR = "Redirect only to relative paths or to an allow-list of hosts; reject values containing // or a scheme."
W_CODE = "Attacker-controlled data is executed as code (eval, dynamic include/call, template compile): full server compromise."
F_CODE = "Never execute strings. Map allowed actions to fixed functions/classes with an allow-list."
W_DESER = "Deserializing attacker data can instantiate arbitrary objects (gadget chains) -> remote code execution, file deletion, auth bypass."
F_DESER = "Use JSON; if native formats are unavoidable: signed payloads (hash_hmac + hash_equals) verified BEFORE decoding, allowed_classes=false."

# ---------------------------------------------------------------------------------- PHP sinks
_PHP_NOTM = r"(?<![\w$>:])"
sink("php", "taint-php-lfi", "HIGH", "User input reaches include/require (LFI/RFI -> code execution)",
     _PHP_NOTM + r"(?:include|require)(?:_once)?\b\s*\(?", "path", "rest", W_PATH, F_PATH, "CWE-98")
sink("php", "taint-php-file-read", "HIGH", "User input in file read / URL fetch (path traversal, LFI, SSRF via wrappers)",
     _PHP_NOTM + r"(?:file_get_contents|readfile|file|fopen|fpassthru|highlight_file|show_source|parse_ini_file|md5_file|sha1_file|filesize|filemtime|is_file|is_dir|file_exists|is_readable|scandir|opendir|glob|readlink|getimagesize|exif_read_data|imagecreatefrom\w+|simplexml_load_file|stream_get_contents|finfo_file|mime_content_type|zip_open|(?:new\s+)?SplFileObject|(?:new\s+)?DirectoryIterator|(?:new\s+)?RecursiveDirectoryIterator)\s*\(|->(?:load|loadHTMLFile)\s*\(",
     "path", (0,), W_PATH, F_PATH, "CWE-22")
sink("php", "taint-php-file-write", "HIGH", "User input in file write / delete / rename (arbitrary file write, webshell, deletion)",
     _PHP_NOTM + r"(?:file_put_contents|unlink|rmdir|rename|copy|mkdir|touch|chmod|chown|symlink|link|tempnam|move_uploaded_file)\s*\(|->extractTo\s*\(",
     "path", _pick_by_name([(r"^move_uploaded_file$", (1,)), (r"^(?:rename|copy|symlink|link)$", (0, 1))]), W_PATH, F_PATH, "CWE-73")
sink("php", "taint-php-sqli", "HIGH", "User input reaches an SQL query (SQL injection)",
     r"(?<![\w$])(?:mysqli_(?:query|multi_query|real_query)|(?:mysql|pg|sqlsrv|mssql|odbc|sqlite)_(?:query|exec|send_query|prepare))\s*\(|->(?:query|exec|prepare|real_query|multi_query|get_results|get_row|get_var|get_col|rawQuery|unprepared|statement|whereRaw|selectRaw|orderByRaw|havingRaw|groupByRaw|joinRaw|execute_query)\s*\(|::(?:raw|select|statement|unprepared|whereRaw|query)\s*\(",
     "sql", _sql_pick, W_SQL, F_SQL, "CWE-89")
sink("php", "taint-php-xss", "HIGH", "Reflected XSS: request data written to output without escaping",
     _PHP_NOTM + r"(?:echo|print|die|exit)\b\s*\(?|<\?=", "html", "rest", W_XSS, F_XSS, "CWE-79",
     db=("MED", "Stored XSS candidate: database data written to output without escaping", "low"))
sink("php", "taint-php-xss", "HIGH", "Reflected XSS: request data written to output without escaping",
     _PHP_NOTM + r"printf\s*\(", "html", "all", W_XSS, F_XSS, "CWE-79",
     db=("MED", "Stored XSS candidate: database data written to output without escaping", "low"))
sink("php", "taint-php-cmdi", "HIGH", "User input reaches a shell command (command injection)",
     _PHP_NOTM + r"(?:shell_exec|exec|system|passthru|proc_open|popen|pcntl_exec|expect_popen)\s*\(", "cmd", (0,), W_CMD, F_CMD, "CWE-78")
_QSTR = re.compile(r'"[^"\\]*(?:\\.[^"\\]*)*"|\'[^\'\\]*(?:\\.[^\'\\]*)*\'')
sink("php", "taint-php-cmdi", "HIGH", "User input reaches a shell command (command injection)",
     r"`", "cmd", "rest", W_CMD, F_CMD, "CWE-78",
     when=lambda stmt, args, rest, ctx, env: stmt.count("`") >= 2 and "`" in _QSTR.sub('""', stmt))
sink("php", "taint-php-rce", "HIGH", "User input is executed as code (eval/assert/dynamic call)",
     _PHP_NOTM + r"(?:eval|assert|create_function|call_user_func(?:_array)?|forward_static_call(?:_array)?|array_map|register_shutdown_function|set_error_handler|class_alias)\s*\(",
     "code", (0,), W_CODE, F_CODE, "CWE-94")
sink("php", "taint-php-rce", "HIGH", "User input is executed as code (eval/assert/dynamic call)",
     _PHP_NOTM + r"(?:array_filter|usort|uasort|uksort|array_walk|preg_replace_callback)\s*\(", "code", (1,), W_CODE, F_CODE, "CWE-94")
for _rx in (r"\$\$(\w+)", r"(?<![\w$>:])\$(\w+)\s*\(", r"\bnew\s+\$(\w+)"):
    TAINT_SINKS["php"].append({"id": "taint-php-rce", "sev": "HIGH", "title": "User input is executed as code (eval/assert/dynamic call)",
                               "rx": re.compile(_rx), "cls": "code", "args": "rest", "var": 1, "when": None, "db": None, "client": None})
sink("php", "taint-php-deser", "HIGH", "User input reaches unserialize() (object injection -> RCE)",
     _PHP_NOTM + r"unserialize\s*\(", "deser", (0,), W_DESER, F_DESER, "CWE-502")
sink("php", "taint-php-redirect", "MED", "Open redirect: Location header built from user input",
     r"""header\s*\(\s*(['"])\s*Location\s*:\s*(?:\1\s*\.\s*)?""", "url", "rest", W_REDIR, F_REDIR, "CWE-601", flags=re.I,
     when=lambda stmt, args, rest, ctx, env: bool(_PHP_SRC.match(rest.lstrip()) or (re.match(r"\s*\{?\$(\w+)", rest) and re.match(r"\s*\{?\$(\w+)", rest).group(1) in env)))
sink("php", "taint-php-redirect", "MED", "Open redirect: Location header built from user input",
     _PHP_NOTM + r"(?:wp_redirect|redirect|redirect_to|Redirect::to)\s*\(", "url", (0,), W_REDIR, F_REDIR, "CWE-601")
sink("php", "taint-php-ssrf", "HIGH", "Server-side request to a user-controlled URL (SSRF)",
     _PHP_NOTM + r"(?:curl_init|get_headers|fsockopen|pfsockopen|stream_socket_client|wp_remote_get|wp_remote_post|wp_safe_remote_get)\s*\(", "url", (0,), W_SSRF, F_SSRF, "CWE-918")
sink("php", "taint-php-ssrf", "HIGH", "Server-side request to a user-controlled URL (SSRF)",
     _PHP_NOTM + r"curl_setopt\s*\(", "url",
     lambda m, args: (2,) if len(args) > 2 and "CURLOPT_URL" in args[1] else (), W_SSRF, F_SSRF, "CWE-918")
sink("php", "taint-php-ssrf", "HIGH", "Server-side request to a user-controlled URL (SSRF)",
     r"CURLOPT_URL\s*=>\s*", "url", "rest", W_SSRF, F_SSRF, "CWE-918")
sink("php", "taint-php-ssrf", "HIGH", "Server-side request to a user-controlled URL (SSRF)",
     r"\$(?:client|http|guzzle)\w*->(?:get|post|put|delete|request|send)\s*\(|Http::(?:get|post|put|delete|withHeaders)\s*\(", "url", (0, 1), W_SSRF, F_SSRF, "CWE-918")
sink("php", "taint-php-mail", "MED", "User input in mail() recipient/subject/headers (header injection, spam relay)",
     _PHP_NOTM + r"mail\s*\(", "misc", (0, 1, 3), "CR/LF in recipient, subject or headers lets attackers add Bcc/headers and relay spam through your server.",
     "Validate with FILTER_VALIDATE_EMAIL, strip \\r\\n from every header value, fixed From/To where possible.", "CWE-93")
sink("php", "taint-php-xpath-ldap", "HIGH", "User input in XPath / LDAP query (injection)",
     r"->(?:xpath|evaluate)\s*\(|(?<![\w$>:])ldap_(?:search|list|read)\s*\(", "misc", "all",
     "Unescaped input changes the query logic (auth bypass, data disclosure).", "Escape with ldap_escape()/XPath variables or validate against an allow-list.", "CWE-643")
sink("php", "taint-php-extract", "HIGH", "extract()/parse_str() on request data (variable overwrite)",
     _PHP_NOTM + r"extract\s*\(", "misc", (0,), "Attackers overwrite any variable (is_admin, config paths, SQL fragments).", "Read only the keys you expect; never extract() request data.", "CWE-621")
sink("php", "taint-php-extract", "HIGH", "extract()/parse_str() on request data (variable overwrite)",
     _PHP_NOTM + r"parse_str\s*\(", "misc", lambda m, args: (0,) if len(args) == 1 else (),
     "Without the 2nd argument parse_str() creates global variables from user data.", "Always pass a result array: parse_str($s, $out).", "CWE-621")
sink("php", "taint-php-session-fixation", "MED", "session_id() set from user input (session fixation)",
     _PHP_NOTM + r"session_id\s*\(", "misc", (0,), "Attacker chooses the victim's session id and then rides the logged-in session.", "Never set session_id from request data; call session_regenerate_id(true) after login.", "CWE-384")
sink("php", "taint-php-regex", "MED", "User input used as a regular-expression pattern (ReDoS / regex injection)",
     _PHP_NOTM + r"preg_(?:match|match_all|replace|split|grep)\s*\(", "misc", (0,),
     "Crafted patterns hang the CPU (ReDoS) or change what the code matches.", "Use preg_quote($input, '/') when embedding user text in a pattern.", "CWE-1333", conf="med")

# ---------------------------------------------------------------------------------- JavaScript sinks
_JS_NOTM = r"(?<![\w$.])"
W_PROTO = "Merging attacker-controlled objects can set __proto__/constructor.prototype and poison every object in the process (auth bypass, RCE gadgets)."
F_PROTO = "Use a patched library version, Object.create(null) targets, or validate keys (reject __proto__, constructor, prototype)."
sink("js", "taint-js-dom-xss", "HIGH", "DOM/reflected XSS: untrusted data written as HTML",
     r"\.(?:innerHTML|outerHTML)\s*(?:\+|\|\|)?=(?!=)\s*|dangerouslySetInnerHTML\s*=\s*\{\{?\s*__html\s*:\s*|\bv-html\s*=\s*[\"']", "html", "rest", W_XSS, F_XSS, "CWE-79",
     client=("HIGH", "DOM XSS: untrusted data written as HTML", "high"))
sink("js", "taint-js-dom-xss", "HIGH", "DOM/reflected XSS: untrusted data written as HTML",
     r"insertAdjacentHTML\s*\(", "html", (1,), W_XSS, F_XSS, "CWE-79")
sink("js", "taint-js-dom-xss", "HIGH", "DOM/reflected XSS: untrusted data written as HTML",
     r"document\.write(?:ln)?\s*\(|bypassSecurityTrust(?:Html|Script|Url|ResourceUrl)\s*\(|\btrustAsHtml\s*\(", "html", "all", W_XSS, F_XSS, "CWE-79")
sink("js", "taint-js-dom-xss", "HIGH", "DOM/reflected XSS: untrusted data written as HTML",
     r"\$\s*\(\s*|\.(?:html|append|prepend|after|before|replaceWith|wrap)\s*\(", "html", (0,), W_XSS, F_XSS, "CWE-79")
sink("js", "taint-js-reflected-xss", "HIGH", "Reflected XSS: request data sent in an HTTP response",
     r"\bres\.(?:send|write|end)\s*\(", "html", (0,), W_XSS, F_XSS, "CWE-79", conf="med",
     when=lambda stmt, args, rest, ctx, env: bool(args and (re.search(r"<[A-Za-z/!]", args[0]) or not re.search(r"\bjson\b|\{", args[0]))))
sink("js", "taint-js-url-sink", "MED", "User-controlled URL assigned to href/src/location/window.open (javascript: URL, open redirect)",
     r"\.(?:href|src|action|formAction|srcdoc)\s*=(?!=)\s*|(?<![\w$.])location(?:\.href)?\s*=(?!=)\s*|\.setAttribute\s*\(\s*['\"](?:href|src|on\w+|srcdoc|formaction)['\"]\s*,\s*", "url", "rest", W_REDIR, F_REDIR, "CWE-601")
sink("js", "taint-js-url-sink", "MED", "User-controlled URL assigned to href/src/location/window.open (javascript: URL, open redirect)",
     r"location\.(?:assign|replace)\s*\(|window\.open\s*\(|\bres\.redirect\s*\(", "url", "all", W_REDIR, F_REDIR, "CWE-601")
sink("js", "taint-js-code-exec", "HIGH", "User input executed as code (eval / Function / vm / timer string)",
     _JS_NOTM + r"eval\s*\(|new\s+Function\s*\(|" + _JS_NOTM + r"Function\s*\(|vm\.(?:runIn\w+|compileFunction)\s*\(|new\s+vm\.Script\s*\(", "code", "all", W_CODE, F_CODE, "CWE-95")
sink("js", "taint-js-code-exec", "HIGH", "User input executed as code (eval / Function / vm / timer string)",
     _JS_NOTM + r"set(?:Timeout|Interval)\s*\(", "code", (0,), W_CODE, F_CODE, "CWE-95")
sink("js", "taint-js-require", "HIGH", "User input in require()/import() (arbitrary module/file load)",
     _JS_NOTM + r"require\s*\(|(?<![\w$.])import\s*\(", "path", (0,), W_PATH, F_PATH, "CWE-98")
sink("js", "taint-js-ssti", "HIGH", "User input compiled as a template (server-side template injection)",
     r"\b(?:ejs|pug|jade|handlebars|Handlebars|nunjucks|mustache|Mustache|dot|doT|_|lodash|underscore|swig|hogan)\.(?:render|renderFile|renderString|compile|template|compileFile)\s*\(", "ssti", (0,),
     "Template source controlled by the user executes arbitrary expressions on the server.", "Never build template source from input; pass data as variables only.", "CWE-1336")
sink("js", "taint-js-path", "HIGH", "User input in file system path (path traversal / arbitrary read-write)",
     r"\bfs(?:Promises|\.promises)?\.(?:readFile|readFileSync|createReadStream|writeFile|writeFileSync|appendFile|appendFileSync|unlink|unlinkSync|rm|rmSync|rmdir|rmdirSync|mkdir|mkdirSync|readdir|readdirSync|stat|statSync|lstat|access|accessSync|open|openSync|existsSync|exists|truncate|chmod|symlink|readlink|opendir|createWriteStream)\s*\(",
     "path", (0,), W_PATH, F_PATH, "CWE-22")
sink("js", "taint-js-path", "HIGH", "User input in file system path (path traversal / arbitrary read-write)",
     r"\bfs(?:Promises|\.promises)?\.(?:rename|renameSync|copyFile|copyFileSync)\s*\(", "path", (0, 1), W_PATH, F_PATH, "CWE-22")
sink("js", "taint-js-path", "HIGH", "User input in file system path (path traversal / arbitrary read-write)",
     r"\bres\.(?:sendFile|download|sendfile)\s*\(|\bres\.render\s*\(", "path", (0,), W_PATH, F_PATH, "CWE-22",
     when=lambda stmt, args, rest, ctx, env: not re.search(r"\broot\s*:", stmt))
sink("js", "taint-js-cmdi", "HIGH", "User input reaches a shell command (command injection)",
     r"(?:(?<![\w$.])|(?:child_process|cp|shelljs|childProcess)\.)(?:exec|execSync|execaCommand)\s*\(", "cmd", (0,), W_CMD, F_CMD, "CWE-78")
sink("js", "taint-js-cmdi", "HIGH", "User input reaches a shell command (command injection)",
     _JS_NOTM + r"(?:spawn|spawnSync|execFile|execFileSync)\s*\(", "cmd",
     lambda m, args: (0,), W_CMD, F_CMD, "CWE-78")
sink("js", "taint-js-sqli", "HIGH", "User input reaches an SQL query (SQL injection)",
     r"\.(?:query|execute|raw|queryRaw|executeRaw|\$queryRawUnsafe|\$executeRawUnsafe|queryRawUnsafe|whereRaw|orderByRaw|havingRaw|groupByRaw|joinRaw|selectRaw)\s*\(|\b(?:db|conn\w*|pool|client|knex|sequelize|prisma|database|cursor|sqlite\w*|mysql\w*|pg|trx|tx|\w*Db|\w*DB)\.(?:all|get|run|exec|prepare)\s*\(",
     "sql", (0,), W_SQL, F_SQL, "CWE-89")
sink("js", "taint-js-nosql", "MED", "Request data used as a NoSQL query object (operator injection: {\"$ne\": null})",
     r"\.(?:find|findOne|findOneAndUpdate|findOneAndDelete|findById|updateOne|updateMany|deleteOne|deleteMany|aggregate|countDocuments|distinct|replaceOne)\s*\(", "nosql", (0,),
     "JSON bodies can carry operators ($ne, $gt, $where) that bypass login checks or dump collections.", "Cast to string (String(x)), validate with a schema, use mongo-sanitize / sanitizeFilter.", "CWE-943", conf="med",
     when=lambda stmt, args, rest, ctx, env: bool(args) and "=>" not in args[0] and "function" not in args[0])
sink("js", "taint-js-ssrf", "HIGH", "Server-side request to a user-controlled URL (SSRF)",
     r"(?:(?<![\w$.])(?:fetch|axios|got|request|needle|superagent)|axios\.(?:get|post|put|delete|patch|head|request)|got\.(?:get|post|put|delete|patch|stream)|request\.(?:get|post|put|delete)|needle\.(?:get|post)|superagent\.(?:get|post)|https?\.(?:get|request)|\$\.(?:ajax|get|post|getJSON)|ky\.(?:get|post)|undici\.(?:request|fetch)|\$http\.(?:get|post))\s*\(",
     "url", (0,), W_SSRF, F_SSRF, "CWE-918", client=("LOW", "Request to a user-controlled URL from browser code (check CORS / token leakage)", "low"))
sink("js", "taint-js-proto", "HIGH", "User object merged recursively (prototype pollution)",
     r"(?:\b_|lodash)\.(?:merge|mergeWith|defaultsDeep|set|setWith|zipObjectDeep)\s*\(|\$\.extend\s*\(\s*true\s*,|(?<![\w$.])(?:deepmerge|mergeDeep|deepExtend|defaultsDeep)\s*\(", "misc", "all", W_PROTO, F_PROTO, "CWE-1321")
sink("js", "taint-js-deser", "HIGH", "User input deserialized with an unsafe loader",
     r"(?:YAML|yaml|jsyaml)\.load\s*\(|(?:serialize|nodeSerialize)\.unserialize\s*\(|(?<![\w$.])unserialize\s*\(", "deser", (0,), W_DESER, F_DESER, "CWE-502")
sink("js", "taint-js-regex", "MED", "User input used as a RegExp (ReDoS / regex injection)",
     r"new\s+RegExp\s*\(", "misc", (0,), "Crafted patterns freeze the event loop (ReDoS) or change what is matched.", "Escape with a escapeRegExp() helper; cap input length.", "CWE-1333", conf="med")

# ---------------------------------------------------------------------------------- Python sinks
_PY_NOTM = r"(?<![\w.])"
sink("py", "taint-py-code-exec", "HIGH", "User input executed as code (eval/exec/import)",
     _PY_NOTM + r"(?:eval|exec|compile|__import__)\s*\(|importlib\.import_module\s*\(", "code", (0,), W_CODE, F_CODE, "CWE-95")
sink("py", "taint-py-cmdi", "HIGH", "User input reaches a shell command (command injection)",
     r"\bos\.(?:system|popen|popen2|spawn\w*|exec\w*)\s*\(|asyncio\.create_subprocess_shell\s*\(|\bcommands\.getoutput\s*\(|\bpty\.spawn\s*\(", "cmd", (0,), W_CMD, F_CMD, "CWE-78")
sink("py", "taint-py-cmdi", "HIGH", "User input reaches a shell command (command injection)",
     r"\bsubprocess\.(?:run|call|Popen|check_output|check_call|getoutput|getstatusoutput)\s*\(", "cmd", (0,), W_CMD, F_CMD, "CWE-78",
     when=lambda stmt, args, rest, ctx, env: bool(re.search(r"shell\s*=\s*True", stmt) or (args and not args[0].lstrip().startswith("["))))
sink("py", "taint-py-argv", "MED", "User input inside a subprocess argument list (argument/option injection)",
     r"\bsubprocess\.(?:run|call|Popen|check_output|check_call)\s*\(", "cmd", (0,),
     "Even without a shell, a value starting with '-' can be parsed as an option (e.g. --output=/etc/cron.d/x).", "Validate against an allow-list; put '--' before user values.", "CWE-88", conf="low",
     when=lambda stmt, args, rest, ctx, env: bool(args and args[0].lstrip().startswith("[") and not re.search(r"shell\s*=\s*True", stmt)))
sink("py", "taint-py-sqli", "HIGH", "User input reaches an SQL query (SQL injection)",
     r"\.(?:execute|executemany|executescript|raw|extra|mogrify|exec_driver_sql)\s*\(|\bRawSQL\s*\(|(?<![\w.])text\s*\(|\bsqlalchemy\.text\s*\(|\bread_sql(?:_query)?\s*\(|\.from_statement\s*\(", "sql", (0,), W_SQL, F_SQL, "CWE-89")
sink("py", "taint-py-path", "HIGH", "User input in file path (path traversal / arbitrary read-write)",
     _PY_NOTM + r"open\s*\(|\bio\.open\s*\(|\bcodecs\.open\s*\(|\bos\.(?:remove|unlink|rmdir|removedirs|mkdir|makedirs|rename|replace|listdir|scandir|walk|chmod|chown|stat|symlink|readlink|truncate)\s*\(|\bshutil\.(?:rmtree|copy|copy2|copyfile|move|copytree|make_archive|unpack_archive)\s*\(|\bsend_file\s*\(|\bsend_from_directory\s*\(|\bFileResponse\s*\(|\bzipfile\.ZipFile\s*\(|\btarfile\.open\s*\(|\bImage\.open\s*\(|\bcv2\.imread\s*\(|\bnp\.load\s*\(|\b(?:pd|pandas)\.read_\w+\s*\(",
     "path", (0,), W_PATH, F_PATH, "CWE-22")
sink("py", "taint-py-path", "HIGH", "User input in file path (path traversal / arbitrary read-write)",
     r"\b([A-Za-z_]\w*)\.(?:read_text|read_bytes|write_text|write_bytes|unlink|rmdir|iterdir|glob|rglob|mkdir|rename|replace|touch|exists|is_file|is_dir|stat)\s*\(", "path", (0,), W_PATH, F_PATH, "CWE-22", var=1)
sink("py", "taint-py-ssrf", "HIGH", "Server-side request to a user-controlled URL (SSRF)",
     r"\b(?:requests|httpx)\.(?:get|post|put|delete|head|patch|options|stream)\s*\(|\burlopen\s*\(|\burlretrieve\s*\(|\burllib\.request\.Request\s*\(|\b(?:session|client|http_client|async_client)\.(?:get|post|put|delete|head|patch)\s*\(",
     "url", (0,), W_SSRF, F_SSRF, "CWE-918")
sink("py", "taint-py-ssrf", "HIGH", "Server-side request to a user-controlled URL (SSRF)",
     r"\b(?:requests|httpx)\.request\s*\(", "url", (1,), W_SSRF, F_SSRF, "CWE-918")
sink("py", "taint-py-ssti", "HIGH", "User input compiled as a template (server-side template injection)",
     r"\brender_template_string\s*\(|\bjinja2\.Template\s*\(|\.from_string\s*\(|\bmako\.template\.Template\s*\(|\btornado\.template\.Template\s*\(|(?<![\w.])Template\s*\(", "ssti", (0,),
     "Template source controlled by the user executes arbitrary Python expressions (RCE).", "Never build template source from input; pass values as context variables.", "CWE-1336")
sink("py", "taint-py-xss", "HIGH", "Reflected XSS: request data returned as HTML without escaping",
     _PY_NOTM + r"(?:Markup|mark_safe|SafeString|HTMLResponse|HttpResponse|make_response|Response)\s*\(", "html", (0,), W_XSS, F_XSS, "CWE-79", conf="med",
     when=lambda stmt, args, rest, ctx, env: not re.search(r"json|mimetype|content_type|application/", stmt, re.I))
sink("py", "taint-py-xss", "HIGH", "Reflected XSS: request data returned as HTML without escaping",
     r"^return\b\s*", "html", "rest", W_XSS, F_XSS, "CWE-79",
     when=lambda stmt, args, rest, ctx, env: bool(re.search(r"<[A-Za-z/!]", rest)))
sink("py", "taint-py-redirect", "MED", "Open redirect to a user-controlled URL",
     _PY_NOTM + r"(?:redirect|HttpResponseRedirect|HttpResponsePermanentRedirect|RedirectResponse)\s*\(", "url", (0,), W_REDIR, F_REDIR, "CWE-601")
sink("py", "taint-py-deser", "HIGH", "User input deserialized with an unsafe loader (pickle/yaml/...)",
     r"\b(?:pickle|cPickle|marshal|dill|cloudpickle|jsonpickle|joblib)\.(?:loads?|decode)\s*\(|\byaml\.(?:load|unsafe_load|full_load)\s*\(|\btorch\.load\s*\(|\bshelve\.open\s*\(|\b(?:pd|pandas)\.read_pickle\s*\(",
     "deser", (0,), W_DESER, F_DESER, "CWE-502",
     when=lambda stmt, args, rest, ctx, env: "SafeLoader" not in stmt)
sink("py", "taint-py-xml", "MED", "User-controlled XML parsed with the stdlib parser (XXE / entity expansion)",
     r"\b(?:etree|ET|ElementTree|minidom|sax|pulldom|expatreader)\.(?:parse|fromstring|XML|parseString|XMLParser)\s*\(", "xml", (0,),
     "External entities read local files or hit internal URLs; entity bombs exhaust memory.", "Use defusedxml, or disable DTD/entity resolution.", "CWE-611", conf="med",
     when=lambda stmt, args, rest, ctx, env: not ctx.get("defused"))
sink("py", "taint-py-nosql", "MED", "Request data used as a NoSQL query document (operator injection)",
     r"\b(?:collection|coll|col|db\.\w+|mongo\w*|\w+_(?:collection|coll|col)|users|items|orders|posts)\.(?:find|find_one|update_one|update_many|delete_one|delete_many|aggregate|count_documents|find_one_and_update)\s*\(",
     "nosql", (0,), "JSON bodies can carry operators ($ne, $gt, $where) that bypass login checks or dump collections.", "Cast to str(), validate with a schema, reject keys starting with $.", "CWE-943", conf="low")


# ---- HTML strings built from request data (XSS once the string is printed, even in another file) ----
_TAG = re.compile(r"<[A-Za-z/!]")
_HB_TITLE = "Request data embedded in an HTML string without escaping (XSS once printed)"
_HB_DB = ("MED", "Stored XSS candidate: database data embedded in an HTML string without escaping", "low")
sink("php", "taint-php-xss", "HIGH", _HB_TITLE, r"^\$\w+(?:\s*\[[^\]]*\])*\s*[.+]?=\s*", "html", "rest", W_XSS, F_XSS, "CWE-79",
     when=lambda stmt, args, rest, ctx, env: bool(_TAG.search(rest)), cap="med", top_only=True, db=_HB_DB)
sink("js", "taint-js-reflected-xss", "HIGH", _HB_TITLE, r"^(?:(?:const|let|var)\s+)?[A-Za-z_$][\w$]*\s*\+?=\s*", "html", "rest", W_XSS, F_XSS, "CWE-79",
     when=lambda stmt, args, rest, ctx, env: bool(_TAG.search(rest)), cap="med", top_only=True, db=_HB_DB)
sink("py", "taint-py-xss", "HIGH", _HB_TITLE, r"^[A-Za-z_]\w*\s*\+?=\s*", "html", "rest", W_XSS, F_XSS, "CWE-79",
     when=lambda stmt, args, rest, ctx, env: bool(_TAG.search(rest)), cap="med", top_only=True, db=_HB_DB)

# ----------------------------------------------------------------------------------------------
# v2.2 · EXTRA RULES  (gaps found while testing 2.1.0: unquoted config secrets, payments/webhooks,
#        uploads, JWT, CORS reflection, env defaults, client-exposed secrets, ...)
# ----------------------------------------------------------------------------------------------
CONF_ORDER = {"high": 3, "med": 2, "low": 1}
_CFG_SECRET_EXTS = {".env", ".ini", ".yml", ".yaml", ".toml", ".properties", ".conf", ".cfg"}
_CFG_NAME_SKIP = re.compile(r"(?i)(?:name|file|path|ref|arn|dir|length|ttl|expir\w*|header|field|type|enabled|required|bits|label|mount|url|uri|host|port|user|username|id|from|to|prefix|suffix|algorithm|alg|mode|version)$")


def _cfg_secret_keep(line, m):
    name, v = m.group(1), m.group(2)
    if _CFG_NAME_SKIP.search(name):
        return False
    if PLACEHOLDER.search(v) or v.startswith(("$", "%", "{{", "<", "/", "http", "@", "env(", "process.", "os.")):
        return False
    if v.lower() in {"true", "false", "null", "none", "required", "optional", "yes", "no", "on", "off", "empty", "string", "secret", "password"}:
        return False
    low = name.lower()
    if len(v) < (4 if re.search(r"pass|pwd", low) else 8) or len(set(v)) < 3:
        return False
    return True


R("cfg-unquoted-secret", "HIGH", "Secret/password stored unquoted in a config or .env file",
  r"""(?ix)^\s*(?:export\s+)?([\w.\-]*(?:secret|token|passw(?:or)?d|passwd|pwd|api[_\-]?key|apikey|private[_\-]?key|auth[_\-]?key|access[_\-]?key)[\w.\-]*)\s*[=:]\s*['"]?([^\s'"#]{4,})['"]?\s*(?:\#.*)?$""",
  _CFG_SECRET_EXTS, "Credentials in config files leak through backups, Docker images, repos and misconfigured web servers.",
  "Keep real values out of git (.env in .gitignore, ship only .env.example); rotate this credential because it has been exposed.",
  "CWE-798", "A02:2021", keep=_cfg_secret_keep, secret=True, conf="high")
# a .env value can contain a secret that the name-based rule misses -> mask any value on a secret-named line (see safe_snippet patch)

R("cfg-default-creds", "HIGH", "Default / trivial credential literal (admin, root, 123456, ...)",
  r"""(?i)\b(?:passw(?:or)?d|passwd|pwd)\b['"\]]?\s*(?:=>|[:=])\s*['"]?(?:admin|root|123456|12345678|password|passw0rd|1234|12345|test|toor|qwerty|letmein|admin123)['"]?\s*[,;]?\s*$""",
  WEB | PY | CFG | SHELL | GO | JAVA | RUBY | CSHARP | {".env"}, "Trivial passwords are the first thing attackers try.",
  "Generate a long random value (random_bytes / secrets.token_urlsafe) and store it in the environment.", "CWE-1392", "A07:2021", secret=True, conf="med")

# ---- PHP -----------------------------------------------------------------------------------
R("php-rfi-literal", "HIGH", "include/require of a remote URL", r"""\b(?:include|require)(?:_once)?\s*\(?\s*['"]https?://""", PHP,
  "Remote code is executed on your server every request; whoever controls that host controls yours.", "Vendor the file locally and verify its hash, or remove it.", "CWE-829", "A08:2021", conf="high")
R("php-client-ip-header", "MED", "Client IP read from a spoofable header", r"""\$_SERVER\[\s*['"](?:HTTP_X_FORWARDED_FOR|HTTP_CLIENT_IP|HTTP_X_REAL_IP|HTTP_FORWARDED)['"]\s*\]""", PHP,
  "Anyone can send these headers: rate limits, bans, geo checks and audit logs are bypassed or poisoned (and the value is a stored-XSS/SQLi vector).",
  "Use REMOTE_ADDR, or trust the header only when the request really comes from your proxy/CDN (check REMOTE_ADDR against its ranges) and validate with FILTER_VALIDATE_IP.", "CWE-348", "A07:2021", conf="med")
R("php-price-from-client", "MED", "Price/amount taken from the client request (tampering)", r"""\$_(?:POST|GET|REQUEST)\[\s*['"](?:price|amount|total|cost|discount|plan_price|unit_amount|currency)['"]\s*\]""", PHP,
  "Buyers can change the amount in the request and pay less (or nothing).", "Look the price up server-side from a plan/product id; never accept amount or discount from the browser.", "CWE-472", "A04:2021", conf="med")
R("php-files-type-trust", "HIGH", "Upload validated by the client-supplied MIME type", r"""\$_FILES\[[^\]]+\]\[\s*['"]type['"]\s*\]""", PHP,
  "The browser (attacker) sets this value, so a .php shell can claim to be image/png.", "Check the real type with finfo, allow-list extensions, rename with a random name, store outside the web root.", "CWE-434", "A04:2021", conf="high")
R("php-weak-traversal-filter", "MED", "'../' removed with str_replace (bypassable)", r"""str_replace\s*\(\s*(?:\[[^\]]*)?['"]\.\.\/?['"]""", PHP,
  "'....//' becomes '../' after the replacement, so traversal still works.", "Use basename() or realpath() + base-directory check.", "CWE-22", "A01:2021", conf="high")
R("php-cors-reflect", "HIGH", "CORS reflects the Origin header", r"""Access-Control-Allow-Origin:\s*['"]?\s*\.?\s*\$_SERVER\[\s*['"]HTTP_ORIGIN""", PHP,
  "Every website can read authenticated responses from your API.", "Compare the Origin against an allow-list and echo only matches.", "CWE-942", "A05:2021", conf="high")
R("php-allow-url-include", "HIGH", "allow_url_include enabled", r"""allow_url_include['"\s,=:]+(?:1|on|true)""", PHP | {".ini", ".htaccess", ".user.ini"},
  "Turns every include() bug into remote code execution.", "Set allow_url_include=0 (and allow_url_fopen=0 if possible).", "CWE-98", "A05:2021", flags=re.I,
  autofix=sub_fix(r"(allow_url_include['\"\s,=:]+)(?:1|on|true)\b", r"\g<1>0", flags=re.I), conf="high")
R("php-secret-env-default", "HIGH", "Secret falls back to a hard-coded literal when the env var is missing",
  r"""(?i)(?:getenv\s*\(\s*['"]\w*(?:secret|token|passw|api_?key|private)\w*['"]\s*\)|\$_ENV\[\s*['"]\w*(?:secret|token|passw|api_?key|private)\w*['"]\s*\])\s*(?:\?\?|\?:|\|\|)\s*['"][^'"\s]{6,}['"]""", PHP,
  "The fallback ships in your code and is used silently in production if the variable is unset.", "Fail loudly when the variable is missing; keep no default for secrets.", "CWE-798", "A02:2021", secret=True, conf="med")
R("php-hash-loose-compare", "MED", "Loose == comparison on a hash (type juggling, '0e...' collisions)",
  r"""\b(?:md5|sha1|hash)\s*\([^)]*\)\s*==(?!=)|==(?!=)\s*(?:md5|sha1)\s*\(""", PHP,
  "'0e123' == '0e456' is true in PHP, so unrelated hashes can match.", "Use hash_equals() (and password_verify for passwords).", "CWE-697", "A07:2021", conf="med")
R("php-error-leak", "MED", "Database/driver error sent to the visitor", r"""(?:die|exit|echo|print)\s*\(?[^;\n]*(?:mysqli?_error|pg_last_error|\$\w+->(?:error|connect_error)\b)""", PHP,
  "Leaks SQL, table names and sometimes credentials.", "error_log() the detail and show a generic message.", "CWE-209", "A05:2021", conf="high")
R("php-ini-expose", "LOW", "expose_php enabled", r"""^\s*expose_php\s*=\s*(?:On|1|true)\b""", {".ini", ".user.ini"}, "Advertises the PHP version to scanners.", "expose_php = Off", "CWE-200", "A05:2021", flags=re.I,
  autofix=sub_fix(r"(expose_php\s*=\s*)(?:On|1|true)", r"\g<1>Off", flags=re.I))
R("php-ini-cookie-flags", "MED", "Session cookie flags disabled in php.ini", r"""^\s*session\.(?:cookie_httponly|cookie_secure|use_strict_mode|use_only_cookies)\s*=\s*(?:0|Off|false)\b""", {".ini", ".user.ini"},
  "Session theft via XSS / over HTTP / fixation.", "Set httponly=1, secure=1, use_strict_mode=1, use_only_cookies=1.", "CWE-1004", "A05:2021", flags=re.I,
  autofix=sub_fix(r"(session\.\w+\s*=\s*)(?:0|Off|false)\b", r"\g<1>1", flags=re.I))


def chk_php_upload(path, rel, text):
    if "move_uploaded_file" not in text:
        return []
    if re.search(r"(?i)finfo_|mime_content_type|getimagesize|exif_imagetype|in_array\s*\([^;]*(?:ext|allowed)|PATHINFO_EXTENSION|allowed_?(?:ext|types|mime)", text):
        return []
    return [_first_line(text, r"move_uploaded_file")]


def chk_php_webhook(path, rel, text):
    if not re.search(r"(?i)(ipn|webhook|callback|postback|notify|hook)", Path(rel).name):
        return []
    if not re.search(r"php://input|\$_POST|\$_GET|\$_REQUEST", text):
        return []
    if re.search(r"(?i)hash_hmac|constructEvent|hash_equals|openssl_verify|signature|hmac|x-nowpayments-sig", text):
        return []
    return [(1, "(file) webhook/IPN handler without visible signature verification")]


def chk_php_login_regen(path, rel, text):
    if not re.search(r"password_verify\s*\(|\$_POST\[\s*['\"](?:pass|password|pwd)['\"]\s*\]", text):
        return []
    if not re.search(r"\$_SESSION\s*\[[^\]]+\]\s*=", text) or "session_regenerate_id" in text:
        return []
    return [_first_line(text, r"\$_SESSION\s*\[[^\]]+\]\s*=")]


def chk_php_login_bruteforce(path, rel, text):
    if not re.search(r"(?i)login|signin|auth", Path(rel).name) or not re.search(r"password_verify\s*\(|\$_POST\[\s*['\"](?:pass|password|pwd)['\"]\s*\]", text):
        return []
    if re.search(r"(?i)attempt|rate_?limit|throttle|lockout|locked|captcha|recaptcha|turnstile|sleep\s*\(|failed_logins", text):
        return []
    return [_first_line(text, r"password_verify|\$_POST\[\s*['\"](?:pass|password|pwd)")]


def chk_php_admin_noauth(path, rel, text):
    if not re.search(r"(?i)(admin|dashboard|panel|manage|backoffice)", Path(rel).name) or "<?php" not in text:
        return []
    if re.search(r"(?i)session_start|\$_SESSION|auth|login|current_user_can|is_admin|password_verify|PHP_AUTH_USER|is_logged|require(?:_once)?\s*\(?[^;]*(?:security|bootstrap|init)", text):
        return []
    return [(1, "(file) admin-looking script with no visible authentication check")]


R("php-upload-no-validation", "HIGH", "Upload handler without file-type validation", None, PHP,
  "Anyone can upload a .php shell and run it.", "finfo MIME check + extension allow-list + random server-side name + store outside web root.", "CWE-434", "A04:2021", file_check=chk_php_upload, conf="med")
R("php-webhook-unsigned", "HIGH", "Webhook/IPN endpoint without signature verification", None, PHP,
  "Anyone can POST a fake 'payment confirmed' event and get licenses/credits for free.", "Verify the provider signature (Stripe constructEvent, NOWPayments HMAC-SHA512 over sorted body) with hash_equals before trusting the payload.", "CWE-345", "A08:2021", file_check=chk_php_webhook, conf="med")
R("php-login-no-regenerate", "MED", "Login sets session data without session_regenerate_id()", None, PHP,
  "Session fixation: an attacker who planted the session id keeps access after the victim logs in.", "Call session_regenerate_id(true) right after authenticating.", "CWE-384", "A07:2021", file_check=chk_php_login_regen, conf="med")
R("php-login-no-bruteforce", "MED", "Login handler with no visible rate limit / lockout / captcha", None, PHP,
  "Passwords can be guessed at full speed.", "Throttle by IP + account, add lockout/captcha after N failures.", "CWE-307", "A07:2021", file_check=chk_php_login_bruteforce, conf="low")
R("php-admin-no-auth", "MED", "Admin-looking script with no visible authentication check", None, PHP,
  "If it is reachable without a login, anyone can use it.", "Require an authenticated admin session at the very top of the file.", "CWE-306", "A01:2021", file_check=chk_php_admin_noauth, conf="low")

# ---- JavaScript / Node ---------------------------------------------------------------------
R("js-secret-env-default", "HIGH", "Secret falls back to a hard-coded literal when the env var is missing",
  r"""(?i)process\.env\.\w*(?:secret|token|passw|api_?key|private)\w*\s*(?:\|\||\?\?)\s*['"`][^'"`\s]{6,}['"`]""", JS,
  "The fallback ships in your code and is used silently in production if the variable is unset.", "Throw when the variable is missing; keep no default for secrets.", "CWE-798", "A02:2021", secret=True, conf="med")
R("js-jwt-secret-literal", "HIGH", "JWT signed with a hard-coded secret", r"""jwt\.sign\s*\([^)]*,\s*['"][^'"]{3,}['"]""", JS,
  "Anyone who reads the code can mint valid tokens for any user.", "Load a long random secret (or an RSA/EC key) from the environment.", "CWE-798", "A02:2021", secret=True, conf="high")
R("js-jwt-verify-no-alg", "MED", "jwt.verify() without a pinned algorithms list", r"""jwt\.verify\s*\((?![^)]*algorithms)""", JS,
  "Algorithm confusion (HS256 with a public key, 'none') can forge tokens on old/misused libraries.", "Pass { algorithms: ['HS256'] } (or the one you use).", "CWE-347", "A02:2021", conf="med")
R("js-cookie-insecure", "MED", "Cookie option httpOnly/secure set to false", r"""\b(?:httpOnly|secure)\s*:\s*false\b""", JS,
  "Session cookie readable by JS / sent over plain HTTP.", "httpOnly: true, secure: true, sameSite: 'lax'.", "CWE-1004", "A05:2021",
  autofix=sub_fix(r"\b(httpOnly|secure)(\s*:\s*)false\b", r"\1\2true"), conf="high")
R("js-electron-unsafe", "HIGH", "Electron webPreferences weakened (nodeIntegration / contextIsolation / webSecurity)",
  r"""nodeIntegration\s*:\s*true|contextIsolation\s*:\s*false|webSecurity\s*:\s*false|enableRemoteModule\s*:\s*true""", JS,
  "Any XSS becomes full control of the user's computer.", "nodeIntegration:false, contextIsolation:true, webSecurity:true; expose a minimal preload API.", "CWE-1188", "A05:2021", conf="high")
R("js-client-exposed-secret", "HIGH", "Secret-looking variable exposed to the browser bundle",
  r"""(?:NEXT_PUBLIC|VITE|REACT_APP|NUXT_PUBLIC|PUBLIC)_\w*(?:SECRET|PRIVATE|PASSWORD|SERVICE_ROLE)\w*""", JS | CFG | {".env"},
  "Variables with these prefixes are compiled into public JavaScript.", "Keep the secret server-side and call it through your backend.", "CWE-200", "A02:2021", conf="high")
R("js-cors-reflect", "HIGH", "CORS reflects the request Origin (or origin: true)",
  r"""Access-Control-Allow-Origin['"]?\s*[,:]\s*(?:req|request)\.headers\.origin|\borigin\s*:\s*true\b""", JS,
  "Every website can read authenticated responses from your API.", "Allow-list origins explicitly.", "CWE-942", "A05:2021", conf="med")
R("js-mass-assignment", "MED", "Request body mapped straight into a model/object (mass assignment)",
  r"""Object\.assign\s*\([^,]+,\s*req\.body|\.(?:create|insertOne|insertMany|updateOne|findOneAndUpdate)\s*\(\s*req\.body\s*[,)]|\.\.\.req\.body|new\s+\w+\s*\(\s*req\.body\s*\)""", JS,
  "Attackers add fields like role, isAdmin or price.", "Pick the allowed fields explicitly (or validate with a schema).", "CWE-915", "A04:2021", conf="med")
R("js-weak-hash", "MED", "createHash('md5'|'sha1')", r"""createHash\s*\(\s*['"](?:md5|sha1)['"]""", JS,
  "Fast, collision-prone hashes are crackable.", "bcrypt/argon2 for passwords; sha256+ otherwise.", "CWE-328", "A02:2021", conf="high")


def chk_js_message_origin(path, rel, text):
    out, lines = [], text.split("\n")
    for i, l in enumerate(lines):
        if re.search(r"""addEventListener\s*\(\s*['"]message['"]""", l) and not re.search(r"(?i)\b(?:ws|socket|worker|port|sse|eventsource|serviceworker|navigator\.serviceWorker)\b", l):
            if not re.search(r"\.origin\b|\.source\b", "\n".join(lines[i:i + 12])):
                out.append((i + 1, l.strip()))
    return out


R("js-message-no-origin", "MED", "postMessage listener without an origin check", None, JS | {".html", ".htm", ".php"},
  "Any page that can open/frame yours can send commands or data into this handler.", "Check event.origin against an exact allow-list before using event.data.", "CWE-346", "A01:2021", file_check=chk_js_message_origin, conf="med")

# ---- Python ---------------------------------------------------------------------------------
R("py-secret-env-default", "HIGH", "Secret falls back to a hard-coded literal when the env var is missing",
  r"""(?i)(?:getenv|environ\.get)\s*\(\s*['"]\w*(?:secret|token|passw|api_?key|private)\w*['"]\s*,\s*['"][^'"\s]{6,}['"]""", PY,
  "The fallback ships in your code and is used silently in production if the variable is unset.", "Raise when the variable is missing; keep no default for secrets.", "CWE-798", "A02:2021", secret=True, conf="med")
R("py-jwt-no-verify", "HIGH", "JWT decoded without verifying the signature", r"""verify_signature['"]?\s*:\s*False|jwt\.decode\s*\([^)]*verify\s*=\s*False""", PY,
  "Anyone can forge tokens.", "Always verify with a key and a pinned algorithms list.", "CWE-347", "A02:2021", conf="high")
R("py-ssl-unverified", "HIGH", "TLS verification disabled (ssl context)", r"""ssl\._create_unverified_context|check_hostname\s*=\s*False|ssl\.CERT_NONE""", PY,
  "Man-in-the-middle on every connection made with this context.", "Use ssl.create_default_context().", "CWE-295", "A02:2021", conf="high")
R("py-mass-assignment", "MED", "Request data expanded into a model (**request.json/form)", r"""\*\*request\.(?:json|form|POST|data|get_json\s*\(\s*\))""", PY,
  "Attackers add fields like is_admin or price.", "Pick allowed fields or validate with a serializer/schema.", "CWE-915", "A04:2021", conf="med")
R("py-django-cookie-flags", "MED", "Django cookie/SSL security flag set to False", r"""(?:SESSION_COOKIE_SECURE|CSRF_COOKIE_SECURE|SESSION_COOKIE_HTTPONLY|SECURE_SSL_REDIRECT)\s*=\s*False""", PY,
  "Cookies travel over HTTP / are readable by JS.", "Set to True in production.", "CWE-614", "A05:2021", autofix=sub_fix(r"(=\s*)False", r"\1True"), conf="high")
R("py-cors-all", "MED", "CORS allows every origin", r"""CORS_ALLOW_ALL_ORIGINS\s*=\s*True|CORS_ORIGIN_ALLOW_ALL\s*=\s*True|allow_origins\s*=\s*\[\s*['"]\*['"]""", PY,
  "Any website can call your API from a victim's browser.", "List the real origins.", "CWE-942", "A05:2021", conf="high")


def chk_py_tar(path, rel, text):
    if "tarfile" not in text:
        return []
    out = []
    for i, l in enumerate(text.split("\n"), 1):
        if ".extractall(" in l and "filter" not in l:
            out.append((i, l.strip()))
    return out


R("py-tar-extractall", "MED", "tarfile.extractall without a filter (path traversal / Zip-Slip)", None, PY,
  "Archive members like ../../etc/cron.d/x are written outside the target folder.", "Python 3.12+: extractall(path, filter='data'); older: validate each member path.", "CWE-22", "A01:2021", file_check=chk_py_tar, conf="med")

# ---- HTML ----------------------------------------------------------------------------------
def chk_html_get_password(path, rel, text):
    out = []
    for m in re.finditer(r"<form\b([^>]*)>(.*?)</form>", text, re.I | re.S):
        if re.search(r"""method\s*=\s*["']?post""", m.group(1), re.I):
            continue
        if re.search(r"""type\s*=\s*["']?password""", m.group(2), re.I):
            out.append((text.count("\n", 0, m.start()) + 1, "<form" + m.group(1)[:80] + ">"))
    return out


R("html-get-password-form", "HIGH", "Password field inside a form that submits with GET", None, HTML,
  "The password ends up in the URL, server logs, browser history and Referer headers.", 'Use method="post".', "CWE-598", "A02:2021", file_check=chk_html_get_password, conf="high")
R("html-hidden-sensitive", "MED", "Security-relevant value in a hidden form field (tampering)",
  r"""<input\b(?=[^>]*type\s*=\s*["']hidden["'])[^>]*name\s*=\s*["'](?:price|amount|total|cost|role|is_?admin|admin|discount|plan_price)["']""", HTML,
  "Users can edit hidden fields before submitting.", "Never trust it; recompute price/role on the server.", "CWE-472", "A04:2021", flags=re.I, conf="med")
R("html-csp-unsafe", "MED", "Content-Security-Policy allows unsafe-inline / unsafe-eval", r"""Content-Security-Policy[^\n]*unsafe-(?:inline|eval)""", WEB,
  "Defeats the main protection CSP gives against XSS.", "Use nonces/hashes and remove inline handlers.", "CWE-693", "A05:2021", flags=re.I, conf="high")


R("php-hardcoded-key", "HIGH", "Hard-coded encryption key / salt / IV in source",
  r"""(?i)\$(?:\w*(?:_key|key|secret|salt|iv|passphrase)\w*)\s*=\s*['"][^'"\s]{6,}['"]""", PHP,
  "Anyone with the code (or a leaked backup) can decrypt or forge data protected by this key.", "Load keys from the environment/secret store; use random_bytes() and an AEAD cipher (sodium_crypto_secretbox / AES-256-GCM).",
  "CWE-321", "A02:2021", secret=True, conf="med",
  keep=lambda line, m: not PLACEHOLDER.search((re.search(r"=\s*['\"]([^'\"]+)", line) or m).group(1) if re.search(r"=\s*['\"]([^'\"]+)", line) else "") and not re.search(r"(?i)\$\w*(?:_key|key)\w*\s*=\s*['\"](?:id|name|type|text|value|key|user|pass)['\"]", line) and not re.search(r"(?i)(?:array_key|api_key_name|key_name)", line))


def chk_php_state_get(path, rel, text):
    if not re.search(r"\$_GET\s*\[", text):
        return []
    m = re.search(r"(?i)\b(?:UPDATE\s+`?\w+`?\s+SET|INSERT\s+INTO|DELETE\s+FROM)\b", text)
    if not m or re.search(r"(?i)csrf|token|nonce|\$_SERVER\[\s*['\"]REQUEST_METHOD['\"]\s*\]\s*={2,3}\s*['\"]POST", text):
        return []
    return [(text.count("\n", 0, m.start()) + 1, m.group(0))]


R("php-state-change-get", "MED", "Database change driven by GET parameters with no CSRF token", None, PHP,
  "Anyone can make a logged-in user change data (e.g. their password) just by loading a link or an <img> tag.", "Use POST + per-session CSRF token, and require the current password for credential changes.",
  "CWE-352", "A01:2021", file_check=chk_php_state_get, conf="low")

_UNQ_SECRET = re.compile(r"""(?i)([\w.\-]*(?:secret|token|passw(?:or)?d|passwd|pwd|api[_\-]?key|apikey|private[_\-]?key|auth[_\-]?key|access[_\-]?key)[\w.\-]*\s*[=:]\s*['"]?)([^\s'"#,;)]{4,})""")


def _mask_unquoted(s):
    return _UNQ_SECRET.sub(lambda m: m.group(0) if m.group(2).startswith(("$", "{", "*")) or "****" in m.group(2) else m.group(1) + mask_val(m.group(2)), s)



_CWE_FAMILY = {"CWE-98": "CWE-22", "CWE-73": "CWE-22", "CWE-918": "CWE-22", "CWE-95": "CWE-94"}
_HEURISTIC = {"php-lfi-include-var", "php-shell", "php-sqli-interp", "php-echo-row", "php-path-traversal-delete", "js-exec-shell", "js-path-traversal", "js-sql-template", "js-ssrf", "js-innerhtml", "js-nosql-injection", "py-path-traversal", "py-sql-format", "py-ssrf", "py-shell-true", "py-ssti-jinja"}


# ----------------------------------------------------------------------------------------------
# v2.5 · GAP RULES  (found by testing 31 classic + modern bug classes against 2.4.0)
#   classic PHP : type juggling / strcmp bypass, execution-after-redirect, client-controlled authz, Referer auth,
#                 Host-header poisoning, addslashes, upload blocklists, webshell/backdoor one-liners, POP gadgets, race conditions, IDOR
#   WordPress   : nopriv AJAX, open REST routes, is_admin() as authorization, missing nonce
#   supply chain: compromised CDNs (polyfill.io...), unpinned CDN scripts, outdated JS/PHP/Python libraries (curated CVE list)
#   malware     : obfuscated / packed JS, decode-and-eval, cookie exfiltration, card-skimmer pattern
#   web server  : AddType/SetHandler php on images, nginx alias traversal, php-fpm without try_files, phpunit eval-stdin.php
# ----------------------------------------------------------------------------------------------
def _vt(s):
    parts = [int(x) for x in re.findall(r"\d+", s)[:3]]
    return tuple(parts + [0] * (3 - len(parts)))


# ---- classic PHP ------------------------------------------------------------------------------------
_SECRETISH = r"(?:pass|pwd|token|key|secret|hash|code|otp|pin|signature|sig|api)"
R("php-loose-auth-compare", "MED", "Loose == comparison between request data and a secret/token/password",
  r"(?i)\$_(?:POST|GET|REQUEST|COOKIE)\[\s*['\"]\w*" + _SECRETISH + r"\w*['\"]\s*\]\s*==(?!=)\s*[\$\w(]|[\$\w)]\s*==(?!=)\s*\$_(?:POST|GET|REQUEST|COOKIE)\[\s*['\"]\w*" + _SECRETISH + r"\w*['\"]|\$_(?:POST|GET|REQUEST|COOKIE)\[[^\]]+\]\s*==(?!=)\s*\$\w*" + _SECRETISH + r"\w*|\$\w*" + _SECRETISH + r"\w*\s*==(?!=)\s*\$_(?:POST|GET|REQUEST|COOKIE)\[", PHP,
  "PHP type juggling: '0e123' == '0e456' and 0 == 'abc' (PHP < 8) are true, so unrelated or empty values can pass the check; == is also not constant-time.",
  "Compare secrets with hash_equals($known, $user) (strings only) and use password_verify() for passwords.", "CWE-697", "A07:2021", conf="med")
R("php-strcmp-bypass", "MED", "strcmp()/strncmp() result compared loosely (array input returns NULL == 0 on PHP < 8)",
  r"\b(?:strcmp|strcasecmp|strncmp|strncasecmp)\s*\([^;]*\)\s*(?:==(?!=)|!=(?!=))\s*0|!\s*(?:strcmp|strcasecmp)\s*\(", PHP,
  "Sending password[]=x makes strcmp() return NULL (PHP 5/7), and NULL == 0 passes the check.", "Use hash_equals() / password_verify(), and cast or type-check the input (is_string).", "CWE-697", "A07:2021", conf="med")
R("php-host-header-link", "MED", "Host header used to build a link (password-reset poisoning -> account takeover)",
  r"""(?i)https?://['"]?\s*\.?\s*\{?\$_SERVER\[\s*['"](?:HTTP_HOST|HTTP_X_FORWARDED_HOST)['"]|HTTP_X_FORWARDED_HOST""", PHP,
  "Attackers send a reset request with their own Host header; the emailed link points to their domain and leaks the token when the victim clicks.",
  "Build absolute URLs from a configured constant (APP_URL), never from HTTP_HOST / X-Forwarded-Host.", "CWE-644", "A05:2021",
  keep=lambda line, m: bool(re.search(r"(?i)reset|token|verify|confirm|activate|invite|recover|forgot|mail|link", line)), conf="med")
R("php-cookie-authz", "HIGH", "Authorization decided by a value the client controls (cookie/GET/POST)",
  r"""(?i)\$_(?:COOKIE|GET|POST|REQUEST)\[\s*['"](?:admin|is_?admin|isadmin|role|level|logged_?in|loggedin|auth(?:ed|enticated)?|user_?id|uid|vip|premium|privilege|access|reseller)['"]\s*\]\s*(?:===?|!==?)""", PHP,
  "Anyone can set admin=1 or role=admin in a cookie/URL and become privileged.", "Keep identity and role in the server-side session (or a signed token) and re-check them on every request.", "CWE-565", "A01:2021", conf="med")
R("php-referer-auth", "MED", "Referer header used as a security check", r"""\$_SERVER\[\s*['"]HTTP_REFERER['"]\s*\]""", PHP,
  "The Referer header is attacker-controlled (curl, extensions) and often absent, so it cannot protect an action.", "Use a per-session CSRF token and real authorization checks.", "CWE-352", "A01:2021",
  keep=lambda line, m: bool(re.search(r"\bif\b|strpos|stripos|strstr|preg_match|parse_url|==|!=", line)), conf="med")
R("php-idor-query", "MED", "Record fetched/changed by a client-supplied id with no visible ownership condition (possible IDOR)",
  r"""(?i)\b(?:SELECT|UPDATE|DELETE)\b[^;\n]*\bWHERE\b[^;\n]*\b(?:id|order_id|invoice_id|ticket_id|license_id|device_id|playlist_id)\s*=\s*['"]?\s*(?:\{?\$_(?:GET|POST|REQUEST)|['"]\s*\.\s*\$_(?:GET|POST|REQUEST)|\{?\$(?:id|order_id|invoice_id|ticket_id|license_id|device_id|playlist_id)\b)""", PHP,
  "If any logged-in user can pass someone else's id, they read or modify other customers' data (Broken Object Level Authorization, the #1 API flaw).",
  "Add the owner to the query (AND user_id = :session_user) or check ownership/role before returning the row.", "CWE-639", "A01:2021",
  keep=lambda line, m: not re.search(r"(?i)user_id|owner|uid\b|customer|account_id|\$_SESSION|session|tenant|reseller_id", line), conf="low")
R("php-idor-eloquent-find", "MED", "ORM find()/findOrFail() called directly on a request-supplied id with no ownership scope (possible IDOR)",
  r"""(?i)\b\w+::\s*(?:find|findOrFail)\s*\(\s*\$(?:request|req)\s*->\s*(?:route\s*\(\s*['"][^'"]*['"]\s*\)|get\s*\(\s*['"][^'"]+['"]\s*\)|input\s*\(\s*['"][^'"]+['"]\s*\)|\w*[Ii]d\w*)""", PHP,
  "Model::find()/findOrFail() called straight on $request->id (or ->route()/->get()/->input()) returns the row for ANY id a logged-in user sends; nothing here checks who owns it.",
  "Scope the lookup to the current user before fetching, e.g. Model::where('user_id', auth()->id())->findOrFail($id), or compare the returned row's owner field to auth()->id() and abort(403) on mismatch.",
  "CWE-639", "A01:2021",
  keep=lambda line, m: not re.search(r"(?i)auth\(\)|Auth::|user_id|owner|tenant_id|->id\(\)\s*==|->where\s*\(", line), conf="low")


_FN_RX = re.compile(r"^\s*(?:(?:public|protected|private|static|final|abstract|async)\s+)*(?:function\b|def\b|async\s+def\b)")


def _fn_bounds(lines, i, back, fwd):
    """Line window around lines[i] that never leaves the enclosing function: `back` lines up (stopping at the line that opens the function) and `fwd` lines down
    (stopping before the next function starts). Session/owner variables set at the top of the same function count; those of a neighbouring function do not."""
    lo = max(0, i - back)
    for j in range(i - 1, lo - 1, -1):
        if _FN_RX.match(lines[j]):
            lo = j
            break
    hi = min(len(lines), i + fwd + 1)
    for j in range(i + 1, hi):
        if _FN_RX.match(lines[j]):
            hi = j
            break
    return lo, hi


def chk_php_idor_pdo(path, rel, text):
    """PDO/mysqli prepared statement selects/updates/deletes a row by id/*_id with no owner column in the SQL
    and no ownership term (user_id, $_SESSION, auth()...) in the surrounding lines before execute() runs."""
    out, lines = [], text.split("\n")
    sql_rx = re.compile(r"""(?i)\b(?:SELECT|UPDATE|DELETE)\b.*\bWHERE\b.*\b(?:\w*_id|id)\s*=\s*(?::\w+|\?)""")
    owner_rx = re.compile(r"(?i)user_id|owner_id|owner\b|customer_id|account_id|tenant_id|\$_SESSION|auth\(\)|getAuthUser|current_user")
    for i, l in enumerate(lines):
        code = re.sub(r"/\*.*?\*/|//.*$|#.*$", "", l)
        if not sql_rx.search(code) or owner_rx.search(code):
            continue
        lo, hi = _fn_bounds(lines, i, 15, 12)
        window = "\n".join(lines[lo:hi])
        if owner_rx.search(window) or not re.search(r"(?i)\bexecute\s*\(", window):
            continue
        out.append((i + 1, l.strip()[:200]))
    return out


R("php-idor-pdo-no-owner", "MED", "PDO/mysqli prepared statement selects/changes a row by id with no owner column and no nearby ownership check (possible IDOR)",
  None, PHP,
  "The query is parameterized (safe from SQL injection) but still has no WHERE user_id = / owner check: any logged-in user who guesses or increments the id gets or changes someone else's row (BOLA, OWASP API #1).",
  "Add the owner to the WHERE clause (AND user_id = :uid, bound to the session user) or verify $row['user_id'] === $_SESSION['user_id'] before using the result.",
  "CWE-639", "A01:2021", file_check=chk_php_idor_pdo, conf="low")
R("php-addslashes-sql", "MED", "addslashes() used as SQL protection",
  r"""\baddslashes\s*\(""", PHP,
  "Not SQL escaping: breaks on multibyte charsets (GBK) and does nothing in numeric/identifier context.", "Use prepared statements (PDO/mysqli bound parameters).", "CWE-89", "A03:2021",
  keep=lambda line, m: bool(re.search(r"(?i)select|insert|update|delete|where|query\s*\(|mysqli?_", line)), conf="med")
R("php-write-user-to-php", "HIGH", "Request data written into a PHP file (webshell / log poisoning)",
  r"""(?i)file_put_contents\s*\(\s*['"][^'"]*\.(?:php\d?|phtml|phar|inc)['"]\s*,[^;]*\$_(?:GET|POST|REQUEST|COOKIE)""", PHP,
  "Whatever the attacker sends is saved as executable PHP: instant remote code execution.", "Never write user data to an executable extension; log to .log/.txt/DB and escape on output.", "CWE-94", "A03:2021", conf="high")
R("php-upload-blocklist", "MED", "Upload protected by an extension blocklist (bypassable)",
  r"""(?i)in_array\s*\(\s*\$\w*(?:ext|extension|type)\w*\s*,\s*(?:\[|array\s*\()[^)\]]*['"](?:php|phtml|php\d|exe|sh|asp)['"]|\$\w*ext\w*\s*===?\s*['"]\.?(?:php|phtml)['"]""", PHP,
  "Blocklists miss .phtml .php5 .pht .phar .PhP, double extensions (x.php.jpg on Apache misconfigs) and trailing dots/spaces on Windows.",
  "Allow-list the extensions you accept, derive them from the real MIME (finfo), rename randomly, store outside the web root.", "CWE-434", "A04:2021", conf="med")
R("php-strip-tags-xss", "LOW", "strip_tags() used as an XSS defense", r"""\bstrip_tags\s*\(""", PHP,
  "strip_tags() does not protect attribute values (value='\" onfocus=alert(1) autofocus x=') or JS contexts and mishandles malformed tags.", "htmlspecialchars($v, ENT_QUOTES | ENT_SUBSTITUTE, 'UTF-8') at output.", "CWE-79", "A03:2021",
  keep=lambda line, m: bool(re.search(r"(?i)echo|print|<\?=|value\s*=|href\s*=|\$_(?:GET|POST|REQUEST)", line)), conf="low")
R("php-predictable-token", "HIGH", "Security token derived from guessable values (time, email, id, rand, uniqid)",
  r"""(?i)\$\w*(?:token|reset|code|hash|key|otp|pin|nonce|csrf|secret)\w*\s*=\s*(?:md5|sha1|crc32|base64_encode|hash\s*\(\s*['"]\w+['"]\s*,)\s*\(?\s*(?:time\s*\(\)|microtime|date\s*\(|\$email|\$user\w*|\$id\b|rand\s*\(|mt_rand\s*\(|uniqid\s*\()|\$\w*(?:token|reset|code|otp|pin)\w*\s*=\s*(?:uniqid|time|mt_rand|rand)\s*\(""", PHP,
  "Anyone who knows or can guess the inputs (an email address, the time of the request) can compute the password-reset / verification / session token and take over the account.",
  "Generate tokens with bin2hex(random_bytes(32)), store only their hash (hash('sha256', $t)), expire them in minutes and make them single-use.", "CWE-330", "A02:2021", conf="med")
R("php-backdoor-call", "HIGH", "Function name or callback taken from the request (classic one-line backdoor / RCE)",
  r"""\$_(?:GET|POST|REQUEST|COOKIE)\[[^\]]+\]\s*\(|(?:call_user_func(?:_array)?|array_map|array_filter|usort|uasort|array_walk|register_shutdown_function)\s*\(\s*\$_(?:GET|POST|REQUEST|COOKIE)\b""", PHP,
  "The attacker chooses which PHP function runs and with which arguments (system, assert, file_put_contents...).", "Delete it if you did not write it (check for compromise); otherwise dispatch from a fixed allow-list of actions.", "CWE-94", "A03:2021", conf="high")
R("php-jwt-alg-mix", "HIGH", "JWT verification accepts both HS* and RS/ES/PS algorithms (key-confusion forgery) or 'none'",
  r"""(?i)JWT::decode\s*\([^;]*(?:\[\s*['"]HS\d+['"]\s*,\s*['"](?:RS|ES|PS)\d+['"]|\[\s*['"](?:RS|ES|PS)\d+['"]\s*,\s*['"]HS\d+['"]|\[\s*['"]none['"])""", PHP,
  "With both families allowed, an attacker signs a token with HMAC using your PUBLIC key as the secret and it validates.", "Pin exactly one algorithm that matches the key type.", "CWE-347", "A02:2021", conf="high")


def chk_php_ear(path, rel, text):
    """Execution After Redirect: header('Location: ...') without exit/die, so the protected code below still runs."""
    out, lines = [], text.split("\n")
    for i, l in enumerate(lines):
        code = re.sub(r"/\*.*?\*/|//.*$|#.*$", "", l)
        if not re.search(r"""(?i)\bheader\s*\(\s*['"]\s*Location\s*:""", code) or re.search(r"\b(?:exit|die|return)\b", code):
            continue
        nxt = []
        for x in lines[i + 1:i + 12]:
            s = re.sub(r"/\*.*?\*/|//.*$", "", x).strip()
            if s and not s.startswith(("//", "#", "/*", "*")) and s not in ("}", "{", "?>", "} else {", "}else{"):
                nxt.append(s)
            if len(nxt) == 3:
                break
        if nxt and not any(re.search(r"\b(?:exit|die|return|throw)\b", s) for s in nxt):
            out.append((i + 1, l.strip()))
    return out


R("php-ear-no-exit", "MED", "header('Location: ...') not followed by exit/die (execution continues after the redirect)", None, PHP,
  "The browser is redirected but PHP keeps running: the 'protected' page body, DB changes or secrets below are still produced and can be read with curl or Burp (auth bypass).",
  "Always write header('Location: ...'); exit;", "CWE-698", "A01:2021", file_check=chk_php_ear, conf="med")


def chk_php_race(path, rel, text):
    sel = re.search(r"(?is)\bSELECT\b[^;]{0,200}\b(?:balance|credits?|stock|quantity|coupon|uses_left|remaining|wallet)\b", text)
    upd = re.search(r"(?is)\bUPDATE\b[^;]{0,250}\bSET\b[^;]{0,200}\b(?:balance|credits?|stock|quantity|uses_left|remaining)\b[^;]{0,200}", text)
    if not (sel and upd):
        return []
    if re.search(r"(?i)FOR\s+UPDATE|START\s+TRANSACTION|BEGIN\b|beginTransaction|LOCK\s+TABLES|GET_LOCK|flock\s*\(|LOCK\s+IN\s+SHARE", text) or re.search(r"(?i)(?:balance|credits?|stock|quantity)\s*>=", upd.group(0)):
        return []
    return [(text.count("\n", 0, upd.start()) + 1, upd.group(0)[:140])]


R("php-race-balance", "MED", "Read-then-update of balance/credits/stock without a transaction or atomic condition (race condition)", None, PHP,
  "Two simultaneous requests both read the same balance and both succeed: double-spend, coupon reuse, negative stock.",
  "Wrap in a transaction with SELECT ... FOR UPDATE, or one atomic statement: UPDATE ... SET balance = balance - :x WHERE id = :id AND balance >= :x and check affected rows.", "CWE-362", "A04:2021", file_check=chk_php_race, conf="low")


def chk_php_gadget(path, rel, text):
    out = []
    for m in re.finditer(r"function\s+__(?:destruct|wakeup|toString)\s*\([^)]*\)\s*\{", text):
        depth, i = 1, m.end()
        while i < len(text) and depth:
            depth += {"{": 1, "}": -1}.get(text[i], 0)
            i += 1
        body = text[m.end():i]
        if re.search(r"(?:unlink|system|exec|passthru|shell_exec|popen|eval|file_put_contents|file_get_contents|include|require|fopen|rmdir|->query|mysqli_query|curl_exec)\s*\(?[^;]*\$this->", body):
            out.append((text.count("\n", 0, m.start()) + 1, text[m.start():m.start() + 100].replace("\n", " ")))
    return out


R("php-gadget-class", "MED", "Magic method (__destruct/__wakeup/__toString) performs a dangerous operation on object properties (POP gadget)", None, PHP,
  "If any unserialize() on user data is reachable anywhere in the app, an attacker crafts an object that triggers this method (file deletion, SQL, code execution).",
  "Remove unserialize() on untrusted data (use JSON) and keep magic methods free of file/SQL/exec calls driven by properties.", "CWE-502", "A08:2021", file_check=chk_php_gadget, conf="low")

# ---- WordPress --------------------------------------------------------------------------------------
R("wp-ajax-nopriv", "MED", "Unauthenticated WordPress AJAX handler (wp_ajax_nopriv_*)", r"""add_action\s*\(\s*['"]wp_ajax_nopriv_\w+['"]""", PHP,
  "Anyone on the internet can call it. If it writes data, sends mail or reads private data it is broken access control (a top cause of plugin takeovers).",
  "Verify a nonce AND validate every input; require current_user_can() unless the action is truly public and read-only.", "CWE-862", "A01:2021", conf="low")
R("wp-rest-open", "MED", "REST route with permission_callback __return_true (public endpoint)", r"""['"]permission_callback['"]\s*=>\s*['"]__return_true['"]""", PHP,
  "Public by design only if it exposes nothing private and changes nothing; otherwise anyone can use it.", "Use a real permission_callback (current_user_can / token check) for anything beyond public read-only data.", "CWE-862", "A01:2021", conf="med")


def chk_wp_isadmin(path, rel, text):
    if "is_admin" not in text or re.search(r"current_user_can|check_admin_referer|wp_verify_nonce|check_ajax_referer", text):
        return []
    m = re.search(r"\bif\s*\(\s*!?\s*is_admin\s*\(\s*\)\s*\)", text)
    if not m or not re.search(r"\$_(?:POST|GET|REQUEST)\b", text) or not re.search(r"(?i)delete|update_option|wp_insert|wp_update|set_role|wp_set_|add_user|->query", text):
        return []
    return [(text.count("\n", 0, m.start()) + 1, m.group(0))]


R("wp-is-admin-authz", "HIGH", "is_admin() used as an authorization check (it only means 'admin area request', true for anonymous admin-ajax.php calls)", None, PHP,
  "is_admin() is true for any request to wp-admin/admin-ajax.php, including unauthenticated ones, so code guarded only by it is open to everyone.",
  "Use current_user_can('manage_options') (or the right capability) plus a nonce (check_ajax_referer / wp_verify_nonce).", "CWE-285", "A01:2021", file_check=chk_wp_isadmin, conf="med")


def chk_wp_nonce(path, rel, text):
    m = re.search(r"add_action\s*\(\s*['\"]wp_ajax_(?:nopriv_)?\w+['\"]", text)
    if not m or not re.search(r"\$_(?:POST|REQUEST)\b", text) or re.search(r"check_ajax_referer|wp_verify_nonce|check_admin_referer", text):
        return []
    return [(text.count("\n", 0, m.start()) + 1, m.group(0))]


R("wp-ajax-no-nonce", "MED", "WordPress AJAX handler reads POST data without nonce verification (CSRF)", None, PHP,
  "Any website can make a logged-in admin's browser trigger the action.", "Add wp_nonce_field()/wp_create_nonce() on the page and check_ajax_referer() first thing in the handler.", "CWE-352", "A01:2021", file_check=chk_wp_nonce, conf="low")

# ---- supply chain: compromised / unpinned CDNs, outdated libraries ---------------------------------------
R("html-malicious-cdn", "HIGH", "Script/stylesheet loaded from a domain reported to have served malicious code (polyfill.io & related, 2024)",
  r"""(?i)(?:src|href)\s*=\s*["'](?:https?:)?//(?:[\w.-]*\.)?(?:polyfill\.io|polyfill\.com|bootcss\.com|bootcdn\.net|staticfile\.net|staticfile\.org)\b""", WEB | {".vue"},
  "Security researchers reported that polyfill.io (after a change of owner) and related Chinese CDN mirrors injected malware/redirects into the sites that embedded them.",
  "Remove it. Use self-hosted files, or cdnjs.cloudflare.com/polyfill (Cloudflare/Fastly mirrors) and add Subresource Integrity (integrity= + crossorigin).", "CWE-829", "A08:2021", conf="high")
R("html-unpinned-cdn", "LOW", "CDN script without a pinned version (unpkg / jsDelivr floating tag)",
  r"""(?i)(?:unpkg\.com|cdn\.jsdelivr\.net/npm)/(?:@[\w.-]+/)?[\w.-]+(?:@(?:latest|next|[\^~*])|/)""", WEB | {".vue"},
  "Whatever the maintainer (or an attacker who hijacks the package) publishes next is executed on your site.", "Pin an exact version and add integrity= (SRI).", "CWE-829", "A08:2021", conf="med")

_LIB_RX = re.compile(r"(?i)(?<![\w-])(jquery-ui|jqueryui|jquery|bootstrap|angular|lodash|underscore|moment|handlebars|vue)(?:\.js|js)?[-./@ ]v?(\d+\.\d+(?:\.\d+)?)")
_LIBS = {
    "jquery": [(lambda v: v < (3, 5, 0), "MED", "XSS in htmlPrefilter / DOM manipulation (CVE-2020-11022, CVE-2020-11023); upgrade to 3.5+")],
    "jquery-ui": [(lambda v: v < (1, 13, 0), "MED", "XSS in several widgets (CVE-2021-41182/41183/41184); upgrade to 1.13+")],
    "bootstrap": [(lambda v: v[0] < 3 or (v[0] == 3 and v < (3, 4, 1)) or (v[0] == 4 and v < (4, 3, 1)), "MED", "XSS via tooltip/popover data attributes (CVE-2019-8331); upgrade to 3.4.1 / 4.3.1+")],
    "angular": [(lambda v: v[0] == 1, "MED", "AngularJS 1.x is end-of-life (Jan 2022): template-injection / sandbox-escape XSS classes will never be patched")],
    "lodash": [(lambda v: v < (4, 17, 21), "MED", "prototype pollution and command injection (CVE-2020-8203, CVE-2021-23337); upgrade to 4.17.21+")],
    "underscore": [(lambda v: v < (1, 12, 1), "MED", "arbitrary code execution through _.template (CVE-2021-23358); upgrade to 1.12.1+")],
    "moment": [(lambda v: v < (2, 29, 4), "LOW", "ReDoS / path traversal (CVE-2022-31129, CVE-2022-24785); upgrade to 2.29.4+")],
    "handlebars": [(lambda v: v < (4, 7, 7), "HIGH", "remote code execution via crafted templates (CVE-2021-23369); upgrade to 4.7.7+")],
    "vue": [(lambda v: v[0] == 2, "LOW", "Vue 2 reached end-of-life on 2023-12-31 (no security fixes)")],
}


def chk_vuln_libs(path, rel, text):
    out, seen = [], set()
    for i, l in enumerate(text.split("\n"), 1):
        if len(l) > 2000 or not _LIB_RX.search(l):
            continue
        for m in _LIB_RX.finditer(l):
            name = m.group(1).lower().replace("jqueryui", "jquery-ui")
            v = _vt(m.group(2))
            for pred, sev, msg in _LIBS.get(name, []):
                if pred(v) and (i, name) not in seen:
                    seen.add((i, name))
                    out.append((i, l.strip()[:160], sev, f"Outdated {name} {m.group(2)}: {msg}", "med"))
    return out


R("lib-outdated-js", "MED", "Outdated front-end library with known vulnerabilities", None, WEB | {".vue"},
  "Public exploits exist for these versions and automated scanners look for them.", "Upgrade to the fixed version (see the finding), or remove the library.", "CWE-1104", "A06:2021", file_check=chk_vuln_libs, conf="med")

_NPM_VULN = {
    "lodash": ((4, 17, 21), "MED", "prototype pollution / command injection (CVE-2020-8203, CVE-2021-23337)"),
    "ejs": ((3, 1, 7), "HIGH", "remote code execution through template options (CVE-2022-29078)"),
    "minimist": ((1, 2, 6), "MED", "prototype pollution (CVE-2021-44906)"),
    "node-fetch": ((2, 6, 7), "MED", "sensitive header leak on redirect (CVE-2022-0235)"),
    "jsonwebtoken": ((9, 0, 0), "MED", "signature-validation bypasses (CVE-2022-23529, -23539, -23540, -23541)"),
    "serialize-javascript": ((3, 1, 0), "HIGH", "remote code execution (CVE-2020-7660)"),
    "handlebars": ((4, 7, 7), "HIGH", "remote code execution (CVE-2021-23369)"),
    "axios": ((0, 21, 2), "MED", "SSRF / ReDoS (CVE-2020-28168, CVE-2021-3749)"),
    "underscore": ((1, 12, 1), "MED", "code execution through _.template (CVE-2021-23358)"),
    "jquery": ((3, 5, 0), "MED", "XSS (CVE-2020-11022, CVE-2020-11023)"),
    "moment": ((2, 29, 4), "LOW", "ReDoS / path traversal (CVE-2022-31129)"),
}
_NPM_PRED: dict = {}
_COMPOSER_PRED: dict = {}
_NPM_ABANDONED: dict = {}
_COMPOSER_VULN = {"phpmailer/phpmailer": ((6, 5, 0), "MED", "multiple fixed vulnerabilities (CVE-2021-3603 and earlier RCE/object-injection issues); upgrade to 6.5+")}
_PIP_VULN = {"pyyaml": ((5, 4, 0), "MED", "arbitrary code execution via full_load (CVE-2020-14343)"),
             "pillow": ((10, 0, 1), "MED", "libwebp heap overflow (CVE-2023-4863)"),
             "requests": ((2, 31, 0), "LOW", "Proxy-Authorization header leak on redirect (CVE-2023-32681)")}


def chk_dep_vuln(path, rel, text):
    name = path.name.lower()
    out = []
    lines = text.split("\n")

    def line_of(needle):
        for i, l in enumerate(lines, 1):
            if needle in l:
                return i, l.strip()[:140]
        return 1, needle

    if name in ("package.json", "composer.json"):
        try:
            data = json.loads(text)
        except ValueError:
            return []
        if name == "package.json":
            groups = [(data.get(k) or {}) for k in ("dependencies", "devDependencies", "optionalDependencies")]
            table = _NPM_VULN
        else:
            groups = [(data.get("require") or {})]
            table = _COMPOSER_VULN
            for pkg in groups[0]:
                if pkg.lower() == "phpunit/phpunit":
                    ln, sn = line_of(pkg)
                    out.append((ln, sn, "MED", "phpunit is a production dependency (its eval-stdin.php has been mass-exploited for RCE, CVE-2017-9841); move it to require-dev and never deploy vendor/phpunit", "med"))
        pred = _NPM_PRED if name == "package.json" else _COMPOSER_PRED
        for deps in groups:
            for pkg, spec in deps.items():
                if name == "package.json" and pkg.lower() in _NPM_ABANDONED:
                    asev, amsg = _NPM_ABANDONED[pkg.lower()]
                    ln, sn = line_of(f'"{pkg}"')
                    out.append((ln, sn, asev, f"Risky dependency {pkg}: {amsg}", "high"))
                if (pkg.lower() in pred and isinstance(spec, str) and not spec.strip().startswith((">", "*", "latest", "x", "dev")) and "||" not in spec):
                    fixer, psev, pmsg = pred[pkg.lower()]
                    fx = fixer(_vt(spec))
                    if fx:
                        exact = bool(re.match(r"^\s*v?\d", spec))
                        ln, sn = line_of(f'"{pkg}"')
                        out.append((ln, sn, psev, f"Vulnerable dependency {pkg} {spec.strip()} (fixed in {'.'.join(map(str, fx))} on this branch): {pmsg}" + ("" if exact else " - declared range starts below the fix; check the lockfile / run npm audit or composer audit"), "high" if exact else "low"))
                    continue
                ent = table.get(pkg.lower())
                if not ent or not isinstance(spec, str) or spec.strip().startswith((">", "*", "latest", "x", "dev")) or "||" in spec:
                    continue
                if _vt(spec) < ent[0]:
                    exact = bool(re.match(r"^\s*v?\d", spec))
                    ln, sn = line_of(f'"{pkg}"')
                    out.append((ln, sn, ent[1], f"Vulnerable dependency {pkg} {spec.strip()} (fixed in {'.'.join(map(str, ent[0]))}): {ent[2]}" + ("" if exact else " - declared range starts below the fix; check the lockfile / run npm audit or composer audit"), "med" if exact else "low"))
    elif re.match(r"requirements.*\.txt$", name):
        for i, l in enumerate(lines, 1):
            m = re.match(r"\s*([A-Za-z0-9_.-]+)\s*(?:==|~=|<=?)\s*([\d.]+)", l)
            if m and m.group(1).lower() in _PIP_VULN and _vt(m.group(2)) < _PIP_VULN[m.group(1).lower()][0]:
                ent = _PIP_VULN[m.group(1).lower()]
                out.append((i, l.strip(), ent[1], f"Vulnerable dependency {m.group(1)} {m.group(2)} (fixed in {'.'.join(map(str, ent[0]))}): {ent[2]}", "med"))
    return out


R("dep-known-vulnerable", "MED", "Dependency pinned below a version with known vulnerabilities", None, {".json", ".txt"},
  "Known CVEs with public exploits; attackers scan for these versions.", "Upgrade to the fixed version, then run `npm audit` / `composer audit` / `pip-audit` for the full picture (this check only knows a short curated list).", "CWE-1104", "A06:2021", file_check=chk_dep_vuln, conf="med")

# ---- malware / injected JavaScript -------------------------------------------------------------------
R("js-decode-eval", "HIGH", "Decoded-then-executed payload (eval/Function of atob, unescape, fromCharCode...)",
  r"""(?:eval|Function|setTimeout|setInterval)\s*\(\s*(?:atob|unescape|decodeURIComponent|String\.fromCharCode)\s*\(|document\.write\s*\(\s*unescape\s*\(|new\s+Function\s*\(\s*atob""", JS | {".html", ".htm", ".php"},
  "Hides the real code from reviewers: the standard pattern of injected skimmers, redirectors and malware.", "If you did not write it, treat the site as compromised (see incident steps: rotate secrets, restore from clean backup, find the entry point). Otherwise remove the obfuscation.", "CWE-506", "A08:2021", conf="med")
R("js-packed", "HIGH", "Packed/obfuscated script (Dean Edwards packer: eval(function(p,a,c,k,e,d))", r"""eval\s*\(\s*function\s*\(\s*p\s*,\s*a\s*,\s*c\s*,\s*k\s*,\s*e\s*,\s*[dr]\s*\)""", JS | {".html", ".htm", ".php"},
  "Packed code is a favourite way to hide injected malware; legitimate libraries ship readable or minified code instead.", "Identify the file's origin; if unknown, treat as compromised and replace from a trusted source.", "CWE-506", "A08:2021", conf="med")
R("js-cookie-exfil", "HIGH", "document.cookie sent to a URL (cookie theft)",
  r"""(?:new\s+Image\s*\(\s*\)\s*\.src|\.src\s*=|sendBeacon\s*\(|fetch\s*\(|XMLHttpRequest|\.open\s*\(|location(?:\.href)?\s*=)[^;\n]*document\.cookie|document\.cookie[^;\n]*(?:sendBeacon|new\s+Image|\.src\s*=)""", JS | {".html", ".htm", ".php"},
  "Session cookies end up on an attacker's server (account takeover).", "Remove it; mark real session cookies HttpOnly so scripts cannot read them.", "CWE-200", "A02:2021", conf="med")


def chk_js_obfuscated(path, rel, text):
    n = len(re.findall(r"\b_0x[0-9a-f]{4,6}\b", text))
    if n >= 8 and len(text) < 3_000_000:
        ln = text[:text.find("_0x")].count("\n") + 1
        return [(ln, f"{n} identifiers of the form _0x1a2b (javascript-obfuscator output)")]
    return []


R("js-obfuscated", "MED", "Obfuscated JavaScript (javascript-obfuscator `_0x....` identifiers)", None, JS | {".html", ".htm", ".php"},
  "Obfuscation is rare in honest first-party code but standard in injected skimmers and malware.", "Verify who added it and why; compare with git history/backups. Unknown origin = treat as compromised.", "CWE-506", "A08:2021", file_check=chk_js_obfuscated, conf="med")


def chk_js_skimmer(path, rel, text):
    if not re.search(r"(?i)card[-_ ]?number|cardnumber|cc[-_ ]?num|\bcvv\b|\bcvc\b|card[-_]?exp", text):
        return []
    if re.search(r"js\.stripe\.com|Stripe\s*\(|braintree|paypal\.com/sdk|adyen|checkout\.com|squareup", text, re.I):
        return []
    m = re.search(r"(?:sendBeacon|new\s+Image\s*\(\s*\)\.src|XMLHttpRequest|fetch)\s*\(?[^;\n]*https?://", text)
    if not m or not re.search(r"querySelector|getElementById|getElementsBy|\.forms\b|\.value\b", text):
        return []
    return [(text.count("\n", 0, m.start()) + 1, m.group(0)[:120])]


R("js-card-skimmer", "MED", "Reads card-number fields and sends data to an external URL (Magecart-style skimmer pattern)", None, JS | {".html", ".htm", ".php"},
  "Heuristic: payment form values + a request to another host is how card skimmers steal checkout data.", "Verify the destination and who added the code; use hosted payment fields (Stripe Elements, PayPal) so card data never touches your JS.", "CWE-506", "A08:2021", file_check=chk_js_skimmer, conf="low")
R("js-proto-assign", "MED", "obj[userKey][userKey2] = value with user-controlled keys (prototype pollution)",
  r"""\b\w+\[\s*(?:req\.(?:body|query|params)\.\w+|\w*(?:key|prop|name|path)\w*)\s*\]\s*\[\s*[^\]]+\]\s*=(?!=)""", JS,
  "A key like __proto__ or constructor lets the attacker set properties on Object.prototype and change behaviour app-wide (auth bypass, RCE gadgets).", "Reject __proto__/constructor/prototype keys, use Map or Object.create(null), or validate keys against an allow-list.", "CWE-1321", "A08:2021", conf="low")
R("regex-redos-nested", "LOW", "Regular expression with a nested quantifier (ReDoS risk)",
  r"""(?<!\\)\((?:\?:)?(?:\\[wdsWDS.]|\[[^\]\\]*\]|\.|[A-Za-z0-9])[+*][^()]*(?<!\\)\)\s*(?:[+*]|\{\d+,\})(?!\+)""", JS | PHP | PY,
  "Crafted input takes exponential time and freezes the process (a few KB can hang a worker).", "Rewrite without nested quantifiers, bound the input length, or use a linear-time engine (RE2).", "CWE-1333", "A05:2021",
  keep=lambda line, m: bool(re.search(r"RegExp|\.test\(|\.match\(|\.replace\(|\.split\(|preg_|re\.(?:match|search|compile|sub)|=~|/[gimsuy]*[;,)\s]", line)) and not re.search(r"^\s*(?://|#|\*)", line) and len(line) < 600, conf="low")

# ---- web-server configuration -------------------------------------------------------------------------
R("srv-php-handler-images", "HIGH", "Server maps images/text to the PHP handler (AddType/SetHandler php on .jpg/.png/.gif/.txt)",
  r"""(?i)(?:AddType|AddHandler|SetHandler)\s+\S*(?:httpd-php|php\d*-script|php-cgi|x-httpd-php)\S*\s*(?:\.(?:jpe?g|png|gif|txt|html?|ico|svg)\b)?""", {".htaccess", ".conf"},
  "An uploaded 'image' containing PHP code executes: remote code execution through the upload form.", "Only .php (and .phtml if needed) may be handled by PHP; in upload folders add `php_flag engine off` / remove the handler.", "CWE-434", "A05:2021", flags=re.I,
  keep=lambda line, m: bool(re.search(r"(?i)\.(?:jpe?g|png|gif|txt|html?|ico|svg)\b", line)), conf="high")
R("srv-nginx-alias-traversal", "HIGH", "nginx `location` without trailing slash used with `alias` (off-by-slash path traversal)",
  r"""location\s+/[\w/.-]*[^/\s]\s*\{[^}]*\balias\s+[^;]*/\s*;""", {".conf"},
  "/static../secret.txt escapes the aliased folder and reads files from the parent directory.", "Make both end with a slash: `location /static/ { alias /var/www/static/; }`.", "CWE-22", "A05:2021", flags=re.S, conf="med")


def chk_nginx_php_trybfiles(path, rel, text):
    if "fastcgi_pass" not in text or re.search(r"try_files\s+\$uri\s*=\s*404|fastcgi_split_path_info|cgi\.fix_pathinfo\s*=\s*0", text):
        return []
    m = re.search(r"fastcgi_pass", text)
    return [(text.count("\n", 0, m.start()) + 1, "fastcgi_pass without `try_files $uri =404` guard")]


R("srv-nginx-php-no-tryfiles", "MED", "nginx hands requests to php-fpm without checking the script exists (PATH_INFO / uploaded-file execution)", None, {".conf"},
  "/uploads/avatar.jpg/x.php can run the image as PHP on misconfigured setups (CVE-2019-11043 class).", "Add `try_files $uri =404;` in the PHP location and set cgi.fix_pathinfo=0.", "CWE-434", "A05:2021", file_check=chk_nginx_php_trybfiles, conf="low")


def project_checks_v25(root, all_files):
    out = []
    cands = [root / "vendor", *[d / "vendor" for d in root.iterdir() if d.is_dir() and not d.name.startswith(".")][:60]]
    for v in cands:
        p = v / "phpunit" / "phpunit" / "src" / "Util" / "PHP" / "eval-stdin.php"
        if p.exists():
            rel = str(p.relative_to(root)).replace(os.sep, "/")
            out.append(Finding(id=make_id("srv-phpunit-eval-stdin", rel, ""), rule="srv-phpunit-eval-stdin", sev="HIGH",
                               title="phpunit eval-stdin.php present (CVE-2017-9841, mass-exploited unauthenticated RCE)", file=rel, line=0,
                               snippet="vendor/phpunit/.../eval-stdin.php", why="If vendor/ is reachable from the web, one POST runs arbitrary PHP on the server; botnets scan for this file constantly.",
                               fix="Deploy with `composer install --no-dev`, delete vendor/phpunit, and keep vendor/ outside the web root (or deny it in the server config).",
                               cwe="CWE-94", owasp="A06:2021", autofix=False, conf="med"))
    return out

def in_webroot(rel: str, root: Path) -> bool:
    parts = [p.lower() for p in Path(rel).parts[:-1]]
    return any(p in WEBROOT_NAMES for p in parts) or root.name.lower() in WEBROOT_NAMES


def project_checks_base(root: Path, all_files: list[str]) -> list[Finding]:
    out: list[Finding] = []

    def add(rule: str, sev: str, title: str, rel: str, why: str, fix: str, cwe: str = "", owasp: str = "A05:2021"):
        out.append(Finding(
            id=make_id(rule, rel, rel),
            rule=rule,
            sev=sev,
            title=title,
            file=rel,
            line=0,
            snippet="(file)",
            why=why,
            fix=fix,
            cwe=cwe,
            owasp=owasp,
            autofix=False
        ))

    env_files = []
    for rel in all_files:
        name = Path(rel).name
        web = in_webroot(rel, root)
        for rx, label, kind in SENSITIVE_NAMES:
            if rx.search(name):
                if kind == "secret":
                    sev = "HIGH"
                    if name.lower().startswith(".env"):
                        env_files.append(rel)
                else:
                    sev = "HIGH" if web else "LOW"
                out_title = f"{label} present" + (" inside a web-root folder" if web else "")
                add(
                    "file-sensitive", sev, out_title, rel,
                    "Files of this type are directly downloadable if exposed via webroot, leaking credentials or source code.",
                    "Move file outside webroot, ensure it is added to .gitignore, and rotate any exposed credentials.",
                    cwe="CWE-538", owasp="A05:2021"
                )
                break
        else:
            if web and BUILD_FILES.match(name):
                add(
                    "file-buildfile-webroot", "LOW", "Build/dependency file in webroot folder", rel,
                    "Exposing package manifests in public directories reveals exact versions and dependencies to attackers.",
                    "Serve files from an isolated public directory or block manifest downloads via web server rules.",
                    cwe="CWE-200", owasp="A05:2021"
                )

    # VCS folders in webroots
    for dirpath, dirnames, _ in os.walk(root):
        d = Path(dirpath)
        if d.name.lower() in WEBROOT_NAMES or (d == root and root.name.lower() in WEBROOT_NAMES):
            for vcs in (".git", ".svn", ".hg"):
                if vcs in dirnames or (d / vcs).exists():
                    rel = os.path.relpath(d / vcs, root)
                    add(
                        "file-vcs-webroot", "HIGH", f"{vcs} repository folder inside web-root", rel,
                        "Entire repository commit history and source code can be downloaded by scraping the VCS folder.",
                        "Move project root outside the web server's document root or configure server to block access.",
                        cwe="CWE-527", owasp="A05:2021"
                    )
        dirnames[:] = [x for x in dirnames if x not in EXCLUDE_DIRS]

    # .env not ignored
    if env_files and (root / ".git").exists():
        gi = root / ".gitignore"
        text = gi.read_text(errors="ignore") if gi.exists() else ""
        if not re.search(r"(?m)^\s*/?\.env", text):
            add(
                "file-env-not-ignored", "HIGH", ".env exists but is not listed in .gitignore", ".gitignore",
                "Failing to ignore .env causes sensitive credentials to be committed to version control on next git add.",
                "Add `.env*` (except .env.example) to .gitignore and purge any previously committed secrets from history.",
                cwe="CWE-540", owasp="A05:2021"
            )
    return out


_MULTI_HIT_RULES: set[str] = set()


def project_checks(root: Path, all_files: list[str]) -> list[Finding]:
    return project_checks_base(root, all_files) + project_checks_v25(root, all_files)

# ----------------------------------------------------------------------------------------------
# Engine Core
# ----------------------------------------------------------------------------------------------

def make_id(rule: str, rel: str, line_text: str) -> str:
    return hashlib.sha1(f"{rule}|{rel}|{line_text.strip()}".encode("utf-8", "ignore")).hexdigest()[:8]


def file_key(p: Path) -> str:
    n = p.name.lower()
    if n.startswith(".env"):
        return ".env"
    if n in {"dockerfile", "containerfile"} or n.startswith(("dockerfile.", "containerfile.")) or n.endswith(".dockerfile"):
        return "dockerfile"
    if n == ".htaccess":
        return ".htaccess"
    return p.suffix.lower()


MASK_RXES = [re.compile(v[0]) for v in SECRET_PATTERNS.values()]


def mask_val(v: str) -> str:
    return (v[:4] + "****") if len(v) > 4 else "****"


def safe_snippet(line: str) -> str:
    s = line.strip()
    for rx in MASK_RXES:
        s = rx.sub(lambda m: mask_val(m.group(0)), s)
    s = GENERIC_SECRET.sub(
        lambda m: m.group(0).replace(m.group("val"), mask_val(m.group("val"))) if _generic_keep(s, m) else m.group(0),
        s
    )
    s = _mask_unquoted(s)
    s = re.sub(r"(://[^\s:/@'\"]+:)([^\s@'\"/]{3,})(@)", lambda m: m.group(1) + mask_val(m.group(2)) + m.group(3), s)
    return s[:180] + ("…" if len(s) > 180 else "")


def is_comment(line: str) -> bool:
    t = line.lstrip()
    return t.startswith(("//", "#", "*", "/*", "<!--", "--", ";"))


def load_config(root: Path) -> dict:
    p = root / ".secscan.json"
    if p.exists():
        try:
            data = json.loads(p.read_text(encoding="utf-8"))
            if isinstance(data, dict):
                return data
            print("warning: .secscan.json must be a JSON object; ignoring", file=sys.stderr)
        except Exception:
            print("warning: could not parse .secscan.json", file=sys.stderr)
    return {}


def load_baseline(root: Path) -> set:
    p = root / ".secscan-baseline.json"
    if p.exists():
        try:
            data = json.loads(p.read_text(encoding="utf-8"))
            if isinstance(data, dict) and isinstance(data.get("ignored"), list):
                return {e["id"] for e in data["ignored"] if isinstance(e, dict) and "id" in e}
        except Exception:
            pass
    return set()


def iter_files(root: Path, cfg: dict, include_tests: bool):
    raw_excl = cfg.get("exclude", [])
    excl_extra = [_strip_rel_prefix(e).strip("/") for e in (raw_excl if isinstance(raw_excl, list) else []) if isinstance(e, str) and e.strip()]
    for dirpath, dirnames, filenames in os.walk(root):
        rel_dir = os.path.relpath(dirpath, root).replace(os.sep, "/")
        next_dirs = []
        for d in dirnames:
            if d in EXCLUDE_DIRS:
                continue
            cand = d if rel_dir == "." else f"{rel_dir}/{d}"
            if any(cand == e or cand.startswith(e + "/") for e in excl_extra):
                continue
            next_dirs.append(d)
        dirnames[:] = next_dirs
        for fn in filenames:
            p = Path(dirpath) / fn
            if p.resolve() == Path(__file__).resolve():
                continue
            rel = os.path.relpath(p, root).replace(os.sep, "/")
            yield p, rel


def read_text(p: Path) -> Optional[str]:
    try:
        if p.stat().st_size > MAX_FILE:
            return None
        data = p.read_bytes()
    except OSError:
        return None
    if b"\x00" in data[:4096]:
        return None
    return data.decode("utf-8", errors="replace")


_ML_RX_CACHE: dict[int, re.Pattern] = {}


def _ml_rx(rx: re.Pattern) -> re.Pattern:
    if (rx.flags & re.MULTILINE) or ("^" not in rx.pattern and "$" not in rx.pattern):
        return rx
    k = id(rx)
    cached = _ML_RX_CACHE.get(k)
    if cached is None:
        try:
            cached = re.compile(rx.pattern, rx.flags | re.MULTILINE)
        except re.error:
            cached = rx
        _ML_RX_CACHE[k] = cached
    return cached


def _inline_prefilter_pat(pat: str, flags: int = 0) -> str:
    m = re.match(r"^\(\?([aiLmsux]+)\)", pat)
    inline = m.group(1) if m else ""
    body = pat[m.end():] if m else pat
    fl = set(inline) - {"a", "u", "L"}
    if flags & re.IGNORECASE:
        fl.add("i")
    if flags & re.MULTILINE:
        fl.add("m")
    if flags & re.DOTALL:
        fl.add("s")
    if flags & re.VERBOSE:
        fl.add("x")
    fstr = "".join(sorted(fl))
    return f"(?{fstr}:{body})" if fstr else f"(?:{body})"


def scan(
    root: Path,
    include_tests: bool = False,
    min_sev: Optional[str] = None,
    use_baseline: bool = True,
    min_conf: Optional[str] = None,
    no_host: bool = True,
    pedantic: bool = False,
    only_files: Optional[set[str]] = None,
):
    del no_host  # Community Edition scans repository files only (zero host checks)
    cfg = load_config(root)
    raw_dis = cfg.get("disable", [])
    disabled = {x for x in (raw_dis if isinstance(raw_dis, list) else []) if isinstance(x, str)}
    raw_sev = cfg.get("severity", {})
    sev_over = {k: str(v).upper() for k, v in (raw_sev.items() if isinstance(raw_sev, dict) else ())}
    baseline = load_baseline(root) if use_baseline else set()

    if min_sev is None:
        cfg_sev = str(cfg.get("min_severity") or "LOW").upper()
        min_sev = cfg_sev if cfg_sev in SEV_ORDER else "LOW"
    else:
        min_sev = min_sev.upper()
    if min_conf is None:
        cfg_conf = str(cfg.get("min_confidence") or "low").lower()
        min_conf = cfg_conf if cfg_conf in CONF_ORDER else "low"
    else:
        min_conf = min_conf.lower()
    eff_pedantic = bool(pedantic or _cfg_bool(cfg.get("pedantic", False)))

    if only_files is not None and len(only_files) == 0:
        return [], 0

    by_ext: dict[str, list[tuple[Rule, re.Pattern]]] = {}
    all_secret_fixed: list[tuple[Rule, re.Pattern]] = []
    all_other: list[tuple[Rule, re.Pattern]] = []
    file_by_ext: dict[str, list[Rule]] = {}
    file_all: list[Rule] = []

    for r in RULES:
        if r.id in disabled:
            continue
        if r.id in _PEDANTIC_RULES and not eff_pedantic:
            continue
        if sev_over.get(r.id) in SEV_ORDER:
            r = dataclasses.replace(r, sev=sev_over[r.id])
        if r.file_check:
            if r.exts is None:
                file_all.append(r)
            else:
                for e in r.exts:
                    file_by_ext.setdefault(e, []).append(r)
        elif r.rx is not None:
            pair = (r, _ml_rx(r.rx))
            if r.exts is None:
                if r.id in SECRET_PATTERNS:
                    all_secret_fixed.append(pair)
                else:
                    all_other.append(pair)
            else:
                for e in r.exts:
                    by_ext.setdefault(e, []).append(pair)

    secret_prefilter: Optional[re.Pattern] = None
    if all_secret_fixed:
        try:
            secret_prefilter = re.compile(
                "|".join(_inline_prefilter_pat(r.rx.pattern, r.rx.flags) for r, _ in all_secret_fixed if r.rx is not None),
                re.MULTILINE,
            )
        except re.error:
            secret_prefilter = None

    findings: dict[tuple, Finding] = {}
    all_files: list[str] = []

    if only_files is not None:
        raw_excl = cfg.get("exclude", [])
        excl_extra = [_strip_rel_prefix(e).strip("/") for e in (raw_excl if isinstance(raw_excl, list) else []) if isinstance(e, str) and e.strip()]
        self_res = Path(__file__).resolve()
        file_iter = []
        for rel in sorted(only_files):
            parts = rel.split("/")
            if any(part in EXCLUDE_DIRS for part in parts[:-1]):
                continue
            if any(rel.startswith(e + "/") or rel == e for e in excl_extra if e):
                continue
            p = root / rel
            if not p.is_file() or p.resolve() == self_res:
                continue
            file_iter.append((p, rel))
    else:
        file_iter = iter_files(root, cfg, include_tests)

    for p, rel in file_iter:
        all_files.append(rel)
        if SKIP_FILES.search(rel) or (not include_tests and TEST_PATH.search(rel)):
            continue
        text = read_text(p)
        if text is None:
            continue
        key = file_key(p)

        lines = text.split("\n")
        prefilter_text = "\n".join(l for l in lines if len(l) <= MAX_LINE) if any(len(l) > MAX_LINE for l in lines) else text

        active_code_rules: list[Rule] = []
        active_comment_rules: list[Rule] = []
        for r, mrx in by_ext.get(key, ()):
            if (not r.skip_path or not r.skip_path.search(rel)) and mrx.search(prefilter_text):
                active_code_rules.append(r)
                if r.comments:
                    active_comment_rules.append(r)
        for r, mrx in all_other:
            if (not r.skip_path or not r.skip_path.search(rel)) and mrx.search(prefilter_text):
                active_code_rules.append(r)
                if r.comments:
                    active_comment_rules.append(r)
        if all_secret_fixed and (secret_prefilter is None or secret_prefilter.search(prefilter_text)):
            for r, mrx in all_secret_fixed:
                if (not r.skip_path or not r.skip_path.search(rel)) and mrx.search(prefilter_text):
                    active_code_rules.append(r)
                    if r.comments:
                        active_comment_rules.append(r)

        if active_code_rules:
            for ln, line in enumerate(lines, 1):
                if len(line) > MAX_LINE:
                    continue
                if "secscan-ignore" in line or "audit-ok" in line or (ln >= 2 and "secscan-ignore-next" in lines[ln - 2]):
                    continue
                rules_for_line = active_comment_rules if is_comment(line) else active_code_rules
                if not rules_for_line:
                    continue
                for r in rules_for_line:
                    m = r.rx.search(line)
                    if not m or (r.keep and not r.keep(line, m)):
                        continue

                    fid = make_id(r.id, rel, line)
                    k = (r.id, rel, ln)
                    if k in findings:
                        continue
                    preview = None
                    if r.autofix:
                        new = r.autofix(line)
                        if new:
                            preview = {"old": safe_snippet(line), "new": safe_snippet(new)}
                    findings[k] = Finding(
                        id=fid,
                        rule=r.id,
                        sev=r.sev,
                        title=r.title,
                        file=rel,
                        line=ln,
                        snippet=safe_snippet(line),
                        why=r.why,
                        fix=r.fix,
                        cwe=r.cwe,
                        owasp=r.owasp,
                        autofix=preview is not None,
                        preview=preview,
                        conf=r.conf
                    )

        frules = file_by_ext.get(key, ())
        if file_all:
            frules = list(frules) + file_all
        for r in frules:
            for item in r.file_check(p, rel, text):
                ln, snip = item[0], item[1]
                sev = item[2] if len(item) > 2 and item[2] else r.sev
                title = item[3] if len(item) > 3 and item[3] else r.title
                conf = item[4] if len(item) > 4 and item[4] else r.conf
                if 1 <= ln <= len(lines) and ("secscan-ignore" in lines[ln - 1] or "audit-ok" in lines[ln - 1] or (ln >= 2 and "secscan-ignore-next" in lines[ln - 2])):
                    continue
                k = (r.id, rel, ln)
                if k not in findings:
                    findings[k] = Finding(
                        id=make_id(r.id, rel, snip),
                        rule=r.id,
                        sev=sev,
                        title=title,
                        file=rel,
                        line=ln,
                        snippet=safe_snippet(snip),
                        why=r.why,
                        fix=r.fix,
                        cwe=r.cwe,
                        owasp=r.owasp,
                        autofix=False,
                        conf=conf
                    )

    proj_findings = project_checks(root, all_files)
    for f in proj_findings:
        if f.rule in disabled:
            continue
        if only_files is not None and f.file not in only_files:
            continue
        if sev_over.get(f.rule) in SEV_ORDER:
            f = dataclasses.replace(f, sev=sev_over[f.rule])
        findings[(f.rule, f.file, f.id if f.rule in _MULTI_HIT_RULES else 0)] = f

    allf = list(findings.values())
    taint_keys = {(f.file, f.line, _CWE_FAMILY.get(f.cwe, f.cwe)) for f in allf if f.rule.startswith(("taint-php-", "taint-js-", "taint-py-")) and f.line}
    allf = [f for f in allf if f.rule.startswith("taint-") or not f.line or (f.file, f.line, _CWE_FAMILY.get(f.cwe, f.cwe)) not in taint_keys]
    for f in allf:
        if f.rule in _HEURISTIC and f.line and (f.file, f.line, _CWE_FAMILY.get(f.cwe, f.cwe)) not in taint_keys:
            f.conf = "low"
    out = [f for f in allf if SEV_ORDER[f.sev] >= SEV_ORDER[min_sev] and CONF_ORDER.get(f.conf, 2) >= CONF_ORDER[min_conf]]
    suppressed = [f for f in out if f.id in baseline]
    out = [f for f in out if f.id not in baseline]
    out.sort(key=lambda f: (-SEV_ORDER[f.sev], f.file, f.line))
    return out, len(suppressed)

# ----------------------------------------------------------------------------------------------
# Output Formats: Text, JSON, Markdown
# ----------------------------------------------------------------------------------------------

USE_COLOR = sys.stdout.isatty() and not os.environ.get("NO_COLOR")
C = {
    "HIGH": "\033[1;31m",
    "MED": "\033[1;33m",
    "LOW": "\033[36m",
    "dim": "\033[2m",
    "ok": "\033[32m",
    "end": "\033[0m",
    "bold": "\033[1m"
}


def col(k: str, s: str) -> str:
    return f"{C[k]}{s}{C['end']}" if USE_COLOR else s


def counts(fs: list[Finding]) -> dict[str, int]:
    return {s: sum(1 for f in fs if f.sev == s) for s in ("HIGH", "MED", "LOW")}


def out_text(fs: list[Finding], suppressed: int):
    for f in fs:
        loc = f"{f.file}:{f.line}" if f.line else f.file
        print(f"{col(f.sev, '[' + f.sev + ']')} {col('bold', f.rule)}  {loc}  {col('dim', f.cwe + ' ' + f.owasp + ' conf=' + f.conf + ' id=' + f.id)}")
        print(f"    > {f.snippet}")
        print(f"    why: {f.why}")
        print(f"    fix: {f.fix}" + (col("ok", "   [autofix available]") if f.autofix else ""))
        print()
    c = counts(fs)
    print(f"== {len(fs)} findings: HIGH={c['HIGH']} MED={c['MED']} LOW={c['LOW']}" + (f"  (+{suppressed} in baseline)" if suppressed else "") + " ==")
    if any(f.autofix for f in fs):
        print("Tip: `secscan.py fix` applies mechanical fixes one by one, asking before each change.")


def out_json(fs: list[Finding], suppressed: int):
    print(json.dumps({
        "version": VERSION,
        "edition": EDITION,
        "counts": counts(fs),
        "suppressed": suppressed,
        "findings": [dataclasses.asdict(f) for f in fs]
    }, indent=2, ensure_ascii=False))


def out_md(fs: list[Finding], suppressed: int):
    c = counts(fs)
    print(f"# Security Scan Report (SecScan {EDITION} v{VERSION})\n\n**🔴 HIGH: {c['HIGH']} · 🟡 MED: {c['MED']} · 🔵 LOW: {c['LOW']}**" + (f" · 🛡️ {suppressed} suppressed" if suppressed else "") + "\n")
    print("> Protocol: Inspect each finding individually. Validate false positives, apply minimal verified changes, and re-run scan.\n")
    for f in fs:
        loc = f"`{f.file}:{f.line}`" if f.line else f"`{f.file}`"
        print(f"## [{f.sev}] {f.rule} — {loc} (`{f.id}`)\n")
        print(f"- **Vulnerability:** {f.title}")
        print(f"- **Standards:** {f.cwe} · {f.owasp}")
        print(f"- **Risk & Impact:** {f.why}")
        print(f"- **Remediation:** {f.fix}")
        print(f"- **Evidence:** `{f.snippet}`")
        if f.autofix:
            print(f"- **Automated Fix:** `python3 secscan.py apply {f.id}`")
        print()

# ----------------------------------------------------------------------------------------------
# Safe Automated Fixer (Backup -> Mutate -> Syntax Check -> Rollback on error)
# ----------------------------------------------------------------------------------------------

class Backup:
    def __init__(self, root: Path):
        self.root = root
        self.dir = root / ".secscan" / "backup" / time.strftime("%Y%m%d-%H%M%S")
        self.saved: set[str] = set()

    def save(self, path: Path):
        rel = os.path.relpath(path, self.root)
        if rel in self.saved:
            return
        dest = self.dir / rel
        dest.parent.mkdir(parents=True, exist_ok=True)
        gi = self.root / ".secscan" / ".gitignore"
        if not gi.exists():
            gi.write_text("*\n")
        shutil.copy2(path, dest)
        self.saved.add(rel)
        (self.dir / "MANIFEST.json").write_text(json.dumps(sorted(self.saved)))


def syntax_ok(path: Path):
    ext = path.suffix.lower()
    cmd = None
    if ext in PHP and shutil.which("php"):
        cmd = ["php", "-l", str(path)]
    elif ext in {".js", ".mjs", ".cjs"} and shutil.which("node"):
        cmd = ["node", "--check", str(path)]
    elif ext == ".py":
        cmd = [sys.executable, "-m", "py_compile", str(path)]
    if not cmd:
        return True, "syntax checker not installed/needed for file type"
    try:
        r = subprocess.run(cmd, capture_output=True, text=True, timeout=30)
    except Exception as e:
        return True, f"syntax check skipped ({e})"
    return r.returncode == 0, (r.stdout + r.stderr).strip()


def rule_by_id(rid: str) -> Optional[Rule]:
    return next((r for r in RULES if r.id == rid), None)


def apply_fix(root: Path, f: Finding, backup: Backup) -> tuple[bool, str]:
    r = rule_by_id(f.rule)
    if not r or not r.autofix:
        return False, "no mechanical autofix available for this rule"
    path = root / f.file
    raw = path.read_bytes().decode("utf-8", errors="surrogateescape")
    lines = raw.split("\n")
    if f.line < 1 or f.line > len(lines):
        return False, "file has changed since last scan; please re-run scan"
    old = lines[f.line - 1]
    if make_id(f.rule, f.file, old) != f.id:
        return False, "target line modified since last scan; please re-run scan"
    cr = "\r" if old.endswith("\r") else ""
    new = r.autofix(old.rstrip("\r"))
    if not new:
        return False, "autofix rule pattern did not match target line"
    lines[f.line - 1] = new + cr
    backup.save(path)
    tmp = path.with_name(path.name + ".secscan.tmp")
    tmp.write_bytes("\n".join(lines).encode("utf-8", errors="surrogateescape"))
    shutil.copymode(path, tmp)
    os.replace(tmp, path)
    ok, msg = syntax_ok(path)
    if not ok:
        shutil.copy2(backup.dir / os.path.relpath(path, root), path)
        return False, "syntax verification failed; change rolled back:\n" + msg
    return True, "applied (" + msg.splitlines()[0] + ")" if msg else "applied successfully"


def show_diff(f: Finding, root: Path):
    r = rule_by_id(f.rule)
    old = (root / f.file).read_text(errors="replace").split("\n")[f.line - 1].rstrip("\r")
    new = r.autofix(old) if r and r.autofix else None
    print(col("HIGH", f"  - {safe_snippet(old)}"))
    print(col("ok", f"  + {safe_snippet(new) if new else '(manual modification required)'}"))


def show_context(f: Finding, root: Path, n: int = 3):
    try:
        lines = (root / f.file).read_text(errors="replace").split("\n")
    except OSError:
        return
    lo, hi = max(0, f.line - 1 - n), min(len(lines), f.line + n)
    for i in range(lo, hi):
        mark = ">>" if i == f.line - 1 else "  "
        print(f"  {mark} {i + 1:4d} | {safe_snippet(lines[i]) if i == f.line - 1 else lines[i][:160]}")


def add_baseline(root: Path, f: Finding, note: str):
    p = root / ".secscan-baseline.json"
    data = {"ignored": []}
    if p.exists():
        try:
            data = json.loads(p.read_text())
        except Exception:
            pass
    data.setdefault("ignored", []).append({
        "id": f.id, "rule": f.rule, "file": f.file, "note": note, "date": time.strftime("%Y-%m-%d")
    })
    p.write_text(json.dumps(data, indent=2, ensure_ascii=False))

def git_dirty(root: Path) -> Optional[bool]:
    if not (root / ".git").exists() or not shutil.which("git"):
        return None
    r = subprocess.run(["git", "-C", str(root), "status", "--porcelain"], capture_output=True, text=True)
    return any(
        ln.strip() and ".secscan" not in ln and "SECSCAN_TODO" not in ln and "__pycache__" not in ln
        for ln in r.stdout.splitlines()
    )


def ask(prompt: str, valid: str) -> str:
    while True:
        try:
            a = input(prompt).strip().lower()
        except (EOFError, KeyboardInterrupt):
            print()
            return "q"
        if a and a[0] in valid:
            return a[0]


# ----------------------------------------------------------------------------------------------
# CLI Commands
# ----------------------------------------------------------------------------------------------

def cmd_fix(args):
    root = Path(args.path).resolve()
    if not sys.stdin.isatty():
        print("`fix` is interactive. For agent execution use: `scan --format json` and `apply ID --yes`.", file=sys.stderr)
        return 2
    fs, _ = scan(root, include_tests=args.include_tests, min_sev="LOW", use_baseline=True)
    if not fs:
        print("All security audits passed! No issues detected. ✔")
        return 0
    if git_dirty(root):
        print(col("MED", "Warning: Working directory has uncommitted git changes. Recommend committing first."))
        if ask("Proceed anyway? [y/N] ", "yn") != "y":
            return 1
    backup = Backup(root)
    stats = {"applied": 0, "skipped": 0, "baseline": 0, "rolled_back": 0}
    todo_path = root / "SECSCAN_TODO.md"
    auto_rules: set[str] = set()

    print(f"\nFound {len(fs)} findings. Backups directory: {backup.dir.relative_to(root)}\n")
    for i, f in enumerate(fs, 1):
        print("─" * 78)
        loc = f"{f.file}:{f.line}" if f.line else f.file
        print(f"({i}/{len(fs)}) {col(f.sev, '[' + f.sev + ']')} {col('bold', f.rule)}  {loc}  {f.cwe}")
        print(f"  {f.title}\n  why: {f.why}\n  fix: {f.fix}")
        if f.line:
            show_context(f, root)
        if f.autofix and f.line:
            print("\n  Proposed automated patch:")
            show_diff(f, root)
            if f.rule in auto_rules:
                a = "y"
            else:
                a = ask("\n  [y] apply  [n] skip  [a] apply ALL of this rule  [b] baseline (ignore)  [q] quit > ", "ynabq")
            if a == "a":
                auto_rules.add(f.rule)
                a = "y"
            if a == "y":
                ok, msg = apply_fix(root, f, backup)
                print(("  ✔ " if ok else "  ✘ ") + msg)
                stats["applied" if ok else "rolled_back"] += 1
                continue
        else:
            a = ask("\n  Manual review required.  [n] next  [b] baseline  [t] add to SECSCAN_TODO.md  [q] quit > ", "nbtq")
            if a == "t":
                with todo_path.open("a", encoding="utf-8") as fh:
                    fh.write(f"- [ ] **{f.sev} {f.rule}** `{loc}` — {f.title}. Fix: {f.fix} (id `{f.id}`)\n")
                print("  Saved to SECSCAN_TODO.md")
                a = "n"
        if a == "b":
            note = input("  Reason/Note for baseline ignore: ").strip() if sys.stdin.isatty() else ""
            add_baseline(root, f, note)
            stats["baseline"] += 1
        elif a == "q":
            break
        else:
            stats["skipped"] += 1

    print("─" * 78)
    print(f"Scan & Fix complete: applied={stats['applied']} skipped={stats['skipped']} baseline={stats['baseline']} rolled_back={stats['rolled_back']}")
    return 0


def cmd_apply(args):
    root, _only = _resolve_scope(args.path)
    fs, _ = scan(root, include_tests=args.include_tests, min_sev="LOW", use_baseline=True, only_files={_only} if _only else None)
    f = next((x for x in fs if x.id == args.id), None)
    if not f:
        print(f"Finding id {args.id} not found. Re-run scan to refresh ids.", file=sys.stderr)
        return 2
    if not f.autofix:
        print(f"Finding {args.id} has no mechanical autofix. Remediation instructions:\n  {f.fix}", file=sys.stderr)
        return 2
    print(f"{f.rule} at {f.file}:{f.line}")
    show_diff(f, root)
    if not args.yes:
        print("\n[DRY RUN] Change not applied. Pass --yes to write change to disk.")
        return 0
    ok, msg = apply_fix(root, f, Backup(root))
    print(("Applied: " if ok else "FAILED: ") + msg)
    return 0 if ok else 1


def cmd_undo(args):
    root = Path(args.path).resolve()
    base = root / ".secscan" / "backup"
    if not base.exists():
        print("No .secscan backup directories found.", file=sys.stderr)
        return 1
    sessions = sorted(p for p in base.iterdir() if p.is_dir())
    if not sessions:
        print("No active backup sessions found.", file=sys.stderr)
        return 1
    sess = (base / args.session) if args.session else sessions[-1]
    man = sess / "MANIFEST.json"
    if not man.exists():
        print(f"Manifest missing in {sess}", file=sys.stderr)
        return 1
    files = json.loads(man.read_text())
    print(f"Restoring {len(files)} file(s) from session {sess.name}:")
    for f in files:
        print("  <-", f)
    if not args.yes and sys.stdin.isatty() and ask("Confirm restoration? [y/N] ", "yn") != "y":
        return 1
    for f in files:
        shutil.copy2(sess / f, root / f)
    print("Files successfully restored.")
    return 0


# ----------------------------------------------------------------------------------------------
# v2.4 · BRIEF FORMAT  (compact, agent-friendly: counts + top findings + hot files; small enough for a chat context)
# ----------------------------------------------------------------------------------------------
def out_brief(fs, suppressed, limit=25):
    c = counts(fs)
    order = sorted(fs, key=lambda f: (-SEV_ORDER[f.sev], -CONF_ORDER.get(f.conf, 2), not f.rule.startswith("taint-"), f.file, f.line))
    print(f"SCAN SUMMARY  secscan v{VERSION} ({EDITION})  |  {len(fs)} findings: HIGH={c['HIGH']} MED={c['MED']} LOW={c['LOW']}" + (f"  (+{suppressed} in baseline)" if suppressed else ""))
    secrets = [f for f in fs if f.rule.startswith(("sec-", "cfg-unquoted", "cfg-default", "php-hardcoded", "php-secret-env", "js-secret-env", "py-secret-env", "js-jwt-secret"))]
    if secrets:
        print(f"!! {len(secrets)} possible exposed credentials -> they must be ROTATED, not just removed (never print their values)")
    per = {}
    for f in fs:
        d = per.setdefault(f.file, [0, 0, 0])
        d[{"HIGH": 0, "MED": 1, "LOW": 2}[f.sev]] += 1
    hot = sorted(per.items(), key=lambda kv: (-kv[1][0], -kv[1][1], kv[0]))[:8]
    print("\nHot files (HIGH/MED/LOW): " + "; ".join(f"{p} ({a}/{b}/{l})" for p, (a, b, l) in hot))
    shown = [f for f in order if f.sev in ("HIGH", "MED")][:limit]
    print(f"\nTop {len(shown)} of {c['HIGH'] + c['MED']} HIGH/MED findings (sorted by severity, then confidence):")
    for i, f in enumerate(shown, 1):
        loc = f"{f.file}:{f.line}" if f.line else f.file
        print(f"{i:>3}. [{f.sev}] conf={f.conf:<4} {f.rule}  {loc}  id={f.id}" + ("  [autofix]" if f.autofix else ""))
        print(f"       {f.title}  ({f.cwe})")
        sn = f.snippet.strip().replace("\n", " ")
        print(f"       > {sn[:140]}")
    rest = (c["HIGH"] + c["MED"]) - len(shown)
    if rest > 0:
        print(f"\n... {rest} more HIGH/MED. Full list: scan --format json --fail-on never  (or raise --limit)")
    if c["LOW"]:
        print(f"{c['LOW']} LOW findings hidden in this view (hygiene/hardening).")


def _resolve_scope(path_str):
    """Scan scope: a project folder, a sub-folder, or a single file. A wrong path must fail loudly, never report 'clean'."""
    p = Path(path_str).resolve()
    if not p.exists():
        print(f"ERROR: path not found: {path_str}  (cwd: {Path.cwd()}). Nothing was scanned.", file=sys.stderr)
        sys.exit(2)
    if p.is_file():
        return p.parent, p.name
    return p, None


_PRO_COMMANDS = {
    "mcp": "Native Offline Zero-Dependency MCP Server (`mcp serve` / `mcp config` for Cursor, Claude Code, Codex, Windsurf, VS Code, Claude Desktop)",
    "probe": "Authorized Live HTTP Surface Prober (TLS, headers, cookies, CORS, methods, sensitive paths)",
    "verify": "Local-only non-destructive taint PoC verification",
    "triage": "Multi-scanner SARIF 2.1.0 & JSON triage and deduplication",
    "patch-check": "Isolated 3-gate unified diff (.patch) security regression validator",
    "audit-check": "Deep-audit findings.json & coverage-ledger validator",
    "map": "Attack-surface hotspot ranking for deep manual audits",
    "graph": "Offline Codebase Knowledge & Attack-Surface Graph (interactive HTML + GRAPH_REPORT.md + --query)",
}

_PRO_SCAN_FLAGS = {
    "--changed": "Fast PR / git-diff scanning (--changed / --base-ref)",
    "--staged": "Pre-commit git-index scanning (--staged)",
    "--base-ref": "PR merge-base diff scanning (--base-ref)",
    "--write-baseline": "One-command baseline snapshot (--write-baseline)",
    "--history": "Git commit history credential scanning (--history)",
    "--pqc": "Post-Quantum Crypto-BOM inventory mapped to NIST IR 8547 / FIPS 203-205 (--pqc)",
}


def _pro_required(feature: str, detail: str = "") -> int:
    desc = f"{feature} — {detail}" if detail else feature
    print(
        f"SecScan Pro feature required: {desc}\n"
        f"Community (Free) includes core static SAST, 3-language taint, core secrets & safe autofixes.\n"
        f"Upgrade to SecScan Pro (958 rules, 63 secret signatures, Native Offline MCP Server, server-audit CIS/ISO/SOC2/PCI, Offline SBOM, secscan graph, --pqc Crypto-BOM,\n"
        f"HTML/SARIF reports, Local Web Console, 3 Pro AI skills & weekly threat updates): {PRO_URL}",
        file=sys.stderr,
    )
    return 2


def cmd_scan(args):
    root, only_file = _resolve_scope(args.path)
    diff_files: Optional[set[str]] = {only_file} if only_file else None
    min_sev = args.min_severity.upper() if getattr(args, "min_severity", None) else None
    min_conf = args.min_confidence.lower() if getattr(args, "min_confidence", None) else None
    no_host = bool(getattr(args, "no_host", True))
    pedantic = bool(getattr(args, "pedantic", False))

    fs, sup = scan(
        root,
        include_tests=args.include_tests,
        min_sev=min_sev,
        use_baseline=not args.no_baseline,
        min_conf=min_conf,
        no_host=no_host,
        pedantic=pedantic,
        only_files=diff_files,
    )
    if not any(True for _ in root.iterdir()):
        print(f"WARNING: {root} is empty. Nothing to scan.", file=sys.stderr)

    formatter = {
        "text": out_text,
        "json": out_json,
        "md": out_md,
        "brief": lambda a, b: out_brief(a, b, getattr(args, "limit", 25)),
    }[args.format]
    formatter(fs, sup)

    thr = {"high": 3, "med": 2, "low": 1, "never": 99}[args.fail_on]
    return 1 if any(SEV_ORDER[f.sev] >= thr for f in fs) else 0


def cmd_rules(args):
    for r in sorted(RULES, key=lambda r: (-SEV_ORDER[r.sev], r.id)):
        cwe_str = f" ({r.cwe})" if args.cwe and r.cwe else ""
        tags = ("  [autofix]" if r.autofix else "") + ("  [pedantic]" if r.id in _PEDANTIC_RULES else "")
        print(f"{r.sev:4} {r.id:32} {r.title}{cwe_str}{tags}")
    print(f"\nTotal rules ({EDITION}): {len(RULES)}  |  Full 971-rule engine + MCP server + server-audit + secscan graph: {PRO_URL}")
    return 0


def cmd_explain(args):
    r = rule_by_id(args.rule)
    if not r:
        print(f"Rule '{args.rule}' not found in Community Edition. Run `secscan.py rules` to inspect available IDs.", file=sys.stderr)
        return 2
    print(f"Rule:      {r.id}")
    print(f"Severity:  [{r.sev}]")
    print(f"Standards: {r.cwe} · {r.owasp}")
    print(f"Title:     {r.title}\n")
    print(f"Why it matters:\n  {r.why}\n")
    print(f"How to remediate:\n  {r.fix}\n")
    print(f"Autofix:   {'Yes (single-line automated patch)' if r.autofix else 'Manual / Agent review required'}")
    rc = recipe_for(r.cwe)
    if rc:
        print("\nSecure replacement pattern (adapt names; verify before applying):\n")
        _print_recipe(next(k for k, v in RECIPES.items() if v is rc), rc)
    return 0

# ----------------------------------------------------------------------------------------------
# SECURE FIX RECIPES
#   recipes  -> vetted secure replacement patterns per vulnerability class (PHP / JS / Python)
#   explain  -> also prints the recipe that matches the rule's CWE
# ----------------------------------------------------------------------------------------------
RECIPES = {
    "sqli": {
        "title": "SQL injection -> prepared statements", "cwe": ["CWE-89"],
        "notes": ["Bind VALUES with placeholders. Identifiers (ORDER BY column, table) cannot be bound: map user choice to a hard-coded allow-list.",
                  "PDO: ATTR_EMULATE_PREPARES=false and ERRMODE_EXCEPTION. Never build SQL with ., +, f-strings or template literals."],
        "php": "$stmt = $pdo->prepare('SELECT * FROM users WHERE id = :id AND status = :s');\n$stmt->execute([':id' => $id, ':s' => 'active']);\n$cols  = ['name' => 'name', 'date' => 'created_at'];\n$order = $cols[$_GET['sort'] ?? ''] ?? 'created_at';   // identifier from allow-list only\n$rows  = $pdo->query(\"SELECT * FROM t ORDER BY $order\")->fetchAll();",
        "js": "const { rows } = await pool.query('SELECT * FROM users WHERE id = $1', [id]);   // pg\n// mysql2: await conn.execute('SELECT * FROM users WHERE id = ?', [id]);",
        "py": "cur.execute('SELECT * FROM users WHERE id = %s', (user_id,))   # psycopg / mysql\n# sqlite3: cur.execute('SELECT * FROM users WHERE id = ?', (user_id,))",
    },
    "xss": {
        "title": "XSS -> escape for the output context", "cwe": ["CWE-79"],
        "notes": ["HTML text/attribute: htmlspecialchars with ENT_QUOTES. JS context: json_encode with JSON_HEX_* flags. URL attribute: allow only http/https/relative.",
                  "If users must submit HTML: allow-list sanitizer (DOMPurify / HTMLPurifier / bleach) + a Content-Security-Policy without unsafe-inline."],
        "php": "function e($v): string { return htmlspecialchars((string)$v, ENT_QUOTES | ENT_SUBSTITUTE, 'UTF-8'); }\necho '<p>Hello ' . e($_GET['name'] ?? '') . '</p>';\necho '<script>const cfg = ' . json_encode($cfg, JSON_HEX_TAG | JSON_HEX_AMP | JSON_HEX_APOS | JSON_HEX_QUOT) . ';</script>';",
        "js": "el.textContent = userValue;                 // never innerHTML with user data\nel.innerHTML = DOMPurify.sanitize(userHtml);  // only when HTML is required\n// React: avoid dangerouslySetInnerHTML; Express: res.json(...) for data, auto-escaping templates for pages",
        "py": "# Jinja2/Django templates auto-escape: never use |safe / mark_safe / Markup() on user data\nfrom markupsafe import escape\nreturn f'<p>Hello {escape(name)}</p>'",
    },
    "path": {
        "title": "LFI / RFI / path traversal -> allow-list or realpath check", "cwe": ["CWE-22", "CWE-73", "CWE-98"],
        "notes": ["Best: map a short key to a fixed file. Otherwise basename + realpath and verify the result stays inside the base directory.",
                  "php.ini: allow_url_include=0, allow_url_fopen=0 when possible, open_basedir. Block php://, phar://, data:// by never passing user input to file functions."],
        "php": "$pages = ['home' => 'pages/home.php', 'about' => 'pages/about.php'];\n$key = $_GET['p'] ?? 'home';\ninclude __DIR__ . '/' . ($pages[$key] ?? $pages['home']);\n\n$base = realpath(__DIR__ . '/files');\n$path = realpath($base . '/' . basename($_GET['f'] ?? ''));\nif ($path === false || strncmp($path, $base . DIRECTORY_SEPARATOR, strlen($base) + 1) !== 0) { http_response_code(404); exit; }\nreadfile($path);",
        "js": "const base = path.resolve(__dirname, 'files');\nconst target = path.resolve(base, path.basename(String(req.query.name)));\nif (!target.startsWith(base + path.sep)) return res.sendStatus(404);\nres.sendFile(target);",
        "py": "from pathlib import Path\nBASE = Path('files').resolve()\np = (BASE / Path(name).name).resolve()\nif not p.is_relative_to(BASE):   # Python 3.9+\n    abort(404)\nreturn send_file(p)   # or werkzeug.utils.safe_join(BASE, name)",
    },
    "cmd": {
        "title": "Command injection -> no shell, validated arguments", "cwe": ["CWE-78", "CWE-88"],
        "notes": ["Prefer a library/API over spawning a process. If you must: fixed binary, argument ARRAY (no shell), strict validation, '--' before user values."],
        "php": "$ip = filter_var($_GET['ip'] ?? '', FILTER_VALIDATE_IP);\nif ($ip === false) { http_response_code(400); exit; }\n$out = shell_exec('ping -c 1 ' . escapeshellarg($ip));   // validation first, escapeshellarg as second layer",
        "js": "import { execFile } from 'node:child_process';\nimport net from 'node:net';\nif (!net.isIP(ip)) return res.sendStatus(400);\nexecFile('ping', ['-c', '1', ip], (err, stdout) => res.send(stdout));   // no shell",
        "py": "import ipaddress, subprocess\nip = str(ipaddress.ip_address(ip))   # raises ValueError if invalid\nout = subprocess.run(['ping', '-c', '1', ip], capture_output=True, text=True, check=True).stdout   # shell=False",
    },
    "ssrf": {
        "title": "SSRF -> allow-listed hosts + block private ranges", "cwe": ["CWE-918"],
        "notes": ["https only, host allow-list, resolve DNS and reject private/loopback/link-local/metadata addresses, no redirects, short timeout.",
                  "To beat DNS rebinding, connect to the IP you validated (CURLOPT_RESOLVE / custom agent)."],
        "php": "function safe_fetch(string $url): string|false {\n  $p = parse_url($url);\n  if (($p['scheme'] ?? '') !== 'https' || !in_array($p['host'] ?? '', ['api.example.com'], true)) return false;\n  $ip = gethostbyname($p['host']);\n  if (!filter_var($ip, FILTER_VALIDATE_IP, FILTER_FLAG_NO_PRIV_RANGE | FILTER_FLAG_NO_RES_RANGE)) return false;\n  $ch = curl_init($url);\n  curl_setopt_array($ch, [CURLOPT_RETURNTRANSFER => true, CURLOPT_FOLLOWLOCATION => false, CURLOPT_TIMEOUT => 5,\n    CURLOPT_PROTOCOLS => CURLPROTO_HTTPS, CURLOPT_RESOLVE => [$p['host'] . ':443:' . $ip]]);\n  return curl_exec($ch);\n}",
        "js": "const ALLOWED = new Set(['api.example.com']);\nconst u = new URL(input);\nif (u.protocol !== 'https:' || !ALLOWED.has(u.hostname)) return res.sendStatus(400);\nconst r = await fetch(u, { redirect: 'error', signal: AbortSignal.timeout(5000) });",
        "py": "from urllib.parse import urlparse\nimport ipaddress, socket, requests\nu = urlparse(url)\nif u.scheme != 'https' or u.hostname not in {'api.example.com'}: abort(400)\nip = ipaddress.ip_address(socket.gethostbyname(u.hostname))\nif ip.is_private or ip.is_loopback or ip.is_link_local or ip.is_reserved: abort(400)\nr = requests.get(url, timeout=5, allow_redirects=False)",
    },
    "redirect": {
        "title": "Open redirect -> relative paths or allow-list", "cwe": ["CWE-601"],
        "notes": ["Accept only same-site relative paths (start with a single '/'), or look the destination up from a fixed map."],
        "php": "$next = $_GET['next'] ?? '/';\nif (!preg_match('~^/(?![/\\\\\\\\])[^\\r\\n]*$~', $next)) { $next = '/'; }\nheader('Location: ' . $next);\nexit;",
        "js": "const next = String(req.query.next || '/');\nconst ok = /^\\/(?![\\/\\\\])[^\\r\\n]*$/.test(next);\nres.redirect(ok ? next : '/');",
        "py": "from django.utils.http import url_has_allowed_host_and_scheme\nnext_url = request.GET.get('next', '/')\nif not url_has_allowed_host_and_scheme(next_url, allowed_hosts={request.get_host()}):\n    next_url = '/'\nreturn redirect(next_url)",
    },
    "deser": {
        "title": "Unsafe deserialization -> JSON or signed data", "cwe": ["CWE-502"],
        "notes": ["Use JSON. If native serialization is unavoidable: verify an HMAC BEFORE decoding and forbid classes."],
        "php": "$data = json_decode($raw, true, 512, JSON_THROW_ON_ERROR);\n// legacy: $obj = unserialize($signedPayload, ['allowed_classes' => false]);   // only after hash_equals() on the HMAC",
        "js": "const data = JSON.parse(raw);   // never node-serialize / yaml.load on untrusted input",
        "py": "data = json.loads(raw)\ncfg = yaml.safe_load(text)   # never pickle.loads / yaml.load on untrusted data",
    },
    "upload": {
        "title": "File upload -> verify content, random name, no execution", "cwe": ["CWE-434"],
        "notes": ["Check size and real MIME (finfo), allow-list extensions from that MIME, random server-side name, store outside the web root and serve via a script, disable script execution in any upload folder.",
                  "Re-encode images (GD/Imagick) to strip embedded payloads."],
        "php": "$f = $_FILES['file'] ?? null;\nif (!$f || $f['error'] !== UPLOAD_ERR_OK || $f['size'] > 2 * 1024 * 1024) { http_response_code(400); exit; }\n$mime = (new finfo(FILEINFO_MIME_TYPE))->file($f['tmp_name']);\n$ext  = ['image/jpeg' => 'jpg', 'image/png' => 'png', 'image/webp' => 'webp'][$mime] ?? null;\nif ($ext === null) { http_response_code(415); exit; }\n$name = bin2hex(random_bytes(16)) . '.' . $ext;\nmove_uploaded_file($f['tmp_name'], '/var/app/uploads/' . $name);   // outside the web root",
        "js": "// multer: limits + fileFilter on file-type detection (not the client mimetype), random filename, storage outside public/",
        "py": "from werkzeug.utils import secure_filename  # plus magic-byte check (python-magic/Pillow), random name, size limit, storage outside static/",
    },
    "csrf": {
        "title": "CSRF -> POST + token + SameSite cookies", "cwe": ["CWE-352"],
        "notes": ["State-changing actions only via POST/PUT/DELETE with a per-session token, SameSite=Lax cookies, require current password for credential changes."],
        "php": "session_set_cookie_params(['httponly' => true, 'secure' => true, 'samesite' => 'Lax']);\nsession_start();\nif (empty($_SESSION['csrf'])) { $_SESSION['csrf'] = bin2hex(random_bytes(32)); }\n// in the form: <input type=\"hidden\" name=\"csrf\" value=\"<?= e($_SESSION['csrf']) ?>\">\nif ($_SERVER['REQUEST_METHOD'] === 'POST' && !hash_equals($_SESSION['csrf'], $_POST['csrf'] ?? '')) { http_response_code(403); exit; }",
        "js": "// Express: csurf replacement (e.g. csrf-csrf) or SameSite=Lax/Strict cookies + Origin header check on state-changing routes",
        "py": "# Django: keep CsrfViewMiddleware, {% csrf_token %}; Flask: Flask-WTF CSRFProtect",
    },
    "idor": {
        "title": "IDOR / BOLA -> scope every lookup to the authenticated user", "cwe": ["CWE-639", "CWE-862"],
        "notes": ["Never trust an id from the URL/body alone. Add the owner (user_id/tenant_id) to the WHERE clause, the ORM query, or the where-object itself - do not fetch first and check after.",
                  "Return 404 (not 403) when the row exists but belongs to someone else, so an attacker cannot use the status code to enumerate valid ids.",
                  "Child resources (comments on a post, items in an order) need the SAME check on the parent id, not just the child id."],
        "php": "// PDO: bind the owner, don't fetch-then-check\n$stmt = $pdo->prepare('SELECT * FROM invoices WHERE id = :id AND user_id = :uid');\n$stmt->execute([':id' => $_GET['id'], ':uid' => $_SESSION['user_id']]);\n$row = $stmt->fetch();\nif (!$row) { http_response_code(404); exit; }\n\n// Eloquent: scope before fetching, never ::find($request->id) alone\n$invoice = Invoice::where('user_id', auth()->id())->findOrFail($request->id);",
        "js": "// Mongoose: filter by owner in the same query\nconst doc = await Document.findOne({ _id: req.params.id, userId: req.user.id });\nif (!doc) return res.sendStatus(404);\n\n// Prisma: owner in the same where clause\nconst order = await prisma.order.findFirst({ where: { id: req.params.id, userId: req.user.id } });\nif (!order) return res.sendStatus(404);\n\n// Child resource: check the parent's owner first\nconst post = await Post.findOne({ _id: req.params.postId, userId: req.user.id });\nif (!post) return res.sendStatus(404);\nconst comments = await Comment.find({ postId: post._id });",
        "py": "# Django ORM: filter by owner, don't fetch then compare\nobj = get_object_or_404(Invoice, id=invoice_id, user=request.user)\n\n# SQLAlchemy\nrow = db.session.query(Invoice).filter_by(id=invoice_id, user_id=current_user.id).first()\nif row is None: abort(404)",
    },
    "webhook": {
        "title": "Webhook / IPN / signed data -> verify signature, amount and replay", "cwe": ["CWE-345", "CWE-347"],
        "notes": ["Never trust a 'payment confirmed' request without verifying the provider signature with a timing-safe compare.",
                  "Then verify order id, amount and currency against YOUR database, make processing idempotent (store event id), and never rely on the browser redirect.",
                  "Stripe: Webhook::constructEvent. NOWPayments: HMAC-SHA512 of the key-sorted JSON body with your IPN secret vs the x-nowpayments-sig header (check their current docs)."],
        "php": "$payload = file_get_contents('php://input');\n$event = \\Stripe\\Webhook::constructEvent($payload, $_SERVER['HTTP_STRIPE_SIGNATURE'] ?? '', getenv('STRIPE_WEBHOOK_SECRET'));   // throws on bad signature\n\n// generic HMAC provider (NOWPayments-style): sort keys recursively, then compare\nfunction ksort_rec(array &$a): void { ksort($a); foreach ($a as &$v) { if (is_array($v)) ksort_rec($v); } }\n$data = json_decode($payload, true); ksort_rec($data);\n$calc = hash_hmac('sha512', json_encode($data, JSON_UNESCAPED_SLASHES), getenv('IPN_SECRET'));\nif (!hash_equals($calc, $_SERVER['HTTP_X_NOWPAYMENTS_SIG'] ?? '')) { http_response_code(401); exit; }\n// then: look up the order, compare amount/currency, ignore duplicates (unique event id), mark paid once",
        "js": "const sig = crypto.createHmac('sha256', process.env.WEBHOOK_SECRET).update(rawBody).digest('hex');   // rawBody = unparsed bytes\nif (!crypto.timingSafeEqual(Buffer.from(sig), Buffer.from(req.get('x-signature') || ''))) return res.sendStatus(401);",
        "py": "import hmac, hashlib\ncalc = hmac.new(SECRET, raw_body, hashlib.sha256).hexdigest()\nif not hmac.compare_digest(calc, request.headers.get('X-Signature', '')): abort(401)",
    },
    "session": {
        "title": "Login / session -> regenerate id, hash passwords, throttle", "cwe": ["CWE-384", "CWE-307", "CWE-916", "CWE-1004"],
        "notes": ["password_hash/password_verify (argon2id or bcrypt), session_regenerate_id(true) after login, generic error text, per-IP and per-account throttling/lockout, secure+httponly+samesite cookies."],
        "php": "$row = $stmt->fetch();\nif ($row && password_verify($_POST['password'] ?? '', $row['password_hash'])) {\n  session_regenerate_id(true);\n  $_SESSION['uid'] = (int)$row['id'];\n  if (password_needs_rehash($row['password_hash'], PASSWORD_ARGON2ID)) { /* store a fresh hash */ }\n} else { usleep(random_int(100000, 300000)); /* record failed attempt, same message for unknown user */ }",
        "js": "const ok = await bcrypt.compare(password, user.hash);   // rate-limit the route (express-rate-limit), regenerate session on success: req.session.regenerate(cb)",
        "py": "from django.contrib.auth.hashers import check_password  # or argon2-cffi / bcrypt; call login(request, user) (rotates the session key)",
    },
    "secrets": {
        "title": "Secrets / keys -> environment + rotation", "cwe": ["CWE-798", "CWE-321", "CWE-200", "CWE-312"],
        "notes": ["Move to environment variables or a secret manager, keep .env out of git and out of the web root, ROTATE anything already committed (history keeps it).",
                  "Purge history only with the user's approval and explicit command (git filter-repo); rotation matters more than purging."],
        "php": "$key = getenv('APP_KEY') ?: throw new RuntimeException('APP_KEY is not set');   // no literal fallback\n$box = sodium_crypto_secretbox($msg, $nonce = random_bytes(SODIUM_CRYPTO_SECRETBOX_NONCEBYTES), $key);",
        "js": "const secret = process.env.JWT_SECRET;\nif (!secret) throw new Error('JWT_SECRET is not set');   // no `|| 'default'`",
        "py": "SECRET_KEY = os.environ['SECRET_KEY']   # KeyError if missing, no default literal",
    },
    "code": {
        "title": "eval / dynamic call / include -> allow-listed actions", "cwe": ["CWE-94", "CWE-95", "CWE-1336"],
        "notes": ["Map user choices to fixed functions; never eval/assert/create_function strings; never compile templates from user text."],
        "php": "$actions = ['list' => 'action_list', 'show' => 'action_show'];\n$fn = $actions[$_GET['a'] ?? ''] ?? null;\nif ($fn === null) { http_response_code(404); exit; }\n$fn();",
        "js": "const actions = { list: listItems, show: showItem };\nconst fn = actions[req.query.a];\nif (!fn) return res.sendStatus(404);\nreturn fn(req, res);",
        "py": "ACTIONS = {'list': list_items, 'show': show_item}\nfn = ACTIONS.get(request.args.get('a'))\nif fn is None: abort(404)\nreturn fn()   # render_template('page.html', name=name) instead of render_template_string(user_text)",
    },
    "auth-logic": {
        "title": "Auth / access-control logic: safe compare, exit after redirect, server-side identity, IDOR, tokens, races", "cwe": ["CWE-697", "CWE-698", "CWE-565", "CWE-639", "CWE-644", "CWE-330", "CWE-362", "CWE-862", "CWE-285", "CWE-306", "CWE-640"],
        "notes": ["Identity and role live in the server session (or a signed token) - never in a cookie/GET/POST value or the Referer header.",
                  "Every route checks WHO may do WHAT, including AJAX/export/download routes; every record lookup includes the owner.",
                  "Money/credits/stock: one atomic UPDATE with a guard condition (or SELECT ... FOR UPDATE in a transaction) and check the affected rows."],
        "php": "if (!hash_equals($stored, (string)($_POST['token'] ?? ''))) { http_response_code(403); exit; }   // never ==\nheader('Location: /login'); exit;                      // ALWAYS stop after a redirect\n$uid = $_SESSION['uid'] ?? null;\nif ($uid === null) { http_response_code(401); exit; }   // identity from the session only\n$st = $pdo->prepare('SELECT * FROM invoices WHERE id = :id AND user_id = :u'); $st->execute([':id' => $id, ':u' => $uid]);   // ownership in the query\n$link = rtrim(APP_URL, '/') . '/reset?token=' . urlencode($token);   // never from HTTP_HOST\n$token = bin2hex(random_bytes(32)); $stored = hash('sha256', $token);   // email $token, save $stored + expiry, single use\n$pdo->beginTransaction();\n$u = $pdo->prepare('UPDATE wallets SET balance = balance - :a WHERE id = :id AND balance >= :a'); $u->execute([':a' => $amt, ':id' => $id]);\nif ($u->rowCount() !== 1) { $pdo->rollBack(); exit('insufficient funds'); }\n$pdo->commit();\n// WordPress handler: check_ajax_referer('my_action'); if (!current_user_can('manage_options')) { wp_die('', 403); }",
        "js": "const ok = a.length === b.length && crypto.timingSafeEqual(Buffer.from(a), Buffer.from(b));\nif (!req.session.uid) return res.redirect('/login');   // return, or the handler keeps running\nconst r = await pool.query('UPDATE wallets SET balance = balance - $1 WHERE id = $2 AND balance >= $1', [amt, id]);\nif (r.rowCount !== 1) return res.status(409).send('insufficient funds');",
        "py": "import hmac, secrets\nif not hmac.compare_digest(stored, supplied): abort(403)\nif 'uid' not in session: return redirect(url_for('login'))   # return stops the view\ntoken = secrets.token_urlsafe(32)   # store only a hash + expiry\ninvoice = Invoice.query.filter_by(id=inv_id, user_id=session['uid']).first_or_404()   # ownership in the query",
    },
    "supply-chain": {
        "title": "Supply chain: pin, verify (SRI), update and trust only known sources", "cwe": ["CWE-829", "CWE-1104", "CWE-506"],
        "notes": ["Self-host or pin an exact version AND add Subresource Integrity (integrity + crossorigin) to every third-party script/style.",
                  "Update dependencies named in findings, then run npm audit / composer audit / pip-audit. Remove domains reported as compromised (polyfill.io, bootcss.com, bootcdn.net, staticfile.*).",
                  "Obfuscated, packed or decode-and-eval JavaScript you did not write means compromise: rotate secrets, restore from a clean backup, find the entry point (outdated plugin, stolen FTP/SSH credentials).",
                  "Lock dependencies with lockfiles, verify checksums, and disable untrusted lifecycle scripts in CI."],
        "html": "<script src=\"https://cdn.jsdelivr.net/npm/bootstrap@5.3.2/dist/js/bootstrap.bundle.min.js\"\n        integrity=\"sha384-REPLACE_WITH_REAL_HASH\" crossorigin=\"anonymous\"></script>",
        "sh": "openssl dgst -sha384 -binary bootstrap.bundle.min.js | openssl base64 -A   # value after 'sha384-'\nnpm audit && npm update lodash minimist\ncomposer audit && composer update phpmailer/phpmailer\ncomposer install --no-dev --optimize-autoloader   # production: no phpunit in vendor/",
    },
    "web-hardening": {
        "title": "CORS / JWT / mass assignment / XXE / NoSQL / errors", "cwe": ["CWE-942", "CWE-915", "CWE-611", "CWE-943", "CWE-209", "CWE-472", "CWE-328", "CWE-327"],
        "notes": ["CORS: explicit origin allow-list. JWT: pin algorithms and verify. Mass assignment: pick fields. XXE: defusedxml / no external entities. NoSQL: cast + schema. Errors: log detail, show generic text. Prices/roles: recompute server-side."],
        "php": "$allowed = ['https://app.example.com'];\n$o = $_SERVER['HTTP_ORIGIN'] ?? '';\nif (in_array($o, $allowed, true)) { header('Access-Control-Allow-Origin: ' . $o); header('Vary: Origin'); }\n$price = $plans[(int)($_POST['plan_id'] ?? 0)]['price'] ?? null;   // never trust a price from the client\nerror_log($e->getMessage()); echo 'Something went wrong.';",
        "js": "jwt.verify(token, secret, { algorithms: ['HS256'] });\nconst { name, email } = req.body;   // pick allowed fields, do not spread req.body into models\nconst user = await User.findOne({ email: String(req.body.email) });   // cast defeats {\"$ne\": null}",
        "py": "jwt.decode(token, key, algorithms=['HS256'])\nfrom defusedxml import ElementTree as ET   # instead of xml.etree\ndata = {k: payload[k] for k in ('name', 'email') if k in payload}   # explicit fields only",
    },
}
_CWE_TO_RECIPE = {c: k for k, v in RECIPES.items() for c in v["cwe"]}
_CWE_TO_RECIPE.update({"CWE-1333": "web-hardening", "CWE-614": "session", "CWE-693": "web-hardening", "CWE-346": "web-hardening", "CWE-1188": "web-hardening"})


def recipe_for(cwe):
    return RECIPES.get(_CWE_TO_RECIPE.get(cwe, ""))


def _print_recipe(key, rc):
    print(f"## {rc['title']}  [{key}]  ({', '.join(rc['cwe'])})")
    for n in rc["notes"]:
        print(f"- {n}")
    for lang, label in (("php", "PHP"), ("js", "JavaScript / Node"), ("py", "Python"), ("html", "HTML"), ("sh", "Shell")):
        if rc.get(lang):
            print(f"\n**{label}**\n```{ {'php': 'php', 'js': 'javascript', 'py': 'python', 'html': 'html', 'sh': 'bash'}[lang] }\n{rc[lang]}\n```")
    print()


def cmd_recipes(args):
    keys = [args.topic] if args.topic else list(RECIPES)
    for k in keys:
        if k not in RECIPES:
            print(f"Unknown topic '{k}'. Topics: {', '.join(RECIPES)}", file=sys.stderr)
            return 2
        _print_recipe(k, RECIPES[k])
    return 0


def _check_pro_invocation(raw_argv: list[str]) -> Optional[int]:
    if not raw_argv:
        return None
    first = raw_argv[0]
    if first in _PRO_COMMANDS:
        return _pro_required(first, _PRO_COMMANDS[first])
    if first == "scan":
        for i, tok in enumerate(raw_argv[1:], 1):
            flag_name = tok.split("=", 1)[0]
            if flag_name in _PRO_SCAN_FLAGS:
                return _pro_required(flag_name, _PRO_SCAN_FLAGS[flag_name])
            if tok == "--format" and i + 1 < len(raw_argv) and raw_argv[i + 1].lower() in ("html", "sarif"):
                fmt = raw_argv[i + 1].lower()
                detail = "Executive standalone HTML report" if fmt == "html" else "GitHub Code Scanning SARIF 2.1.0 output"
                return _pro_required(f"--format {fmt}", detail)
            if tok.startswith("--format=") and tok.split("=", 1)[1].lower() in ("html", "sarif"):
                fmt = tok.split("=", 1)[1].lower()
                detail = "Executive standalone HTML report" if fmt == "html" else "GitHub Code Scanning SARIF 2.1.0 output"
                return _pro_required(f"--format {fmt}", detail)
    return None


def main(argv=None):
    raw_argv = list(sys.argv[1:] if argv is None else argv)
    gated = _check_pro_invocation(raw_argv)
    if gated is not None:
        return gated

    ap = argparse.ArgumentParser(
        prog="secscan",
        description=f"SecScan {EDITION} v{VERSION} — Zero-dependency static security scanner & safe autofix engine ({PRO_URL})."
    )
    ap.add_argument("--version", action="version", version=f"secscan v{VERSION} ({EDITION})")
    sub = ap.add_subparsers(dest="cmd", required=True)

    def common(p):
        p.add_argument("path", nargs="?", default=".", help="Target project directory or file")
        p.add_argument("--include-tests", action="store_true", help="Include test suites & fixtures in scan")

    # Scan command
    s = sub.add_parser("scan", help="Run read-only static security scan")
    common(s)
    s.add_argument("--format", choices=["text", "json", "md", "brief"], default="text", help="Output format (brief = compact AI summary)")
    s.add_argument("--limit", type=int, default=25, help="Findings listed by --format brief")
    s.add_argument("--min-severity", choices=["low", "med", "high"], default=None, help="Minimum severity filter (overrides .secscan.json)")
    s.add_argument("--fail-on", choices=["high", "med", "low", "never"], default="high", help="Exit code 1 threshold")
    s.add_argument("--no-baseline", action="store_true", help="Ignore .secscan-baseline.json suppressions")
    s.add_argument("--min-confidence", choices=["low", "med", "high"], default=None, help="Hide findings below this confidence (overrides .secscan.json)")
    s.add_argument("--no-host", action="store_true", help="Code/project files only (default in Community Edition)")
    s.add_argument("--pedantic", action="store_true", help="Enable noisy hygiene rules (e.g. php-no-strict-types)")
    s.set_defaults(fn=cmd_scan)

    # Fix command
    f = sub.add_parser("fix", help="Interactive fix mode (prompts before applying basic autofixes)")
    common(f)
    f.set_defaults(fn=cmd_fix)

    # Apply command
    a = sub.add_parser("apply", help="Apply single mechanical autofix by ID")
    a.add_argument("id", help="Target finding ID")
    common(a)
    a.add_argument("--yes", action="store_true", help="Apply fix to disk (otherwise dry-run preview)")
    a.set_defaults(fn=cmd_apply)

    # Undo command
    u = sub.add_parser("undo", help="Roll back applied autofixes from backup")
    u.add_argument("path", nargs="?", default=".")
    u.add_argument("--session", help="Specific backup session timestamp directory")
    u.add_argument("--yes", action="store_true", help="Skip confirmation prompt")
    u.set_defaults(fn=cmd_undo)

    # Rules catalog
    r_cmd = sub.add_parser("rules", help="List all Community Edition detection rules")
    r_cmd.add_argument("--cwe", action="store_true", help="Show CWE IDs")
    r_cmd.set_defaults(fn=cmd_rules)

    # Explain rule
    e = sub.add_parser("explain", help="Detailed remediation instructions for a rule")
    e.add_argument("rule", help="Rule ID (e.g. php-lfi-include-var)")
    e.set_defaults(fn=cmd_explain)

    # Recipes
    rc_cmd = sub.add_parser("recipes", help="Vetted secure fix patterns (PHP / JS / Python) per vulnerability class")
    rc_cmd.add_argument("topic", nargs="?", help="sqli xss path cmd ssrf redirect deser upload csrf idor webhook session secrets code auth-logic supply-chain web-hardening")
    rc_cmd.set_defaults(fn=cmd_recipes)

    args = ap.parse_args(raw_argv)
    return args.fn(args)


if __name__ == "__main__":
    try:
        sys.exit(main())
    except BrokenPipeError:
        try:
            sys.stdout = None
        finally:
            os._exit(0)

