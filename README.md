<div align="center">

# SecScan

**Zero-dependency static security scanner, sanitizer-aware taint engine & AI-agent fix skill — built for Vibe Coding, AI-Assisted Development & Production Engineering Teams.**

*Ship fast with Cursor, Claude Code, Antigravity, Windsurf, Bolt, Lovable, v0, and Replit without shipping vulnerabilities. Find SQLi, XSS, IDOR, SSRF, RCE, auth flaws, and leaked secrets locally in milliseconds — zero `pip install`, zero Docker, zero cloud uploads.*

**English** · [العربية (Arabic)](README.ar.md)

[![Version](https://img.shields.io/badge/version-2.29.0-0ea5e9?style=flat-square)](https://getsecscan.com/)
[![Edition](https://img.shields.io/badge/edition-Community_Free-22c55e?style=flat-square)](#community-free-vs-secscan-pro)
[![Rules](https://img.shields.io/badge/rules-226_Free_%7C_755_Pro-6366f1?style=flat-square)](references/RULES-FREE.md)
[![Python](https://img.shields.io/badge/python-3.8%2B_stdlib_only-3b82f6?style=flat-square)](#quick-start-cli)
[![License: MIT](https://img.shields.io/badge/license-MIT-slate?style=flat-square)](LICENSE)
[![SecScan Pro](https://img.shields.io/badge/SecScan_Pro-%2450_First_100_Founders-f59e0b?style=flat-square)](https://getsecscan.com/)

[Built for Vibe Coding](#built-for-vibe-coding--ship-fast-with-ai-without-shipping-vulnerabilities) · [Benchmarks & Proof](#verified-real-world-benchmarks-owasp--vibe-coding) · [Quick Start](#quick-start-cli) · [AI Agent Install](#multi-ide--ai-agent-installation) · [New in Pro v2.29.0](#pro-v226) · [Free vs Pro](#community-free-vs-secscan-pro) · [Changelog](CHANGELOG.md) · **[Claim Founder Seat ($50 · First 100 Lifetime Updates) ->](https://getsecscan.com/)**

<br>

<a href="https://getsecscan.com/#benchmarks">
  <img src="assets/secscan-demo.gif" alt="SecScan Pro v2.29.0 Studio Demo — Offline 755-Rule CLI Scan, Interactive secscan graph, 127.0.0.1 Local Web Console & OWASP Benchmarks" width="900">
</a>

*`v2.29.0` Studio Demo: Offline CLI scan (`755` Pro rules, `0.56s`, `0` bytes uploaded) -> Interactive **Engine 2 (`secscan graph`)** Attack-Surface Map (`-85%` AI Tokens) -> Offline `127.0.0.1` Local Web Console -> Verified `98.7%` OWASP Recall (`0%` FP). [Watch full 1080p narrated demos ->](https://getsecscan.com/#benchmarks)*

</div>

---

## Why SecScan?

Software now ships at AI speed — whether you are vibe coding an MVP in **Cursor, Claude Code, Antigravity, Windsurf, Bolt, Lovable, v0, or Replit**, or reviewing high-velocity PRs on a production engineering team. Traditional SAST tools require Docker containers, heavy JVM/Node toolchains, cloud accounts, or per-seat SaaS subscriptions just to tell you that an endpoint has SQL injection or a Stripe key was committed to `.env`.

**SecScan** runs as a single pure-Python standard-library engine that works equally well from your terminal **and** natively as an AI coding agent skill (`SKILL.md`) across **Antigravity, Claude Code, Cursor, Windsurf, and OpenAI Codex CLI**.

| Principle | What It Means in Practice |
|---|---|
| **100% Local & Air-Gapped** | Zero telemetry, zero cloud APIs, zero external binaries. Your proprietary source code and secrets never leave your machine. |
| **Sanitizer-Aware Taint Engine** | Goes far beyond noisy grep patterns — traces untrusted request data through assignments, concatenations, and loops while respecting casts, allow-lists, and escapers. |
| **Human-in-the-Loop AI Fixing** | Built specifically for AI coding agents: scans read-only, verifies false positives, proposes minimal diffs backed by vetted recipes, and asks explicit approval before every single edit. |
| **Zero Dependencies & Sub-Second Speed** | Pure Python 3.8+ stdlib with file-level superset regex prefiltering and fast-skip taint indexing. Runs cleanly anywhere Python exists. |
| **Strict Secret Redaction** | Detected API keys, tokens, and credentials are automatically redacted (`sk_l****`) in terminal, JSON, and Markdown outputs — raw secret values are never echoed back. |

---

## Built for Vibe Coding — Ship Fast with AI Without Shipping Vulnerabilities

AI coding assistants optimize for *"make it work right now."* That speed is a superpower — until an AI-scaffolded feature goes live with classic, exploitable bugs that pass every functional test:

- **Hardcoded API keys & `.env` leaks** — Stripe, OpenAI, Anthropic, AWS, or database credentials left inside source files, client bundles, or tracked `.env` configs.
- **SQL injection** — string-interpolated queries (`SELECT ... WHERE id = ${id}`) generated for quick CRUD routes instead of parameterized bindings.
- **Broken auth & IDOR** — endpoints reading or mutating records straight from client-supplied IDs without ownership checks, loose token comparisons, or trusting client cookies for roles.
- **Unsafe `innerHTML` & XSS** — unescaped template interpolation, `innerHTML` / `dangerouslySetInnerHTML`, and reflected request output wired straight into the DOM.
- **Missing CSRF protection & rate limits** — state-changing forms, auth flows, and webhook handlers scaffolded without CSRF token checks or abuse guards.
- **SSRF** — AI-written link previewers, webhook dispatchers, and media fetchers calling `fetch()` / `requests.get()` / `curl` on unvalidated user URLs.
- **Insecure CORS & missing security headers** — overly permissive origins (`Access-Control-Allow-Origin: *` with credentials), cookies missing `HttpOnly`/`Secure`/`SameSite`, or exposed server/config paths.

### One Offline Command: Scan -> Verify -> Fix (One Approved Diff at a Time)

Export from **Bolt, Lovable, v0, or Replit** — or run right inside **Cursor, Claude Code, Antigravity, or Windsurf** — before you push or deploy:

```bash
python3 scripts/secscan.py scan . --no-host --format brief --fail-on never
```

1. **Scan in milliseconds (100% offline)** — runs sanitizer-aware taint analysis, deterministic security rules, and redacted secret scanning locally with zero cloud uploads.
2. **Verify with zero fluff** — ranks findings by severity and confidence (`high` / `med` / `low`) and walks surrounding sanitizers, casts, and allow-lists so real bugs stand out immediately from false positives.
3. **Fix one approved diff at a time** — whether driving the `scan-audit-fix` agent skill or running `explain`, `recipes`, and `apply`, every change is a minimal, syntax-verified diff with automatic rollback (`.secscan/backup/`) that never touches a line until you explicitly approve it.

---

## What's Included in Community (Free)

- **226 deterministic & taint security rules** covering PHP, JavaScript/TypeScript, Python, HTML/Templates, WordPress basics, Shell, Docker, Nginx, and Apache configs ([full catalog](references/RULES-FREE.md)).
- **3-language sanitizer-aware taint engine** (PHP, JavaScript/TypeScript, Python) tracking SQLi, Reflected/DOM XSS, LFI/RFI, Path Traversal, Command Injection, Code Injection, SSRF, Open Redirect, Deserialization, SSTI, XXE, and NoSQLi.
- **29 secret detection rules** (20 essential provider signatures — Stripe, AWS, Google/GCP, GitHub, GitLab, OpenAI, Anthropic, Slack, Discord, Telegram, SendGrid, Mailgun, PEM keys, JWTs — plus Shannon entropy, `.env`, and DB URL credential checks).
- **16 safe mechanical autofixes** (`apply` / `undo` / `fix`) with automatic timestamped backups under `.secscan/backup/`, syntax verification (`php -l`, `node --check`, `py_compile`), and automatic rollback on syntax error.
- **17 vetted remediation recipes** (`explain <rule>` & `recipes [topic]`) with copy-ready secure patterns in PHP, JavaScript/Node, Python, and HTML ([recipes guide](references/fix-recipes.md)).
- **4 clean output formats**: `brief` (token-efficient AI summary), `text`, `json`, and `md`.
- **1 AI Agent Skill**: `scan-audit-fix` (`SKILL.md`) ready for instant drop-in across major AI IDEs and CLI agents.

---

## What a Scan Looks Like

Running `python3 scripts/secscan.py scan . --no-host --format brief --fail-on never` on a sample web project produces compact, confidence-ranked, secret-redacted output in milliseconds:

```text
SCAN SUMMARY  secscan v2.29.0 (Community Free)  |  7 findings: HIGH=6 MED=1 LOW=0
!! 2 possible exposed credentials -> they must be ROTATED, not just removed (never print their values)

Hot files (HIGH/MED/LOW): .env (3/0/0); api/users.php (2/1/0); server.js (1/0/0)

Top 7 of 7 HIGH/MED findings (sorted by severity, then confidence):
  1. [HIGH] conf=high taint-php-xss  api/users.php:4  id=d0baee23
       Reflected XSS: request data written to output without escaping  (CWE-79)
       > echo '<h1>User: ' . $_GET['name'] . '</h1>'
  2. [HIGH] conf=high taint-js-cmdi  server.js:3  id=f275752c
       User input reaches a shell command (command injection)  (CWE-78)
       > cp.exec('ping -c 1 ' + req.query.host, (e, out) => res.send(out))
  3. [HIGH] conf=high cfg-unquoted-secret  .env:1  id=d20c918f
       Secret/password stored unquoted in a config or .env file  (CWE-798)
       > STRIPE_SECRET=sk_l****
  4. [HIGH] conf=med  taint-php-sqli  api/users.php:3  id=b1cb1728
       User input reaches an SQL query (SQL injection)  (CWE-89)
       > $rows = $pdo->query("SELECT * FROM users WHERE id = $id")->fetchAll()
  5. [HIGH] conf=med  file-sensitive  .env  id=5dd14a4e
       .env credentials file present  (CWE-538)
       > (file)
  6. [HIGH] conf=med  sec-stripe-live  .env:1  id=961ca2c3
       Stripe LIVE secret key in source  (CWE-798)
       > STRIPE_SECRET=sk_l****
  7. [MED] conf=low  php-idor-query  api/users.php:3  id=2902f3fd
       Record fetched/changed by a client-supplied id with no visible ownership condition (possible IDOR)  (CWE-639)
       > $rows = $pdo->query("SELECT * FROM users WHERE id = $id")->fetchAll();
```

---

## Verified Real-World Benchmarks (OWASP & Vibe-Coding)

Don't take marketing slogans on faith — reproduce every detection below locally with zero cloud uploads ([full methodology & commands in `BENCHMARKS.md`](BENCHMARKS.md)):

| Benchmark Target (Exact Commit) | Community MIT (`226` rules) | **SecScan Pro `v2.16.0` (+ `--pqc`)** | Coverage (Pro) | Pro Scan Time |
|---|---:|---:|---|---:|
| **OWASP DVWA** (`502ac15` · PHP · `252` files) | `237` (`104H / 126M / 7L`) | **`249`** (`111H / 127M / 11L` · `23` autofixes) | `46` rules · `32` CWEs | **`3.53s`** |
| **OWASP Juice Shop** (`9fdb1f8` · TS/Node · `1,500` files) | `233` (`177H / 53M / 3L`) | **`298`** w/ `--pqc` (**`+65`** vs Free · `+2` PQC) | `37` rules · `29` CWEs | **`25.2s`** |
| **OWASP WebGoat** (`6c8aa91` · Java/Spring · `1,473` files) | `453` (`369H / 67M / 17L`) | **`495`** w/ `--pqc` (**`+42`** vs Free · `+9` PQC) | `25` rules · `20` CWEs | **`14.3s`** |
| **2026 Vibe-Coding + Crypto/Web3 Demo** (Next.js, Firebase, Supabase, Gemini Live, Go, Solidity) | `5` (`4H / 0M / 1L`) | **`23`** w/ `--pqc` (**`4.6×`** more vs Free) | `22` rules · `15` CWEs | **`0.56s`** |
| **Hardened Production Codebases** (`getsecscan.com` PHP 8.4 Backend & Local Web UI) | `0` false positives | **`0` false positives** (default & `--pqc`) | `0` bytes uploaded | **`0.78s – 1.57s`** |

> **Engine `v2.29.0` milestone (`755` Pro rules · `41` autofixes · `30` recipes) — Offline SBOM (CycloneDX 1.6 / SPDX 2.3), GitHub PR Annotations, Live Watch & Cross-File Taint Level-2:** `v2.29.0` preserves **100%** of the verified OWASP & Vibe-Coding benchmark recall and `0` false positives above, expanding SecScan Pro to **`755` rules** (`+22` new MySQL/MariaDB & PHP/PHP-FPM rules + `5` safe autofixes + `2` vetted recipes on top of `v2.25.0`'s Go/MySQL/High-Traffic pack): **MySQL/MariaDB EOL Host & Container Checks (`<= 8.0` / `<= 10.6`)**, **PDO Insecure Defaults (`ATTR_EMULATE_PREPARES` / `utf8mb4`)**, **`PDO::ATTR_PERSISTENT`**, **PHP TX Rollback**, **`mysqli_multi_query`**, **`INTO OUTFILE`/`DEFINER='root'@'%'`**, **InnoDB PK / Money `FLOAT` / `ORDER BY RAND()` / Deep `OFFSET` / Legacy SHA-1 Auth**, **PHP-FPM `www.conf` Pool Hardening**, **`php.ini` Security (`cgi.fix_pathinfo`, `use_strict_mode`)**, **cURL Redirect SSRF**, **Unauthenticated AES-CBC**, **`phar://` Deser**, **Loose `switch`**, **Laravel `APP_DEBUG`/TrustProxies/CSRF**, **CSV Formula Injection**, and **PHP-FPM RAM/Connection Storm Detection**.

---

## Quick Start (CLI)

Requirements: **Python 3.8+** — nothing to install.

```bash
# 1. Clone the repository
git clone https://github.com/DimaJahiz/secscan.git
cd secscan

# 2. Compact AI/developer scan of any repository or folder
python3 scripts/secscan.py scan /path/to/your-project --no-host --format brief --fail-on never

# 3. Export structured JSON or Markdown reports
python3 scripts/secscan.py scan /path/to/your-project --format json --fail-on never > secscan.json
python3 scripts/secscan.py scan /path/to/your-project --format md --fail-on never > SECURITY_REPORT.md

# 4. Inspect rules, deep explanations, and secure fix recipes
python3 scripts/secscan.py rules --cwe
python3 scripts/secscan.py explain taint-php-sqli
python3 scripts/secscan.py recipes sqli

# 5. Preview and apply a single mechanical autofix (with automatic backup & syntax verification)
python3 scripts/secscan.py apply <finding-id> /path/to/your-project
python3 scripts/secscan.py apply <finding-id> /path/to/your-project --yes

# 6. Roll back the last autofix session cleanly
python3 scripts/secscan.py undo /path/to/your-project --yes

# 7. Run the built-in self-test suite
python3 scripts/selftest_free.py
```

---

## Multi-IDE & AI Agent Installation

SecScan ships with a clean, token-efficient `SKILL.md` right at the repository root. Clone or copy this directory into your IDE or coding agent's skills folder:

| AI IDE / Coding Agent | Project-Level Skill Path | Global Skill Path |
|---|---|---|
| **Antigravity** | `<repo>/.agents/skills/scan-audit-fix/` | `~/.gemini/config/skills/scan-audit-fix/` |
| **Claude Code** | `<repo>/.claude/skills/scan-audit-fix/` | `~/.claude/skills/scan-audit-fix/` |
| **Cursor** | `<repo>/.cursor/skills/scan-audit-fix/` | `~/.cursor/skills/scan-audit-fix/` |
| **Windsurf** | `<repo>/.windsurf/skills/scan-audit-fix/` | `~/.codeium/windsurf/skills/scan-audit-fix/` |
| **OpenAI Codex CLI** | `<repo>/.agents/skills/scan-audit-fix/` | `~/.codex/skills/scan-audit-fix/` |
| **Standalone CLI** | Anywhere in your repo | Invoke `scripts/secscan.py` directly |

Once installed, prompt your agent naturally:
- *"Run `scan-audit-fix` on this project and give me a security summary."*
- *"Audit `api/` with `scan-audit-fix` and walk me through fixes one at a time."*
- *"Explain rule `taint-php-sqli` and show me the secure recipe."*

---

## Project Configuration (`.secscan.json`)

Place an optional `.secscan.json` in your project root (CLI flags always take precedence):

```json
{
  "exclude": ["legacy/", "generated/"],
  "disable": ["php-weak-hash"],
  "severity": {
    "js-cookie-flags": "MED"
  },
  "min_severity": "low",
  "min_confidence": "med",
  "pedantic": false
}
```

Suppress a verified false positive inline only after review:
- Same line: `// secscan-ignore: validated against strict allow-list`
- Previous line: `# secscan-ignore-next`

---

## Community (Free) vs SecScan Pro

SecScan Community is open-source (MIT) and free forever for core web SAST (`226` rules, `29` secret signatures + auto-redaction, `3`-language taint, `16` autofixes, `17` fix recipes, `scan-audit-fix` skill, pure Python 3 stdlib, `0` bytes uploaded).

For production teams, security engineers, agencies, and serious indie builders, **[SecScan Pro `v2.46.0` — Founder's Edition ($50 one-time)](https://getsecscan.com/)** unlocks **two zero-dependency offline engines** (`980`-rule SAST/Taint/SBOM/Server-Guardian/Crypto-BOM + **`secscan graph`**), a **Native Offline Zero-Dependency MCP Server (`secscan mcp serve`)** for Claude Code / Cursor / Windsurf / Codex / VS Code / Claude Desktop, **3 Pro AI agent skills** installed in one command (`python3 install.py --ide all --mcp`), the **offline `127.0.0.1` Local Web Console**, CI/CD SARIF & GitHub PR annotations, and **weekly curated threat intelligence updates**.

> **Limited Founder's Offer (First 100 Buyers Only):** Only the **first 100 buyers** get SecScan Pro for **`$50` one-time** with **lifetime weekly rule & CVE updates**. After seat `#100`, the price rises to **`$100`** (includes 12 months of updates + perpetual right to keep downloaded versions) **+ optional `$29/yr` annual update renewal fees**.

<a id="pro-v231"></a>
### What's New in SecScan Pro `v2.46.0` — Jan 2, 2027 Threat DB (`980` Rules · `63` Autofixes · `37` Recipes) + Native Offline MCP Server + `secscan server-audit` + Two Offline Engines + 3 Pro AI Skills

- **NEW `v2.46.0` Jan 2, 2027 Threat DB Update (`+9` rules -> `980` Pro rules · `63` autofixes · `37` recipes · `+4` WP plugins · `0` FPs across 41 suites):** Adds Linux kernel `3.13..< 7.4` "BunkerBuster" IPv6 Netfilter firewall bypass (`linux-kernel-bunkerbuster-cve2026`, `CVE-2026-157642` -> `6.6.166 / 6.12.123 / 6.18.69 / 7.3.10 / 7.4+`, honoring distro changelogs & `disable_ipv6=1`), LiteSpeed Enterprise `< 6.3.7` & OpenLiteSpeed `< 1.9.3` `lscgid` `LS_STDERR_LOG` root LPE (`CVE-2026-163990` / `GHSA-g2wg-f9qp-q764`), `Image::ExifTool` `< 13.68` Perl eval RCE (`CVE-2026-151084` CVSS 9.8 & `CVE-2026-7580`, Debian DSA-6744-1 `13.25+dfsg-1+deb13u1`), ONLYOFFICE Document Server `< 10.0.0` path traversal (`CVE-2026-97727`), Dolibarr ERP CRM `8.0.0..24.0.4` LDAP empty-password auth bypass (`CVE-2026-163740` CVSS 9.8 -> `24.0.5+`), NocoBase `< 2.2.59` `targetCollection` admin escalation (`CVE-2026-163905` CVSS 9.8), Python `fastavro < 1.16.0` DoS (`CVE-2026-163770`), Apache Kyuubi `1.6.0..1.12.0` JDBC RCE & LDAP bypass (`CVE-2026-102617`/`86266` -> `1.12.1+`), ProjectDiscovery `nuclei-templates` `v10.5.6` / `code/probes/` CI compromise + 7 Jan 1–2 GitHub Critical Malware Advisories (`amazon-payment-services@0.0.2`, `@gpzhang2001/sharpkit-tools-*@0.4.0`, `voidx-helper`, `cryptonia`, `kryptonia`), plus WordPress `Contest Gallery` (`CVE-2026-160013` CVSS 9.9 RCE), `WPFunnels` (`CVE-2026-159974`), `All-in-One Video Gallery` (`CVE-2026-162597`), and `RepairBuddy` (`CVE-2026-162599`).
- **Previous `v2.45.0` Jan 1, 2027 Threat DB & Hot-Loop Performance Pack (`+7` rules -> `971` · `-26%` CLI `graph+scan`, `7.2x` faster graph extraction):** Adds IBM Langflow OSS `CVE-2026-19295` (CVSS 9.9), SGLang `< 1.0.0` (`CVE-2026-15978`/`15977`), Ruby `debug < 1.11.2` (`CVE-2026-162279`/`162280`), Ruby `puma`, Node.js `ws` & `js-yaml`, Go `kamal-proxy`, 20 Dec 31–Jan 1 crypto-wallet MCP & npm trojan malware advisories, WordPress `TranslatePress` (`CVE-2026-156503` CVSS 9.8) & `Email Log`, and CISA KEV enrichments on HaloPSA & PaperCut.
- **Previous `v2.44.0` Dec 31, 2026 Threat DB (`+6` rules -> `964`):** Adds `musl < 1.2.7` (`CVE-2026-162324`/`162325`), Pacemaker `redis` OCF RA (`CVE-2026-162399`), SOPE/SOGo & `mailcow` traversal (`CVE-2026-160795`/`162589`), Apache Syncope (`CVE-2026-149407`), ByteDance UI-TARS MCP (`CVE-2026-81735` CVSS 10.0), Perl `Net::SAML2` (`CVE-2026-160917`), AdalFlow persistence IOCs, and 4 WP plugins.
- **Previous `v2.43.0` Native Offline Zero-Dependency MCP Server (`secscan mcp serve` / `mcp config` / `install.py --mcp` · `38/38` suites · `0` deps):** Pure Python 3 stdlib Model Context Protocol (`2025-06-18` / `2025-03-26` / `2024-11-05`) JSON-RPC 2.0 server over `stdio` exposing **9 read-only tools** (`secscan_scan`, `secscan_graph`, `secscan_graph_query`, `secscan_sbom`, `secscan_server_audit`, `secscan_map`, `secscan_explain`, `secscan_recipes`, `secscan_probe` dry-run by default) & **2 resources** (`secscan://info`, `secscan://recipes`) with strict `--root` workspace confinement, automatic secret redaction, stdout isolation, and one-command IDE registration (`python3 install.py --ide all --mcp` or `secscan mcp config --ide claude|cursor|windsurf|codex|antigravity|vscode`).
- **Previous `v2.42.0` Dec 30, 2026 Threat DB Update (`+8` rules -> `958` Pro rules · `63` autofixes · `37` recipes · `+3` WP plugins · `0` FPs across 37 suites):** Adds Linux kernel `3.6..< 7.4` "ConfusedTCP" remote ICMP/TCP memory corruption (`linux-kernel-confusedtcp-cve2026`, `CVE-2026-157840` -> `6.18.71`/`7.3.11`/`7.4+`), CISA KEV Dec 29 GLPI `GenericObject` `2.12.0..2.14.14` RCE (`CVE-2026-52728` -> `2.14.15+`) & GLPI `< 9.5.2` (`CVE-2020-15175`), Meteor `< 3.4.4` / `< 3.5.5` `accounts-passwordless` NoSQLi ATO (`CVE-2026-162164` CVSS 9.3), Wing FTP Server `< 8.2.7` Lua session root LPE (`CVE-2026-149663` CVSS 9.4), `node-forge < 1.5.0` X.509 constraint bypass (`CVE-2026-159116`), Apache `httpclient5` `5.6..5.6.5` SPKI pinning bypass (`CVE-2026-135460`/`135461`), Apache Karaf `< 4.4.14`/`4.5.0` (`CVE-2026-146959`) & Calcite Avatica `< 1.30.0` (`CVE-2026-141098`), `code-ollama <= 0.36.0` `grepSearch` CMDi (`CVE-2026-160496`), plus WordPress `Custom Price for WooCommerce` (`CVE-2026-152559`), `Points and Rewards for WooCommerce` (`CVE-2026-162143`), and `WP Crowdfunding` (`CVE-2026-159903`).
- **Previous `v2.41.0` Dec 29, 2026 Threat DB Update (`+7` rules -> `950` + GiveWP `CVE-2026-152575`):** Adds PaperCut NG/MF `< 25.0.15` / `< 26.0.8` active RCE/auth-bypass chain (`CVE-2026-160619` CVSS 9.2, `CVE-2026-160620` CVSS 9.2), Apache `mod_perl` `1.99_09..2.0.14` (`CVE-2026-151086`, `CVE-2026-154396..154398`), Alinto SOGo `< 5.12.13` (`CVE-2026-160954` CVSS 9.8), Unmark `< 2026.2`, Leantime `< 3.10.0`, HaloPSA/ITSM/CRM Halo2Shell RCE (`CVE-2026-160777`/`160778`), PyGhost PyPI malware (`MAL-2026-22331`), plus WordPress `GiveWP < 4.21.1.1` (`CVE-2026-152575`).
- **Previous `v2.40.0` Real-World Audit Hardening Pack (`+21` rules -> `943` + `2` cross-module graph checks):** Added 21 PHP/Payment/Redis/SSRF/2FA/Shell/JS audit rules (`php-redis-unsigned-json-tamper`, `php-ssrf-ipv6-transition-bypass`, `php-smtp-ssrf-arbitrary-port`, `php-xxe-bom-encoding-bypass`, `pay-late-webhook-after-hold-expiry`, `pay-currency-convert-array-as-int`, `php-ratelimit-redis-failopen`, `php-totp-disable-optional-code`, etc.) plus `graph-ratelimit-bucket-drift` and `graph-signed-settings-key-drift` in `secscan_graph.py`.
- **Previous `v2.39.0` Dec 28, 2026 Threat DB Update (`+8` rules -> `922` Pro rules · `63` autofixes · `37` recipes · `+4` WP plugins · `0` FPs across 34 suites):** Adds Adminer `<= 6.3.3` pre-auth `pdo_pgsql` NUL-byte RCE (`GHSA-ppcf-545x-q33p` CVSS 9.8 & `GHSA-g58q-jvwr-x3pg` -> `6.3.4+`), Apache ActiveMQ Classic pre-auth WebSocket RCE (`CVE-2026-149118` -> `5.19.13`/`6.4.1`), Nodemailer `< 11.4.1` STARTTLS stripping (`CVE-2026-160626`), `m3u-editor < 0.14.13` SSRF/WebDAV/IDOR/XSS (`CVE-2026-160400..160403`), .NET `MySqlConnector 2.4.0..< 3.1.0` TLS auth relay (`CVE-2026-160212` CVSS 9.1), Dozzle `< 11.6.0` CSRF (`CVE-2026-160333`), Python `notte` `< 1.10.43` path traversal (`CVE-2026-160119`), Terminal Vim `< 9.2.1608` modeline keycode CMDi (`CVE-2026-160591` CVSS 8.5), plus WordPress `Essential Addons for Elementor` (`CVE-2026-151988`), `Masteriyo LMS` (`CVE-2026-152341`), `WP Fusion Lite` (`CVE-2026-159767`), and `Wikiloops Track Player` (`CVE-2026-1611`).
- **Previous `v2.38.0` 2026 Full-Year Threat DB Completion & Linux Anacron Backdoor Pack (`+20` rules -> `914`):** Crosses the **900+ Pro rules** milestone! Adds Linux `anacron` supply-chain root LPE backdoor (`CVE-2026-159651` `2.3-46..2.3-53` & `2.3-50ubuntu1`, `readtab.c`/binary/`/tmp/anacron-XXXXXXX` 4096-byte SHA-256 trigger), `systemd-homed` LPE (`CVE-2026-16742`), Linux Kernel "Januscape" KVM escape (`CVE-2026-53359`), `containerd` (`CVE-2026-5348` CVSS 9.4) & `runc` escapes, `Podman` (`CVE-2026-94603`), March 2026 12-Day supply-chain wave (`axios@1.14.1`/`plain-crypto-js` RAT, `litellm` `1.82.7/8`, `telnyx` `4.87.1/2`, Trivy/Checkmarx GHA hijack), CanisterSprawl (`pgserve`) & `@redhat-cloud-services/*` (RHSB-2026-006), GitLab CE/EE CISA KEV CVSS 10.0 (`CVE-2026-97229`/`85706`), Argo CD (`CVE-2026-159562`), Gitea (`CVE-2026-60004` CVSS 9.8), Coolify (`CVE-2026-59737` CVSS 9.9), Jenkins plugins, Caddy/Traefik/Envoy/Jetty/Tomcat 2026 CVEs, MongoDB Time-Series RCE (`CVE-2026-8053`), CloudNativePG (`CVE-2026-44477` CVSS 9.4), Ollama (`CVE-2026-103663`), vLLM (`CVE-2026-22778`), ComfyUI (`CVE-2026-68771`), Open WebUI (`CVE-2026-0766`), and `GitPython < 3.1.60`.
- **Previous `v2.37.0` Dec 27, 2026 Threat DB & PHP / Supply-Chain / Infra Pack (`894` Pro rules · `63` autofixes):** Added PHP `xmlseclibs` (`CVE-2026-160417`), `openspout`, `grav-plugin-api`, Dec 25–27 GitHub Malware Advisories (`bitget-wallet-mcp`, `httpfetch`, `fanza-baileys`, `relax.7`), `authentik` (`CVE-2026-160086`/`160087`), Proxmox `spiceterm` (`CVE-2026-157312`), Movable Type KEV, Portabase, Headplane, plus 4 WordPress plugins.
- **Engine 1 — Offline SAST, Enterprise Server Audit, Taint, SBOM & Crypto-BOM:** `980` rules · `63` secret signatures + auto-redaction · `secscan server-audit` (CIS/ISO/SOC2/PCI + Drift) · `6`-language taint + Cross-File Taint Level-2 · 7-language Cross-File Route-Graph & OWASP API Top 10 · Offline SBOM (`secscan sbom` CycloneDX 1.6 / SPDX 2.3 across 10 lockfiles + unified SCA) · `--format github` PR annotations & `secscan watch` · Deep SQL/Redis/Valkey/ES/ClickHouse/Memcached/RabbitMQ/Kafka + Linux/Nginx/Docker/K8s/Python/OAuth2/OpenAPI/Java/C# + Redsys/Bizum/CMI/Stripe PCI-DSS 4.0 packs · Vibe-Coding BaaS Shield · `--pqc` Post-Quantum Crypto-BOM · `63` mechanical autofixes · `37` fix recipes · 3-gate `patch-check` · Executive HTML & SARIF 2.1.0 · Offline `127.0.0.1` Local Web Console.
- **Engine 2 — `secscan graph` (Offline Codebase Knowledge & Attack-Surface Graph):** Zero-dependency pure Python 3 stdlib graph engine (zero `pip install`, zero vector DB). Maps imports, functions, HTTP routes, SQL tables, and Firebase/Dockerfile/Nginx configs; ranks **God Nodes** & transitive **Blast Radius**; overlays real SecScan vulnerabilities directly onto the graph; traces **Attack Paths**; and generates `secscan-graph.html` (interactive offline visualizer), `GRAPH_REPORT.md` (saves `70–85%` LLM tokens for Cursor & Claude Code), and `secscan-graph.json`, plus instant `--query <symbol>` lookups.
- **3 Pro AI Agent Skills (installed in 1 command via `python3 install.py --ide all`):**
  1. `scan-audit-fix` — Pro offline SAST + taint + autofix + `--pqc` + `secscan graph` workflow.
  2. `surface-pentest-harden` — Authorized read-only HTTP/TLS surface prober & header/cookie/CORS hardening skill.
  3. **`secure-fullstack-architect` (Bonus Skill)** — `14` senior 2026 production architecture & OWASP Top 10:2025 engineering playbooks (Next.js 15/16 & React 19, Node.js/TS, Python/FastAPI, PHP 8.4/8.5, PostgreSQL RLS/MySQL/Redis, REST RFC 9457, Docker/Nginx, Tailwind v4/WCAG 2.2, i18n/RTL + `i18n_audit.py`, Java 25, .NET 10, C++23, Flutter/Android 16) so Cursor & Claude Code write hardened senior-grade code on the first try.

| Capability | Community (Free · MIT) | [SecScan Pro v2.46.0 — $50 Founder's Edition](https://getsecscan.com/) |
|---|:---:|:---:|
| **Detection Rules (Engine 1)** | **226** core rules | **980** full rules (+ weekly drops) |
| **NEW Native Offline MCP Server (`secscan mcp serve`)** | — | **Zero-dependency Python 3 stdlib stdio JSON-RPC 2.0 MCP Server** (9 read-only tools + 2 resources + `--root` jail) for **Claude Code, Cursor, Windsurf, Codex, Antigravity, VS Code Copilot, Cline & Claude Desktop** (`install.py --mcp`) |
| **NEW Engine 2 — `secscan graph` (Codebase & Attack-Surface Graph)** | — | **Zero-dependency Python 3 stdlib graph** (zero `pip`, zero vector DB): imports, functions, HTTP routes, SQL tables, Firebase/Dockerfile/Nginx, **God Nodes**, **Blast Radius**, **Attack Paths**, `secscan-graph.html`, `GRAPH_REPORT.md` (**`70–85%` token savings**), `secscan-graph.json` & `--query <symbol>` |
| **Vibe-Coding BaaS, Weak Crypto & Post-Quantum (`--pqc`)** | — | **Firebase `firestore.rules`/`storage.rules` · Supabase RLS/`service_role` · Next.js App Router · Gemini Live** + **Weak Crypto** + **NIST IR 8547 / FIPS 203–205 `--pqc` Crypto-BOM** |
| **Solidity Web3 & Deep IaC/CI Packs** | Basic syntax checks | **Solidity `.sol`** smart contracts, GitLab CI, CloudFormation, Helm, Terraform, K8s, Ruby, Rust, Swift, C/C++ |
| **Secrets Engine** | **29** essential rules + auto-redaction | **63** provider signatures + auto-redaction (2026 Cloud/AI/SaaS/Registries) + `--history` git leak scan |
| **Taint Analysis Engine** | **3 languages** (PHP, JS/TS, Python) | **6 languages** (Python, JS/TS, PHP, Go, Java, C#) + **Cross-File Route-Graph Auditor** |
| **Mechanical Autofixes & Fix Recipes** | **16** autofixes · **17** recipes | **63** autofixes · **37** vetted recipes |
| **2026 KEV, 0-Day & Supply-Chain Packs** | — | Full host/runtime CVEs (PHP2Shell, Linux kernel, glibc, Nginx, Apache, Node, Go, OpenSSH, Java, Postgres, Redis, WordPress/Drupal/Django/Laravel/Next.js) + npm/PyPI/IDE/MCP/CI worm IOCs |
| **Report Formats** | `brief`, `text`, `json`, `md` | + **Executive Standalone HTML Report** (Score `0–100`, Grade `A+–F`, charts, print-to-PDF) & **GitHub Code Scanning SARIF 2.1.0** |
| **Fast PR & Pre-Commit Git Diff Mode** | — | `--changed`, `--staged`, `--base-ref` (merge-base aware, exact git-index blobs) + `--write-baseline` |
| **Multi-Scanner SARIF Triage & 3-Gate Patching** | — | `triage` (CodeQL/Semgrep/Trivy/Bandit dedupe & citation verification) + isolated 3-gate `patch-check` |
| **Authorized Live HTTP/TLS Surface Prober (`probe`)** | — | TLS protocol/cipher & expiry audit, HSTS/CSP/`__Host-` cookies, CORS reflection, `OPTIONS`/`TRACE`, soft-404 canary path audit |
| **Local Non-Destructive PoC Confirmation (`verify`)** | — | Confirms taint findings against localhost/authorized staging with proof |
| **AI Agent Skills Included** | **1 Skill** (`scan-audit-fix` Free) | **3 Pro Skills** (1-command `python3 install.py --ide all`): `scan-audit-fix` Pro (`+ --pqc` & `secscan graph`) + `surface-pentest-harden` + **NEW `secure-fullstack-architect`** (`14` OWASP Top 10:2025 playbooks + `i18n_audit.py`) |
| **Local Scanner & Offline Web Console (`127.0.0.1`)** | CLI only | Standalone CLI + **Zero-dependency `127.0.0.1` Local Web Console** with `--pqc` toggle and one-click HTML/SARIF/JSON/MD export |
| **CI/CD & Pre-Commit Templates** | — | Production-ready GitHub Actions SARIF workflow + Git pre-commit hook + multi-IDE installer |
| **Weekly Threat Intelligence Updates** | Community releases | **First 100 Founders: Lifetime weekly updates** (after seat `#100`: `$100` + optional `$29/yr` update fees) |
| **License & Pricing** | MIT · Free Forever | Commercial Perpetual · **$50 One-Time (First 100 Only)** · `$100 + $29/yr` after seat `#100` |

<div align="center">

### Ready for the complete security & architecture suite?

**[Claim a Founder's Edition Seat ($50 One-Time · First 100 Only -> Rises to $100 + Update Fees) -> https://getsecscan.com/](https://getsecscan.com/)**

*First 100 buyers only: `$50` one-time with perpetual commercial license & lifetime weekly rule/CVE packs. After seat `#100`, price rises to `$100` (12 months of updates included) + optional `$29/yr` annual update renewal fees.*<br>
*Arabic RTL portal: [getsecscan.com/ar/](https://getsecscan.com/ar/) · Creator or security educator? [Join the SecScan Creator Affiliate Program](https://getsecscan.com/affiliate.php).*

</div>

---

## Verification & Self-Test

Every commit in Community Edition is verified against an automated recall, precision, gating, and self-scan test suite:

```bash
python3 scripts/selftest_free.py
```

---

## License & Attribution

- **License**: Released under the [MIT License](LICENSE). Copyright (c) 2026 **DimaJahiz S.A.R.L.** ([dimajahiz.com](https://dimajahiz.com) · [getsecscan.com](https://getsecscan.com)).
- **Third-Party Notices**: Zero third-party runtime dependencies. Structured audit verification principles incorporate concepts adapted from Cloudflare's `security-audit-skill` (MIT) — see [THIRD_PARTY_NOTICES.md](THIRD_PARTY_NOTICES.md).
