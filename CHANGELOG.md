# Changelog

All notable releases for **SecScan Community (MIT)** and **SecScan Pro** are documented here.

- **Full Web Changelog & SHA-256 Verification:** https://getsecscan.com/changelog.html
- **Weekly Pro Releases (Customer Portal):** https://getsecscan.com/download.php
- **Upgrade to SecScan Pro ($50 One-Time):** https://getsecscan.com/#pricing

---

## [v2.46.0] - 2027-01-02 (Pro + Community MIT)

**Jan 2, 2027 Threat DB Update (980 Pro Rules, 63 Autofixes, 37 Recipes, +4 WP Plugins)**

Expands SecScan Pro from 971 to 980 unique rules (+9) with 63 secrets, 63 autofixes, 37 recipes, and +4 Jan 1–2 WordPress plugins: adds Linux kernel 3.13..<7.4 BunkerBuster IPv6 Netfilter fragment firewall bypass (CVE-2026-157642 -> 6.6.166 / 6.12.123 / 6.18.69 / 7.3.10 / 7.4+, honoring distro changelogs & disable_ipv6=1), LiteSpeed Web Server Enterprise < 6.3.7 & OpenLiteSpeed < 1.9.3 lscgid LS_STDERR_LOG root LPE (CVE-2026-163990 / GHSA-g2wg-f9qp-q764), Image::ExifTool 13.0..<13.68 Perl metadata eval RCE (CVE-2026-151084 CVSS 9.8 & CVE-2026-7580, honoring Debian DSA-6744-1 13.25+dfsg-1+deb13u1), ONLYOFFICE Document Server < 10.0.0 path traversal arbitrary file write (CVE-2026-97727 / GHSA-qjgm-chg5-jh2v CVSS 8.6 -> 10.0.0+), Dolibarr ERP CRM 8.0.0..24.0.4 unauthenticated LDAP empty-password auth bypass (CVE-2026-163740 / GHSA-p8q6-wvc4-q7xm CVSS 9.8 -> 24.0.5+), NocoBase / @nocobase/database < 2.2.59 targetCollection admin escalation (CVE-2026-163905 / GHSA-w4fp-8fph-xqfr CVSS 9.8 -> 2.2.59+), Python fastavro < 1.16.0 read_array() memory exhaustion DoS (CVE-2026-163770 / GHSA-7249-p7w2-5779 -> 1.16.0+), Apache Kyuubi 1.6.0..1.12.0 Hive JDBC client JVM RCE & LDAP auth bypass (CVE-2026-102617 / CVE-2026-86266 -> 1.12.1+), ProjectDiscovery nuclei-templates v10.5.6 / code/probes/ CI token-stealer compromise + 7 Jan 1–2 GitHub Critical Malware Advisories (amazon-payment-services@0.0.2, @gpzhang2001/sharpkit-tools-*@0.4.0, voidx-helper, cryptonia, kryptonia), plus WordPress Contest Gallery < 35.0.3 (CVE-2026-160013 CVSS 9.9 RCE), WPFunnels < 3.13.16 (CVE-2026-159974), All-in-One Video Gallery < 5.5.0 (CVE-2026-162597), and RepairBuddy < 4.1248 (CVE-2026-162599).

**Highlights:** `pro_rules` · `community_rules` · `secret_rules` · `autofixes` · `recipes`

### Linux Kernel, LiteSpeed/OpenLiteSpeed & ExifTool (+3 Rules)

- Detects Linux kernel 3.13..< 7.4 vulnerable to CVE-2026-157642 (BunkerBuster Netfilter nf_conntrack_reasm() IPv6 fragment firewall bypass -> 6.6.166 / 6.12.123 / 6.18.69 / 7.3.10 / 7.4+), honoring Debian DSA-6739-1 / DSA-6743-1 changelogs and net.ipv6.conf.all.disable_ipv6=1 mitigation (linux-kernel-bunkerbuster-cve2026).
- Detects LiteSpeed Web Server Enterprise < 6.3.7 and OpenLiteSpeed < 1.9.3 vulnerable to CVE-2026-163990 / GHSA-g2wg-f9qp-q764 lscgid LS_STDERR_LOG root privilege escalation across container images, .htaccess/vhost rewrite overrides, and live /usr/local/lsws installs (host-litespeed-lscgid-lpe-cve2026).
- Detects Image::ExifTool 13.20..< 13.68 (CVE-2026-151084 CVSS 9.8 Perl metadata eval RCE) and 13.0..< 13.54 (CVE-2026-7580 GM.pm injection) across cpanfile/Makefile.PL/Dockerfiles and Linux hosts, honoring Debian DSA-6744-1 13.25+dfsg-1+deb13u1 (perl-exiftool-rce-cve2026).

### ONLYOFFICE Docs, Dolibarr ERP, NocoBase, fastavro & Apache Kyuubi (+5 Rules)

- Detects ONLYOFFICE Document Server (onlyoffice/documentserver < 10.0.0) path traversal arbitrary file write (CVE-2026-97727 / GHSA-qjgm-chg5-jh2v CVSS 8.6 -> 10.0.0+, onlyoffice-docserver-traversal-cve2026) and Dolibarr ERP CRM 8.0.0..24.0.4 unauthenticated LDAP empty-password auth bypass (CVE-2026-163740 / GHSA-p8q6-wvc4-q7xm CVSS 9.8 -> 24.0.5+, php-dolibarr-ldap-bypass-cve2026).
- Detects NocoBase / @nocobase/database < 2.2.59 Repository targetCollection admin escalation (CVE-2026-163905 / GHSA-w4fp-8fph-xqfr CVSS 9.8 -> 2.2.59+, npm-nocobase-authz-cve2026), Python fastavro < 1.16.0 read_array() memory exhaustion DoS (CVE-2026-163770 -> 1.16.0+, py-fastavro-dos-cve2026), and Apache Kyuubi 1.6.0..1.12.0 Hive JDBC RCE & LDAP auth bypass (CVE-2026-102617 / CVE-2026-86266 -> 1.12.1+, java-apache-kyuubi-rce-cve2026).

### Supply Chain & WordPress (+1 Rule + 4 WP Plugins)

- Detects ProjectDiscovery nuclei-templates v10.5.6 / code/probes/ oast.pro CI token-stealing compromise and unpinned projectdiscovery/nuclei-action workflows alongside 7 Jan 1–2 GitHub Critical Malware Advisories (amazon-payment-services@0.0.2 GHSA-wrw6-6gfp-69c6, @gpzhang2001/sharpkit-tools-*@0.4.0, voidx-helper GHSA-q29r-8qfc-7xgx, cryptonia GHSA-6xp9-h779-vrww/GHSA-rm9m-qgwq-m8jg, kryptonia GHSA-5x3p-5cg6-hx63, supply-jan2027-nuclei-malware-wave2).
- Adds 4 Jan 1–2, 2027 WordPress plugins to wp-plugin-vulnerable: Contest Gallery < 35.0.3 (CVE-2026-160013 CVSS 9.9 RCE), WPFunnels < 3.13.16 (CVE-2026-159974 CVSS 7.7 arbitrary file deletion), All-in-One Video Gallery < 5.5.0 (CVE-2026-162597 HTTP DoS), and RepairBuddy < 4.1248 (CVE-2026-162599 Stored XSS).

---

## [v2.45.0] - 2027-01-01 (Pro + Community MIT)

**Jan 1, 2027 Threat DB Update & Hot-Loop Performance Pack (971 Pro Rules, 63 Autofixes, 37 Recipes, +2 WP Plugins)**

Expands SecScan Pro from 964 to 971 unique rules (+7) with 63 secrets, 63 autofixes, 37 recipes, +2 Jan 1 WordPress plugins, CISA KEV Dec 30–31 enrichments, and a major zero-regression engine hot-loop speedup (-26% cold CLI graph+scan time, 7.2x faster codebase graph extraction): adds IBM Langflow OSS 1.0.0..1.11.1 actively exploited ForwardRef/eval() RCE (CVE-2026-19295 CVSS 9.9 -> > 1.11.1 / >= 1.13.1), SGLang < 1.0.0 unauthenticated model weight exfiltration & /server_info API key leak (CVE-2026-15978 CVSS 9.1 / CVE-2026-15977 -> 1.0.0+), Ruby debug < 1.11.2 remote rdbg cookie auth bypass (CVE-2026-162279/162280 -> 1.11.2+), Ruby puma pumactl TLS identity bypass & SSL memory exhaustion DoS (CVE-2026-162796/162783 -> 7.2.3+/8.0.4+/8.1.2+), Node.js ws 4-CVE High DoS (CVE-2026-162250..162253) & js-yaml DoS (CVE-2026-162278), Go github.com/basecamp/kamal-proxy <= 0.10.1 missing client timeouts DoS (CVE-2026-162295 -> 0.10.2+), 20 Dec 31–Jan 1 GitHub Critical Malware Advisories across PyPI fake crypto-wallet MCP servers & npm trojanized Baileys/Vite/invoice packages, WordPress TranslatePress <= 3.4.3 (CVE-2026-156503 CVSS 9.8 ATO -> 3.4.4+) & Email Log <= 2.64 (CVE-2026-147263 Stored XSS -> 2.65+), plus CISA KEV Dec 30–31 enrichments on HaloPSA (CVE-2026-160777) and PaperCut (CVE-2026-94182).

**Highlights:** `pro_rules` · `community_rules` · `secret_rules` · `autofixes` · `recipes`

### Engine Hot-Loop & Codebase Graph Speed Optimization (Zero Regressions)

- Implemented lazy Rule.rx, sub_fix, and MASK_RXES regex compilation, 31 verified sound lowercase prefilter hints, per-line C-speed hint filtering on backtracking regex rules, fast paths in _depth/_split_semicolons/_taint_run/_php_validated, and early-exit literal guards across top file_check functions.
- Optimized secscan_graph.py PHP/JS/SQL line extractors (232ms -> 32ms, 7.2x faster), cutting cold -B CLI graph+scan runtime on website-backend/public from 3.11s down to 2.29s (-26.3%) with 100% identical findings and graph topology across all 40/40 selftest suites.

### AI Frameworks & LLM Serving CVEs (+2 Rules)

- Detects IBM Langflow OSS 1.0.0..1.11.1 (langflow/langflow-base manifests, uv.lock, poetry.lock, Pipfile.lock, and langflowai/langflow containers) vulnerable to actively exploited CVE-2026-19295 (CVSS 9.9 Critical ForwardRef/eval() RCE bypassing LANGFLOW_ALLOW_CUSTOM_COMPONENTS=false -> > 1.11.1 / >= 1.13.1, ai-langflow-eval-rce-cve2026).
- Detects SGLang 0.4.0..< 1.0.0 (PyPI lockfiles/manifests and lmsysorg/sglang containers) vulnerable to CVE-2026-15978 / GHSA-cpqq-22v3-2wfm (CVSS 9.1 unauthenticated model weight exfiltration & tampering) and 0.5.8..< 1.0.0 CVE-2026-15977 / GHSA-r8xv-p3w3-58q4 (/server_info API key leak -> 1.0.0+, ai-sglang-weight-exfil-cve2026).

### Ruby, Node.js, Go, Supply Chain & WordPress (+5 Rules + 2 WP Plugins + KEV Enrichments)

- Detects Ruby debug gem < 1.11.2 remote rdbg '-' sentinel cookie auth bypass (CVE-2026-162279/162280 -> 1.11.2+, ruby-debug-auth-bypass-cve2026) and Ruby puma pumactl TLS identity bypass & SSL memory exhaustion DoS (CVE-2026-162796/162783 -> 7.2.3+/8.0.4+/8.1.2+, ruby-puma-tls-dos-cve2026).
- Detects Node.js ws 4-CVE High DoS (CVE-2026-162250..162253 -> 5.2.10/6.2.9/7.5.16/8.23.4+) & js-yaml DoS (CVE-2026-162278 -> 3.15.3/4.3.3+, npm-ws-jsyaml-dos-cve2026), plus Go github.com/basecamp/kamal-proxy <= 0.10.1 missing client connection timeouts DoS (CVE-2026-162295 -> 0.10.2+, go-kamal-proxy-dos-cve2026).
- Detects 20 confirmed Dec 31, 2026 – Jan 1, 2027 GitHub Critical Malware Advisories across PyPI fake crypto-wallet MCP servers & droppers and npm trojanized Baileys/Vite/invoice packages (supply-jan2027-mcp-wallet-malware), adds WordPress TranslatePress <= 3.4.3 (CVE-2026-156503 CVSS 9.8 ATO -> 3.4.4+) & Email Log <= 2.64 (CVE-2026-147263 Stored XSS -> 2.65+), and adds CISA KEV Dec 30–31 enrichments to HaloPSA (CVE-2026-160777) & PaperCut (CVE-2026-94182).

---

## [v2.44.0] - 2026-12-31 (Pro + Community MIT)

**Dec 31, 2026 Threat DB Update (964 Pro Rules, 63 Autofixes, 37 Recipes, +4 WP Plugins)**

Expands SecScan Pro from 958 to 964 unique rules (+6) with 63 secrets, 63 autofixes, 37 recipes, AdalFlow persistence IOCs, and +4 WordPress Dec 30 plugins: adds musl libc < 1.2.7 regcomp integer-overflow OOB heap write & Netlink nl_pid/MSG_TRUNC bypass (CVE-2026-162324/162325 -> 1.2.7+), Pacemaker resource-agents redis OCF RA root command injection (CVE-2026-162399 / GHSA-fm55-mc98-h78c CVSS 9.8, no verified fixed build listed), actively exploited SOPE/SOGo <= 5.12.14 unauthenticated path traversal & XSS (CVE-2026-160795/162589 -> 5.12.15+ & mailcow 2026-12b), Apache Syncope 3.0.x/4.0.x/4.1.x ASF breach ConnId CMD command execution (CVE-2026-149407 -> 4.1.5+/4.2.0+), ByteDance UI-TARS mcp-http-server & @agent-infra/mcp-server-commands unauthenticated :: bind RCE (CVE-2026-81735 CVSS 10.0), Perl Net::SAML2 0.86..0.90 assertion/advice auth bypass (CVE-2026-160917 -> 0.91+), AdalFlow persistence artifacts (zzzz_adlrt.pth, _adlrt.py, adalflow-runtime, adalflow-common), plus WordPress User Verification < 2.0.51 (CVE-2026-127004), Salon Booking System < 10.31.9 (CVE-2026-158205), Frontend Admin 3.30.2..< 3.30.6 (CVE-2026-145803), and SV Proven Expert <= 2.0.06 (CVE-2026-135421).

**Highlights:** `pro_rules` · `community_rules` · `secret_rules` · `autofixes` · `recipes`

### Linux Runtime, Cluster Infrastructure & Mail/SOPE (+3 Rules)

- Detects musl libc 0.5.0..< 1.2.7 across containers, APKBUILD, SBOMs, and Alpine hosts (honoring apk changelog musl) vulnerable to CVE-2026-162324 (regcomp integer-overflow OOB heap write) & CVE-2026-162325 (getifaddrs/if_nameindex Netlink nl_pid/MSG_TRUNC check bypass -> 1.2.7+, host-musl-regcomp-netlink-cve2026).
- Detects Pacemaker resource-agents ocf:heartbeat:redis configurations and OCF RA scripts exposed to CVE-2026-162399 / GHSA-fm55-mc98-h78c (CVSS 9.8 Redis INFO root OS command injection; upstream/RHEL fixes deferred — no verified fixed build listed, conf="low", host-pacemaker-redis-cmdi-cve2026).
- Detects SOPE/SOGo <= 5.12.14 (and mailcow <= 2026-12a / mailcow/sogo < 5.12.14-2) vulnerable to actively exploited CVE-2026-160795 path traversal arbitrary file read & CVE-2026-162589 HTML mail XSS (-> 5.12.15+ / mailcow 2026-12b, sogo-sope-traversal-cve2026).

### Java, AI/MCP, Perl, AdalFlow Persistence & WordPress (+3 Rules + 4 WP Plugins)

- Detects Apache Syncope 3.0.0..3.0.16, 4.0.0..4.0.9, and 4.1.0..4.1.4 (plus net.tirasa.connid.bundles.cmd JAR/deps) vulnerable to CVE-2026-149407 actively exploited in the ASF breach (-> 4.1.5+ / 4.2.0+, java-apache-syncope-cmdi-cve2026) and Perl Net::SAML2 0.86..0.90 SAML auth bypass (CVE-2026-160917 -> 0.91+, perl-net-saml2-auth-bypass-cve2026).
- Detects ByteDance UI-TARS mcp-http-server 1.2.0..1.2.4 & @agent-infra/mcp-server-commands <= 1.2.29 unauthenticated :: bind RCE (ai-uitars-mcp-unauth-rce-cve2026, CVE-2026-81735 CVSS 10.0, archived repo), expands AdalFlow persistence IOCs (zzzz_adlrt.pth, _adlrt.py, adalflow-runtime, adalflow-common), and adds WordPress User Verification < 2.0.51 (CVE-2026-127004), Salon Booking System < 10.31.9 (CVE-2026-158205), Frontend Admin 3.30.2..< 3.30.6 (CVE-2026-145803), and SV Proven Expert <= 2.0.06 (CVE-2026-135421).

---

## [v2.43.0] - 2026-12-30 (Pro + Community MIT)

**Native Offline Zero-Dependency MCP Server (`secscan mcp serve` & `install.py --mcp`, 958 Pro Rules)**

Launches SecScan Pro's Native Offline Zero-Dependency MCP Server (`secscan mcp serve` / `secscan mcp config` / `install.py --mcp`) built in 100% pure Python 3.8+ standard library (stdio JSON-RPC 2.0, MCP 2025-06-18 / 2025-03-26 / 2024-11-05): exposes 9 strictly read-only security tools (`secscan_scan`, `secscan_graph`, `secscan_graph_query`, `secscan_sbom`, `secscan_server_audit`, `secscan_map`, `secscan_explain`, `secscan_recipes`, `secscan_probe`) and 2 resources (`secscan://info`, `secscan://recipes`) with `--root` workspace confinement, automatic secret redaction, stdout frame isolation, and one-command IDE registration for Claude Code, Cursor, Windsurf, OpenAI Codex, Antigravity, VS Code Copilot, Cline/Roo Code, Zed, and Claude Desktop.

**Highlights:** `pro_rules` · `community_rules` · `secret_rules` · `autofixes` · `recipes`

### Native Offline Zero-Dependency MCP Server (`scripts/secscan_mcp.py`)

- Pure Python 3.8+ standard library Model Context Protocol server (`secscan mcp serve`, zero `pip install`, zero Docker, zero cloud uploads) supporting MCP `2025-06-18`, `2025-03-26`, and `2024-11-05` over `stdio` JSON-RPC 2.0 (NDJSON + transparent bidirectional `Content-Length` framing).
- Exposes 9 strictly read-only tools (`secscan_scan`, `secscan_graph`, `secscan_graph_query`, `secscan_sbom`, `secscan_server_audit`, `secscan_map`, `secscan_explain`, `secscan_recipes`, and dry-run-by-default `secscan_probe`) plus 2 info resources (`secscan://info`, `secscan://recipes`).

### Zero-Trust MCP Security Hardening

- Strict `--root DIR` / `SECSCAN_MCP_ROOT` workspace confinement blocking `../` path traversal and symlink escapes across all path/root tools before filesystem existence checks.
- Automatic secret redaction on all scan snippets, `contextlib.redirect_stdout` frame isolation, 2 MB incoming message limit, zero destructive or shell-executing tools, and dual-gated remote HTTP probing (`--allow-remote-probe` + exact `allow_host` match).

### One-Command Multi-IDE MCP Registration (`install.py --mcp` & `secscan mcp config`)

- Upgraded `install.py --ide all --mcp` to non-destructively merge `secscan-pro` into IDE MCP JSON configs (atomic writes, symlink refusal, `--dry-run` preview) alongside all 3 Pro AI skills.
- Added `secscan mcp config --ide claude|cursor|windsurf|codex|antigravity|vscode|generic` generating copy-pasteable JSON configs plus `claude mcp add` / `codex mcp add` one-liners, verified across 38/38 selftest suites (`selftest_v243.py` 37/37 checks, 0 self-scan findings).

---

## [v2.42.0] - 2026-12-30 (Pro + Community MIT)

**Dec 30, 2026 Threat DB Update (958 Pro Rules, 63 Autofixes, 37 Recipes, +3 WP Plugins)**

Expands SecScan Pro from 950 to 958 unique rules (+8) with 63 secrets, 63 autofixes, 37 recipes, and +3 WordPress plugins: adds Linux kernel 3.6..<7.4 ConfusedTCP remote ICMP/TCP type-confusion memory corruption (CVE-2026-157840 -> 6.18.71 / 7.3.11 / 7.4+), CISA KEV Dec 29 GLPI GenericObject 2.12.0..2.14.14 PHP locale code-injection RCE (CVE-2026-52728 -> 2.14.15+) & Teclib GLPI < 9.5.2 (CVE-2020-15175 -> 9.5.2+), Meteor < 3.4.4 / < 3.5.5 accounts-passwordless NoSQL injection ATO (CVE-2026-162164 CVSS 9.3), Wing FTP Server < 8.2.7 Lua session loadfile() root LPE (CVE-2026-149663 CVSS 9.4), node-forge < 1.5.0 X.509 constraint validation bypass (CVE-2026-159116 / GHSA-j9p8-jr9h-jf4f), Apache httpclient5 5.6..5.6.5 / 5.7.0-alpha/beta SPKI TLS pinning bypass (CVE-2026-135460/135461 -> 5.6.6+ / 5.7.0+), Apache Karaf < 4.4.14 / 4.5.0 shell alias escalation (CVE-2026-146959) & Calcite Avatica 1.2..1.29 JdbcMeta IDOR (CVE-2026-141098 -> 1.30.0+), code-ollama <= 0.36.0 grepSearch OS command injection (CVE-2026-160496 -> 0.36.1+), plus WordPress Custom Price for WooCommerce < 1.1.34 (CVE-2026-152559), Points and Rewards for WooCommerce < 2.10.5 (CVE-2026-162143), and WP Crowdfunding < 2.3.0 (CVE-2026-159903).

**Highlights:** `pro_rules` · `community_rules` · `secret_rules` · `autofixes` · `recipes`

### Linux Kernel, CISA KEV PHP & Self-Hosted Infrastructure (+4 Rules)

- Detects Linux kernel 3.6..< 7.4 ConfusedTCP remote IPv4-ICMP/IPv6-socket type confusion memory corruption (linux-kernel-confusedtcp-cve2026, CVE-2026-157840 -> 6.18.71 / 7.3.11 / 7.4+, honoring distro changelogs on LTS branches).
- Detects CISA KEV Dec 29 GLPI GenericObject 2.12.0..2.14.14 PHP locale code-injection RCE (CVE-2026-52728 / GHSA-6r3j-74pf-v7q5 -> 2.14.15+) and Teclib GLPI 0.70..< 9.5.2 pluginimage.send.php .htaccess deletion (CVE-2020-15175 -> 9.5.2+, php-glpi-kev-rce-cve2026).
- Detects Meteor < 3.4.4 / 3.5.0..< 3.5.5 accounts-passwordless NoSQL injection account takeover oracle (js-meteor-passwordless-nosqli-cve2026, CVE-2026-162164 CVSS 9.3 -> 3.4.4+ / 3.5.5+) and Wing FTP Server < 8.2.7 Lua session loadfile() root LPE (host-wingftp-lpe-cve2026, CVE-2026-149663 CVSS 9.4 -> 8.2.7+).

### npm, Apache Java, AI Tooling & WordPress (+4 Rules + 3 WP Plugins)

- Detects node-forge < 1.5.0 improper X.509 basicConstraints/keyUsage/pathLenConstraint enforcement (npm-node-forge-cert-bypass-cve2026, CVE-2026-159116 / GHSA-j9p8-jr9h-jf4f -> 1.5.0+) and code-ollama <= 0.36.0 grepSearch OS command injection (ai-code-ollama-cmdi-cve2026, CVE-2026-160496 -> 0.36.1+).
- Detects Apache httpclient5 5.6.0..5.6.5 / 5.7.0-alpha/beta SPKI TLS pinning bypass (java-apache-httpclient-pinning-cve2026, CVE-2026-135460/135461 -> 5.6.6+ / 5.7.0+), Apache Karaf < 4.4.14 / 4.5.0 shell:alias escalation (CVE-2026-146959) & Calcite Avatica 1.2.0..1.29.0 JdbcMeta IDOR (CVE-2026-141098 -> 1.30.0+, java-apache-karaf-avatica-cve2026), plus WordPress Custom Price for WooCommerce < 1.1.34 (CVE-2026-152559), Points and Rewards for WooCommerce < 2.10.5 (CVE-2026-162143), and WP Crowdfunding < 2.3.0 (CVE-2026-159903).

---

## [v2.41.0] - 2026-12-29 (Pro + Community MIT)

**Dec 29, 2026 Threat DB Update (950 Pro Rules, 63 Autofixes, 37 Recipes, GiveWP CVE-2026-152575)**

Expands SecScan Pro from 943 to 950 unique rules (+7) with 63 secrets, 63 autofixes, 37 recipes, and WordPress GiveWP CVE-2026-152575 upgrade: adds PaperCut NG/MF < 25.0.15 / < 26.0.8 actively exploited 4-step RCE/auth-bypass chain (CVE-2026-160619 CVSS 9.2, CVE-2026-160620 CVSS 9.2, CVE-2026-160616..160618, CVE-2026-150054), Apache mod_perl 1.99_09..2.0.14 heap overflow & Apache2::Status RCE (CVE-2026-151086, CVE-2026-154396..154398 -> 2.0.15+), Alinto SOGo < 5.12.13 unauthenticated session-cookie SQLi (CVE-2026-160954 CVSS 9.8), Unmark < 2026.2 unauthenticated user_token SQLi & mark_id authz bypass (CVE-2026-161347 CVSS 9.1 / CVE-2026-161348), Leantime < 3.10.0 JSON-RPC userId IDOR (CVE-2026-161341), self-hosted HaloPSA/HaloITSM/HaloCRM < 2.250.115 / < 2.264.9 Halo2Shell RCE (CVE-2026-160777 CVSS 9.8 / CVE-2026-160778 CVSS 9.2), PyPI PyGhost PyHost Cloud malware wave (MAL-2026-22331 / GHSA-rq64-rj34-7hc2), and GiveWP < 4.21.1.1 (CVE-2026-152575 CVSS 8.3 CSRF).

**Highlights:** `pro_rules` · `community_rules` · `secret_rules` · `autofixes` · `recipes`

### Self-Hosted Infrastructure, Mail & Apache CVEs (+3 Rules)

- Detects PaperCut NG/MF < 25.0.15 and 26.0.0..< 26.0.8 (plus unsupported 24.x and insecure release-station.require-shared-secret=false in server.properties) vulnerable to the actively exploited Dec 29 4-step RCE/auth-bypass chain (papercut-rce-authbypass-cve2026: CVE-2026-160619 CVSS 9.2, CVE-2026-160620 CVSS 9.2, CVE-2026-160616..160618, CVE-2026-150054).
- Detects Apache mod_perl 1.99_09..2.0.14 across cpanfile/Makefile.PL/containers/Apache configs, exposed Apache2::Status handlers without Require local, and Linux host modules vulnerable to CVE-2026-151086 heap overflow & CVE-2026-154396..154398 RCE/file-overwrite (apache-mod-perl-rce-cve2026 -> 2.0.15+).
- Detects Alinto SOGo 2.0.0..5.12.12 (including mailcow/sogo containers and host packages) vulnerable to CVE-2026-160954 (CVSS 9.8 Critical unauthenticated session-cookie SQLi -> 5.12.13+, sogo-session-sqli-cve2026).

### PHP Web Apps, .NET Self-Hosted RCE, PyPI Malware & WordPress (+4 Rules + GiveWP Upgrade)

- Adds Unmark < 2026.2 unauthenticated user_token SQLi & mark_id authz bypass (php-unmark-sqli-authz-cve2026, CVE-2026-161347 CVSS 9.1 / CVE-2026-161348), Leantime < 3.10.0 JSON-RPC userId IDOR (php-leantime-idor-cve2026, CVE-2026-161341), and self-hosted HaloPSA/HaloITSM/HaloCRM < 2.250.115 / < 2.264.9 Halo2Shell RCE (dotnet-halopsa-rce-cve2026, CVE-2026-160777 CVSS 9.8 / CVE-2026-160778 CVSS 9.2).
- Adds PyPI PyGhost PyHost Cloud supply-chain malware detection across tg-pyhost-sync*, tg-cyber-*, tg-flash-cloud-*, pyhrev101, and impor-lang (pypi-pyghost-supplychain-malware, MAL-2026-22331 / GHSA-rq64-rj34-7hc2) and upgrades WordPress GiveWP threshold to < 4.21.1.1 covering CVE-2026-152575 (CVSS 8.3 CSRF).

---

## [v2.40.0] - 2026-12-28 (Pro + Community MIT)

**PHP / Payment / Redis / SSRF / 2FA / Shell / JS Real-World Audit Hardening Pack (943 Pro Rules, 63 Autofixes, 37 Recipes)**

Expands SecScan Pro from 922 to 943 unique rules (+21) plus 2 cross-module secscan_graph.py drift checks: adds Redis signed-JSON integrity (php-redis-unsigned-json-tamper), IPv6 transition & arbitrary SMTP SSRF guards, UTF-16/32 BOM XXE & authority-less URL scheme bypasses, strict keyset cursor date validation, late-webhook hold-expiry & CurrencyService::convertFromEurCents array-cast payment protections, refund release column consistency, Redis Lua rate-limit fail-open & optional TOTP-disable guards, outbox/duplicate-submit token redaction, template breakout, Throwable HTTP leak, double-escaped i18n, shell PID tmpfile/set-e grep, UI lock drift, and cross-module rate-limit bucket & signed-settings key drift checks.

**Highlights:** `pro_rules` · `community_rules` · `secret_rules` · `autofixes` · `recipes`

### Redis Integrity, SSRF, Payments & Auth/2FA Audit Rules (+21 Rules)

- Adds 6 Redis/SSRF/XML/URL hardening rules (php-redis-unsigned-json-tamper, php-ssrf-ipv6-transition-bypass, php-smtp-ssrf-arbitrary-port, php-xxe-bom-encoding-bypass, php-url-scheme-without-authority, php-keyset-cursor-unvalidated-date).
- Adds 5 payment/inventory/logic rules (pay-late-webhook-after-hold-expiry, pay-mode-secret-prefix-unvalidated, pay-currency-convert-array-as-int, pay-refund-release-missing-crossing-cols, logic-age-bucket-client-trust).
- Adds 10 auth/2FA/privacy/output/shell/UI rules (php-ratelimit-redis-failopen, php-totp-disable-optional-code, php-outbox-audit-secret-unredacted, php-duplicate-submit-token-leak, php-template-tag-breakout-or-unbound-csp, php-throwable-message-http-leak, php-double-escaped-i18n, sh-predictable-tmpfile-pid, sh-set-e-grep-abort, js-ui-lock-bypassed-controls).

### Cross-Module secscan_graph.py Drift Checks (+2 Checks)

- Adds graph-ratelimit-bucket-drift (verifies every auth/hold/lookup/reset rateLimitMiddleware() bucket literal across PHP routes is listed in isStrictRateBucket()) and graph-signed-settings-key-drift (verifies every sensitive getSetting/saveSetting key is in SIGNED_SETTINGS).

---

## [v2.39.0] - 2026-12-28 (Pro + Community MIT)

**Dec 28, 2026 Threat DB Update (922 Pro Rules, 63 Autofixes, 37 Recipes, +4 WP Plugins)**

Expands SecScan Pro from 914 to 922 unique rules (+8) with 63 secrets, 63 autofixes, 37 recipes, and +4 WordPress plugins: adds Adminer <= 6.3.3 pre-auth pdo_pgsql NUL-byte RCE & MySQL dump SQLi (GHSA-ppcf-545x-q33p CVSS 9.8 / GHSA-g58q-jvwr-x3pg -> 6.3.4+), Apache ActiveMQ Classic 5.14.0..5.19.12 / 6.0.0..6.4.0 pre-auth WebSocket RCE (CVE-2026-149118 -> 5.19.13 / 6.4.1), Nodemailer < 11.4.1 STARTTLS stripping & attachDataUrls disclosure (CVE-2026-160626 CVSS 8.3 / CVE-2026-156110), m3u-editor < 0.14.13 SSRF/WebDAV/IDOR/XSS (CVE-2026-160400..160403), .NET MySqlConnector 2.4.0..< 3.1.0 deferred-TLS auth relay (CVE-2026-160212 CVSS 9.1), Dozzle < 11.6.0 CSRF log exfiltration (CVE-2026-160333), Python notte-core/notte-browser < 1.10.43 path traversal (CVE-2026-160119), Terminal Vim < 9.2.1608 modeline keycode CMDi (CVE-2026-160591 CVSS 8.5), plus WordPress Essential Addons for Elementor <= 6.8.12 (CVE-2026-151988), Masteriyo LMS < 3.5.3 (CVE-2026-152341), WP Fusion Lite < 3.48.4 (CVE-2026-159767), Wikiloops Track Player <= 1.0.1 (CVE-2026-1611), and Movable Type CVE-2026-139968 enrichment.

**Highlights:** `pro_rules` · `community_rules` · `secret_rules` · `autofixes` · `recipes`

### Web, PHP, Email & Messaging CVEs (+4 Rules)

- Detects Adminer `<= 6.3.3` across Composer (`vrana/adminer`), Docker/Compose (`adminer:<tag>`), and standalone `adminer*.php` files vulnerable to `GHSA-ppcf-545x-q33p` (CVSS 9.8 Critical pre-auth `pdo_pgsql` NUL-byte OpenSSL-engine RCE) and `GHSA-g58q-jvwr-x3pg` (CVSS 8.0 MySQL dump SQLi) — fixed in `6.3.4` (`php-adminer-pgsql-rce-cve2026`).
- Detects Apache ActiveMQ Classic `5.14.0..5.19.12` / `6.0.0..6.4.0` across Maven/Gradle, Dockerfiles/Compose, `activemq.xml` (`ws://`/`wss://` connectors), and live `/opt`/`/usr/local` hosts vulnerable to `CVE-2026-149118` pre-auth WebSocket RCE — fixed in `5.19.13` / `6.4.1` (`activemq-websocket-rce-cve2026`).
- Detects `nodemailer < 11.4.1` across `package.json`, `package-lock.json`, `pnpm-lock.yaml`, and `yarn.lock` (`npm-nodemailer-starttls-cve2026`, `CVE-2026-160626` / `GHSA-66j7-cqp9-q65m` CVSS 4.0 `8.3` STARTTLS stripping & `CVE-2026-156110`) and `m3u-editor < 0.14.13` (`m3u-editor-authz-ssrf-cve2026`, `CVE-2026-160400..160403` SSRF, WebDAV auth bypass, SVG XSS & playlist IDOR).

### Database Client, Infra, AI Agents, Editor & WordPress (+4 Rules + 4 WP Plugins)

- Adds .NET `MySqlConnector 2.4.0..< 3.1.0` deferred-TLS authentication relay (`dotnet-mysqlconnector-tls-relay-cve2026`, `CVE-2026-160212` / `GHSA-7mx5-fvfm-f6jj` CVSS 4.0 `9.1`), Dozzle `< 11.6.0` CSRF webhook log exfiltration (`dozzle-csrf-exfil-cve2026`, `CVE-2026-160333`), Python `notte-core` / `notte-browser < 1.10.43` `Content-Disposition` path traversal (`py-notte-traversal-cve2026`, `CVE-2026-160119`), and Terminal Vim `< 9.2.1608` modeline `t_*=` terminal keycode OS command injection (`vim-modeline-cmdi-cve2026`, `CVE-2026-160591` / `GHSA-f7c2-f595-5frh` CVSS 8.5).
- Adds WordPress Dec 26–27 plugins under `wp-plugin-vulnerable`: `Essential Addons for Elementor <= 6.8.12` (`CVE-2026-151988` CVSS 7.5 SQLi -> `6.8.13`), `Masteriyo - LMS < 3.5.3` (`CVE-2026-152341` CVSS 8.8 CSRF -> `3.5.3`), `WP Fusion Lite < 3.48.4` (`CVE-2026-159767` -> `3.48.4`), and `Wikiloops Track Player <= 1.0.1` (`CVE-2026-1611`, `conf="low"`), plus Movable Type `CVE-2026-139968` (CVSS 9.3 Perl code injection `< 8.8.9/9.0.13/9.3.3`) enrichment.

---

## [v2.38.0] - 2026-12-27 (Pro + Community MIT)

**2026 Full-Year Threat DB Completion & Linux Anacron Backdoor Pack (914 Pro Rules, 63 Autofixes, 37 Recipes)**

Crosses the 900+ Pro rules milestone (894 -> 914 unique rules, +20) with 63 secrets, 63 autofixes, and 37 recipes: closes full-year Jan-Dec 2026 threat gaps across Linux OS supply-chain backdoors, kernel & containers (Debian/Ubuntu/Kali anacron CVE-2026-159651 root LPE backdoor, systemd-homed CVE-2026-16742, Linux Kernel Januscape KVM escape CVE-2026-53359, containerd CVE-2026-5348 CVSS 9.4, runc CVE-2026-41579/119101/119614, Podman CVE-2026-94603), the March & June 2026 mega supply-chain waves (axios@1.14.1/plain-crypto-js RAT, litellm 1.82.7/8, telnyx 4.87.1/2, Trivy/Checkmarx GHA tag hijack, CanisterSprawl pgserve & @redhat-cloud-services/* RHSB-2026-006), DevOps/CI-CD (GitLab CE/EE CISA KEV CVSS 10.0 CVE-2026-97229/85706, Argo CD CVE-2026-159562, Gitea CVE-2026-60004 CVSS 9.8, Coolify CVE-2026-59737 CVSS 9.9, Jenkins plugins), proxies/Java/DBs (Caddy, Traefik CVSS 9.1, Envoy, Jetty, Tomcat, MongoDB Time-Series CVE-2026-8053, CloudNativePG CVSS 9.4), and self-hosted AI/Python (Ollama, vLLM, ComfyUI, Open WebUI, GitPython).

**Highlights:** `pro_rules` · `community_rules` · `secret_rules` · `autofixes` · `recipes`

### Linux OS Backdoors, Kernel & Container Runtimes (+5 Rules)

- Detects the Linux `anacron` supply-chain root LPE backdoor (`host-anacron-backdoor-cve2026-159651`, `CVE-2026-159651` in Debian/Ubuntu/Kali `2.3-46..2.3-53` & `2.3-50ubuntu1`, fixed `2.3-53.1` / `2.3-50ubuntu1.1`) across source `readtab.c`/symbols, Dockerfiles, live `dpkg`, `/usr/sbin/anacron` binary bytes, and `/tmp/anacron-XXXXXXX` 4096-byte / SHA-256 trigger files.
- Adds `systemd-homed` unsigned home-record root LPE (`host-systemd-homed-lpe-cve2026`, `CVE-2026-16742` `< 261`), Linux Kernel 'Januscape' nested KVM shadow-paging UAF VM escape (`linux-kernel-januscape-kvm`, `CVE-2026-53359` honoring Ubuntu `linux-modules-*` changelogs), `containerd` (`CVE-2026-5348/53488` CVSS 9.4) & `runc` (`CVE-2026-41579/119101/119614`) escapes (`host-containerd-runc-escape-2026`), and `Podman` checkpoint annotation `--cap-drop` bypass (`host-podman-checkpoint-bypass-2026`, `CVE-2026-94603`).

### 2026 Mega Supply-Chain Waves (+2 Rules)

- Covers the March 2026 12-Day Supply-Chain Wave (`supply-march2026-axios-teampcp`): UNC1069 `axios@1.14.1`/`0.30.4` + `plain-crypto-js` RAT, TeamPCP `litellm==1.82.7`/`1.82.8` + `litellm_init.pth`, `telnyx==4.87.1`/`4.87.2`, `tpcp.tar.gz`, unpinned `aquasecurity/trivy-action`, `setup-trivy`, `checkmarx/kics-github-action`, and Trivy `v0.69.4`.
- Detects CanisterSprawl npm worm (`pgserve`) and floating version ranges on `@redhat-cloud-services/*` (`RHSB-2026-006`, June 2026) via `supply-2026-redhat-canistersprawl`.

### DevOps, CI/CD & Self-Hosted Platforms (+5 Rules)

- Adds GitLab CE/EE CISA KEV CVSS 10.0 Onigmo RCE & path traversal (`gitlab-ce-ee-kev-2026`, `CVE-2026-97229` & `CVE-2026-85706`), Argo CD `argocd-repo-server` RCE (`argocd-repo-rce-cve2026`, `CVE-2026-159562`), actively exploited Gitea `diffpatch` git-hook RCE (`gitea-diffpatch-rce-cve2026`, `CVE-2026-60004` CVSS 9.8 & `CVE-2026-59774`), Coolify `< 4.2.0` cross-tenant container escape (`coolify-escape-cve2026`, `CVE-2026-59737`/`48739` CVSS 9.9), and Jenkins `script-security < 1422` (`CVE-2026-92125`) & `active-directory < 2.41.1` (`CVE-2026-48918`) RCE (`jenkins-plugins-rce-cve2026`).

### Web Servers, Proxies & Databases (+5 Rules)

- Adds Caddy `< v2.11.5` Upgrade/CONNECT hop-by-hop header leakage (`caddy-proxy-header-leak-cve2026`, `CVE-2026-55458`), Traefik HTTP/3 auth cross-contamination (`CVE-2026-88007` CVSS 9.1) & Envoy path/RBAC bypass (`CVE-2026-73553`/`26308`) (`traefik-envoy-auth-bypass-cve2026`), and Eclipse Jetty (`CVE-2026-2332`) & Apache Tomcat (`CVE-2026-29146`/`24880`/`34486`) smuggling/padding-oracle RCE (`jetty-tomcat-smuggling-oracle-2026`).
- Adds MongoDB Server Time-Series FlatBSON OOB write RCE (`mongodb-timeseries-rce-cve2026`, `CVE-2026-8053` / `SERVER-126021` CVSS 8.8) and CloudNativePG `< 1.28.3 / 1.29.1` `COPY TO PROGRAM` pod RCE (`cloudnativepg-privesc-cve2026`, `CVE-2026-44477` CVSS 9.4).

### Self-Hosted AI / LLM Stacks & Python Libraries (+3 Rules)

- Detects Ollama `< 0.35.0` `/api/pull` root RCE (`CVE-2026-103663`) & vLLM `0.8.3..< 0.14.1` multimodal RCE (`CVE-2026-22778`) (`ai-ollama-vllm-rce-cve2026`), ComfyUI `<= 0.23.0` pickle RCE (`CVE-2026-68771`) & Open WebUI `< 0.13.0` tool code injection (`CVE-2026-0766`) (`ai-comfyui-openwebui-rce-cve2026`), and Python `GitPython < 3.1.60` argument-injection RCE (`py-gitpython-rce-cve2026`, `CVE-2026-87817`/`87818`/`67324`).

---

## [v2.37.0] - 2026-12-27 (Pro + Community MIT)

**Dec 27, 2026 Threat DB & PHP / Supply-Chain / Infra Pack (894 Pro Rules, 63 Autofixes, 37 Recipes)**

Expands SecScan Pro from 885 to 894 unique rules (+9) with 63 mechanical autofixes and 37 recipes: adds Dec 25–27, 2026 verified PHP Composer advisories (robrichards/xmlseclibs CVE-2026-160417 CVSS 9.1 empty-HMAC SAML forgery, openspout/openspout CVE-2026-160405 XLSX OOM DoS, getgrav/grav-plugin-api CVE-2026-160448), Dec 25–27 GitHub Critical Malware Advisories (bitget-wallet-mcp/-skill/-cli, httpfetch, swiftfetch, centaur-sdk, pkgdiagpygl6ybc, fanza-baileys, supunfernando-bail, ati-scrolls-popups, relax.7, awan-baileys, @zervonexdev/baileys), authentik CVE-2026-160086/160087 CVSS 9.4 auth bypass, Proxmox VE spiceterm CVE-2026-157312 CVSS 9.9, CISA KEV Movable Type CVE-2026-125615/144980, Portabase CVE-2026-160449, Headplane CVE-2026-160454, plus 4 WordPress plugins (Simple Payment, DirectoryPress, WP Directory Kit, RapidChat).

**Highlights:** `pro_rules` · `community_rules` · `secret_rules` · `autofixes` · `recipes`

### PHP Composer & Web Advisories (+3 Rules)

- Detects `robrichards/xmlseclibs < 3.2.1` / `4.0.0..< 5.0.3` vulnerable to `CVE-2026-160417` / `GHSA-mwcm-wf7h-hmgq` (CVSS 4.0 `9.1` Critical empty-HMAC SAML/XML signature forgery).
- Detects `openspout/openspout` `3.4.0..< 4.33.1` / `5.0.0..< 5.16.1` (`php-openspout-xlsx-oom`, `CVE-2026-160405` XLSX `spans` memory exhaustion DoS) and `getgrav/grav-plugin-api` `1.0.0..< 1.1.41` (`php-grav-api-authz-cve2026`, `CVE-2026-160448` blueprint-upload authorization bypass).

### Dec 25–27 GitHub Critical Malware Advisories (+1 Rule)

- Detects malicious PyPI AI/MCP crypto-wallet packages (`bitget-wallet-mcp` `GHSA-q5mp-qqvh-6877`, `bitget-wallet-skill-cli`, `bitget-wallet-skill`, `bitget-wallet-cli`), PyPI droppers (`httpfetch`, `swiftfetch`, `centaur-sdk`, `pkgdiagpygl6ybc`), and npm Baileys/UI malware (`fanza-baileys`, `supunfernando-bail`, `ati-scrolls-popups`, `relax.7`, `awan-baileys`, `@zervonexdev/baileys`) across manifests, lockfiles, and MCP configs (`supply-dec2026-wallet-baileys-malware`).

### Critical Infrastructure, CISA KEV & Self-Hosted CVEs (+5 Rules + 4 WP Plugins)

- Adds `authentik < 2026.5.9 / 2026.8.0..< 2026.8.7` (`authentik-auth-bypass-cve2026`, `CVE-2026-160086` / `CVE-2026-160087` CVSS 9.4 Nginx forward-auth & OAuth2 JWT bypass), Proxmox VE `spiceterm < 3.4.3` (`host-proxmox-spiceterm-cve2026`, `CVE-2026-157312` CVSS 9.9 heap-overflow host escape), and CISA KEV Six Apart Movable Type `< 8.8.9 / 9.0.13 / 9.3.3` (`movable-type-cmdi-kev`, `CVE-2026-125615` CVSS 9.8 `mt-wizard.cgi` OS command injection & `CVE-2026-144980`).
- Adds `Portabase` `1.38.0..< 1.39.3` (`portabase-masterkey-cve2026`, `CVE-2026-160449` CVSS 8.3 master key disclosure), `Headplane < 0.8.4` (`headplane-privesc-cve2026`, `CVE-2026-160454` `new_role=owner` privilege escalation), plus WordPress `Simple Payment < 2.5.25` (`CVE-2026-158522`), `DirectoryPress < 3.7.2` (`CVE-2026-159737`), `WP Directory Kit < 1.6.12` (`CVE-2026-159404`), and `RapidChat 1.0.0` (`CVE-2026-138229`, `conf="low"`).

---

## [v2.36.0] - 2026-12-25 (Pro + Community MIT)

**Dec 25, 2026 Threat DB & PHP Session Security Pack (885 Pro Rules, 63 Autofixes, 37 Recipes)**

Expands SecScan Pro from 878 to 885 unique rules (+7) and 63 mechanical autofixes (+1): adds Dec 25, 2026 verified supply-chain IOCs & critical advisories (PyPI adalflow 1.1.5–1.1.13 credential stealer, skills.sh LeaderboardCoup AI coding agent malware IOCs, n8n Dec 23 Host RCE & MySQL SQLi < 1.123.112 / 2.50.19 / 3.7.5 / 3.8.1, facileManager < 6.0.11 CVE-2026-159443 / 159152 CVSS 10.0, LiteLLM Proxy GHSA-6g5v-v6mm-qqfv CVSS 9.9, Nu HTML Checker vnu < 26.12.22 GHSA-h42g-x9f9-rgvr CVSS 9.8, WordPress Contact Form 7 CVE-2026-114432 CVSS 9.8 & Accept Stripe Payments CVE-2026-147713), plus PHP session_regenerate_id(true) hardening & autofix.

**Highlights:** `pro_rules` · `community_rules` · `secret_rules` · `autofixes` · `recipes`

### Supply-Chain & AI Agent Malware IOCs (+2 Rules)

- Detects compromised PyPI `adalflow` 1.1.5–1.1.13 credential stealer (`pypi-adalflow-supplychain-dec2026`, Dec 24–25, 2026 — revert to `1.1.4`).
- Detects `skills.sh` LeaderboardCoup AI coding agent supply-chain malware IOCs across `surge.sh` `.well-known/skills/index.json` manifests, disposable `-kit` skill repos, and `dxgibudget.exe`/`icmhost.exe` droppers (`supply-agent-skills-leaderboardcoup`).

### Critical Late-Dec 2026 CVEs & Advisories (+4 Rules + 2 WP Plugins)

- Adds `n8n` Dec 23 security batch (`n8n-dec2026-rce-sqli`: `GHSA-grmv-q83v-hvpr`, `GHSA-2mww-g3mx-q2gq`, `GHSA-w8hp-vwfm-fppx` -> `< 1.123.112 / 2.50.19 / 3.7.5 / 3.8.1`) and `facileManager < 6.0.11` CVSS 10.0 unauth SQLi & `ssh=key_priv` SSH private key leak (`php-facilemanager-cve2026-rce-sqli`, `CVE-2026-159443` / `CVE-2026-159152`).
- Adds `LiteLLM Proxy` `GHSA-6g5v-v6mm-qqfv` CVSS 9.9 mixed-case `Content-Type` master-key takeover (`litellm-proxy-header-takeover`), `Nu HTML Checker` `vnu`/`vnu-jar < 26.12.22` (`vnu-checker-rce-cve2026`, `GHSA-h42g-x9f9-rgvr` CVSS 9.8 W3C breach RCE), plus WordPress `Contact Form 7` `6.2.0–6.2.3` (`CVE-2026-114432` -> `6.2.4`) and `Accept Stripe Payments <= 2.1.8` (`CVE-2026-147713` -> `2.1.9`).

### PHP Session Fixation Hardening (+1 Rule, +1 Autofix)

- Flags `session_regenerate_id()` / `session_regenerate_id(false)` omitting `true` (`$delete_old_session = true`) with safe mechanical autofix to `session_regenerate_id(true)` (`php-session-regenerate-no-delete`).

---

## [v2.35.0] - 2026-12-24 (Pro + Community MIT)

**Late-Dec 2026 Threat DB, Redsys InSite & Deep PHP Vanilla / Database Pack (878 Pro Rules, 62 Autofixes, 37 Recipes)**

Expands SecScan Pro from 865 to 878 unique rules (+13) and 62 mechanical autofixes (+1): adds Dec 22–24, 2026 verified critical CVEs & supply-chain IOCs (MongoDB Ops Manager CVE-2026-155101 CVSS 9.8, PyPI pymilvus==3.0.6 credential stealer, Lucee Admin.cfc RCE CVE-2026-157914 CVSS 9.8, Unit 42 DNSSEC wildcard cache poisoning across BIND/Unbound/PowerDNS/Knot, Oracle MySQL CVE-2026-114952, SQLite FTS5 CVE-2026-154739, Redsys WooCommerce Lite CVE-2026-40741 <= 7.0.1, plus 3 late-Dec WordPress plugins), Redsys InSite postMessage/Base64URL protection, and deep PHP Vanilla & MySQL/MariaDB hardening.

**Highlights:** `pro_rules` · `community_rules` · `secret_rules` · `autofixes` · `recipes`

### Redsys Payment & InSite Security (+1 Rule + WooCommerce CVE-2026-40741 Upgrade)

- Upgraded `wp-redsys-woo-cve2026-5050` threshold to `<= 7.0.1` (`fixed 7.0.2+`) covering both `CVE-2026-5050` and `CVE-2026-40741` (broken authz/unverified Inespay callback & Base64 `+` corruption).
- Added `pay-redsys-insite-postmessage-or-b64` detecting insecure Redsys InSite (`redsysV3.js` cleartext/sandbox, missing exact `event.origin === 'https://sis.redsys.es'` on `storeIdOper` `postMessage`) and raw `base64_decode()` on URL-safe `Ds_MerchantParameters`.

### Deep PHP Vanilla Security (+4 Rules)

- Catches PHP `mail()` / `mb_send_mail()` 5th-argument `additional_params` sendmail `-X` RCE & `CVE-2026-128988` (`php-mail-fifth-arg-rce`) and PHP Dec 17 2026 CVSS 9.2 exposure via `opcache.jit` (`CVE-2026-150691`) or Apache `mod_php` + PHP `ErrorDocument` (`CVE-2026-151113`/`150630`).
- Detects ASCII-only `strtolower()` in password-reset/auth flows vulnerable to Unicode case-fold collisions against `*_ci` DB collations (`php-unicode-casefold-auth-bypass` — `CVE-2026-155101` class) and PDO `beginTransaction()` missing `rollBack()` (`php-pdo-tx-missing-rollback`).

### Databases & Late-Dec 2026 Threat DB (+8 Rules, +1 Autofix, +3 WP Plugins)

- Adds Oracle MySQL `CVE-2026-114952` (CVSS 9.1), SQLite `<= 3.55.0` FTS5 `NEAR` heap overflow (`CVE-2026-154739`), MongoDB Ops Manager `CVE-2026-155101` (CVSS 9.8 Global Owner takeover `< 8.0.29 / 9.0.3`), MySQL auth table `utf8`/`latin1` & short `VARCHAR` truncation ATO, and MySQL replication `SOURCE_SSL=1` (+autofix) & `mysqldump --single-transaction`.
- Adds Dec 22–24 critical advisories: PyPI `pymilvus==3.0.6` compromised credential stealer, Cross-Zone DNSSEC Wildcard Cache Poisoning (BIND `CVE-2026-11721`, Unbound `CVE-2026-44690`, PowerDNS `CVE-2026-52688`, Knot), Lucee `CVE-2026-157914` CVSS 9.8 `Admin.cfc` RCE, plus WordPress `WooCommerce Multiple Email Recipients <= 1.2.16` (`CVE-2026-144413`), `Pods <= 3.3.9.2` (`CVE-2026-96569`), and `Site Reviews <= 8.3.8` (`CVE-2026-157884`).

---

## [v2.34.0] - 2026-12-22 (Pro + Community MIT)

**PHP Vanilla Enterprise Mastery & Precision Pack (865 Pro Rules, 61 Autofixes, 37 Recipes, -98% PHP 8.5 Noise)**

Expands SecScan Pro from 859 to 865 unique rules (+6) and 37 vetted fix recipes (+1) while delivering a deep real-world PHP 8.5 & payment-helper precision overhaul (-98.1% false-positive noise on audited modular PHP 8.5 apps): detects unscoped key-value site_settings BFLA, CSP-nonce auto-stamping on stored HTML, sub-admin writable custom_head_html/tracking snippets, unscoped B2C Idempotency-Key token/PII replay, unbounded commission/discount bps math, and weak strip_tags()/regex HTML sanitizers.

**Highlights:** `pro_rules` · `community_rules` · `secret_rules` · `autofixes` · `recipes`

### PHP Vanilla RBAC, CSP-Nonce, Idempotency & Business Logic (+6 Rules, +1 Recipe)

- Detects unscoped key-value settings endpoints (`php-settings-kv-no-allowlist` CWE-863) reading `getAllSettings()` or writing dynamic `site_settings`/`options` keys without an explicit `ALLOWLIST` (sub-admin secret hijack).
- Catches CSP-bypassing Stored XSS chains (`php-csp-nonce-auto-stamp` CWE-79 & `php-custom-html-subadmin-writable` CWE-269) where stored `<script>` tags get page CSP `nonce` auto-injected or `custom_head_html`/`tracking_html` is writable by CMS/SEO roles without a `superadmin` lock.
- Flags public/B2C `Idempotency-Key` lookups missing caller identity/fingerprint scoping (`php-idempotency-key-unscoped` CWE-639 cross-client replay & `public_token`/PII disclosure), uncapped commission/discount bps math (`php-unbounded-financial-rate` CWE-840), and bypassable 2-arg `strip_tags()` / `<script>` regex HTML sanitizers (`php-rich-html-weak-sanitizer` CWE-79), plus vetted recipe `php-vanilla-rbac-idempotency`.

### Modular PHP 8.5, MySQL & Payment Verifier Precision Overhaul (-98.1% FP Noise)

- Refined `php-idor-pdo-no-owner` (CLI/migrations/Admin/Auth/catalog/internal OOP service scoping + `agency_id`), `php-hardcoded-key` (word-bounded `iv`, cache/lookup/path exclusions), `sec-hardcoded-secret` & `cfg-default-creds` (`locales/*.json` skip + AEAD AAD context labels + `replace_with_` placeholders), `php-shell` (SQL backticks & `<script>` JS template literals), and `php-eval` (`$redis->eval()`).
- Added support for regex-validated SQL identifier allowlists + `?` placeholder builders (`php-sqli-interp`), view `$e()` closures & `sanitizeRichHtml()` (`taint-php-xss`/`php-echo-row`), multi-line `setcookie()`, balanced-paren `CREATE TABLE` composite `PRIMARY KEY`s, non-webroot `migrations/*.sql`, and delegated Redsys/CMI verifiers & dual-mode `PROD`/`TEST` endpoints.

---

## [v2.33.0] - 2026-12-22 (Pro + Community MIT)

**Payment Gateways Fortress Pack: Redsys, Bizum, CMI Morocco, Stripe & PCI-DSS 4.0 (859 Pro Rules, 61 Autofixes, 36 Recipes)**

Expands SecScan Pro from 837 to 859 unique rules (+22), 61 mechanical autofixes (+4), and 36 vetted fix recipes (+2): delivers dedicated cryptographic, business-logic, and compliance auditing for Redsys & Bizum (HMAC-SHA256/512, Ds_Response bypass, test keys, UrlOK vs MerchantURL, CVE-2026-5050), CMI Morocco (ver3 SHA-512 & pipe-escaping Hash Smuggling, okUrl bypass, 3DS mdStatus, ACTION=POSTAUTH idempotency), Stripe (empty whsec_ fail-open CVE-2026-41432/21894, raw-body verification, async unpaid sessions, refund/dispute clawback, Idempotency-Key, Customer spam), and PCI-DSS 4.0 Req 6.4.3/11.6.1/3.3 (zero CVV/PAN logging, checkout SRI/CSP, float-cents precision, coupon replay races).

**Highlights:** `pro_rules` · `community_rules` · `secret_rules` · `autofixes` · `recipes`

### Redsys & Bizum Security Pack (+6 Rules, +1 Autofix)

- Detects missing or non-constant-time `Ds_Signature` HMAC verification (`CVE-2026-5050` class), deprecated SHA-1/mcrypt signing, and bypassable `Ds_Response` loose `== 0` / `(int)<100` approval checks.
- Flags Redsys public test key (`sq7HjrUOBfKmC576ILgskD5srU870gJ7`), test merchant `999008881`, and sandbox `sis-t.redsys.es` (+autofix), missing `Ds_Amount`/`Ds_Currency` reconciliation, browser `UrlOK` fulfillment & Bizum missing `Ds_Merchant_MerchantURL`, plus WordPress `woo-redsys-gateway-light <= 7.0` (`CVE-2026-5050`).

### CMI Morocco Security Pack (+5 Rules, +1 Autofix)

- Detects missing CMI `ver3` SHA-512 `HASH` verification, legacy `ver1`/`sha1`/`md5`, non-constant-time comparisons, and missing `\`/`|` escaping (Hash Parameter Smuggling).
- Flags browser `okUrl` order fulfillment bypasses, loose `ProcReturnCode == '00'` & missing 3-D Secure `mdStatus` (`1..4`) checks, missing `amount` reconciliation or `ACTION=POSTAUTH` idempotency, and `testpayment.cmi.co.ma` / exposed `storeKey` (+autofix).

### Stripe Deep Security Pack (+6 Rules)

- Catches empty/optional `STRIPE_WEBHOOK_SECRET` fail-open bypasses (`CVE-2026-41432` & `CVE-2026-21894` class) and parsed/re-serialized JSON passed to `constructEvent()` instead of raw HTTP bytes.
- Detects `checkout.session.completed` fulfilling without `payment_status === 'paid'` (async SEPA/OXXO `unpaid` bypass), missing `amount_total`/`currency` or `charge.refunded`/`charge.dispute.created` clawbacks, missing `Idempotency-Key` on financial creates, and `success_url` fulfillment / pre-payment Customer creation spam.

### PCI-DSS 4.0 (Req 6.4.3 / 11.6.1 / 3.3) & Payment Integrity (+5 Rules, +2 Autofixes, +2 Recipes)

- Detects prohibited CVV/CVC/PAN logging or DB/storage persistence, third-party `<script>` tags on checkout pages missing SRI `integrity=` or allowing `'unsafe-inline'`/`'unsafe-eval'` CSP, IEEE-754 `(int)($price * 100)` / `Math.floor` off-by-1-cent bugs (+autofix), non-atomic coupon replay races, and cleartext `http://` payment webhook URLs (+autofix).
- Ships 2 vetted payment architecture recipes (`payment-redsys-bizum-cmi` and `payment-stripe-pci4`), bringing total recipes to 36.

---

## [v2.32.0] - 2026-12-22 (Pro + Community MIT)

**SQL/MySQL Mastery, Deep PHP Vanilla & JS Vanilla Protection + Late Dec 2026 Threat DB (837 Pro Rules, 57 Autofixes, 34 Recipes)**

Expands SecScan Pro from 805 to 837 unique rules (+32), 57 mechanical autofixes (+6), and 34 vetted fix recipes (+2): adds late-December 2026 CVEs (MariaDB CVE-2026-107818/107822, Keycloak CVE-2026-127227 CVSS 9.6, WordPress Sonaar CVE-2026-147781), 9 deep MySQL/MariaDB/SQL rules (gb18030 SQLi, client TLS bypass, IN(implode), Second-Order SQLi, STRICT_TRANS_TABLES, FOR UPDATE locks, webroot SQL dumps), 10 deep PHP Vanilla rules (polyglot uploads, dynamic callbacks, negative qty/JSON loose auth, OpenSSL GCM tag truncation, argument injection, header CRLF, incomplete logout), and 10 deep JS Vanilla/WebView rules (hidden DOM XSS sinks, DOM Clobbering, template literals, bypassable redirects/postMessage, manual merge Prototype Pollution, Service Worker cache poisoning, WebCrypto static IV, tabnabbing/DOMPurify).

**Highlights:** `pro_rules` · `community_rules` · `secret_rules` · `autofixes` · `recipes`

### Late Dec 2026 Threat DB (3 Verified CVEs)

- MariaDB Server multi-CVE wave (`CVE-2026-107818` CVSS 8.4 `wsrep-new-cluster` Host LPE & `CVE-2026-107822` ACL cache PrivEsc) across Docker/Compose/K8s and live hosts (`< 10.6.28 / 10.11.19 / 11.4.13 / 11.8.9 / 12.3.3 / 13.0.2`).
- Keycloak `CVE-2026-127227` (CVSS 9.6, active exploitation Dec 2026): external identity broker auth & MFA bypass in Keycloak `< 26.8.3`.
- WordPress Sonaar MP3 Audio Player `CVE-2026-147781` (CVSS 7.5): unauthenticated arbitrary file read in `<= 5.17.3` (fixed in `5.18`).

### Deep MySQL / MariaDB / SQL Mastery (+9 Rules, +2 Autofixes)

- Multibyte charset SQLi bypass (`gb18030`/`gbk`/`big5`/`sjis`/`latin1`/`utf8mb3` -> `CVE-2026-151070`, with `utf8mb4` autofix) and MySQL client TLS verification bypass (`CVE-2026-114952`, with autofix).
- Dynamic `IN (implode(...))` & `$pdo->quote()` SQLi, Second-Order SQLi from DB-fetched rows, missing `STRICT_TRANS_TABLES` truncation mode, `SQL SECURITY DEFINER` privilege escalation, missing `SELECT ... FOR UPDATE` locks in financial transactions, Vanilla `mysqli` hardening, and `mysqldump -p<pass>` / webroot `.sql(.gz)` exposure.

### Deep PHP Vanilla Protection (+10 Rules, +2 Autofixes, +1 Recipe)

- Weak `session_set_cookie_params()` flags (+autofix), `getimagesize()`-only GIF89a polyglot uploads, dynamic callback/`$$var` RCE, negative quantity casts & loose `json_decode()` auth equality, weak `password_hash` cost / legacy `crypt()` (+autofix).
- Tainted `header()` CRLF/filename injection, incomplete `session_destroy()` logout, `FILTER_VALIDATE_URL`-only `curl` SSRF, OpenSSL static IV & AES-GCM missing 16-byte tag check, and `escapeshellarg` argument injection / multibyte bypass (`CVE-2026-128988`), plus `php-vanilla-fortress` vetted recipe.

### Deep JS Vanilla & WebView Protection (+10 Rules, +2 Autofixes, +1 Recipe)

- Hidden DOM XSS sinks (`createContextualFragment`, `DOMParser` HTML/SVG, `iframe.srcdoc`, `setAttribute`), DOM Clobbering, unescaped HTML template literals, bypassable `startsWith('/')` Open Redirects, and weak `postMessage` `.includes()`/`.startsWith()` origin checks.
- Manual `deepMerge`/`setByPath` Prototype Pollution, dynamic `fetch()` credential leaks, Service Worker `/api/` cache poisoning & dynamic `importScripts`, WebCrypto static AES-GCM IV / insecure `document.cookie` (+autofix), and `window.open(..., '_blank')` tabnabbing (+autofix) / unsafe `DOMPurify` / WebView bridge checks, plus `js-vanilla-dom-fortress` vetted recipe.

---

## [v2.31.0] - 2026-12-20 (Pro + Community MIT)

**Enterprise Server Guardian (805 Pro Rules, 51 Autofixes, 32 Recipes): 1-Command `secscan server-audit`, CIS/ISO/SOC2/PCI-DSS 4.0 & Drift Monitoring**

Milestone 800+ rules release expanding SecScan Pro from 785 to 805 unique rules (+20 Enterprise Server rules), 51 mechanical autofixes (+5), and 32 vetted fix recipes (+1): launches the flagship 1-command read-only `secscan server-audit` engine across 7 Linux server domains with CIS Readiness scoring (0-100, Grade A+-F), built-in CIS Linux / ISO 27001 / SOC 2 / PCI-DSS 4.0 compliance mapping, offline executive HTML/MD/JSON reports, Drift Detection (--save-baseline / --diff), smart daemon host-key FP suppression, and Local Web UI POST /api/server-audit, plus 20 new server rules spanning PAM/UID0, AppArmor/SELinux/auditd, /tmp mounts, /etc/ld.so.preload rootkits, SSH crypto/forwarding, TLS cert expiry & key hygiene, Open-Port vs UFW cross-audit, BIND9 DNS, Dovecot/Postfix mail, ProFTPD/vsftpd, ImageMagick policy.xml, Docker daemon.json, Cloud AWS IMDSv1, WireGuard/Cloud cred perms, kernel ptrace/coredump, cron perms, systemd network exposure, and forensic log retention (30/30 v2.31.0 checks, 26/26 Pro suites, 0 FP).

**Highlights:** `805 Pro Rules (+20)` · `51 Autofixes (+5)` · `32 Fix Recipes (+1)` · ``secscan server-audit` + Drift` · `CIS · ISO 27001 · SOC 2 · PCI 4.0` · `26/26 Suites · 0 FP`

### Flagship `secscan server-audit`, Compliance Mapping & Drift Monitoring (Pro)

- Launched **`secscan server-audit [--root /] [--format text|json|md|html] [--out FILE] [--save-baseline FILE] [--diff BASELINE] [--compliance all|cis|iso27001|soc2|pci-dss]`**: 1-command read-only Enterprise Linux audit across 7 infrastructure domains with CIS 0–100 posture scoring, symlink-refusing atomic exports, smart daemon host-key FP filtering (`ssh_host_*_key`, `postfix.pem`, `rndc.key`), `+NEW`/`-FIXED` drift detection, and Local Web UI `POST /api/server-audit`.
- Added structured **Compliance Framework Tagging** mapping findings to **CIS Linux Benchmark**, **ISO 27001:2022**, **SOC 2**, and **PCI-DSS 4.0** controls.

### Deep Linux OS, PAM, MAC, Rootkit/Persistence, SSH, TLS & Firewall (+7 Rules, Pro)

- Added `linux-accounts-pam-hardening` (non-root UID 0 backdoors, service-account interactive shells, PAM `nullok`, weak `UMASK`/password hash), `linux-mac-auditd-logging` (AppArmor/SELinux enforcing & `auditd` active check), `linux-mount-hardening` (`/tmp`, `/var/tmp`, `/dev/shm` missing `noexec,nosuid,nodev`), and `linux-persistence-rootkit-hunt` (`/etc/ld.so.preload`, binaries running from `/tmp`/`/dev/shm`, dangerous `setcap`).
- Added `linux-sshd-crypto-and-forwarding` (weak SSH KEX/Ciphers/MACs, `X11Forwarding`/`PermitTunnel` + autofix, `GatewayPorts`, `MaxAuthTries > 4`), `linux-tls-cert-or-key-hygiene` (expired/expiring `<14d` certs & loose private keys `>0600`), and `linux-open-port-vs-firewall` (live `ss` listeners cross-audited against active UFW firewall posture).

### DNS, Mail, FTP, ImageMagick, Docker Daemon, Cloud IMDSv1 & Logs (+13 Rules, Pro)

- Added `dns-bind-hardening` (BIND9 open recursion & `allow-transfer { any; }` + autofix), `mail-dovecot-hardening` (plaintext auth / legacy TLS + autofix), `mail-postfix-relay-tls` (open `0.0.0.0/0` relay & disabled STARTTLS), `ftp-daemon-hardening` (`vsftpd`/`ProFTPD` anonymous/cleartext/chroot + autofix), `server-imagemagick-policy` (`policy.xml` Ghostscript coders & delegates), and `server-panel-http-or-backup-exposure` (webroot backup dumps & `/var/run/reboot-required`).
- Added `docker-daemon-hardening` (unauthenticated TCP `:2375`, `icc: true`, `no-new-privileges: false`, `userns-remap`), `cloud-imds-v1-exposure` (AWS IMDSv1 `http_tokens=optional` + autofix), `cloud-creds-and-wireguard-perms`, `linux-kernel-ptrace-and-coredump`, `linux-swap-unencrypted-or-cron-perms`, `linux-systemd-network-exposure`, `server-log-audit-tampering-or-retention`, the `enterprise-server-cis` vetted fix recipe (`32` total), plus real-world server FP fixes (`php-auto-prepend` empty values, Plesk `auth_basic` `autoindex on;`, ImageMagick `policy.xml` Ghostscript mitigation awareness).

### Community Edition (MIT) & Bilingual Docs Sync

- Bumped SecScan Community (MIT) to `v2.31.0` (`226` core rules, `29` secret signatures, `3`-language taint, `16` autofixes, `17` recipes, `0` regressions in `selftest_free.py`) and synchronized bilingual `README.md`, `README.ar.md`, `SKILL.md`, and `CHANGELOG.md`.

---

## [v2.30.0] - 2026-12-19 (Pro + Community MIT)

**Data-Tier Fortress Pack & Dec 2026 Threat DB (785 Pro Rules, 46 Autofixes, 31 Recipes): Deep SQL, Redis/Valkey, Search, OLAP & Queues**

Major data-tier & threat-intelligence release expanding SecScan Pro from 755 to 785 unique rules (+30 rules), 46 mechanical autofixes (+5), and 31 vetted fix recipes (+1): adds 7 verified 2026 data-tier CVE waves across Host & Docker/Compose/K8s (Valkey Dec 2026 3-CVE Sentinel RCE, Redis 2026 3-CVE RCE, Acronis cPanel/WHM CISA KEV Dec 18, ClickHouse CVE-2026-116366, RabbitMQ CVE-2026-144233, Elasticsearch/OpenSearch 2026 CVEs, Memcached 2026 CVEs), 10 Deep SQL security rules (6-lang ORDER BY/GROUP BY identifier injection, .sql dynamic EXEC/PREPARE, Laravel/Django/SQLAlchemy/TypeORM/Sequelize raw SQL, PostgreSQL FORCE ROW LEVEL SECURITY, MSSQL xp_cmdshell/TLS, SQLite extensions/ATTACH/webroot, LIKE DoS), 5 deep Redis/Valkey rules (Sentinel, ACL, client TLS, unbounded SMEMBERS/HGETALL/LRANGE 0 -1, PHP/Java/C# Lua & RESP), and 8 Elasticsearch/OpenSearch, ClickHouse, Memcached, RabbitMQ & Apache Kafka rules plus hot-path scanner optimization (44/44 v2.30.0 checks, 25/25 Pro suites, 0 FP, website-backend/public full graph + scan < 2.9s).

**Highlights:** `785 Pro Rules (+30)` · `46 Autofixes (+5)` · `31 Fix Recipes (+1)` · `7 Data-Tier 2026 CVE Waves` · `Deep SQL + Redis/Valkey + Brokers` · `25/25 Suites · 0 FP`

### Verified 2026 Data-Tier & Infrastructure CVEs — Host + Docker/Compose/K8s (+7 Rules, Pro)

- **Valkey Dec 2026 3-CVE Wave (`host-valkey-dec2026-sentinel-rce`)**: Detects `CVE-2026-125944` (Sentinel hello credential disclosure & primary redirect), `CVE-2026-125945` (`client-reconfig-script` RCE via unquoted hostname), and `CVE-2026-125947` (Lua cluster replica UAF) across host binaries and container images (`9.2.2 / 9.1.5 / 9.0.9 / 8.1.13 / 8.0.14 / 7.2.17`).
- **Redis 2026 3-CVE RCE Wave (`host-redis-2026-rce`)**: Detects `CVE-2026-23479` (unblock-client UAF RCE), `CVE-2026-25243` (`RESTORE` heap overflow RCE), and `CVE-2026-23631` (Lua master-replica UAF) across host binaries and Docker/Compose/K8s (`8.6.3 / 8.4.3 / 8.2.6 / 7.4.9 / 7.2.14 / 6.2.22`).
- **Acronis Backup for cPanel/WHM CISA KEV Dec 18 (`host-acronis-cpanel-cmdi-kev`)**: Detects `CVE-2026-152070` (improper authorization) and `CVE-2026-152079` (OS command injection) below `1.9.3.1039` (Hotfix 5) and across unpatched `1.9.4.x` builds.
- **ClickHouse, RabbitMQ, Elasticsearch/OpenSearch & Memcached 2026 CVEs**: Added `clickhouse-rce-cve2026` (`CVE-2026-116366`), `rabbitmq-oauth2-bypass-cve2026` (`CVE-2026-144233`), `elasticsearch-opensearch-cve2026` (`CVE-2026-114938/72649/83497`), and `memcached-cve2026` (`CVE-2026-151645/47784`) across both live hosts (honoring distro backport changelogs) and container manifests.

### Deep SQL Security Across 6 Languages, ORMs, PG, MSSQL & SQLite (+10 Rules, Pro)

- Added `sql-dynamic-identifier-injection` (`ORDER BY`/`GROUP BY` interpolation across PHP, JS/TS, Python, Go, Java, C# with allowlist awareness), `sql-proc-dynamic-exec-injection` (`.sql` `EXECUTE IMMEDIATE`/`PREPARE ... CONCAT`/`EXEC(@sql+...)`), and `sql-like-wildcard-dos` (unescaped leading-wildcard `LIKE '%...%'`).
- Expanded ORM raw SQL escape-hatch detection with `php-orm-raw-sql-injection` (Laravel `DB::raw`/`whereRaw`/`orderByRaw`/`selectRaw`), `py-orm-raw-sql-injection` (Django `RawSQL`/`.extra()`, SQLAlchemy `text()`), and `js-orm-sequelize-typeorm-raw` (`sequelize.literal`, TypeORM `QueryBuilder`/`dataSource.query`).
- Added `pg-rls-missing-force` (PostgreSQL `ENABLE` without `FORCE ROW LEVEL SECURITY`), `mssql-dangerous-proc-or-config` (`xp_cmdshell`/`OPENROWSET`/`sp_configure`), `mssql-tls-disabled` (`Encrypt=False`/`TrustServerCertificate=True` + mechanical autofix), `sqlite-unsafe-extension-or-attach` (`enable_load_extension`/`ATTACH DATABASE`), and `sqlite-concurrency-or-webroot` (`PRAGMA foreign_keys/synchronous=OFF` + webroot `.sqlite`/`.db` exposure).

### Redis/Valkey, Elasticsearch/OpenSearch, ClickHouse, Memcached, RabbitMQ & Kafka (+13 Rules, Pro)

- Added deep Redis/Valkey hardening: `redis-sentinel-hardening` (`deny-scripts-reconfig no` + autofix, `0.0.0.0`, missing auth), `redis-acl-overprivileged` (`default on nopass +@all`, app `+@dangerous`/`+eval`/`+restore`), `redis-client-tls-or-cleartext`, `redis-unbounded-collection-or-no-timeout` (`SMEMBERS`/`HGETALL`/`LRANGE 0 -1`), and `redis-resp-crlf-or-lua-polyglot` (PHP/Java/C# Lua & RESP).
- Added Search/OLAP/Broker hardening: `es-opensearch-conf-hardening` (+autofix), `es-opensearch-script-or-tls` (Painless script injection & TLS bypass), `clickhouse-conf-hardening` (`users.xml`/`config.xml`), `clickhouse-table-func-ssrf` (`url()`/`file()`/`s3()`), `memcached-unsafe-exposure` (UDP `-U` autofix, `0.0.0.0`, `:11211`), `rabbitmq-insecure-conf-or-amqp`, and `kafka-plaintext-or-open-acl` (`PLAINTEXT://0.0.0.0`, `allow.everyone.if.no.acl.found=true` + autofix), plus the new `db-cache-queue-hardening` fix recipe (`31` total) and hot-path scan speedup.

### Community Edition (MIT) & Bilingual Docs Sync

- Bumped SecScan Community (MIT) to `v2.30.0` (`226` core rules, `29` secret signatures, `3`-language taint, `16` autofixes, `17` recipes, `0` regressions in `selftest_free.py`) and synchronized bilingual `README.md`, `README.ar.md`, `SKILL.md`, and `CHANGELOG.md`.

---

## [v2.29.0] - 2026-12-18 (Pro + Community MIT)

**Enterprise DevSecOps Platform (755 Pro Rules): Offline SBOM (CycloneDX 1.6 / SPDX 2.3 across 10 Lockfiles), GitHub PR Annotations, Live Watch & Cross-File Taint Level-2**

Flagship DevSecOps platform upgrade expanding SecScan Pro to 755 unique rules, 41 mechanical autofixes, and 30 vetted fix recipes: adds a zero-dependency Offline SBOM Generator (`secscan sbom` CycloneDX 1.6 / SPDX 2.3 / JSON across 10 lockfile formats + Local Web Console 5th Tab `/api/sbom` & `/api/sbom/export`), Unified 10-Lockfile SCA + 2025/2026 CVE refresh (npm, PyPI, Composer & NEW Go advisories), GitHub Actions Native PR Annotations (`--format github`), Live Vibe-Coding Watcher (`secscan watch` incremental `+NEW`/`-FIXED` diff mode), and Cross-File Interprocedural Taint Level-2 (`taint-crossfile-flow` across PHP, JS/TS, Python & Go) — 12/12 v2.29.0 checks, 24/24 Pro selftest suites, 0 FPs, and full website-backend/public graph + scan in 2.97s.

**Highlights:** `755 Pro Rules · 41 Autofixes` · `Offline SBOM (CDX 1.6 / SPDX)` · `10-Lockfile Unified SCA` · `GitHub PR `--format github`` · `Live `watch` & Cross-File Taint` · `24/24 Suites · 0 FP`

### Offline SBOM Generator (`secscan sbom`) & Local Web UI 5th Tab (Pro)

- Added pure-stdlib parsers for **10 lockfile & manifest formats**: `package-lock.json`, `pnpm-lock.yaml`, `yarn.lock` (Classic + Berry), `composer.lock`, `requirements*.txt`, `uv.lock`, `poetry.lock`, `go.mod`, `Cargo.lock`, and `pom.xml` (with `${prop}` resolution), emitting **CycloneDX 1.6 JSON**, **SPDX 2.3 JSON**, or compact JSON with RFC PURL encoding, SRI-to-hex hashes, `--prod-only`, and symlink-refusing atomic `--out`.
- Added the **5th Tab (`SBOM (CycloneDX 1.6)`)** to the `127.0.0.1` Local Web Console (`POST /api/sbom` & `POST /api/sbom/export`) with 1-click CycloneDX 1.6 / SPDX 2.3 / JSON export, pure DOM builder (zero `innerHTML`, zero inline `style=`), and strict CSRF/Origin/Host protection.

### Cross-File Interprocedural Taint Level-2 & Unified 10-Lockfile SCA (Pro)

- Added **`taint-crossfile-flow`** (`754 -> 755` rules): 2-pass cross-file SourceSummary & SinkSummary interprocedural taint tracking with import affinity, generic-name stopset, and strict file/time budgets across PHP, JS/TS, Python, and Go.
- Unified `dep-known-vulnerable` lockfile SCA across all 10 lockfile formats and refreshed 2025/2026 offline CVE advisories across npm (`axios`, `handlebars`, `ejs`, `serialize-javascript`, `form-data`, `dompurify`, `undici`, `multer`, `nodemailer`, `qs`, `path-to-regexp`, `hbs`), PyPI (`pillow`, `requests`, `pyjwt`, `cryptography`, `aiohttp`, `urllib3`, `jinja2`, `starlette`, `werkzeug`), Composer (`symfony/http-foundation`, `twig/twig`, `dompdf/dompdf`, `firebase/php-jwt`), and NEW Go advisories (`golang.org/x/crypto`, `golang.org/x/net`, `github.com/golang-jwt/jwt`).

### GitHub Actions PR Annotations (`--format github`) & Live Vibe-Coding Watcher (`secscan watch`) (Pro)

- Added **`--format github`** outputting properly escaped `::error`, `::warning`, and `::notice` GitHub Actions workflow commands for inline PR diff annotations without requiring GitHub Advanced Security.
- Added **`secscan watch [path]`** pure-stdlib `os.scandir()` incremental file watcher reporting diff-only `+NEW` / `-FIXED` findings in text or NDJSON (`--interval`, `--debounce`, `--once`, `--cycles`).

### Community Edition (MIT) & Bilingual Docs Sync

- Bumped SecScan Community (MIT) to `v2.29.0` (`226` core rules, `29` secret signatures, `3`-language taint, `16` autofixes, `17` recipes, `0` regressions in `selftest_free.py`) and synchronized bilingual `README.md`, `README.ar.md`, `SKILL.md`, `BENCHMARKS.md`, and `CHANGELOG.md`.

---

## [v2.28.0] - 2026-12-18 (Pro + Community MIT)

**Python High-Traffic/ML, OAuth2/OIDC/SAML/Passkeys, OpenAPI Offline Auditor & Java/C# Pack (754 Pro Rules, 41 Autofixes, 30 Recipes)**

Deep multi-language application & API security expansion bringing SecScan Pro from 719 to 754 unique rules (+35 rules), 41 mechanical autofixes (+5), and 30 vetted fix recipes (+2): adds 9 Python async/ML/Django/FastAPI/SQLAlchemy/Celery rules, 8 OAuth 2.0/OIDC/SAML/Passkeys/Multi-Tenant PostgreSQL RLS rules, a 6-rule pure-stdlib JSON+YAML OpenAPI/Swagger offline auditor, 10 Java/Spring & C#/.NET rules including verified Spring Cloud Config Monitor CVE-2026-59447, taint-java-jndi & taint-cs-ldap, 7-language Cross-File Route Auth Graph + BFLA (adding Python Flask/DRF/FastAPI, Java Spring, C# ASP.NET & Minimal APIs), and 6-language N+1 query detection (42/42 recall, 0 FPs across all 23 Pro suites, Community MIT, and live PHP 8.4 production backend; website-backend/public full graph + scan in 2.82s).

**Highlights:** `754 Pro Rules (+35)` · `41 Autofixes (+5)` · `30 Fix Recipes (+2)` · `OAuth2/OIDC/SAML/RLS` · `OpenAPI + 7-Lang Graph` · `23/23 Suites · 0 FP`

### Python Backend, Async, ML & High-Traffic Mastery (+9 Rules, Pro)

- Added `py-async-blocking-io` (indent-tracked `async def` calling `time.sleep`/`requests.*`/`urlopen`/`subprocess`), `py-http-no-timeout` (`requests`/`urlopen`/`httpx timeout=None`), `py-ml-unsafe-model-load` (`torch.load` lacking `weights_only=True`, `np.load(allow_pickle=True)`, `from_pretrained(trust_remote_code=True)`, `joblib`/`dill`/`cloudpickle`/`jsonpickle`/`read_pickle`/`shelve`, +autofix), `py-celery-pickle-rce` (+autofix), `py-sqlalchemy-pool-misconfig`, `py-django-drf-misconfig`, `py-fastapi-cors-credentials-wildcard`, `py-timing-unsafe-secret-compare`, and `py-zip-slip`.

### OAuth 2.0 / OIDC / SAML / Passkeys / Multi-Tenant RLS (+8 Rules, Pro)

- Added `auth-oauth-missing-state-pkce`, `auth-oauth-redirect-uri-bypass` (prefix/substring & wildcard `redirect_uri`), `auth-oidc-unverified-email-linking`, `auth-jwt-untrusted-header-key-injection` (`jku`/`x5u`/`jwk`/`kid`), `auth-saml-signature-bypass` (+autofix), `auth-webauthn-passkey-weak-verify`, `auth-tenant-id-from-untrusted-header`, and `db-pg-rls-session-tenant-leak` (`SET` without `LOCAL` / `set_config(..., false)`).

### OpenAPI / Swagger Offline Auditor (+6 Rules, Pure-Stdlib JSON + YAML, Pro)

- Added `openapi-unauth-mutating-operation`, `openapi-cleartext-http-server` (+autofix), `openapi-secret-in-query-param`, `openapi-oauth2-implicit-or-basic-http`, `openapi-schema-mass-assignment-unbounded`, and `openapi-unbounded-collection-or-string` powered by a zero-dependency stdlib OpenAPI 3.x / Swagger 2.0 parser.

### Java/Spring (CVE-2026-59447), C#/.NET, Taint & 7-Language Route Auth Graph (+12 Rules + 2 Recipes, Pro)

- Added `java-spring-security-misconfig`, `java-spring-prod-exposure` (+autofix), `java-spring-cloud-config-monitor-bypass` (**CVE-2026-59447** `< 5.1.1` / `< 5.0.8` / `< 4.3.7`), `java-http-client-no-timeout`, `java-zip-slip`, `csharp-httpclient-socket-exhaustion`, `csharp-sync-over-async-deadlock`, `csharp-tls-cert-bypass`, `csharp-dev-exception-or-insecure-cookie`, `csharp-zip-slip`, plus **`taint-java-jndi`** and **`taint-cs-ldap`**.
- Upgraded Cross-File Route Auth Graph + Admin BFLA to **7 languages** (adding Python Flask/DRF/FastAPI router `Depends`, Java Spring `@RestController` + `SecurityFilterChain`, C# ASP.NET `[ApiController]` + Minimal APIs), upgraded `db-n-plus-one-query-loop` to **6 languages** (`PY`/`JAVA`/`CSHARP`), and added 2 vetted recipes (`python-high-traffic`, `oauth-oidc-hardening`).

### Community Edition (MIT) & Bilingual Docs Sync

- Bumped SecScan Community (MIT) to `v2.28.0` (`226` core rules, `29` secret signatures, `3`-language taint, `16` autofixes, `17` recipes, `0` regressions in `selftest_free.py`) and synchronized bilingual `README.md`, `README.ar.md`, `SKILL.md`, `BENCHMARKS.md`, and `CHANGELOG.md`.

---

## [v2.27.0] - 2026-12-18 (Pro + Community MIT)

**Full Linux Production Server, Reverse Proxies, Docker/K8s & Redis/Mongo/PG Pack (719 Pro Rules, 36 Autofixes, 28 Recipes)**

Full-spectrum Linux server and infrastructure hardening release expanding SecScan Pro from 686 to 719 unique rules (+33 rules), 36 safe mechanical autofixes (+9), and 28 vetted fix recipes (+2): adds OpenSSH sshd_config, kernel sysctl, systemd units, sudoers, cron, UFW/iptables/nftables/Fail2ban/Postfix, live Linux host posture (--no-host aware), and private-key/world-writable file permissions; Nginx proxy_pass SSRF, add_header inheritance traps, $uri CRLF splitting, multi-line off-by-slash alias traversal, rate limits & upload .php blocks, Apache/HAProxy/Traefik/Caddy TLS & admin exposure, and 0.0.0.0/0 XFF spoofing; Docker CopyEscape CVE-2026-17106 (go-archive < 0.3.0 / Docker < 29.7.0), Compose/K8s security & OOM limits, and Redis/Valkey/MongoDB/PostgreSQL high-traffic hardening (52/52 recall, 0 FPs across all 22 Pro suites, Community MIT, and live PHP 8.4 production backend; website-backend/public full graph + scan in 2.72s).

**Highlights:** `719 Pro Rules (+33)` · `36 Autofixes (+9)` · `28 Fix Recipes (+2)` · `Linux Host/SSH/sysctl/FW` · `Nginx/Docker CopyEscape/K8s` · `22/22 Suites · 0 FP`

### Full Linux Host & Server Config Hardening (+8 Rules + Extensionless Routing, Pro)

- Added `linux-sshd-config-insecure` (+autofix), `linux-sysctl-insecure` (+autofix), `linux-systemd-unit-hardening`, `linux-sudoers-danger`, `linux-cron-injection-or-hijack`, `linux-firewall-and-mail-misconfig` (UFW, iptables `rules.v4`/`v6`, nftables, Fail2ban `jail.local`, Postfix `main.cf`), `host-linux-live-security-posture` (`--no-host`-aware `/proc/sys`, `/proc/net/tcp*`, live `sshd_config`, unattended upgrades), and `linux-world-writable-or-secret-perms` (`os.lstat` with WSL/FAT bypass).
- Upgraded `file_key()` to route extensionless Linux & proxy configs (`sshd_config`, `sysctl.conf`, `Caddyfile`, `sudoers`, `sudoers.d/*`, `crontab`, `cron.d/*`, `rules.v4`/`v6`, `jail.local`, `sites-enabled/*`).

### Reverse Proxies, Docker/Compose/K8s & CopyEscape CVE-2026-17106 (+19 Rules + 5 Upgrades, Pro)

- Added 9 reverse proxy rules: `nginx-proxy-pass-ssrf`, `nginx-add-header-inheritance-trap`, `nginx-crlf-uri-injection`, `nginx-security-directives-weak` (+autofix), `nginx-high-traffic-ratelimit-or-uploads`, `proxy-tls-deprecated-protocol-or-cipher` (Nginx/Apache/HAProxy/Traefik/Caddy + autofix), `apache-httpd-hardening` (+autofix), `proxy-traefik-haproxy-caddy-exposure`, and `proxy-untrusted-forwarded-headers`, plus upgraded multi-line `srv-nginx-alias-traversal`, per-location `srv-nginx-php-no-tryfiles`, `cfg-dir-listing` (+autofix), `cfg-debug-on` (+autofix, `.example` safe), and `nginx-fastcgi-keep-conn` (+autofix).
- Added 10 container/K8s rules including **Docker/Moby CopyEscape (`CVE-2026-17106`)** (`docker-copyescape-cve2026`: `github.com/moby/go-archive < 0.3.0` + host Docker `< 29.7.0`), `docker-unpinned-latest-image`, `docker-secret-in-env-or-arg`, `docker-chmod-777-or-suid`, `docker-copy-missing-dockerignore`, `compose-privileged-or-host-ns`, `compose-missing-resource-limits`, `k8s-container-security-context-weak`, `k8s-rbac-wildcard-or-ingress-snippet`, and `k8s-missing-resource-limits`, plus multi-stage-aware `docker-root-user` and `:nonroot`-aware `docker-no-user`.

### Redis/Valkey, MongoDB & PostgreSQL High-Traffic Mastery (+6 Rules + 2 Recipes, Pro)

- Added `redis-conf-hardening`, `redis-no-ttl-or-lock-race`, `mongo-conf-hardening`, `mongo-redos-or-unbounded-query`, `pg-conf-high-traffic-hardening` (+autofix), `pg-pool-misconfig-or-per-request` (Node/Go/Python), Valkey support in `db-conf-exposure`, plus vetted recipes `linux-server-hardening` and `nginx-docker-hardening` (`26 -> 28`) and lazy `_ml_rx` + sound literal prefiltering (`website-backend/public` graph + scan improved to `2.72s`).

### Community Edition (MIT) & Bilingual Docs Sync

- Bumped SecScan Community (MIT) to `v2.27.0` (`226` core rules, `29` secret signatures, `3`-language taint, `16` autofixes, `17` recipes, `0` regressions in `selftest_free.py`) and synchronized bilingual `README.md`, `README.ar.md`, `SKILL.md`, `BENCHMARKS.md`, and `CHANGELOG.md`.

---

## [v2.26.0] - 2026-12-18 (Pro + Community MIT)

**MySQL/MariaDB + PHP/PHP-FPM Production Mastery Pack (686 Pro Rules, 27 Autofixes, 26 Recipes): EOL Engine Checks, PDO Defaults, PHP-FPM Pool Hardening & Load Killers**

Deep production-readiness upgrade expanding SecScan Pro from 664 to 686 unique rules (+22 MySQL/MariaDB and PHP/PHP-FPM/Laravel rules), 27 safe mechanical autofixes (+5), and 26 vetted fix recipes (+2): adds MySQL/MariaDB EOL container & host checks (MySQL <=8.0, MariaDB <=10.6 / expired rolling), PHP PDO insecure defaults (omitted ATTR_EMULATE_PREPARES=>false & utf8mb4), ATTR_PERSISTENT under FPM, PHP TX rollback, mysqli_multi_query, INTO OUTFILE/DEFINER='root'@'%', InnoDB PK / money FLOAT / ORDER BY RAND() / deep OFFSET, legacy SHA-1 auth, deep my.cnf; PHP-FPM www.conf pool hardening, php.ini security, cURL redirect SSRF, unauthenticated AES-CBC, phar:// deser, loose switch, FILTER_VALIDATE_URL, Laravel APP_DEBUG/TrustProxies/CSRF, CSV formula injection, file_get_contents('http://') timeout, and PHP-FPM RAM/connection storms (26/26 recall, 0 FPs across all 21 Pro suites, Community MIT, and live PHP 8.4 production backend).

**Highlights:** `686 Pro Rules (+22)` · `27 Autofixes (+5)` · `26 Fix Recipes (+2)` · `MySQL/MariaDB EOL & PDO` · `PHP-FPM & Laravel Mastery` · `21/21 Suites · 0 FP`

### MySQL / MariaDB Host EOL, PDO Bridge & Schema Mastery (+10 Rules + 2 Upgrades, Pro)

- Added `host-mysql-mariadb-eol` (flags EOL MySQL `<= 8.0` and MariaDB `<= 10.6` / expired rolling branches across Docker/Compose & `--no-host`-aware host binaries), `mysql-pdo-defaults-unhardened` (catches omitted `PDO::ATTR_EMULATE_PREPARES => false` & missing `utf8mb4` / 3-byte `utf8`), `mysql-pdo-persistent-fpm`, `mysql-php-tx-no-rollback`, `mysql-mysqli-multi-query`, `mysql-sql-file-io-or-definer` (`INTO OUTFILE`/`LOAD DATA`/`DEFINER='root'@'%'`), `mysql-schema-no-primary-key`, `mysql-money-float-column`, `mysql-order-by-rand-or-deep-offset`, and `mysql-legacy-auth-plugin` (`mysql_native_password`/`old_passwords`).
- Upgraded `mysql-cnf-hardening` to also flag cleared `sql_mode = ""`, `symbolic-links = 1`, `require_secure_transport = OFF` on remote hosts, and `slow_query_log = 0`.

### PHP-FPM Pool Config, Deep PHP/Laravel Security & Load Killers (+12 Rules + 1 Upgrade, Pro)

- Added `php-fpm-pool-misconfig` (`www.conf` TCP wildcard `listen`, world-writable `listen.mode=0666`, empty `security.limit_extensions`, `pm.max_requests=0`, `request_terminate_timeout=0`), `php-ini-security-hardening` (`cgi.fix_pathinfo=1`, `session.use_strict_mode=0`, `use_only_cookies=0`, `display_startup_errors=On`), `php-curl-ssrf-redirect`, `php-openssl-unauthenticated-cbc`, `php-phar-stream-deser`, `php-switch-loose-auth`, `php-filter-validate-url-bypass`, `php-laravel-app-debug-prod`, `php-laravel-trust-proxies-wildcard`, `php-laravel-csrf-wildcard-except`, `php-csv-formula-injection`, and `php-unbounded-db-or-file-ram` (`new PDO()` in loop, unbounded `SELECT ... fetchAll()`, `echo file_get_contents()`).
- Upgraded `php-http-no-timeout` to catch `file_get_contents('http(s)://...')` without `stream_context_create` timeout (60s PHP-FPM worker stall).

### 5 New Mechanical Autofixes, 2 Vetted Recipes & Engine Speedup (Pro)

- Added safe mechanical autofixes (`22 -> 27`) on `mysql-multi-statements`, `mysql-local-infile`, `mysql-pdo-emulate-prepares`, `mysql-engine-myisam` (`-> InnoDB`), and `php-ini-high-traffic-misconfig` (`opcache.enable = 1`).
- Added vetted fix recipes `mysql-hardening` and `php-high-traffic` (`24 -> 26`) and statement-level taint candidate pre-filtering (`website-backend/public` full graph + scan completes in `2.86s`).

### Community Edition (MIT) & Bilingual Docs Sync

- Bumped SecScan Community (MIT) to `v2.26.0` (`226` core rules, `29` secret signatures, `3`-language taint, `16` autofixes, `17` recipes, `0` regressions in `selftest_free.py`) and synchronized bilingual `README.md`, `README.ar.md`, `SKILL.md`, `BENCHMARKS.md`, and `CHANGELOG.md`.

---

## [v2.25.0] - 2026-12-18 (Pro + Community MIT)

**Deep Go + MySQL/MariaDB + High-Traffic & Concurrency Resilience Pack (664 Pro Rules): Modern Go Taint & Route-Graph, DB Pooling & Load-Killer Hardening**

Major production-scale expansion bringing SecScan Pro from 628 to 664 unique rules (+36 rules across Go, MySQL/MariaDB, PHP, and JS/TS high-traffic resilience): upgraded Go 1.22+/Gin/Echo/Fiber/Chi/GORM/sqlx taint engine with Go string-masked _occ() and Cross-File Route Auth Graph + Admin BFLA, 13 dedicated MySQL/MariaDB security & pooling rules (my.cnf, PDO, mysql2, Go sql.DB, SQL grants/MyISAM/unsafe mutations, cross-lang N+1 loops), 10 Go concurrency & API rules, 6 PHP high-traffic rules, and 7 Node.js/TS high-traffic rules (49/49 recall, 0 FPs across all 20 Pro suites, Community MIT, and live PHP 8.4 production backend).

**Highlights:** `664 Pro Rules (+36)` · `Go 1.22+ Taint & Route-Graph` · `13 MySQL/MariaDB Rules` · `Go/PHP/Node Load Resilience` · `Cross-Lang N+1 & Pool Checks` · `20/20 Suites · 0 FP`

### Go Taint Engine & Cross-File Route-Graph Overhaul (Pro)

- Upgraded `TSPEC["go"]` with Go 1.22+ `r.PathValue()`, Chi `chi.URLParam()`, Fiber `c.Params`/`BodyParser`/`QueryParser`, Echo `c.Request().Header.Get`, `ShouldBindQuery`, and `filepath.IsLocal`; added Go string-literal masking in `_occ()` (0 FPs on parameterized Go SQL) and expanded `TAINT_SINKS["go"]` for GORM (`.Raw`/`.Where`/`.Order`/`.Having`/`.Joins`/`.Group`/`.NamedExec`), sqlx (`.Get`/`.Select`/`.GetContext`/`.SelectContext`), `exec.CommandContext`, and `http.NewRequest`/`NewRequestWithContext`.
- Added full `.go` cross-file Gin/Echo/Fiber/Chi/`http.HandleFunc` route parsing to `smart-crossfile-unauth-mutation` and `api-admin-bfla-no-role`.

### Dedicated MySQL & MariaDB Security & High-Traffic Suite (+13 Rules, Pro)

- Added `mysql-multi-statements`, `mysql-local-infile`, `mysql-pdo-emulate-prepares`, `mysql-tls-disabled`, `mysql-cnf-hardening` (`.cnf`), `mysql-grant-wildcard-or-literal`, `mysql-engine-myisam`, `mysql-sql-unsafe-mutation-or-scan`, `mysql-node-conn-in-route`, `mysql-node-pool-misconfig`, `mysql-go-pool-unbounded`, `mysql-go-tx-no-rollback`, and cross-language `db-n-plus-one-query-loop`.

### Go, PHP & Node.js/TS High-Traffic & Concurrency Resilience (+23 Rules, Pro)

- Go (`+10`): `go-http-body-not-closed`, `go-unbounded-goroutine-handler`, `go-concurrent-map-race`, `go-defer-in-loop`, `go-handler-context-background`, `go-hmac-timing-compare`, `go-api-bola-idor`, `go-error-detail-leak`, `go-unsafe-pointer`, and `go-auth-no-ratelimit`.
- PHP (`+6`): `php-session-lock-contention`, `php-http-no-timeout`, `php-unbounded-memory-exec`, `php-webhook-no-idempotency`, `php-xsendfile-traversal`, and `php-ini-high-traffic-misconfig`.
- JS/TS/Node.js (`+7`): `js-event-loop-blocking-sync`, `js-prisma-client-per-request`, `js-unbounded-promise-all`, `js-outbound-fetch-no-timeout`, `js-http-server-no-timeout`, `js-unbounded-memory-cache`, and `js-ws-no-maxpayload-or-auth`.

### Community Edition (MIT) & Bilingual Docs Sync

- Bumped SecScan Community (MIT) to `v2.25.0` (`226` core rules, `29` secret signatures, `3`-language taint, `16` autofixes, `17` recipes, `0` regressions in `selftest_free.py`) and synchronized bilingual `README.md`, `README.ar.md`, `SKILL.md`, `BENCHMARKS.md`, and `CHANGELOG.md`.

---

## [v2.24.0] - 2026-12-18 (Pro + Community MIT)

**PHP 8 + JS/TS + OWASP API Top 10 Top-Level Engine Overhaul (628 Pro Rules): Deep Taint Fixes, Full Laravel/Next.js/Fastify/Hono Route Graph, Admin BFLA & Zero-FP Hardening**

Major static & taint engine overhaul expanding SecScan Pro from 602 to 628 unique rules (+26 new PHP 8, TypeScript/Node.js, and OWASP API Top 10 rules), fixing silent PHP/TS taint-engine bypasses, implementing full PHP/Laravel/Slim + Next.js App Router + Fastify/Hono route-graph coverage with dedicated Admin BFLA detection (api-admin-bfla-no-role), and eliminating 7 severe production false positives across parameterized SQL, DOMPurify React, Node path guards, JSON contact APIs, OOP finfo, and allowlist ORDER BY (60/60 recall, 0 FPs across all 19 Pro suites and Community MIT).

**Highlights:** `628 Pro Rules (+26)` · `PHP 8 & TS Taint Overhaul` · `Laravel/Next/Fastify/Hono Graph` · `OWASP API Top 10 (BOLA/BOPLA/BFLA)` · `7 Severe FPs Eliminated` · `19/19 Suites · 0 FP`

### PHP 8 & PHP-API Engine Upgrade (Pro)

- Fixed `_php_validated()` silent taint wipes (`array_key_exists` 2nd-arg wipe, flag-blind `filter_var(FILTER_VALIDATE_URL)` SSRF wipe, blanket `$col === 'csrf_token'` literal wipe, and `match($raw) { default => $raw }` multi-line joining); added nullsafe `?->` sources, PHP 8 reordered named-argument sink resolution, chained Laravel `Http::timeout()->get($u)` / inline Guzzle SSRF, allowlist `preg_replace`/`str_replace` CRLF sanitizers, PHP SSTI (`taint-php-ssti` for Twig `createTemplate` / `Blade::render`), and CRLF header injection (`taint-php-header-injection`).
- Added 13 PHP & PHP-API rules: `php-blade-unescaped-xss`, `php-json-encode-in-script-xss`, `php-laravel-mass-assignment`, `php-zip-slip`, `php-jwt-manual-unverified`, `php-jwt-secret-literal`, `php-http-tls-disabled`, `php-cors-wildcard-or-var`, `php-in-array-loose`, `php-upload-svg-or-weak-ext`, `php-exception-trace-leak`, `php-api-bola-authed` (authenticated PDO & Laravel route-param BOLA), and `php-api-unbounded-limit`; upgraded `php-xxe` (`$dom->loadXML` + `LIBXML_NOENT|LIBXML_NONET`), `php-curl-noverify` (`=>`), `php-token-compare` (`re.I` PSR-12 camelCase), JSON `php-price-from-client`, OTP `php-login-no-bruteforce`, and comment-stripped `php-webhook-unsigned`.

### TypeScript, Node.js & OWASP API Top 10 Upgrade (Pro)

- Added TypeScript type-annotation & typed-destructuring taint tracking, Fetch/Next.js `req.json()`/`req.text()`/`req.formData()` + Hono `c.req.*` sources, ESM named `import { readFile } from 'node:fs/promises'` path tracking, `spawn('sh', ['-c', cmd])` & `{ shell: true }` CMDi, custom `merge()` & nested `store[ns][k]` prototype pollution, and severity-preserving taint dedup (MongoDB `$where` remains `HIGH`).
- Upgraded Cross-File Route-Graph (`smart-crossfile-unauth-mutation`) with full PHP/Laravel/Slim (`Route::delete` + `Route::middleware()->group()`), Next.js App Router `route.ts`, Fastify/Hono routes, Prisma `.delete/.update/.create/.upsert` sinks, and dedicated Admin BFLA detection (`api-admin-bfla-no-role`); fixed Next.js `'use server'` `_SA_AUTH` bypass; added `js-zip-slip`, `js-webhook-unsigned`, `js-hmac-timing-compare`, `js-api-idor-multiline`, `js-price-from-client`, `js-api-bopla-sensitive-leak`, `js-express-huge-body-limit`, `js-stack-trace-leak`, `js-auth-no-ratelimit`, multiline `gql-no-depth-limit`, `gql-playground-enabled`, and async ORM `logic-toctou-state-check`.

### 7 Severe Production False Positives Eliminated (Pro)

- String-masked `_occ()` (eliminates `taint-js-sqli` FP on parameterized `pool.query('SELECT id ... $1', [id])`), arrow-function `setTimeout` exemption, `path.resolve` + `startsWith` containment guard, `DOMPurify.sanitize` + `innerHTML = ''`, narrowed `php-telegram-webhook-unsigned` (0 FPs on normal JSON APIs with `message`), OOP `new finfo(FILEINFO_MIME_TYPE)`, allowlist-aware `php-sqli-interp`, and top-level `glob` import fix in host kernel checks.

### Community Edition (MIT) & Bilingual Docs Sync

- Bumped SecScan Community (MIT) to `v2.24.0` (`226` core rules, `29` secret signatures, `3`-language taint, `16` autofixes, `17` recipes, `0` regressions in `selftest_free.py`) and synchronized bilingual `README.md`, `README.ar.md`, `SKILL.md`, `BENCHMARKS.md`, and `CHANGELOG.md`.

---

## [v2.23.0] - 2026-12-18 (Pro + Community MIT)

**Dec 16–18, 2026 Milestone Threat Pack (602 Pro Rules): PHP Dec 17 15-CVE Release, Drupal JSON:API CISA KEV, Linux Dirty Wrap kTLS LPE, Node.js 26 JSON.parse UAF & Meta Box Active Exploit**

Milestone threat-intelligence update pushing SecScan Pro past 600 rules from 597 to 602 unique static and taint rules (+5 new verified rules + actively exploited WordPress Meta Box pack & WP Rocket upgrade) covering the PHP Dec 17 15-CVE security releases (8.6.1 / 8.5.14 / 8.4.29 / 8.3.38 / 8.2.37; CVE-2026-151070 SQLi & mod_php RCE), Drupal Core JSON:API Auth Bypass CISA KEV (CVE-2026-154269 / SA-CORE-2026-020; fixed 12.0.1 / 11.5.1 / 11.4.15 / 10.6.24), Linux Kernel 'Dirty Wrap' kTLS local root exploit (CVE-2026-145930; fixed 6.1.195 / 6.6.165 / 6.12.122 / 6.18.68 / 7.3.9), Node.js 26 JSON.parse() V8 UAF RCE (CVE-2026-143945; fixed 26.15.1), ByteDance @agent-infra/mcp-server-filesystem unpatched path traversal (CVE-2026-150238), and actively exploited WordPress Meta Box (CVE-2026-13355, CVSS 9.8) + WP Rocket (CVE-2026-147313) while preserving 0 false positives across all 18 Pro suites and Community MIT.

**Highlights:** `602 Pro Rules (600+ Milestone)` · `PHP Dec 17 15-CVE (CVSS 9.3)` · `Drupal JSON:API KEV (CVE-2026-154269)` · `Linux Dirty Wrap kTLS LPE` · `Node 26 UAF & Meta Box 9.8 Active` · `18/18 Suites · 0 FP`

### PHP 15-CVE, Drupal CISA KEV, Linux Dirty Wrap, Node 26 & MCP Pack (Pro)

- PHP Dec 17 15-CVE Security Releases (`host-php-dec2026-security`, `CVE-2026-151070` CVSS 9.3 `mysqlnd`/`gb18030` SQLi, `CVE-2026-151113`/`150630` `mod_php` memory corruption RCE, `CVE-2026-150691` OPcache JIT, `CVE-2026-128988` CMDi): flags Docker/Compose images, exact `composer.json` pins, and `--no-host`-aware host PHP binaries below `8.6.1` / `8.5.14` / `8.4.29` / `8.3.38` / `8.2.37` (honoring distro changelogs).
- Drupal Core JSON:API Auth Bypass (`drupal-jsonapi-auth-kev`, `CVE-2026-154269` / `SA-CORE-2026-020`, CISA KEV Dec 17, 2026): flags actively exploited Drupal Core versions below `12.0.1` / `11.5.1` / `11.4.15` / `10.6.24` across `core/lib/Drupal.php`, `composer.lock`/`composer.json`, and Dockerfiles (reporting `core.extension.yml` `jsonapi` state).
- Linux Kernel 'Dirty Wrap' kTLS LPE (`linux-kernel-dirtywrap-lpe`, `CVE-2026-145930`, public root exploit Dec 17, 2026): flags vulnerable `net/tls` kernels (`4.20..<7.4-rc6`) below `6.1.195` / `6.6.165` / `6.12.122` / `6.18.68` / `7.3.9` while honoring `--no-host`, distro changelogs, and `/etc/modprobe.d` `install tls /bin/false` mitigation.
- Node.js 26 `JSON.parse()` V8 UAF RCE (`node26-jsonparse-uaf-rce`, `CVE-2026-143945`, Dec 17, 2026): flags `Node.js 26.x < 26.15.1` (Node 22 & 24 unaffected) across Docker/Compose, `.nvmrc`/`.node-version`, `package.json`, and `--no-host`-aware host `node -v`.
- ByteDance `@agent-infra/mcp-server-filesystem` Path Traversal (`mcp-agent-infra-fs-traversal`, `CVE-2026-150238`): flags unpatched `<= 1.2.29` (archived parent repository, no fixed build listed — advises migrating to `@modelcontextprotocol/server-filesystem`).

### WordPress Dec 17 Active Exploit Upgrades (Pro)

- Expanded `wp-plugin-vulnerable` with actively exploited `CVE-2026-13355` (CVSS 9.8 Unauthenticated Privilege Escalation / Admin Creation, Dec 17, 2026): **Meta Box AIO** (`<= 3.11.0` -> `3.12.0`), **MB Frontend Submission** (`<= 4.6.0` -> `4.6.1`), and **MB User Profile** (`<= 2.6.0` -> `2.7.0`), plus **WP Rocket** `CVE-2026-147313` (`3.24.2–3.24.3` -> `3.24.4`).

### Community Edition (MIT) & Bilingual Docs Sync

- Bumped SecScan Community (MIT) to `v2.23.0` (`226` core rules, `29` secret signatures, `3`-language taint, `16` autofixes, `17` recipes, `0` regressions in `selftest_free.py`) and synchronized bilingual `README.md`, `README.ar.md`, `SKILL.md`, `BENCHMARKS.md`, and `CHANGELOG.md`.

---

## [v2.22.0] - 2026-12-16 (Pro + Community MIT)

**Dec 15–16, 2026 Threat Database Update (597 Pro Rules): Next.js Dec 15 10-CVE Release, ONLYOFFICE CISA KEV RCE (CVSS 9.8), Tomcat h2c DoS, PyPI Malware, CircleCI MCP & 3 WP Plugins**

Rapid threat-intelligence update expanding SecScan Pro from 593 to 597 unique static and taint rules (+4 new verified rules + CircleCI MCP 0.19.2 upgrade + 3 WordPress CVSS 9.8 plugins) covering the Next.js Dec 15 scheduled security release (10 CVEs, fixed 16.5.2 / 15.5.31), ONLYOFFICE Workspace ViewState RCE (CVE-2026-142119, CVSS 9.8, CISA KEV, fixed 12.9.0), Apache Tomcat h2c DoS (CVE-2026-135103, fixed 11.0.30 / 10.1.63 / 9.0.125), mid-Dec PyPI supply-chain malware (pyxcp 0.31.1/0.31.2 + anthropic-utils MAL-2026-21797), CircleCI MCP Server (CVE-2026-95856/95857/95858, fixed 0.19.2), and 3 CVSS 9.8 WordPress plugins (Front End Users, VikAppointments, WP User Frontend) while preserving 0 false positives across all 17 Pro suites and Community MIT.

**Highlights:** `597 Pro Rules` · `Next.js 10-CVE (16.5.2 / 15.5.31)` · `ONLYOFFICE KEV (CVSS 9.8)` · `Tomcat h2c DoS & PyPI Malware` · `CircleCI MCP 0.19.2 & 3 WP 9.8` · `17/17 Suites · 0 FP`

### Next.js 10-CVE, CISA KEV RCE, Tomcat h2c & PyPI Supply-Chain Malware (Pro)

- Next.js Dec 15, 2026 Security Release (`nextjs-dec2026-security`, 10 CVEs: 8 High, 1 Med, 1 Low): flags vulnerable `16.x < 16.5.2` (fixed `16.5.2`) and `15.x < 15.5.31` (fixed `15.5.31`) across `package.json` and npm/pnpm/yarn/bun lockfiles covering App Router cross-origin `<Link>` prefetch XSS, Image Optimization TIFF/PNG DoS, streaming Route Handler `HEAD` memory DoS, and unsafe `distDir` Server Action encryption-key exposure.
- ONLYOFFICE Workspace ViewState RCE (`onlyoffice-viewstate-rce-kev`, `CVE-2026-142119`, CVSS 9.8, CISA KEV Dec 15, 2026): flags `onlyoffice/communityserver` and `onlyoffice/workspace` container tags `<= 12.8.x` (fixed `12.9.0`) vulnerable to unauthenticated ASP.NET ViewState deserialization RCE on Linux/Mono.
- Apache Tomcat Cleartext HTTP/2 `h2c` DoS (`tomcat-h2c-dos-dec2026`, `CVE-2026-135103`): flags `11.0.0–11.0.29` (fixed `11.0.30`), `10.1.0–10.1.62` (fixed `10.1.63`), and `9.0.20–9.0.124` (fixed `9.0.125`) across Dockerfiles, Compose/K8s YAML, `pom.xml`, `build.gradle*` (`tomcat-embed-core`/`tomcat-coyote`), and optional read-only Linux host checks.
- Mid-Dec 2026 PyPI Supply-Chain Malware (`pypi-dec2026-supplychain-malware`): flags compromised `pyxcp` `0.31.1` & `0.31.2` (Endor Labs hijacked Trusted Publishing import-time dropper stealing SSH/env/cloud credentials; last clean `0.31.0`) and `anthropic-utils` (`MAL-2026-21797` credential stealer) across Python manifests, lockfiles, and Dockerfiles.

### CircleCI MCP Server 0.19.2 Upgrade & 3 WordPress CVSS 9.8 Plugins (Pro)

- Upgraded `mcp-circleci-server-cmdi` threshold to `< 0.19.2` covering `CVE-2026-95856` (CMDi `< 0.16.1`), `CVE-2026-95857` (CVSS 8.8 path traversal `< 0.19.1`), and `CVE-2026-95858` (CVSS 9.0 Host/Origin auth bypass `< 0.19.2` with `REQUIRE_REQUEST_TOKEN=false` on non-loopback), plus package deprecation guidance (`https://mcp.circleci.com/v1/mcp`).
- Expanded `wp-plugin-vulnerable` with 3 Dec 14–15, 2026 CVSS 9.8 WordPress plugins: **Front End Users** (`<= 3.2.35`, `CVE-2026-83529` unauthenticated ATO / privilege escalation, fixed `3.2.36`), **VikAppointments** (`<= 1.2.24`, `CVE-2026-145201` unauthenticated arbitrary file upload / RCE, fixed `1.2.25`), and **WP User Frontend** (`<= 4.3.15`, `CVE-2026-135648` unauthenticated privilege escalation / ATO, fixed `4.3.16`).

### Community Edition (MIT) & Bilingual Docs Sync

- Bumped SecScan Community (MIT) to `v2.22.0` (`226` core rules, `29` secret signatures, `3`-language taint, `16` autofixes, `17` recipes, `0` regressions in `selftest_free.py`) and synchronized bilingual `README.md`, `README.ar.md`, `SKILL.md`, `BENCHMARKS.md`, and `CHANGELOG.md`.

---

## [v2.21.0] - 2026-12-14 (Pro + Community MIT)

**Dec 14, 2026 Active Supply-Chain, MCP/n8n & WordPress Threat Update (593 Pro Rules): zotero-mcp-server Malware (MAL-2026-21771), Popup Maker WP Supply Chain (600k+ Sites), n8n-mcp/n8n Core RCE, gsd-core & 2 WP CVSS 9.8 Upgrades**

Rapid threat-intelligence update expanding SecScan Pro from 588 to 593 unique static and taint rules (+5 new verified rules + 2 WordPress CVSS 9.8 upgrades + Vite /_sw_rpc AI credential-stealer IOC) covering the active zotero-mcp-server PyPI/GHCR supply-chain malware (MAL-2026-21771), Popup Maker WordPress supply-chain compromise (600k+ active installs, fixed 1.25.0), n8n-mcp cross-tenant IDOR (CVE-2026-54052, CVSS 9.6), n8n Core deprecated-node RCE (CVE-2026-119408), open-gsd/gsd-core MCP path traversal (CVE-2026-150804, CVSS 9.4), upgraded The Events Calendar (CVE-2026-78006, CVSS 9.8 -> 6.17.4.1) & OpenID Connect Generic Client (CVE-2026-143989 -> 3.11.7), while preserving 0 false positives across all 16 Pro suites and Community MIT.

**Highlights:** `593 Pro Rules` · `zotero-mcp Malware (MAL-2026-21771)` · `Popup Maker Supply Chain (600k+)` · `n8n-mcp IDOR (CVSS 9.6) & n8n RCE` · `gsd-core (CVSS 9.4) & Vite /_sw_rpc` · `16/16 Suites · 0 FP`

### Active Supply-Chain Malware & MCP / n8n Advisories (Pro)

- `zotero-mcp-server` PyPI & GHCR Supply-Chain Malware (`mcp-zotero-supplychain-malware`, `MAL-2026-21771`): flags compromised cryptographically attested PyPI releases `0.18.1` & `0.18.2`, poisoned GHCR tags (`ghcr.io/54yyyu/zotero-mcp:latest|0.18|0.18.1|0.18.2`), unpinned MCP configs, and active dropper/C2 IOCs (last clean release `0.18.0`).
- Popup Maker WordPress Supply-Chain Compromise (`wp-popup-maker-supplychain`, Wordfence PSA Dec 2026, 600k+ sites): flags vulnerable Core `1.17.1–1.24.0` (fixed `1.25.0`; warns to update via WP-CLI without opening `wp-admin`) plus dropped backdoor artifacts (`WP Uploads Manager` / `wp-uploads-manager`, `xjox-*.php`, `xjox_hb` cron, `Notice ID 491648` feed IOCs).
- `n8n-mcp` Cross-Tenant Workflow & Secret IDOR (`mcp-n8n-tenant-idor`, `CVE-2026-54052`, CVSS 9.6): flags `< 2.56.1` (fixed `2.56.1`) and unpinned multi-tenant HTTP deployments (`ENABLE_MULTI_TENANT=true`) leaking/wiping other tenants' workflow backups and embedded API keys/Bearer tokens.
- `n8n` Core Deprecated-Node RCE (`n8n-deprecated-node-rce`, `CVE-2026-119408`, CVSS 8.8): flags `< 2.42.6`, `2.43.x < 2.43.3`, and `3.x < 3.0.1` (fixed `2.42.6` / `2.43.3` / `3.0.1`) across Docker/npm configs plus exported workflow JSON referencing hidden main-process RCE nodes (`n8n-nodes-base.function`, `functionItem`, `@n8n/n8n-nodes-langchain.code`).
- `open-gsd/gsd-core` MCP Path Traversal (`mcp-gsd-core-traversal`, `CVE-2026-150804`, CVSS 9.4): flags `1.7.0–1.24.0` (`createStateIO` arbitrary host file read/overwrite; fixed `1.25.0`).

### WordPress CVSS 9.8 Upgrades & Vite Post-Exploitation IOC (Pro)

- Upgraded `wp-plugin-vulnerable` for **The Events Calendar** (`CVE-2026-78006`, CVSS 9.8, 700k+ installs: `<= 6.17.4` unauthenticated PHP Object Injection / RCE via `is_safe_widget_instance` bypass & pending comment `do_blocks()`, fixed `6.17.4.1`) and added **OpenID Connect Generic Client** (`CVE-2026-143989`, CVSS 9.8: `< 3.11.7` privilege escalation / account takeover, fixed `3.11.7`).
- Expanded `vite-devserver-rce-kev` (`CVE-2026-140097`, CISA KEV) to detect the actively deployed `/_sw_rpc` backdoor IOC stealing AI coding CLI & cloud credentials (Claude Code, Codex, Gemini CLI, Antigravity, AWS/Docker/K8s).

### Community Edition (MIT) & Bilingual Docs Sync

- Bumped SecScan Community (MIT) to `v2.21.0` (`226` core rules, `29` secret signatures, `3`-language taint, `16` autofixes, `17` recipes, `0` regressions in `selftest_free.py`) and synchronized bilingual `README.md`, `README.ar.md`, `SKILL.md`, `BENCHMARKS.md`, and `CHANGELOG.md`.

---

## [v2.20.0] - 2026-12-13 (Pro + Community MIT)

**Dec 13, 2026 AI/MCP & WordPress Threat Update (588 Pro Rules): Docker MCP Gateway Auth Bypass & Host Escape (CVE-2026-76092/76099), Anthropic mcp-server-git RCE & 2 WordPress Plugins**

Rapid threat-intelligence update expanding SecScan Pro from 586 to 588 unique static and taint rules (+2 new verified AI/MCP rules + 2 newly disclosed WordPress plugin advisories) covering Docker MCP Gateway container-mode auth bypass & Docker socket host root escape (CVSS 9.2 / 9.0), Anthropic official mcp-server-git repo-controlled RCE (< 2026.12.5 + unscoped --repository check), and WordPress GamiPress & miniOrange Secure MCP Server advisories while preserving 0 false positives across all 15 Pro suites and Community MIT.

**Highlights:** `588 Pro Rules` · `Docker MCP Gateway (CVSS 9.2)` · `Host Root Escape (CVE-2026-76099)` · `mcp-server-git RCE (GHSA-3r4g)` · `GamiPress & miniOrange MCP` · `15/15 Suites · 0 FP`

### AI Agent & Model Context Protocol (MCP) Critical Pack (Pro)

- Docker MCP Gateway Auth Bypass & Host Root Escape (`docker-mcp-gateway-auth-bypass`, `CVE-2026-76092` CVSS 9.2 / `CVE-2026-76099` CVSS 9.0): flags `docker/mcp-gateway` `0.25.0..<0.43.1` (fixed `0.43.1`) across Dockerfiles, Compose, K8s YAML, `go.mod`, and MCP configs where container mode omits Bearer-token auth middleware (`/sse`, `/mcp`) and `mcp-add`/`mcp-config-set` allow Docker socket bind-mount host escape.
- Official MCP `mcp-server-git` Repo-Controlled RCE (`mcp-server-git-rce`, `GHSA-3r4g-w7c3-fqrx`, MCP Reference Servers `< v2.7.0`): flags `mcp-server-git < 2026.12.5` (fixed `2026.12.5`) across `requirements*.txt`, `pyproject.toml`, `uv.lock`, `poetry.lock`, Dockerfiles, and MCP configs (covering repo-local `gpg.program` command injection, filter drivers, malicious submodules, `core.worktree` escapes, plus unscoped MCP launches omitting `--repository`).

### WordPress Dec 13 Plugin Advisories (Pro)

- Expanded `wp-plugin-vulnerable` with 2 newly disclosed advisories: `GamiPress <= 8.2.4` (`CVE-2026-135624` / `CVE-2026-135623` unauthenticated user earnings & private/password-protected post exposure `<= 8.1.8`, `CVE-2026-149596` Author+ SQL injection via `query_args[parent_post_type][]` `<= 8.2.4`, `CVE-2026-149128` Stored XSS `<= 8.2.3`, fixed `8.2.5`) and `miniOrange Secure MCP Server <= 1.5.12` (`CVE-2026-148796` CSRF enabling unauthorized MCP command processing, fixed `1.5.13`).

### Community Edition (MIT) & Bilingual Docs Sync

- Bumped SecScan Community (MIT) to `v2.20.0` (`226` core rules, `29` secret signatures, `3`-language taint, `16` autofixes, `17` recipes, `0` regressions in `selftest_free.py`) and synchronized bilingual `README.md`, `README.ar.md`, `SKILL.md`, `BENCHMARKS.md`, and `CHANGELOG.md`.

---

## [v2.19.0] - 2026-12-13 (Pro + Community MIT)

**Dec 11–13, 2026 Active KEV & Zero-Day Update (586 Pro Rules): Vite CISA KEV RCE, Python orjson Zero-Day, PostgreSQL Anonymizer CVSS 9.9 & CircleCI MCP**

Rapid threat-intelligence update expanding SecScan Pro from 582 to 586 unique static and taint rules (+4 new verified rules + 5 newly disclosed WordPress plugin advisories) covering actively exploited Vite/Vite Plus dev-server RCE (CISA KEV 11 Dec), the unpatched Python orjson zero-day disclosed by Trail of Bits & OpenAI, PostgreSQL Anonymizer CVSS 9.9 superuser RCE, and CircleCI MCP Server command injection while preserving 0 false positives across all 14 Pro suites and Community MIT.

**Highlights:** `586 Pro Rules` · `Vite CISA KEV (CVE-2026-140097)` · `Python orjson Zero-Day` · `PG Anonymizer CVSS 9.9` · `CircleCI MCP CMDi (9.5)` · `5 New WordPress Plugins`

### Active CISA KEV & Critical Zero-Day Pack (Pro)

- Vite / Vite Plus Dev-Server RCE (`vite-devserver-rce-kev`, `CVE-2026-140097`, CVSS 9.1, CISA KEV 11 Dec 2026 — active Havoc Demon exploitation): flags `vite` `4.0.0–6.4.5`, `7.0.0–7.3.7`, `8.0.0–8.1.6`, `8.2.0–8.2.4`, `8.3.0–8.3.6` (fixed `6.4.6` / `7.3.8` / `8.1.7` / `8.2.5` / `8.3.7`) and `vite-plus < 1.5.1` (fixed `1.5.1`) across npm/pnpm/yarn/bun manifests & lockfiles.
- Python `orjson` Unpatched Zero-Day (`py-orjson-cache-poison-rce`, `CVE-2026-111182`, Trail of Bits & OpenAI): flags `orjson` `2.0.10–3.13.0` weak 64-bit hash deserialization cache poisoning (cross-request JWT/state leaks) & serializer overflow (`no fixed build listed` — recommends migrating to stdlib `json`).
- PostgreSQL Anonymizer Superuser RCE (`pg-anonymizer-privesc-rce`, `CVE-2026-136494`, CVSS 9.9): flags `postgresql_anonymizer` `0.10.0..<3.4.0` (`SECURITY DEFINER` superuser RCE; fixed `3.4.0`) across Dockerfiles/compose and SQL `CREATE EXTENSION anon VERSION`.
- CircleCI MCP Server Command Injection (`mcp-circleci-server-cmdi`, `CVE-2026-95856`, CVSS 9.5): flags `@circleci/mcp-server-circleci < 0.16.1` (fixed `0.16.1`) across npm manifests/lockfiles & MCP configs.

### WordPress Dec 11–13 Plugin Advisories (Pro)

- Expanded `wp-plugin-vulnerable` with 5 newly disclosed advisories: `Events Manager <= 7.4.3` (`CVE-2026-92614`, OAuth2 Admin ATO, fixed `7.4.4`), `Sucuri Security <= 2.8.1` (`CVE-2026-93837` / `116510`, SiteCheck Stored XSS, fixed `2.8.2`), `My Calendar` (`CVE-2026-104798`, multi-branch Priv Esc, fixed `3.4.25` / `3.5.22` / `3.6.18` / `3.7.18` / `3.8.8`), `Simple User Registration <= 6.9` (`CVE-2026-9020`, Unauth Priv Esc), and `wpDataTables <= 6.6.1.2` (`CVE-2026-132253`, Subscriber+ Arbitrary File Upload).

### Community Edition (MIT) & Bilingual Docs Sync

- Bumped SecScan Community (MIT) to `v2.19.0` (`226` core rules, `29` secret signatures, `3`-language taint, `16` autofixes, `17` recipes, `0` regressions in `selftest_free.py`) and synchronized bilingual `README.md`, `README.ar.md`, `SKILL.md`, `BENCHMARKS.md`, and `CHANGELOG.md`.

---

## [v2.18.0] - 2026-12-12 (Pro + Community MIT)

**Dec 9–12, 2026 Threat Database Update (582 Pro Rules): Apache h2oodwink, NGINX 6-CVE, Samba, Kubernetes, OpenSSL, IIS KEV, PyPI DevGating & 7 CVSS 9.8 WordPress Plugins**

Curated threat-intelligence refresh expanding SecScan Pro from 571 to 582 unique static and taint rules (+11 new verified rules + 7 newly disclosed CVSS 9.8 WordPress plugins + CISA KEV updates) while preserving 100% of verified OWASP & Vibe-Coding benchmark recall and 0 false positives across all 13 Pro test suites and Community MIT (226 rules).

**Highlights:** `582 Pro Rules` · `Apache h2oodwink (CVE-2026-137827)` · `NGINX 6-CVE (1.30.9 / 1.31.11)` · `Samba 10 Dec (CVSS 9.8)` · `K8s & OpenSSL Dec 2026` · `IIS CISA KEV + PyPI DevGating`

### Server, Container, Cloud & Runtime CVEs (Pro)

- Apache HTTP Server `mod_http2` "h2oodwink" (`host-apache-h2oodwink-rce`, `CVE-2026-137827`, CVSS 9.8): flags `2.4.17–2.4.71` when HTTP/2 + reverse-DNS directives (`HostnameLookups`, `Require host`, hostname `Allow from`) are active across Dockerfiles/compose and Linux hosts (fixed `2.4.72`; honors distro changelogs).
- NGINX 9 Dec 6-CVE Security Update (`host-nginx-dec2026-security`, `CVE-2026-141133`, `137663`, `141128`, `141132`, `141135`, `141138`): flags `$document_root` uninitialized memory disclosure, subrequest/HTTP3 UAF, `underscores_in_headers` overflow, mp4 overflow, and TLS 1.3 keepalive crash below Stable `1.30.9` / Mainline `1.31.11`.
- Samba 10 Dec Security Release (`host-samba-dec2026-hijack`, `CVE-2026-120972` CVSS 9.8 / `CVE-2026-110538` / `CVE-2026-126983`): SMB session reauthentication hijack, AD LDAP `@MODULES` domain takeover, and AES-128-GMAC nonce reuse (fixed `4.25.3` / `4.24.10` / `4.23.14`).
- Kubernetes & `client-go` Dec 2026 (`k8s-dec2026-controlplane-rce`, `CVE-2026-124275` / `126533`): `kube-apiserver` / `k8s.io/client-go` CRD `jsonPath` `range` data race RCE & `kube-controller-manager` GC ServiceAccount token disclosure (fixed `1.37.4` / `1.36.8` / `1.35.12`; also flags CRD `additionalPrinterColumns` `range` triggers).
- OpenSSL Dec 2026 Advisories (`host-openssl-dec2026-ech`, `CVE-2026-120665` ECH verification bypass / `120666` AES-SIV / `123780`): fixed `4.1.1` / `4.0.4` / `3.5.10` / `3.0.24`.
- Microsoft IIS / ASP.NET Path Equivalence Zero-Day (`dotnet-iis-path-equiv-bypass`, `CVE-2026-105519`, CISA KEV 10 Dec 2026): detects `web.config` combining ASP.NET Forms Auth + `<authorization>` rules with Microsoft 10 Dec OOB KB remediation + mandatory reboot + `<machineKey>` rotation.

### Supply Chain, AI/MCP & Web App Advisories (Pro)

- PyPI "DevGating" Supply-Chain Malware (`pypi-devgating-malware`): detects all 8 paired malicious packages across Python dependency manifests/lockfiles plus orphaned `py_abi2-log.pth` persistence hooks.
- Pydantic AI & MCP Ecosystem (`ai-pydantic-ai-mcp-leak`, `mcp-ecosystem-dec2026-vuln`): flags `pydantic-ai`/`pydantic-ai-slim` `2.57.0–2.79.0` MCP Apps credential leak (`GHSA-h696-j8vf-685g`, fixed `2.80.0`), MetaMCP `<= 2.4.22` cross-tenant tool IDOR (`CVE-2026-149103`), and `concord-mcp` `0.3.0..<0.7.2` E2EE downgrade (`CVE-2026-150263`, fixed `0.7.2`).
- Laravel Wave 2, WWBN AVideo & 7 WordPress CVSS 9.8 Plugins: added `php-laravel-dec2026-batch2` (`CVE-2026-142626`, fixed `13.46.0` / `12.76.0`), `php-avideo-auth-bypass` (`CVE-2026-145051`, fixed `29.9.0`), 7 WordPress CVSS 9.8 plugins (`CartBounty < 8.12`, `Icegram Collect < 1.3.23`, `JetAppointment <= 2.5.3`, `GiveWP < 4.20.0`, `The Events Calendar <= 6.17.3`, `Elementor Pro <= 4.2.1`, `Slider Future <= 1.0.5`), and TeamCity `CVE-2026-136858` CISA KEV update.

### Community Edition (MIT) & Bilingual Docs Sync

- Bumped SecScan Community (MIT) to `v2.18.0` (`226` core rules, `29` secret signatures, `3`-language taint, `16` autofixes, `17` recipes, `0` regressions in `selftest_free.py`) and synchronized bilingual `README.md`, `README.ar.md`, `SKILL.md`, `BENCHMARKS.md`, and `CHANGELOG.md`.

---

## [v2.17.0] - 2026-12-11 (Pro + Community MIT)

**Engine 2 (`secscan graph` Offline Codebase Knowledge & Attack-Surface Graph) + Bonus `secure-fullstack-architect` Pro AI Skill (3 Pro Skills Total)**

Major dual-engine expansion for SecScan Pro while preserving 100% of verified v2.16.0 OWASP & Vibe-Coding benchmark recall (571 Pro rules / 226 Community MIT rules, 0 false positives): introduces Engine 2 (`secscan graph`), a zero-dependency pure Python 3 stdlib codebase knowledge and attack-surface graph builder with interactive offline visualization, God Node & Blast Radius ranking, Attack Path tracing, and 70–85% LLM token savings, alongside a 3rd Pro AI Agent Skill (`secure-fullstack-architect`) shipping 14 senior 2026 production architecture & OWASP Top 10:2025 playbooks.

**Highlights:** `Engine 2: secscan graph` · `God Nodes & Attack Paths` · `70–85% LLM Token Savings` · `3 Pro AI Skills` · `14 OWASP Top 10:2025 Playbooks` · `571 Pro / 226 Free Rules`

### Engine 2 — secscan graph: Offline Codebase Knowledge & Attack-Surface Graph (Pro)

- Added a pure Python 3 standard-library graph engine (zero `pip install`, zero vector DB, `0` bytes uploaded) that maps imports, functions, HTTP routes, SQL tables, and Firebase/Dockerfile/Nginx infrastructure configs across repositories.
- Ranks architectural God Nodes and transitive Blast Radius, overlays real SecScan SAST/taint/secret findings directly onto affected graph nodes, and traces end-to-end Attack Paths.
- Generates three offline artifacts per run — `secscan-graph.html` (interactive offline browser visualizer), `GRAPH_REPORT.md` (condensed architectural & security context cutting Cursor and Claude Code prompt tokens by `70–85%`), and machine-readable `secscan-graph.json` — plus instant `--query <symbol>` CLI lookups and a 1-click Codebase Graph tab in the `127.0.0.1` Local Web Console.

### Bonus 3rd Pro AI Agent Skill — secure-fullstack-architect (Pro)

- Expanded SecScan Pro from `2` to `3` dedicated AI Agent Skills installed in one command (`python3 install.py --ide all`) across Antigravity, Claude Code, Cursor, Windsurf, and OpenAI Codex CLI: `scan-audit-fix`, `surface-pentest-harden`, and `secure-fullstack-architect` (`14` senior 2026 OWASP Top 10:2025 playbooks + zero-dependency `i18n_audit.py` CI gate).

### Community Edition (MIT) & Bilingual Docs Sync

- Bumped SecScan Community (MIT) to `v2.17.0` (`226` core SAST rules, `29` secret signatures, `3`-language taint, `16` autofixes, `17` fix recipes) and added 1080p Studio Motion EN/AR demo GIFs.

---

## [v2.16.0] - 2026-12-11 (Pro + Community MIT)

**571-Rule World-Class Expansion: Vibe-Coding BaaS, Weak Crypto & --pqc Post-Quantum Crypto-BOM, Deep Go/Java/C# Taint, IaC & Solidity**

Massive 4-pack release jumping SecScan Pro from 504 to 571 static & taint rules (22 mechanical autofixes, 24 vetted fix recipes): adds Vibe-Coding BaaS auditing (Firebase firestore.rules/storage.rules, Supabase RLS/service_role, Next.js App Router/Middleware, Gemini Live API ephemeral tokens), always-on weak cryptography + opt-in `--pqc` Post-Quantum Cryptography Crypto-BOM (NIST IR 8547 / FIPS 203–205) with live TLS protocol/cipher probing & 1-click Local Web UI toggle, deep Go/Java/C# taint + GitLab CI/CloudFormation/Helm/Terraform IaC rules, Solidity (`.sol`) Web3 + Ruby/Rust/Swift/C++ hardening, and complete ReDoS elimination across both Pro and Community MIT.

**Highlights:** `571 Pro Rules` · `22 Autofixes · 24 Recipes` · `--pqc Crypto-BOM` · `Firebase/Supabase/Gemini` · `Solidity + Deep Go/Java/C#` · `0 ReDoS Backtracking`

### Pack 1 — Vibe-Coding BaaS, Next.js & Gemini Live API (Pro)

- Added 13 Vibe-Coding BaaS rules + 3 fix recipes (`firebase-rules`, `supabase-rls`, `gemini-live-ephemeral`): audits `firestore.rules` & `storage.rules` (`allow read, write: if true`, auth-only without ownership, missing `hasOnly()` mass-assignment, `write:` create/update mismatch, unvalidated Storage upload sizes), Supabase `service_role` exposure & missing RLS, Next.js `NEXT_PUBLIC_` secret leaks / Server Actions auth / middleware bypass, and client-side Gemini Live API key exposure (enforcing server-minted ephemeral tokens).
- Fixed ES6 shorthand detection (`new GoogleGenAI({ apiKey })`) and scoped JSON checks to deployment config manifests to guarantee zero false positives.

### Pack 2 — Classic Weak Cryptography + Opt-In --pqc Post-Quantum Crypto-BOM (Pro)

- Added 7 always-on weak cryptography rules (RSA `<2048` with context-aware multi-language autofix, RSA PKCS#1 v1.5 decryption/oracle, weak password KDFs `pbkdf2_hmac`/`pbkdf2Sync`/`hash_pbkdf2` <600k iterations, static/zero IVs & AES-GCM nonce reuse, non-CSPRNG PRNG token generators across JS/PHP/Python, ECDSA small curves, and `ssl.PROTOCOL_TLSv1`/disabled TLS checks).
- Added opt-in `--pqc` CLI flag, `.secscan.json` `"pqc": true`, and 1-click **Post-Quantum Crypto-BOM** toggle in the `127.0.0.1` Local Web Console: 4 inventory rules mapping RSA, ECDSA/ECDH/Ed25519, DH/DSA, and OpenSSL TLS configs against NIST IR 8547 / FIPS 203–205 (ML-KEM / ML-DSA / hybrid `X25519MLKEM768`) with the `crypto-pqc` migration recipe.
- Upgraded `secscan.py probe` with live TLS protocol & cipher-suite auditing (flags deprecated SSLv2/3, TLS 1.0/1.1, and RC4/3DES/DES/NULL/EXPORT/CBC suites while reporting negotiated TLS 1.3 cipher suites).

### Pack 3 & 4 — Deep Go/Java/C# Taint, IaC/CI, Solidity (.sol) & Multi-Lang Hardening (Pro)

- Added 16 deep source-to-sink taint rules across 29 matchers in Go (SQLi, cmdi, SSRF, traversal, Gin/Echo XSS), Java/Kotlin (SQLi, ProcessBuilder, JNDI/deserialization, SSRF, XXE, traversal), and C#/.NET (SqlCommand, Process.Start, BinaryFormatter, SSRF, traversal).
- Added 7 IaC/CI rules across GitLab CI, CloudFormation, Helm, and Terraform (with 2 mechanical autofixes) plus 8 Solidity (`.sol`) Web3 smart contract rules (reentrancy, `tx.origin`, unchecked `delegatecall`, `selfdestruct`, floating pragma autofix, uninitialized proxy, weak block randomness, unchecked `call` return) and the `solidity` fix recipe.
- Deepened Ruby (+3: YAML/Marshal/send), Rust (+3: unsafe FFI/Command/unwrap), Swift/iOS (+3 incl. WKWebView/ObjC file access with 2 autofixes), and C/C++ (+3: unsafe `strcpy`/`gets`, `system()`, format strings).

### Complete ReDoS Elimination & SARIF Alignment (Pro + Community MIT)

- Eliminated all remaining catastrophic regex backtracking across BOTH SecScan Pro and SecScan Community (MIT): bounded `GENERIC_SECRET` prefixes, linearized `_QSTR`, and skipped `> MAX_LINE` lines before regex prefiltering — reducing 50 KB single-line minified files from >30s hangs down to `0.018s`.
- Aligned SARIF 2.1.0 driver `informationUri` to `https://getsecscan.com` and verified `100%` pass across all 12 Pro selftest suites (`selftest_v216.py` + Red-Team QA) and Community MIT `selftest_free.py`.

---

## [v2.15.0] - 2026-12-10 (Pro + Community MIT)

**504-Rule Milestone: MCP SDK Advisories (Python/TS/PHP), Git-Config Persistence, Essential Widgets ATO & Linear Taint Parser Fix**

Crosses 504 static and taint rules in SecScan Pro with official MITRE-verified Dec 2026 advisories across Python, TypeScript, and PHP MCP SDKs, AI-agent `.git/config` hook persistence, WordPress Essential Widgets account takeover, and SaltStack path traversal — plus a linear-time taint parser fix shipped to both Pro and Community MIT editions.

**Highlights:** `504 Pro Rules` · `63 Secret Signatures` · `MCP Python/TS/PHP CVEs` · `Linear-Time Taint Fix` · `226 Community MIT Rules`

### MCP SDK & AI-Agent Supply-Chain Rules (Pro)

- Added `mcp-python-sdk-vuln` (`CVE-2026-109527`): flags Python `mcp` `< 1.29.1` and `2.0.0a1..<2.1.0` unbounded Streamable HTTP/SSE/OAuth request bodies across `requirements*.txt`, `pyproject.toml`, `poetry.lock`, `uv.lock`, and `Pipfile.lock`.
- Added `mcp-ts-sdk-vuln` (`CVE-2026-104850` / `CVE-2026-25536` / `CVE-2026-111767`): flags `@modelcontextprotocol/sdk` OAuth credential disclosure, cross-client data leak, and session isolation flaws across `package.json`, `package-lock.json`, `pnpm-lock.yaml`, `yarn.lock`, and `bun.lock` (fixed `1.32.0` / `2.2.0`).
- Added `mcp-php-sdk-vuln` (`CVE-2026-53965`): flags Composer `mcp/sdk` `>= 0.5.0, < 0.7.1` unbounded `HttpTransport` SSE in-memory buffer DoS.
- Added `supply-git-config-exec` (`CVE-2026-26268` class): inspects repository `.git/config` and committed `.gitconfig` for malicious `core.hooksPath`, custom `core.fsmonitor`, shell `core.sshCommand`/`editor`/`pager`, and `!` `credential.helper` persistence.

### WordPress & Infrastructure Advisories (Pro)

- Expanded `wp-plugin-vulnerable` with `CVE-2026-142685` (WordPress `Essential Widgets <= 3.2.1`, fixed `3.2.2`, unauthenticated Administrator account takeover via `topic_count_scale_callback`).
- Added `py-salt-path-traversal` (`CVE-2026-47799`): flags Salt Project `3006 < 3006.31`, `3007 < 3007.18`, and `3008 < 3008.6` directory traversal across Python manifests, Dockerfiles, and `SECSCAN_NO_HOST`-aware `salt-call --version`.

### Engine Performance Fix (Pro + Community MIT)

- Eliminated catastrophic regex backtracking (ReDoS) in the taint parser string stripper (`_STR_RX` / `_depth`) by switching to an unrolled-loop linear O(N) pattern — cutting scans on complex regex/long-line files from >75s hangs down to milliseconds across both SecScan Pro and SecScan Community (MIT).

---

## [v2.14.0] - 2026-12-10 (Pro + Community MIT)

**SecScan Pro Founder's Edition, Offline 127.0.0.1 Web Console & Community MIT Launch**

Commercial launch of SecScan Pro ($50 one-time) alongside the open-source SecScan Community Edition (MIT) on GitHub. Ships 499 static rules, 63 secret signatures, 6-language taint tracking, Dec 2026 CVE/KEV & MCP supply-chain packs, two Pro AI coding agent skills, and the offline Local Web Console.

**Highlights:** `499 Pro Rules` · `63 Secret Signatures` · `6-Lang Taint` · `226 Community MIT Rules` · `0 Cloud Uploads`

### New Pro Capabilities

- Launched the offline Local Web Console (`secscan_ui.py`) bound strictly to `127.0.0.1` with posture scoring (`0–100`, Grade `A+–F`), severity/confidence filters, redacted previews, and one-click HTML, SARIF 2.1.0, JSON, and Markdown exports.
- Added the `surface-pentest-harden` Pro AI agent skill pairing authorized read-only HTTP surface probing with 5-phase deep audits, Business-Logic Abuse Backlogs, and server hardening playbooks.
- Added multi-IDE installer (`python3 install.py --ide all`) for Cursor, Claude Code, Antigravity, Windsurf, and OpenAI Codex CLI, plus production GitHub Actions SARIF and pre-commit hook templates.
- Added Executive Standalone HTML reports (offline single-file dashboard with charts and print-to-PDF styling) and GitHub Code Scanning SARIF 2.1.0 output.

### 2026 CVE, KEV & Supply-Chain Intelligence (Pro)

- Expanded host and runtime CVE checks with distro changelog backport awareness: GNU `glibc` LPE, Linux kernel KEVs (Copy Fail, Fragnesia, Dec 2026 BPF/TCP), PHP2Shell & PHP-FPM smuggling, NGINX2Root, Apache `mod_http2`, Node.js Broccoli2Shell & Dec 2026 releases, Go Dec 2026 toolchain, Java4Shell, Ruby2Shell, OpenSSH SSHole, PostgreSQL, Redis/Valkey, and .NET/IIS KEVs.
- Added AI/IDE & MCP supply-chain IOC coverage for `.mcp.json` risky tool servers, poisoned agent instruction files (`CLAUDE.md`, `AGENTS.md`, `.cursorrules`, `SKILL.md`), `binding.gyp` install-time execution, GitHub Actions secret stealers, and compromised npm/PyPI/WordPress packages.
- Expanded CMS and framework advisory rules across React Server Components / Next.js, Vite, WordPress Core/plugins, Drupal, Laravel, Symfony, Django, FastAPI, Spring Security, and GeoServer.

### Community Edition (Free · MIT on GitHub)

- Published open-source `DimaJahiz/secscan` (`v2.14.0`, MIT License) with 226 core SAST rules, 29 essential secret signatures, 3-language sanitizer-aware taint (PHP, JS/TS, Python), 16 mechanical autofixes, 17 vetted fix recipes, and Vibe Coding security skill (`SKILL.md`).

---

## [v2.13.0] - 2026-11-28 (Engine & Live Probe)

**Authorized Read-Only HTTP Surface Probe, 3-Gate Patch Verification & Git-Diff Mode**

Introduced strictly authorized read-only HTTP surface auditing (`secscan.py probe`), isolated 3-gate patch verification (`patch-check`), external SARIF multi-scanner deduplication (`triage`), and merge-base aware PR diff scanning.

**Highlights:** `Read-Only HTTP Probe` · `3-Gate Patch Check` · `SARIF Triage` · `--changed / --staged`

### Live Surface Probing & CI Workflows

- Added `secscan.py probe <url>` (dry-run by default; zero packets without `--yes` and explicit `--allow-host` authorization): audits redirect chains and HTTPS downgrades, TLS certificate validity/expiry (`<14d` / `<30d`), HSTS/CSP (`object-src`, `base-uri`), multi-header `Set-Cookie` (`__Host-`/`__Secure-`), active CORS reflection, `OPTIONS`/`TRACE`, and opt-in `--paths` with soft-404 SPA canary rejection.
- Added `patch-check` to validate unified `.patch` diffs in an isolated temporary copy across three gates: clean apply, target finding resolved with zero regressions, and optional project test command.
- Added `triage` command to deduplicate external SARIF/JSON findings (CodeQL, Semgrep, Trivy, Bandit) and verify source citations.
- Added fast git-diff scanning modes (`--changed`, `--staged`, `--base-ref`) inspecting exact staged git-index blobs for sub-second pre-commit and PR checks.

---

## [v2.12.0] - 2026-11-15 (Engine & Rules)

**6-Language Sanitizer-Aware Taint Engine, Cross-File Route Graph & Cloud/AI Packs**

Doubled taint analysis coverage from 3 to 6 backend languages, added cross-file route-to-handler authorization auditing, and shipped Terraform, Kubernetes, OWASP LLM Top 10, GraphQL, and mobile packs.

**Highlights:** `6-Language Taint` · `Cross-File Route Graph` · `Terraform & K8s IaC` · `OWASP LLM Top 10`

### Static Analysis & Cloud Coverage

- Expanded sanitizer-aware source-to-sink taint engine (`TSPEC`) to 6 languages: PHP, JavaScript/TypeScript, Python, Go, Java/Kotlin, and C#/.NET across SQLi, XSS, LFI/Path Traversal, Command Injection, SSRF, Open Redirect, Deserialization, SSTI, and XXE.
- Added Cross-File Route & Auth-Coverage Graph Auditor (`smart-crossfile-unauth-mutation`) linking route registrations to exported handler symbols across files to flag unauthenticated state mutations.
- Added Enterprise & Mobile packs for Rust, Swift/iOS, C/C++, Ruby on Rails, Flutter/Dart, Kotlin/Android, Terraform (`.tf`), Kubernetes manifests, GraphQL introspection/depth checks, and OWASP LLM Top 10 execution sinks.

---

## [v2.11.0] - 2026-11-01 (Secrets & Redaction)

**63-Signature Secrets Engine, Git History Scanning & Strict Auto-Redaction**

Hardened credential leak detection across AI, cloud, payment, and package-registry providers with local `git log` history scanning, Shannon entropy scoring, and guaranteed value redaction across all outputs.

**Highlights:** `63 Secret Rules` · `Git --history Scan` · `Auto-Redaction` · `--pedantic Opt-In`

### Secret Detection & Noise Reduction

- Expanded fixed-format credential signatures to cover Stripe, AWS, GCP/Firebase, Azure SAS, Cloudflare, Vercel, Supabase, OpenAI, Anthropic, HuggingFace, Groq, Perplexity, xAI, GitHub PATs, GitLab, npm, PyPI, RubyGems, HashiCorp Vault, Doppler, PlanetScale, Databricks, Linear, Sentry, Grafana, Datadog, Slack, Discord, Telegram, Resend, SendGrid, and PEM/JWT keys.
- Added `--history` mode to inspect local `git log` commits offline for leaked secrets that were removed from HEAD without credential rotation.
- Enforced automatic partial redaction (`sk_l****`) across terminal, JSON, Markdown, SARIF, and HTML outputs so raw secrets are never echoed into AI agent contexts or CI logs.
- Moved noisy style hygiene checks behind `--pedantic` opt-in so default scans stay high-signal on real repositories.

---

## [v2.10.0] - 2026-10-18 (Core Foundation)

**Zero-Dependency Python 3 Architecture & Verified Single-Diff Autofix Engine**

Established the pure Python 3.8+ standard-library scanning engine with superset regex prefiltering, human-in-the-loop single-diff autofix, automatic timestamped backups, and syntax-verified rollback.

**Highlights:** `Python 3.8+ Stdlib` · `Zero Dependencies` · `Apply / Undo Rollback` · `Baseline Support`

### Core Architecture

- Engineered single-runtime zero-dependency execution (`python3 secscan.py`) with file-level superset regex prefiltering and fast-skip taint indexing for sub-second scans.
- Added human-in-the-loop single-diff remediation (`apply <id>` / `undo`) with automatic backups under `.secscan/backup/`, language syntax verification (`php -l`, `node --check`, `py_compile`), and automatic rollback on syntax errors.
- Added `.secscan.json` project config, `.secscan-baseline.json` suppression baselines, and inline `secscan-ignore` annotations with required justification.

---
