# Changelog

All notable releases for **SecScan Community (MIT)** and **SecScan Pro** are documented here.

- **Full Web Changelog & SHA-256 Verification:** https://getsecscan.com/changelog.html
- **Weekly Pro Releases (Customer Portal):** https://getsecscan.com/download.php
- **Upgrade to SecScan Pro (First 100 Only: $50 One-Time + Lifetime Updates; then $100 + $29/yr update fees):** https://getsecscan.com/#pricing

---

## [v2.17.0] - 2026-12-11 (Pro + Community MIT)

**Engine 2 (`secscan graph` Offline Codebase Knowledge & Attack-Surface Graph) + Bonus `secure-fullstack-architect` Pro AI Skill (3 Pro Skills Total)**

Major dual-engine expansion for **SecScan Pro** while preserving 100% of verified `v2.16.0` OWASP & Vibe-Coding benchmark recall (`571` Pro rules / `226` Community MIT rules, `0` false positives): introduces **Engine 2 (`secscan graph`)**, a zero-dependency pure Python 3 stdlib codebase knowledge and attack-surface graph builder with interactive offline visualization, God Node & Blast Radius ranking, Attack Path tracing, and `70–85%` LLM token savings, alongside a **3rd Pro AI Agent Skill (`secure-fullstack-architect`)** shipping `14` senior 2026 production architecture & OWASP Top 10:2025 playbooks.

**Highlights:** `Engine 2: secscan graph` · `God Nodes & Attack Paths` · `70–85% LLM Token Savings` · `3 Pro AI Skills` · `14 OWASP Top 10:2025 Playbooks` · `571 Pro / 226 Free Rules`

### Engine 2 — `secscan graph`: Offline Codebase Knowledge & Attack-Surface Graph (Pro)

- Added a pure Python 3 standard-library graph engine (zero `pip install`, zero vector DB, `0` bytes uploaded) that maps imports, functions, HTTP routes, SQL tables, and Firebase/Dockerfile/Nginx infrastructure configs across repositories.
- Ranks architectural **God Nodes** and transitive **Blast Radius**, overlays real SecScan SAST/taint/secret findings directly onto affected graph nodes, and traces end-to-end **Attack Paths**.
- Generates three offline artifacts per run — `secscan-graph.html` (interactive offline browser visualizer), `GRAPH_REPORT.md` (condensed architectural & security context cutting Cursor and Claude Code prompt tokens by `70–85%`), and machine-readable `secscan-graph.json` — plus instant `--query <symbol>` CLI lookups.

### Bonus 3rd Pro AI Agent Skill — `secure-fullstack-architect` (Pro)

- Expanded SecScan Pro from `2` to **`3` dedicated AI Agent Skills** installed in one command (`python3 install.py --ide all`) across Antigravity, Claude Code, Cursor, Windsurf, and OpenAI Codex CLI:
  1. `scan-audit-fix` — Pro offline SAST (`571` rules, `63` secrets, `6`-language taint), `22` autofixes, `24` recipes, `--pqc` Crypto-BOM, and `secscan graph` integration.
  2. `surface-pentest-harden` — Authorized read-only HTTP/TLS surface prober and header/cookie/CORS hardening playbooks.
  3. **`secure-fullstack-architect` (NEW)** — `14` senior 2026 production architecture & OWASP Top 10:2025 engineering playbooks covering Next.js 15/16 & React 19, Node.js/TS, Python/FastAPI, PHP 8.4/8.5, PostgreSQL RLS/MySQL/Redis, REST RFC 9457, Docker/Nginx, Tailwind v4/WCAG 2.2, i18n/RTL + `i18n_audit.py`, Java 25, .NET 10, C++23, and Flutter/Android 16 so AI coding agents generate hardened code on the first try.

### Community Edition (MIT) & Bilingual Docs Sync

- Bumped SecScan Community (MIT) to `v2.17.0` (`226` core SAST rules, `29` secret signatures + auto-redaction, `3`-language taint, `16` autofixes, `17` fix recipes, `scan-audit-fix` skill, pure Python 3 stdlib, `0` bytes uploaded) with zero regressions across `selftest_free.py`.
- Synchronized English (`README.md`), Arabic RTL (`README.ar.md`), `SKILL.md`, and `CHANGELOG.md` for `v2.17.0` and verified `100%` parity with reproducible `v2.16.0` OWASP benchmark coverage.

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
