# SecScan `v2.16.0` — Verified Reproducible Benchmarks

> All measurements below were executed **100% offline** (`0` bytes uploaded, zero external dependencies, pure Python 3.12 stdlib) on unmodified upstream commits of official OWASP vulnerable applications plus a reproducible 2026 multi-stack Vibe-Coding & Crypto/Web3 suite.

## Summary Results (`v2.16.0`)

| Benchmark Target | Exact Commit / Stack | Community MIT (`226` rules) | **SecScan Pro (`571` rules)** | **SecScan Pro + `--pqc`** | Coverage (Pro) | Scan Time (Pro) |
|---|---|---:|---:|---:|---|---:|
| **OWASP DVWA** | `502ac15` · PHP (`252` files) | `237` (`104H / 126M / 7L`) | **`249`** (`111H / 127M / 11L`) | `249` (`+0` PQC) | `46` rules · `32` CWEs · `23` autofixes | **`3.53s`** |
| **OWASP Juice Shop** | `9fdb1f8` · TS/Node/Angular (`1,500` files, `56 MB`) | `233` (`177H / 53M / 3L`) | **`296`** (`210H / 63M / 23L`) | **`298`** (`+65` vs Free · `+2` PQC) | `37` rules · `29` CWEs (NoSQL/SQLi taint, Terraform, Solidity) | **`25.2s`** |
| **OWASP WebGoat** | `6c8aa91` · Java/Spring (`1,473` files, `39 MB`) | `453` (`369H / 67M / 17L`) | **`486`** (`381H / 78M / 27L`) | **`495`** (`+42` vs Free · `+9` PQC) | `25` rules · `20` CWEs · `23` autofixes | **`14.3s`** |
| **2026 Vibe-Coding + Crypto/Web3** | Next.js, Firebase, Supabase, Gemini Live, Go, Python, Solidity (`9` files) | `5` (`4H / 0M / 1L`) | **`22`** (`17H / 2M / 3L`) | **`23`** (**`4.6×`** more vs Free) | `22` rules · `15` CWEs | **`0.56s`** |
| **Hardened Production Repos** | `getsecscan.com` PHP 8.4 Backend & Local Web UI | `0` false positives | **`0` false positives** | **`0` false positives** | `0` bytes uploaded | **`0.78s – 1.57s`** |

---

## Notable Real-World Detections by Benchmark

### 1. OWASP DVWA (`digininja/DVWA` @ `502ac15`)
- **Top Pro Detections:** `taint-php-xss` (`41`), `php-post-no-csrf` (`22`), `php-weak-hash` (`21`), `php-error-leak` (`18`), `html-inline-handler` (`13`), `js-innerhtml` (`12`), plus `taint-php-sqli`, `taint-php-cmdi`, `taint-php-lfi`, and `23` single-click mechanical autofixes.
- **Speed:** `1.80s` (Community MIT) / `3.53s` (Pro) across `252` files.

### 2. OWASP Juice Shop (`juice-shop/juice-shop` @ `9fdb1f8`)
- **Top Pro Detections:** `sec-hardcoded-secret` (`109`), `taint-js-nosql` (`30`), `tf-open-ingress-cidr` (`25`), `cfg-unquoted-secret` (`18`), `sol-floating-pragma` (`17`), `taint-js-sqli` (`8`), plus **`+2` PQC Crypto-BOM** RSA/ECDSA hits when `--pqc` is enabled.
- **Pro Delta over Free:** **`+63` findings** (`+65` with `--pqc`) — catching real Terraform IaC misconfigurations, embedded Solidity `.sol` contracts, and Post-Quantum classical crypto inventory that Community MIT does not scan.

### 3. OWASP WebGoat (`WebGoat/WebGoat` @ `6c8aa91`)
- **Top Pro Detections:** Java/Spring secrets & hardcoded credentials (`331`), `html-inline-handler` (`34`), `js-innerhtml` (`18`), `file-sensitive` (`17`), `lib-outdated-js` (`12`), `ci-gha-risk` (`10`), deep Java taint sinks, plus **`+9` PQC Crypto-BOM** hits (RSA/ECDSA/DH) with `--pqc`.

### 4. 2026 Vibe-Coding + Crypto/Web3 Demo (`9` files)
Tests the exact bugs generated most frequently by AI coding assistants (Cursor, Claude Code, Antigravity, Bolt, Lovable, v0):
- **Firebase & Supabase:** `firebase-rules-open-all` (`allow read, write: if true`), `firebase-rules-auth-only-write`, `firebase-storage-no-size-limit`, `supabase-client-service-role`
- **Next.js & Gemini Live API:** `nextjs-public-env-secret`, `ai-gemini-client-apikey-exposure` (enforcing server-minted ephemeral tokens)
- **Classic Weak Crypto + `--pqc` Crypto-BOM:** `crypto-rsa-small-key` (`1024`-bit RSA + autofix), `crypto-weak-password-kdf` (`PBKDF2 1000`), `crypto-rsa-pkcs1v15-enc`, `pqc-rsa-usage` (NIST IR 8547 / ML-KEM)
- **Go Taint, Solidity Web3 & MCP Supply Chain:** `taint-go-sqli`, `taint-go-ssrf`, `sol-reentrancy`, `sol-tx-origin-auth`, `sol-floating-pragma`, `supply-mcp-config`, `sec-stripe-live`
- **Result:** Community MIT caught `5` findings (`0.19s`); SecScan Pro + `--pqc` caught **`23` findings across `22` rules & `15` CWEs in `0.56s`** (**`4.6×`** higher recall).

---

## Reproduce Locally (Zero Dependencies)

Any developer can verify these exact numbers offline in seconds:

```bash
# 1. Clone official OWASP benchmarks (shallow)
git clone --depth 1 https://github.com/digininja/DVWA.git /tmp/bench-dvwa
git clone --depth 1 https://github.com/juice-shop/juice-shop.git /tmp/bench-juiceshop
git clone --depth 1 https://github.com/WebGoat/WebGoat.git /tmp/bench-webgoat

# 2. Run Community Edition (MIT)
python3 scripts/secscan.py scan /tmp/bench-dvwa --no-host --format brief --fail-on never
python3 scripts/secscan.py scan /tmp/bench-juiceshop --no-host --format brief --fail-on never
python3 scripts/secscan.py scan /tmp/bench-webgoat --no-host --format brief --fail-on never

# 3. With SecScan Pro (add --pqc for Post-Quantum Cryptography Crypto-BOM)
python3 secscan.py scan /tmp/bench-juiceshop --no-host --pqc --format brief --fail-on never
```

## Notes on Methodology & Honesty

- **Zero Cloud / Zero Network:** All runs used `--no-host` and executed purely locally using Python's standard library (`0` outbound packets).
- **What SAST Does (and Doesn't Do):** Static rules + intra-procedural taint analysis dramatically reduce exposed secrets, injection sinks, insecure BaaS rules, weak crypto, and misconfigurations in milliseconds — they complement (rather than replace) business-logic threat modeling and manual penetration testing.
- **Upgrade:** Explore [SecScan Pro](https://getsecscan.com) (`755` rules, `63` secrets, `41` autofixes, `30` recipes, `--pqc`, `secscan graph`, 3 Pro AI skills, Local `127.0.0.1` Web Console, live HTTP/TLS probe). **Limited to the first 100 Founder's Edition buyers only:** `$50` one-time locks in **lifetime weekly updates** — after seat `#100`, the price rises to **`$100`** (12 months of updates) **+ `$29/yr` optional update fees**.
