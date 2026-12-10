# SecScan Community Edition (`v2.14.0`) — Rules & Coverage Reference

> Complete coverage reference for **SecScan Community (Free, MIT)** (`scripts/secscan.py`).
> **226 deterministic & taint rules** · **29 secret signatures & entropy rules** · **3-language taint engine** · **16 mechanical autofixes** · **Zero runtime dependencies**.
>
> Looking for **499 rules**, **63 secret signatures**, 6-language taint (Go/Java/C#), 2026 KEV/0-day & supply-chain threat packs, Executive HTML / GitHub Code Scanning SARIF 2.1.0 reports, live HTTP surface probing (`probe`), isolated 3-gate `patch-check`, 2 Pro skills, Local Web UI, and weekly threat updates? See **[SecScan Pro](https://getsecscan.com)**.

---

## 1. 3-Language Sanitizer-Aware Taint Engine (41 Rules)

Traces untrusted request data (superglobals, `req.*`, `request.*`, `location.*`) across multi-line statements, variable assignments, string concatenation, loops, and destructuring inside a file while recognizing standard sanitizers, type casts, and allow-lists:

- **PHP**: SQLi (`taint-php-sqli`), XSS (`taint-php-xss`), LFI/RFI (`taint-php-lfi`), File Read/Write/Delete (`taint-php-file-read`, `taint-php-file-write`, `taint-php-file-delete`), Command Injection (`taint-php-cmdi`), Code Injection (`taint-php-code`), Deserialization (`taint-php-deser`), SSRF (`taint-php-ssrf`), Open Redirect (`taint-php-redirect`), XXE (`taint-php-xml`), Header Injection (`taint-php-header`), Mail Injection (`taint-php-mail`).
- **JavaScript / TypeScript / Node / Browser**: Reflected & DOM XSS (`taint-js-reflected-xss`, `taint-js-dom-xss`), SQLi (`taint-js-sqli`), NoSQLi (`taint-js-nosql`), Command Injection (`taint-js-cmdi`), Code Injection (`taint-js-code`), Path Traversal (`taint-js-path`), SSRF (`taint-js-ssrf`), Open Redirect (`taint-js-url-sink`), Deserialization (`taint-js-deser`), SSTI (`taint-js-ssti`), XXE (`taint-js-xml`).
- **Python (Django / Flask / FastAPI)**: SQLi (`taint-py-sqli`), XSS (`taint-py-xss`), SSTI (`taint-py-ssti`), Command Injection (`taint-py-cmdi`), Code Injection (`taint-py-code`), Path Traversal (`taint-py-path`), SSRF (`taint-py-ssrf`), Open Redirect (`taint-py-redirect`), Deserialization (`taint-py-deser`), XXE (`taint-py-xml`), NoSQLi (`taint-py-nosql`).

---

## 2. Core Static SAST & Web Security Rules

- **PHP (67 rules)**: LFI/RFI, SQLi interpolation, `addslashes` SQL, shell execution, `eval`/`assert`/dynamic calls, `unserialize`, loose `==` auth comparisons, `strcmp` array bypass, missing `exit` after `header('Location')`, Host-header password-reset poisoning, cookie/GET/Referer authorization, IDOR queries, balance race conditions, upload blocklists, predictable tokens, POP gadgets, JWT alg mix, weak crypto/hashes, webshell/backdoor signatures, session & cookie flags.
- **JavaScript / TypeScript / Node (36 rules)**: `eval`/`Function`, `child_process.exec`, `innerHTML`/`document.write`, `dangerouslySetInnerHTML`, prototype pollution (`js-proto-assign`), NoSQL injection, SSRF, open redirects, JWT decode/verify pitfalls, CORS wildcard with credentials, `postMessage` wildcard origin, decoded-then-executed payloads, obfuscated JS, cookie exfiltration, weak crypto, ReDoS nested quantifiers.
- **Python (19 rules)**: `subprocess(..., shell=True)`, `eval`/`exec`, `pickle`/`yaml.load`, SQL string formatting, Jinja2 SSTI, path traversal, SSRF, insecure TLS (`verify=False`), Flask debug mode, weak hashing.
- **HTML & Templates (11 rules)**: Compromised CDNs (`polyfill.io`), outdated frontend libraries (`jQuery`, `Bootstrap`, `AngularJS`), missing Subresource Integrity (`integrity` + `crossorigin`), `target="_blank"` without `noopener`, unsafe inline event handlers, unsandboxed hidden iframes, mixed HTTP content.
- **WordPress Basics (4 rules)**: `wp_ajax_nopriv`, open REST routes (`__return_true`), `is_admin()` mistaken for authorization, missing nonces on privileged handlers.
- **Server, Docker, Shell & Config Hygiene**: `.htaccess` PHP-on-images handler (`AddType`/`SetHandler`), Nginx off-by-slash `alias` traversal, Nginx `fastcgi_pass` without `try_files`, `phpunit` `eval-stdin.php` presence, Docker root/privileged/secrets hygiene, exposed `.env`/backups/dumps/VCS folders in webroot, `.env` missing from `.gitignore`, curated classic package CVE pins (`lodash`, `ejs`, `minimist`, `handlebars`, `axios`, `jsonwebtoken`, `PHPMailer`, `PyYAML`, `Pillow`, `requests`).
- **Additional Basic Syntax Checks**: Core baseline patterns for Go, Java, Ruby, C#, and Shell scripts.
- **Pedantic Hygiene (`--pedantic` opt-in)**: `php-no-strict-types` (silent by default so normal PHP/WordPress/Laravel repositories stay noise-free).

---

## 3. Core Secrets & Credentials Engine (29 Rules)

20 essential fixed-format provider signatures + 9 contextual/entropy/config rules (strictly redacted in all terminal, JSON, and Markdown outputs):

- **Payments**: Stripe Live (`sk_live_`/`rk_live_`), Stripe Webhook (`whsec_`), Stripe Test (`sk_test_`).
- **Cloud**: AWS Access Key (`AKIA`/`ASIA`...) & Secret Key, Google API Key (`AIza...`), Google OAuth Client ID, GCP Service Account JSON.
- **VCS & AI**: GitHub Classic tokens (`ghp_`/`gho_`/`ghu_`/`ghs_`/`ghr_`), GitLab PAT (`glpat-`), OpenAI (`sk-`/`sk-proj-`), Anthropic Claude (`sk-ant-`).
- **Messaging & Email**: Slack tokens & webhooks, Discord webhooks, Telegram Bot tokens, SendGrid (`SG.`), Mailgun (`key-`).
- **Crypto & Generic**: PEM Private Keys, hardcoded JWTs, Shannon-entropy generic secrets (`sec-hardcoded-secret`), database URL credentials (`sec-db-url-creds`), unquoted `.env`/config secrets (`cfg-unquoted-secret`), default credentials (`cfg-default-creds`), hardcoded PHP/JS/Python secret fallbacks.

---

## 4. Safe Mechanical Autofixes (16 Rules)

Run `python3 scripts/secscan.py rules` to see `[autofix]` markers. Every autofix previews the diff first (`apply <id>`), creates a timestamped backup under `.secscan/backup/`, runs language syntax verification (`php -l`, `node --check`, `py_compile`), and rolls back automatically on syntax error. Undo any session with `python3 scripts/secscan.py undo --yes`.

---

## Inspect Rules Live

```bash
python3 scripts/secscan.py rules --cwe
python3 scripts/secscan.py explain taint-php-sqli
python3 scripts/secscan.py recipes sqli
```
