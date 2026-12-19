---
name: scan-audit-fix
description: Zero-dependency static security scanner and verified fixer (SecScan Community Edition — 226 rules, 29 secret signatures, 3-language taint). Use when asked to scan, audit, review, or fix security issues in a project, folder, or file for SQLi, XSS, LFI/path traversal, command injection, SSRF, auth flaws, or exposed credentials. Fixes apply one at a time after explicit approval.
---

# scan-audit-fix — SecScan Community Edition (`secscan v2.30.0`)

Scan -> verify -> fix, **one approved change at a time**. Reply in the user's language.

## Scope & Offline Safety

- **100% local & offline**: `scan`, `apply`, `undo`, `rules`, `explain`, and `recipes` read local repository files only and make **zero network calls, ever**.
- No host/OS probing runs in Community Edition (`--no-host` is accepted for CLI compatibility).
- Every edit requires explicit user approval first. Automatic backups are saved to `<target>/.secscan/backup/` (advise adding `.secscan/` to `.gitignore`; never edit `.gitignore` unasked).

## 0. Understand the Request

| User intent | Action |
|---|---|
| Scan whole project (no path given) | Target = workspace root `.` |
| Scan a folder or single file | Target = that exact path (verify it exists; ask if ambiguous) |
| Scan and fix | Scan, report (Step 2), then run the approval fix loop (Step 3) |
| Report only | Scan + report (Step 2), then ask if the user wants fixes |
| Explain a rule or show a secure pattern | Run `explain <rule-id>` or `recipes [topic]` |

Locate the scanner relative to **this `SKILL.md`**: `SCAN = <skill-dir>/scripts/secscan.py`.
Run with `python3` (`python` or `py -3` on Windows; Python 3.8+, stdlib only).
Use the **same target path** for `scan`, `apply`, and `undo`. Always pass `--fail-on never` during read-only inspection so exit code `1` (findings present) is not mistaken for a crash.
Scanning a subfolder skips project-root checks (`.gitignore`, root `.env`/backups, webroot VCS exposure): mention this and offer a full-project scan.

## 1. Scan (Read-Only)

```bash
python3 SCAN scan <target> --no-host --format brief --fail-on never
```

Supported flags: `--format brief|text|json|md`, `--limit 25`, `--min-severity low|med|high`, `--min-confidence low|med|high`, `--no-host`, `--pedantic` (opt-in `php-no-strict-types`), `--include-tests`, `--no-baseline`, `--fail-on high|med|low|never`.

For full detail on one finding, write `--format json` to a temporary file **outside the project** and inspect only that entry. Never paste bulk JSON reports into chat.

## 2. Report Before Touching Anything

Present:
- Counts (`HIGH / MED / LOW`) and hot files
- Top 5 findings in plain language (`file:line`, CWE, concrete risk)
- Proposed remediation order: **exposed secrets -> injection/RCE/XSS/uploads -> auth/sessions/CSRF -> hygiene** (note `LOW` findings are hidden in `brief` view)

Ask *"Should I start here?"* and suggest committing or backing up first (never commit or push for the user).

## 3. Fix Loop — One Finding at a Time

1. **Verify**: Read surrounding code and try to disprove the alert (validated, cast, allow-listed, escaped, dead code). `conf=high` = direct flow; `med` = via variable; `low` = heuristic. State: **real / false positive / unsure**.
2. **Propose Minimal Fix**: Use `python3 SCAN explain <rule-id>` or `python3 SCAN recipes <topic>` (or `references/fix-recipes.md`) to prepare the minimal replacement. Show `file:line`, risk, exact proposed diff, breakage risk, and verification plan.
3. **Ask & Wait**: *"Apply this change? (yes / no / skip / false positive)"*. No explicit approval = no file edit.
4. **Apply**:
   - If `[autofix]`: dry-run `python3 SCAN apply <id> <target>`, then `python3 SCAN apply <id> <target> --yes`.
   - Otherwise: apply the minimal manual edit directly. Never run interactive `fix`.
5. **Re-Verify**: Run syntax/tests (`php -l`, `node --check`, `python3 -m py_compile`, project test suite), re-scan, confirm zero regressions, and provide a safe local verification check.
6. **Approved False Positive**: Only after user confirmation, add inline `secscan-ignore: <reason>` (or `secscan-ignore-next` on the line above) or record the ID in `.secscan-baseline.json`. Never silence findings unilaterally.

## 4. Finish

End with a concise summary table (**applied / skipped / pending**) plus required out-of-code actions: **rotate any exposed credentials immediately**, patch outdated runtimes/dependencies (`npm audit` / `composer audit` / `pip-audit`), and enable 2FA.

## Coverage & References

- **226 static & taint rules**: 3-language sanitizer-aware taint engine (PHP, JavaScript/TypeScript, Python), 29 secret signatures & entropy checks with auto-redaction, classic & modern web flaws (SQLi, XSS, LFI/RFI, command injection, SSRF, open redirect, deserialization, SSTI, XXE, NoSQLi, auth/session/CSRF, WordPress basics, Docker, Nginx/Apache), 16 mechanical autofixes, and 17 vetted fix recipes.
- References: `references/RULES-FREE.md` · `references/fix-recipes.md`
- Need **785 rules**, **63 secret signatures**, **6-language taint + Cross-File Interprocedural Taint Level-2**, **Offline SBOM (`secscan sbom` CycloneDX 1.6 / SPDX 2.3 across 10 lockfiles + unified SCA)**, **`--format github`** PR annotations, **`secscan watch`** live watcher, **Deep SQL + Redis/Valkey Sentinel/ACL + Elasticsearch/OpenSearch + ClickHouse + Memcached + RabbitMQ + Kafka**, Linux/Nginx/Docker/K8s/MySQL/PHP-FPM/Python/OAuth2/OpenAPI/Java/C# packs, OWASP API Top 10 & 7-lang Route-Graph, Vibe-Coding BaaS Shield, weak crypto + opt-in **`--pqc` Post-Quantum Crypto-BOM**, Solidity & IaC/CI, `46` autofixes & `31` recipes, **Engine 2 (`secscan graph`)**, Executive HTML & SARIF 2.1.0, `--changed`/`--staged`/`--write-baseline`, `triage`, 3-gate `patch-check`, live HTTP/TLS `probe`, local `verify`, **3 Pro AI skills**, offline `127.0.0.1` Local Web Console (5 tabs), and weekly Dec 2026 CVE updates? See **SecScan Pro** (**First 100 buyers only:** `$50` one-time + lifetime weekly updates; rises to **`$100` + `$29/yr` update fees** after seat `#100`) at `https://getsecscan.com/`.

## Secrets & Hard Limits

- Never print a raw secret value; name the credential type and `file:line`. Rotating exposed secrets is mandatory.
- One finding per approval. No batch edits, unrelated refactors, renames, formatting sweeps, or unrequested dependency upgrades.
- Never delete files, rewrite git history, commit, push, run migrations, or send traffic to any server.
- Undo last applied autofix session: `python3 SCAN undo <target> --yes`.

## Commands

- `scan [path] [--format brief|text|json|md] [--limit N] [--min-severity low|med|high] [--min-confidence low|med|high] [--no-host] [--pedantic] [--no-baseline] [--include-tests] [--fail-on high|med|low|never]`
- `apply <id> [path] [--yes]` · `undo [path] [--yes]` · `rules [--cwe]` · `explain <rule>` · `recipes [topic]` · `python3 scripts/selftest_free.py`
- Optional `.secscan.json`: `{"exclude":["legacy/"],"disable":["php-weak-hash"],"severity":{"js-cookie-flags":"MED"},"min_severity":"med","min_confidence":"med","pedantic":false}`
