<div align="center">

# SecScan

<p dir="rtl"><strong>ماسح أمني ثابت (SAST) بدون أي اعتماديات خارجية، محرك تتبّع تدفق البيانات (Taint Engine) مراعٍ للمُعقِّمات، ومهارة إصلاح لوكلاء الذكاء الاصطناعي — مصمم خصيصاً لـ Vibe Coding والتطوير المعزَّز بالذكاء الاصطناعي وفرق الهندسة الإنتاجية.</strong></p>

<p dir="rtl"><em>اشحن مشاريعك بسرعة مع Cursor و Claude Code و Antigravity و Windsurf و Bolt و Lovable و v0 و Replit دون شحن ثغرات أمنية. اكتشف ثغرات SQLi و XSS و IDOR و SSRF و RCE وعيوب المصادقة والأسرار المسرَّبة محلياً في أجزاء من الثانية — بدون <code>pip install</code>، بدون Docker، وبدون رفع حرف واحد إلى السحابة.</em></p>

[English](README.md) · **العربية (Arabic)**

[![Version](https://img.shields.io/badge/version-2.29.0-0ea5e9?style=flat-square)](https://getsecscan.com/ar/)
[![Edition](https://img.shields.io/badge/edition-Community_Free-22c55e?style=flat-square)](#free-vs-pro)
[![Rules](https://img.shields.io/badge/rules-226_Free_%7C_755_Pro-6366f1?style=flat-square)](references/RULES-FREE.md)
[![Python](https://img.shields.io/badge/python-3.8%2B_stdlib_only-3b82f6?style=flat-square)](#quick-start)
[![License: MIT](https://img.shields.io/badge/license-MIT-slate?style=flat-square)](LICENSE)
[![SecScan Pro](https://img.shields.io/badge/SecScan_Pro-%2450_First_100_Founders-f59e0b?style=flat-square)](https://getsecscan.com/ar/)

<p dir="rtl">
<a href="#vibe-coding">مصمم لـ Vibe Coding</a> · <a href="#benchmarks">الاختبارات والنتائج</a> · <a href="#quick-start">البدء السريع</a> · <a href="#ai-agent-install">التثبيت في أدوات الذكاء الاصطناعي</a> · <a href="#pro-v226">الجديد في Pro v2.29.0</a> · <a href="#free-vs-pro">المجانية مقابل Pro</a> · <a href="CHANGELOG.md">سجل التغييرات</a> · <strong><a href="https://getsecscan.com/ar/">احجز مقعد المؤسسين ($50 · تحديثات مدى الحياة لأول 100) ←</a></strong>
</p>

<br>

<a href="https://getsecscan.com/ar/#benchmarks">
  <img src="assets/secscan-demo-ar.gif" alt="عرض استوديو لإصدار SecScan Pro v2.29.0 بالعربية — فحص 755 قاعدة محلياً، خريطة secscan graph التفاعلية، لوحة 127.0.0.1 ونتائج OWASP" width="900">
</a>

<p dir="rtl"><em>عرض استوديو لإصدار <code>v2.29.0</code>: فحص CLI محلي (<code>755</code> قاعدة Pro في <code>0.56s</code>، <code>0</code> بايت للسحابة) ← المحرك الثاني التفاعلي (<code>secscan graph</code> لتوفير حتى <code>85%</code> من AI Tokens) ← لوحة التحكم المحلية <code>127.0.0.1</code> ← نتائج OWASP الموثّقة (<code>98.7%</code> دقة كشف و <code>0%</code> إنذارات كاذبة). <a href="https://getsecscan.com/ar/#benchmarks">شاهد العروض الكاملة بدقة 1080p بالصوت العربي ←</a></em></p>

</div>

---

<a id="why-secscan"></a>
<div dir="rtl">

## لماذا SecScan؟

تُطوَّر البرمجيات اليوم بسرعة الذكاء الاصطناعي — سواء كنت تبني منتجاً أولياً بأسلوب **Vibe Coding** عبر **Cursor أو Claude Code أو Antigravity أو Windsurf أو Bolt أو Lovable أو v0 أو Replit**، أو تراجع طلبات سحب (PRs) متسارعة ضمن فريق هندسي إنتاجي. أدوات SAST التقليدية تفرض عليك حاويات Docker، وبيئات JVM/Node ثقيلة، وحسابات سحابية، أو اشتراكات شهرية لكل مطور فقط لتخبرك أن نقطة نهاية تحتوي على حقن SQL أو أن مفتاح Stripe تسرّب داخل `.env`.

يعمل **SecScan** كمحرك واحد نقي مكتوب بالمكتبة القياسية لـ **Python 3** فقط (Zero-Dependency)، ليمنحك الأداء نفسه سواء من سطر الأوامر (**CLI**) أو كمهارة أصلية لوكلاء البرمجة بالذكاء الاصطناعي (**AI Agent Skill** عبر `SKILL.md`) داخل **Antigravity و Claude Code و Cursor و Windsurf و OpenAI Codex CLI**.

| المبدأ | ماذا يعني ذلك عملياً؟ |
|---|---|
| **محلي 100% ويعمل دون إنترنت (Air-Gapped)** | صفر تتبّع (Telemetry)، صفر واجهات سحابية، صفر ملفات ثنائية خارجية. شيفرتك المصدرية وأسرارك لا تغادر جهازك أبداً. |
| **محرك تتبّع تدفق البيانات المراعي للمُعقِّمات** | يتجاوز بكثير البحث السطحي بـ grep — يتتبّع المدخلات غير الموثوقة عبر المتغيرات والدمج والحلقات، مع احترام عمليات التحويل (Casts) والقوائم المسموحة (Allow-lists) ودوال الترميز (Escapers). |
| **إصلاح بإشراف بشري لوكلاء الذكاء الاصطناعي** | مبني خصيصاً لوكلاء البرمجة: يفحص بوضع القراءة فقط، يتحقق من الإنذارات الكاذبة، يقترح فروقات (Diffs) دقيقة مبنية على وصفات معتمدة، ويطلب موافقتك الصريحة قبل كل تعديل. |
| **بدون اعتماديات وبسرعة أجزاء من الثانية** | Python 3.8+ بالمكتبة القياسية فقط مع تصفية مسبقة سريعة وفهرسة ذكية للتتبّع. يعمل مباشرة أينما تتوفر Python. |
| **إخفاء صارم للأسرار المسرَّبة** | أي مفاتيح API أو رموز وصول مكتشَفة تُحجب تلقائياً (`sk_l****`) في مخرجات الطرفية و JSON و Markdown — لا تُطبع القيم الحقيقية أبداً. |

</div>

---

<a id="vibe-coding"></a>
<div dir="rtl">

## مصمم خصيصاً لـ Vibe Coding — اشحن بسرعة الذكاء الاصطناعي دون شحن الثغرات

مساعدات البرمجة بالذكاء الاصطناعي تركز على هدف واحد: *«اجعل الميزة تعمل الآن»*. هذه السرعة ميزة خارقة — إلى أن تنتقل شيفرة مولَّدة بالذكاء الاصطناعي إلى الإنتاج وهي تحمل ثغرات كلاسيكية قابلة للاستغلال رغم نجاح جميع الاختبارات الوظيفية:

- **مفاتيح API المدمجة وتسريبات `.env`** — مفاتيح Stripe أو OpenAI أو Anthropic أو AWS أو بيانات قواعد البيانات متروكة في الشيفرة المصدرية أو حزم الواجهة الأمامية أو ملفات `.env` المتتبَّعة في Git.
- **حقن SQL (SQL Injection)** — استعلامات مبنية بدمج النصوص (`SELECT ... WHERE id = ${id}`) في نقاط CRUD السريعة بدلاً من الاستعلامات المعاملية (Parameterized Queries).
- **عيوب المصادقة وثغرات IDOR** — نقاط نهاية تقرأ أو تعدّل السجلات مباشرة من معرّف يرسله العميل دون التحقق من الملكية، أو مقارنات رموز ضعيفة، أو الاعتماد على الكوكيز لتحديد الصلاحيات.
- **استخدام غير آمن لـ `innerHTML` وثغرات XSS** — حقن قوالب بدون ترميز، أو `innerHTML` / `dangerouslySetInnerHTML`، أو طباعة مدخلات الطلب مباشرة في DOM.
- **غياب حماية CSRF وحدود المعدل (Rate Limits)** — نماذج تعديل الحالة ومسارات المصادقة ومعالجات Webhooks مولَّدة دون رموز CSRF أو حماية ضد إساءة الاستخدام.
- **ثغرات SSRF** — معاينات الروابط ومرسلات Webhooks وجالبات الوسائط التي تستدعي `fetch()` أو `requests.get()` أو `curl` على روابط مستخدم غير متحقق منها.
- **إعدادات CORS المتساهلة وغياب ترويسات الأمان** — السماح بأصول مفتوحة (`Access-Control-Allow-Origin: *`) مع بيانات الاعتماد، أو كوكيز تفتقر إلى `HttpOnly`/`Secure`/`SameSite`، أو مسارات إعدادات مكشوفة.

### أمر محلي واحد: افحص ← تحقّق ← أصلِح (تعديل واحد مُعتمد في كل مرة)

بعد التصدير من **Bolt أو Lovable أو v0 أو Replit** — أو مباشرة داخل **Cursor أو Claude Code أو Antigravity أو Windsurf** — نفّذ هذا الأمر قبل الرفع أو النشر:

</div>

```bash
python3 scripts/secscan.py scan . --no-host --format brief --fail-on never
```

<div dir="rtl">

1. **افحص في أجزاء من الثانية (100% دون إنترنت)** — يشغّل تحليل تتبّع التدفق والقواعد الأمنية الحتمية وفحص الأسرار المخفيّة محلياً دون أي اتصال خارجي.
2. **تحقّق بدون ضوضاء** — يرتّب النتائج حسب الخطورة ومستوى الثقة (`high` / `med` / `low`) ويراجع المعقّمات والقوائم المسموحة المحيطة لتمييز الثغرات الحقيقية فوراً.
3. **أصلِح فرقاً واحداً مُعتمداً في كل مرة** — سواء عبر مهارة `scan-audit-fix` أو أوامر `explain` و `recipes` و `apply`، كل تعديل هو فرق مصغَّر مفحوص صياغياً مع نسخ احتياطي وتراجع تلقائي (`.secscan/backup/`) ولا يلمس أي سطر إلا بعد موافقتك الصريحة.

</div>

---

<a id="community-included"></a>
<div dir="rtl">

## ما تتضمنه النسخة المجانية (Community — رخصة MIT)

- **226 قاعدة فحص أمنية حتمية وتتبع تدفق** تغطي PHP و JavaScript/TypeScript و Python و HTML/Templates وأساسيات WordPress و Shell و Docker و Nginx و Apache ([الدليل الكامل للقواعد](references/RULES-FREE.md)).
- **محرك تتبّع تدفق البيانات (Taint Engine) لـ 3 لغات** (PHP و JavaScript/TypeScript و Python) يراعي المعقّمات ويكشف: SQLi، و Reflected/DOM XSS، و LFI/RFI، و Path Traversal، و Command/Code Injection، و SSRF، و Open Redirect، و Deserialization، و SSTI، و XXE، و NoSQLi.
- **29 توقيعاً وقاعدة لاكتشاف الأسرار** (20 توقيعاً لأشهر المزودين: Stripe، AWS، Google/GCP، GitHub، GitLab، OpenAI، Anthropic، Slack، Discord، Telegram، SendGrid، Mailgun، مفاتيح PEM، ورموز JWT — بالإضافة إلى تحليل إنتروبيا Shannon وفحص `.env` وروابط قواعد البيانات).
- **16 إصلاحاً تلقائياً آمناً (Mechanical Autofixes)** عبر `apply` / `undo` / `fix` مع نسخ احتياطية مؤرَّخة في `.secscan/backup/` وفحص صحة الصياغة (`php -l`, `node --check`, `py_compile`) والتراجع التلقائي عند أي خطأ.
- **17 وصفة إصلاح موثَّقة (Remediation Recipes)** عبر `explain <rule>` و `recipes [topic]` بأنماط آمنة جاهزة للنسخ بـ PHP و JavaScript/Node و Python و HTML ([دليل الوصفات](references/fix-recipes.md)).
- **4 صيغ إخراج نظيفة**: `brief` (ملخص موجز موفِّر للرموز لوكلاء الذكاء الاصطناعي)، و `text`، و `json`، و `md`.
- **مهارة وكيل ذكاء اصطناعي واحدة**: `scan-audit-fix` (`SKILL.md`) جاهزة للتثبيت الفوري في أشهر بيئات IDE ووكلاء سطر الأوامر.

</div>

---

<a id="scan-output"></a>
<div dir="rtl">

## كيف تبدو مخرجات الفحص؟

تشغيل `python3 scripts/secscan.py scan . --no-host --format brief --fail-on never` على مشروع ويب نموذجي يعطيك تقريراً مضغوطاً مرتباً حسب الخطورة والثقة مع حجب تلقائي للأسرار خلال أجزاء من الثانية:

</div>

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

<a id="benchmarks"></a>
<div dir="rtl">

## نتائج الاختبارات الحقيقية والقابلة لإعادة الإنتاج (OWASP و Vibe-Coding)

لا تعتمد على شعارات تسويقية — يمكنك إعادة إنتاج كل نتيجة أدناه محلياً دون إنترنت ودون رفع أي بيانات ([المنهجية الكاملة وأوامر التحقق في `BENCHMARKS.md`](BENCHMARKS.md)):

| هدف الاختبار (معرّف Commit الدقيق) | النسخة المجانية MIT (`226` قاعدة) | **SecScan Pro `v2.16.0` (مع `--pqc`)** | التغطية (Pro) | زمن فحص Pro |
|---|---:|---:|---|---:|
| **OWASP DVWA** (`502ac15` · PHP · `252` ملف) | `237` (`104H / 126M / 7L`) | **`249`** (`111H / 127M / 11L` · `23` إصلاحاً تلقائياً) | `46` قاعدة · `32` CWE | **`3.53s`** |
| **OWASP Juice Shop** (`9fdb1f8` · TS/Node · `1,500` ملف) | `233` (`177H / 53M / 3L`) | **`298`** مع `--pqc` (**`+65`** عن المجانية · `+2` PQC) | `37` قاعدة · `29` CWE | **`25.2s`** |
| **OWASP WebGoat** (`6c8aa91` · Java/Spring · `1,473` ملف) | `453` (`369H / 67M / 17L`) | **`495`** مع `--pqc` (**`+42`** عن المجانية · `+9` PQC) | `25` قاعدة · `20` CWE | **`14.3s`** |
| **تطبيق Vibe-Coding 2026 + Crypto/Web3** (Next.js, Firebase, Supabase, Gemini Live, Go, Solidity) | `5` (`4H / 0M / 1L`) | **`23`** مع `--pqc` (**`4.6×`** أكثر من المجانية) | `22` قاعدة · `15` CWE | **`0.56s`** |
| **قواعد كود إنتاجية محصَّنة** (`getsecscan.com` PHP 8.4 وواجهة الويب المحلية) | **`0` إنذارات كاذبة** | **`0` إنذارات كاذبة** (الافتراضي ومع `--pqc`) | `0` بايت مرفوع | **`0.78s – 1.57s`** |

> **إنجاز محرك `v2.29.0` (`755` قاعدة Pro · `41` إصلاحاً تلقائياً · `30` وصفة) — منصة DevSecOps المتكاملة: مولّد SBOM محلي (CycloneDX 1.6 / SPDX 2.3)، تنبيهات GitHub PR، المراقب الفوري watch، وتتبع Taint عبر الملفات:** يحافظ إصدار `v2.29.0` على **100%** من معدلات الاكتشاف الموثَّقة أعلاه (مع `0` إنذارات كاذبة)، ويوسّع SecScan Pro إلى **`755` قاعدة** (`+22` قاعدة جديدة + `5` إصلاحات تلقائية + وصفتَين موثَّقتَين): فحص نسخ **MySQL (`<= 8.0`) و MariaDB (`<= 10.6`)** المنتهية، تحصين إعدادات **PDO** الافتراضية (`ATTR_EMULATE_PREPARES`/`utf8mb4`/`ATTR_PERSISTENT`/Rollback)، `mysqli_multi_query`، `INTO OUTFILE`/`DEFINER='root'@'%'`، فحص **Primary Key / أعمدة المال `FLOAT` / `ORDER BY RAND()` / Deep `OFFSET`**، تحصين **PHP-FPM `www.conf`** و `php.ini`، **cURL Redirect SSRF**، تشفير **AES-CBC غير المصادَق**، **`phar://`**، `switch` الضعيف، **Laravel `APP_DEBUG`/TrustProxies/CSRF**، **CSV Formula Injection**، واختناقات ذاكرة PHP-FPM.

راجع التفاصيل الكاملة لأبرز الثغرات المكتشفة وأوامر إعادة التشغيل في [`BENCHMARKS.md`](BENCHMARKS.md).

</div>

---

<a id="quick-start"></a>
<div dir="rtl">

## البدء السريع (CLI)

المتطلب الوحيد: **Python 3.8+** — لا حاجة لتثبيت أي حزم إضافية.

</div>

```bash
# 1. استنساخ المستودع
git clone https://github.com/DimaJahiz/secscan.git
cd secscan

# 2. فحص سريع وموجز لأي مشروع أو مجلد (100% محلي)
python3 scripts/secscan.py scan /path/to/your-project --no-host --format brief --fail-on never

# 3. تصدير تقارير مهيكلة بصيغة JSON أو Markdown
python3 scripts/secscan.py scan /path/to/your-project --format json --fail-on never > secscan.json
python3 scripts/secscan.py scan /path/to/your-project --format md --fail-on never > SECURITY_REPORT.md

# 4. استعراض القواعد والشروحات التفصيلية ووصفات الإصلاح الآمنة
python3 scripts/secscan.py rules --cwe
python3 scripts/secscan.py explain taint-php-sqli
python3 scripts/secscan.py recipes sqli

# 5. معاينة وتطبيق إصلاح تلقائي واحد (مع نسخ احتياطي وفحص صياغة تلقائي)
python3 scripts/secscan.py apply <finding-id> /path/to/your-project
python3 scripts/secscan.py apply <finding-id> /path/to/your-project --yes

# 6. التراجع النظيف عن آخر جلسة إصلاح تلقائي
python3 scripts/secscan.py undo /path/to/your-project --yes

# 7. تشغيل حزمة الاختبار الذاتي المدمجة
python3 scripts/selftest_free.py
```

---

<a id="ai-agent-install"></a>
<div dir="rtl">

## التثبيت في بيئات التطوير ووكلاء الذكاء الاصطناعي

يأتي SecScan مزوَّداً بملف مهارة خفيف وموفِّر للرموز (`SKILL.md`) في جذر المستودع مباشرة. انسخ المجلد أو استنسخه في مسار المهارات الخاص ببيئة التطوير أو وكيل البرمجة لديك:

| بيئة IDE / وكيل الذكاء الاصطناعي | مسار المهارة على مستوى المشروع | مسار المهارة العام (Global) |
|---|---|---|
| **Antigravity** | `<repo>/.agents/skills/scan-audit-fix/` | `~/.gemini/config/skills/scan-audit-fix/` |
| **Claude Code** | `<repo>/.claude/skills/scan-audit-fix/` | `~/.claude/skills/scan-audit-fix/` |
| **Cursor** | `<repo>/.cursor/skills/scan-audit-fix/` | `~/.cursor/skills/scan-audit-fix/` |
| **Windsurf** | `<repo>/.windsurf/skills/scan-audit-fix/` | `~/.codeium/windsurf/skills/scan-audit-fix/` |
| **OpenAI Codex CLI** | `<repo>/.agents/skills/scan-audit-fix/` | `~/.codex/skills/scan-audit-fix/` |
| **CLI مستقل** | أي مسار داخل مشروعك | تشغيل `scripts/secscan.py` مباشرة |

بعد التثبيت، وجّه وكيلك بلغة طبيعية:
- *«شغّل `scan-audit-fix` على هذا المشروع وأعطني ملخصاً أمنياً.»*
- *«دقّق مجلد `api/` باستخدام `scan-audit-fix` وناقشني في الإصلاحات واحداً تلو الآخر.»*
- *«اشرح لي القاعدة `taint-php-sqli` وأرِني وصفة الإصلاح الآمنة.»*

</div>

---

<a id="config"></a>
<div dir="rtl">

## إعداد المشروع (`.secscan.json`)

يمكنك وضع ملف اختياري `.secscan.json` في جذر مشروعك (تبقى خيارات سطر الأوامر ذات أولوية أعلى دائماً):

</div>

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

<div dir="rtl">

لتجاهل إنذار كاذب تم التحقق منه يدوياً فقط بعد المراجعة:
- في السطر نفسه: `// secscan-ignore: validated against strict allow-list`
- في السطر السابق: `# secscan-ignore-next`

</div>

---

<a id="free-vs-pro"></a>
<div dir="rtl">

## مقارنة شاملة: النسخة المجانية (MIT) مقابل SecScan Pro v2.46.0 — إصدار المؤسسين ($50 دفعة واحدة)

نسخة **SecScan Community** مفتوحة المصدر برخصة MIT ومجانية للأبد لفحص أمن تطبيقات الويب الأساسي (`226` قاعدة، `29` توقيع أسرار مع الحجب التلقائي، تتبّع تدفق لـ `3` لغات، `16` إصلاحاً تلقائياً، `17` وصفة إصلاح، مهارة `scan-audit-fix`، مكتبة Python 3 القياسية فقط، `0` بايت مرفوع).

أما للفرق الإنتاجية ومهندسي الأمن والوكالات والمطورين المستقلين الجادين، فإن **[SecScan Pro `v2.46.0` — إصدار المؤسسين ($50 دفعة واحدة)](https://getsecscan.com/ar/)** يفتح لك **خادم MCP محلي أصلي بدون اعتماديات (`secscan mcp serve`)** لـ Claude Code وCursor وWindsurf وCodex وVS Code وClaude Desktop، و**محركَين محليَّين بدون اعتماديات** (محرك SAST/Server-Guardian/Taint/SBOM/Crypto-BOM بـ `980` قاعدة + **محرك `secscan graph`**)، و**3 مهارات Pro لوكلاء الذكاء الاصطناعي** تُثبَّت بأمر واحد (`python3 install.py --ide all --mcp`)، و**واجهة الويب المحلية `127.0.0.1`** دون إنترنت، وتكامل **SARIF / GitHub PR** لخطوط CI/CD، و**تحديثات أسبوعية** لقواعد الثغرات و CVEs.

> **عرض المؤسسين المحدود (أول 100 مشتري فقط):** يحصل **أول 100 مشتري فقط** على SecScan Pro مقابل **`$50` دفعة واحدة** مع **تحديثات أسبوعية مدى الحياة** للقواعد وثغرات CVE (رخصة تجارية دائمة). بعد المقعد رقم `#100`، يرتفع السعر إلى **`$100`** (يشمل 12 شهراً من التحديثات مع الاحتفاظ بالإصدارات المحمَّلة للأبد) **+ رسوم تجديد تحديثات سنوية اختيارية (`$29/سنة`)**.

<a id="pro-v231"></a>

### الجديد في SecScan Pro `v2.46.0` — تحديث تهديدات 2 يناير 2027 (`980` قاعدة · `63` إصلاحاً تلقائياً · `37` وصفة) + خادم MCP المحلي + `secscan server-audit` + محركان محليان + 3 مهارات Pro

- **جديد — `v2.46.0` تحديث تهديدات 2 يناير 2027 (`+9` قواعد ← `980` قاعدة Pro · `63` إصلاحاً تلقائياً · `37` وصفة · `+4` إضافات WordPress · `0` إنذارات كاذبة عبر 41 مجموعة):** يضيف كشف ثغرة نواة Linux "BunkerBuster" لتجاوز جدار حماية IPv6 (`CVE-2026-157642` ← `6.6.166 / 6.12.123 / 6.18.69 / 7.3.10 / 7.4+`)، وتصعيد الصلاحيات في LiteSpeed Enterprise `< 6.3.7` وOpenLiteSpeed `< 1.9.3` عبر `lscgid` و`LS_STDERR_LOG` (`CVE-2026-163990`)، وتنفيذ الشيفرة في `Image::ExifTool < 13.68` (`CVE-2026-151084` CVSS 9.8 و`CVE-2026-7580` / Debian DSA-6744-1)، واجتياز المسار في ONLYOFFICE Document Server `< 10.0.0` (`CVE-2026-97727`)، وتجاوز مصادقة LDAP في Dolibarr ERP CRM `8.0.0..24.0.4` (`CVE-2026-163740` CVSS 9.8 ← `24.0.5+`)، وتصعيد صلاحيات NocoBase `< 2.2.59` (`CVE-2026-163905` CVSS 9.8)، و`fastavro < 1.16.0` (`CVE-2026-163770`)، وثغرات Apache Kyuubi `1.6.0..1.12.0` (`CVE-2026-102617`/`86266` ← `1.12.1+`)، واختراق حزمة `nuclei-templates` `v10.5.6` / `code/probes/` مع 7 حزم خبيثة في npm/PyPI (`amazon-payment-services@0.0.2` و`voidx-helper` و`cryptonia` و`kryptonia` و`sharpkit-tools`)، و4 إضافات WordPress (`Contest Gallery` CVSS 9.9 RCE و`WPFunnels` و`All-in-One Video Gallery` و`RepairBuddy`).
- **السابقة `v2.45.0` تحديث تهديدات 1 يناير 2027 وتسريع المحرك (`+7` قواعد ← `971` قاعدة Pro · تسريع `-26%` لفحص CLI و`7.2x` للرسم البياني):** أضاف IBM Langflow (`CVE-2026-19295` CVSS 9.9) وSGLang `< 1.0.0` (`CVE-2026-15978`/`15977`) وRuby `debug`/`puma` و`ws`/`js-yaml` و`kamal-proxy` وموجة 20 حزمة MCP/Trojan خبيثة و`TranslatePress`/`Email Log` وترقيات CISA KEV.
- **السابقة `v2.44.0` تحديث تهديدات 31 ديسمبر 2026 (`+6` قواعد ← `964` قاعدة Pro · `63` إصلاحاً تلقائياً · `37` وصفة · `+4` إضافات WordPress · `0` إنذارات كاذبة عبر 39 مجموعة):** يضيف كشف ثغرات `musl` libc `< 1.2.7` (`CVE-2026-162324` في `regcomp` و`CVE-2026-162325` في Netlink ← `1.2.7+`)، وثغرة Pacemaker `resource-agents` `ocf:heartbeat:redis` (`CVE-2026-162399` / `GHSA-fm55-mc98-h78c` CVSS 9.8)، وثغرة اجتياز المسار المستغلة في SOPE/SOGo `<= 5.12.14` و`mailcow <= 2026-12a` (`CVE-2026-160795` و`CVE-2026-162589` ← `5.12.15+` / `mailcow 2026-12b`)، وثغرة Apache Syncope (`CVE-2026-149407` اختراق ASF ← `4.1.5+`/`4.2.0+` + حزمة ConnId CMD)، وخوادم ByteDance UI-TARS MCP (`CVE-2026-81735` CVSS 10.0)، وتجاوز مصادقة Perl `Net::SAML2` `0.86..0.90` (`CVE-2026-160917` ← `0.91+`)، وتوسيع مؤشرات `AdalFlow` الدائمة (`zzzz_adlrt.pth` و`adalflow-runtime`)، و4 إضافات WordPress (`User Verification` و`Salon Booking System` و`Frontend Admin` و`SV Proven Expert`).
- **السابقة `v2.43.0` خادم MCP محلي أصلي بدون اعتماديات (`secscan mcp serve` / `mcp config` / `install.py --mcp` · `38/38` مجموعة اختبارات):** خادم Model Context Protocol نقي بمكتبة Python 3 القياسية فقط (`stdio` JSON-RPC 2.0، بدون `pip` أو Docker أو رفع للسحابة) يقدّم **9 أدوات قراءة فقط** (`secscan_scan`, `secscan_graph`, `secscan_graph_query`, `secscan_sbom`, `secscan_server_audit`, `secscan_map`, `secscan_explain`, `secscan_recipes`, `secscan_probe` بوضع تجريبي افتراضي) و**موردين** (`secscan://info`, `secscan://recipes`) مع حبس صارم لمجلد العمل `--root` وحجب تلقائي للأسرار وتسجيل بضغطة واحدة عبر `python3 install.py --ide all --mcp`.
- **السابقة `v2.42.0` (30 ديسمبر 2026، `+8` قواعد ← `958` قاعدة Pro · `63` إصلاحاً تلقائياً · `37` وصفة · `+3` إضافات WordPress · `0` إنذارات كاذبة عبر 37 مجموعة):** تضيف كشف ثغرة نواة Linux "ConfusedTCP" (`CVE-2026-157840` ← `6.18.71`/`7.3.11`/`7.4+`)، وإضافات CISA KEV في GLPI GenericObject `2.12.0..2.14.14` (`CVE-2026-52728` ← `2.14.15+`) و GLPI Core (`CVE-2020-15175` ← `9.5.2+`)، وحقن NoSQL في Meteor `accounts-passwordless` (`CVE-2026-162164` CVSS 9.3 ← `3.4.4+`/`3.5.5+`)، وتصعيد الصلاحيات في Wing FTP Server (`CVE-2026-149663` CVSS 9.4 ← `8.2.7+`)، وتجاوز قيود شهادات `node-forge < 1.5.0` (`CVE-2026-159116`)، وتجاوز pinning في Apache `httpclient5` (`CVE-2026-135460`/`135461`)، وثغرات Apache Karaf و Calcite Avatica (`CVE-2026-146959`/`141098`)، وحقن الأوامر في `code-ollama <= 0.36.0` (`CVE-2026-160496`)، و3 إضافات WordPress (`Custom Price for WooCommerce` و `Points and Rewards for WooCommerce` و `WP Crowdfunding`).
- **السابقة `v2.41.0` (29 ديسمبر 2026، `+7` قواعد ← `950` قاعدة Pro · `63` إصلاحاً تلقائياً · `37` وصفة · ترقية `GiveWP` · `0` إنذارات كاذبة عبر 36 مجموعة):** تضيف كشف سلسلة RCE المستغلة في PaperCut NG/MF `< 25.0.15` / `< 26.0.8` (`CVE-2026-160619` CVSS 9.2 و`CVE-2026-160620` CVSS 9.2)، وثغرات Apache `mod_perl` `1.99_09..2.0.14` (`CVE-2026-151086` و`CVE-2026-154396..154398` ← `2.0.15+`)، وحقن SQL في كوكيز جلسة Alinto SOGo `< 5.12.13` (`CVE-2026-160954` CVSS 9.8)، وتطبيق Unmark `< 2026.2` (`CVE-2026-161347` CVSS 9.1 / `CVE-2026-161348`)، وتجاوز صلاحيات Leantime `< 3.10.0` (`CVE-2026-161341`)، وسلسلة Halo2Shell في HaloPSA/HaloITSM/HaloCRM `< 2.250.115` / `< 2.264.9` (`CVE-2026-160777` CVSS 9.8 / `CVE-2026-160778`)، وحزم PyPI الخبيثة PyGhost (`MAL-2026-22331`)، وترقية إضافة WordPress `GiveWP < 4.21.1.1` (`CVE-2026-152575` CVSS 8.3).
- **السابقة `v2.40.0` (+21 قاعدة ← `943` قاعدة + فحصين عبر الوحدات في `secscan_graph.py`):** حزمة تحصين PHP والمدفوعات وRedis وSSRF و2FA وShell وJS من تدقيقات إنتاجية فعلية.
- **السابقة `v2.39.0` (28 ديسمبر 2026، `+8` قواعد ← `922` قاعدة Pro · `63` إصلاحاً تلقائياً · `37` وصفة · `+4` إضافات WordPress · `0` إنذارات كاذبة عبر 34 مجموعة):** تضيف كشف ثغرة التنفيذ عن بُعد في Adminer `<= 6.3.3` (`GHSA-ppcf-545x-q33p` CVSS 9.8)، وثغرة Apache ActiveMQ Classic WebSocket RCE (`CVE-2026-149118`)، وتجريد STARTTLS في Nodemailer `< 11.4.1` (`CVE-2026-160626`)، وثغرات `m3u-editor < 0.14.13` (`CVE-2026-160400..160403`)، وتمرير المصادقة في .NET `MySqlConnector` (`CVE-2026-160212` CVSS 9.1)، وCSRF في Dozzle `< 11.6.0` (`CVE-2026-160333`)، و`notte < 1.10.43` (`CVE-2026-160119`)، وحقن أوامر Terminal Vim `< 9.2.1608` (`CVE-2026-160591` CVSS 8.5)، بالإضافة إلى 4 إضافات WordPress (`Essential Addons for Elementor` و`Masteriyo LMS` و`WP Fusion Lite` و`Wikiloops Track Player`).
- **التحديث السابق `v2.38.0` لاستكمال تهديدات عام 2026 بالكامل (`+20` قاعدة ← `914` قاعدة Pro):** تتجاوز حاجز **900 قاعدة Pro**! تضيف كشف الباب الخلفي الحرج في Linux `anacron` (`CVE-2026-159651` مع فحص الشيفرة والملف التنفيذي و`/tmp/anacron-XXXXXXX`)، و`systemd-homed` (`CVE-2026-16742`)، وهروب KVM Januscape (`CVE-2026-53359`)، و`containerd`/`runc`/`Podman`، وموجة سلسلة التوريد مارس 2026 (`axios@1.14.1`/`plain-crypto-js` و`litellm` `1.82.7/8` و`telnyx` وTrivy/Checkmarx Actions)، وCanisterSprawl (`pgserve`) و`@redhat-cloud-services/*`، وثغرات GitLab CE/EE CISA KEV CVSS 10.0 (`CVE-2026-97229`/`85706`)، وArgo CD وGitea وCoolify وJenkins، وCaddy/Traefik/Envoy/Jetty/Tomcat، وMongoDB Time-Series (`CVE-2026-8053`) وCloudNativePG (`CVE-2026-44477`)، وحزم الذكاء الاصطناعي Ollama/vLLM/ComfyUI/Open WebUI، و`GitPython < 3.1.60`.
- **التحديث السابق `v2.37.0` (27 ديسمبر 2026 · `894` قاعدة):** أضاف ثغرات PHP (`xmlseclibs`, `openspout`, `grav-plugin-api`)، وموجة GitHub Malware Advisories، و`authentik` وProxmox `spiceterm` وMovable Type KEV وPortabase وHeadplane و4 إضافات ووردبريس.
- **المحرك الأول — SAST و Server-Audit و Taint و SBOM و Crypto-BOM دون إنترنت:** `980` قاعدة · `63` توقيع أسرار مع الحجب التلقائي · `secscan server-audit` (CIS/ISO/SOC2/PCI + Drift) · تتبّع تدفق لـ `6` لغات + تتبّع عبر الملفات Level-2 · مخطط المسارات لـ 7 لغات و OWASP API Top 10 · مولّد SBOM دون إنترنت (`secscan sbom` CycloneDX 1.6 / SPDX 2.3 عبر 10 ملفات lockfile) · `--format github` و `secscan watch` · أمن SQL و Redis/Valkey و ES/ClickHouse/Kafka/RabbitMQ · تحصين Linux و Nginx/Docker/K8s و Python/OAuth2/OpenAPI و Java/C# · درع بوابات الدفع Redsys/Bizum/CMI/Stripe PCI-DSS 4.0 · درع Vibe-Coding BaaS · `--pqc` · `63` إصلاحاً تلقائياً · `37` وصفة إصلاح · `patch-check` ثلاثي البوابات · تقارير HTML التنفيذية و SARIF 2.1.0 · واجهة الويب المحلية `127.0.0.1`.
- **المحرك الثاني — `secscan graph` (رسم المعرفة وسطح الهجوم دون إنترنت):** محرك رسوم بيانية نقي بالمكتبة القياسية لـ Python 3 بدون أي اعتماديات (بدون `pip install` وبدون قاعدة متجهات Vector DB). يرسم الواردات والدوال ومسارات HTTP وجداول SQL وإعدادات Firebase و Dockerfile و Nginx، ويصنّف **العُقد المحورية (God Nodes)** و**نطاق الانفجار المتعدي (Blast Radius)**، ويُسقط ثغرات SecScan الحقيقية مباشرة على الرسم البياني، ويتتبّع **مسارات الهجوم (Attack Paths)**، ويولّد `secscan-graph.html` (عارض تفاعلي دون إنترنت) و `GRAPH_REPORT.md` (يوفر `70–85%` من رموز LLM لـ Cursor و Claude Code) و `secscan-graph.json`، مع استعلامات فورية عبر `--query <symbol>`.
- **3 مهارات Pro لوكلاء الذكاء الاصطناعي (تُثبَّت بأمر واحد عبر `python3 install.py --ide all`):**
  1. `scan-audit-fix` — النسخة الاحترافية لفحص SAST المحلي وتتبع التدفق والإصلاح التلقائي وخيار `--pqc` وتكامل `secscan graph`.
  2. `surface-pentest-harden` — مهارة الفحص المباشر المصرَّح به لسطح HTTP/TLS للقراءة فقط وتحصين الترويسات والكوكيز و CORS.
  3. **`secure-fullstack-architect` (مهارة إضافية)** — `14` دليل هندسة إنتاجية متقدمة بمعايير 2026 و OWASP Top 10:2025 (Next.js 15/16 و React 19، Node.js/TS، Python/FastAPI، PHP 8.4/8.5، PostgreSQL RLS و MySQL و Redis، واجهات REST RFC 9457، Docker و Nginx، Tailwind v4 و WCAG 2.2، التدويل i18n/RTL مع `i18n_audit.py`، Java 25، .NET 10، C++23، Flutter و Android 16) حتى يكتب Cursor و Claude Code شيفرة محصّنة بمستوى مهندس أول من المحاولة الأولى.

| الميزة / القدرة | النسخة المجانية (MIT) | [SecScan Pro v2.46.0 — إصدار المؤسسين ($50)](https://getsecscan.com/ar/) |
|---|:---:|:---:|
| **قواعد الاكتشاف (المحرك الأول)** | **226** قاعدة أساسية | **980** قاعدة كاملة (+ تحديثات أسبوعية) |
| **جديد: خادم MCP محلي أصلي (`secscan mcp serve`)** | — | **خادم MCP نقي بـ Python 3 القياسية (stdio JSON-RPC 2.0)** — 9 أدوات قراءة فقط + موردان + حبس `--root` لـ **Claude Code وCursor وWindsurf وCodex وAntigravity وVS Code Copilot وCline وClaude Desktop** (`install.py --mcp`) |
| **جديد: المحرك الثاني `secscan graph` (رسم المعرفة وسطح الهجوم)** | — | **محرك Python 3 قياسي بدون اعتماديات** (بدون `pip` أو Vector DB): يرسم الواردات والدوال ومسارات HTTP وجداول SQL وإعدادات Firebase/Dockerfile/Nginx، **God Nodes**، **Blast Radius**، **مسارات الهجوم (Attack Paths)**، `secscan-graph.html`، `GRAPH_REPORT.md` (**توفير `70–85%` من رموز LLM**)، `secscan-graph.json` و `--query <symbol>` |
| **حماية Vibe-Coding و BaaS والتشفير الضعيف وما بعد الكم (`--pqc`)** | — | درع **Firebase `firestore.rules`/`storage.rules` · Supabase RLS/`service_role` · Next.js App Router · Gemini Live** + كشف **التشفير الضعيف** + جرد التشفير لما بعد الكم **NIST IR 8547 / FIPS 203–205 (`--pqc` Crypto-BOM)** |
| **حزم Solidity Web3 و IaC/CI العميقة** | فحوصات أساسية | عقود **Solidity `.sol`** الذكية، GitLab CI، CloudFormation، Helm، Terraform، Kubernetes، Ruby، Rust، Swift، C/C++ |
| **محرك اكتشاف الأسرار** | **29** توقيعاً وقاعدة + حجب تلقائي | **63** توقيع مزوِّد + حجب تلقائي (2026 Cloud/AI/SaaS/Registries) + فحص تسريبات تاريخ Git (`--history`) |
| **محرك تتبّع تدفق البيانات (Taint Engine)** | **3 لغات** (PHP و JS/TS و Python) | **6 لغات** (Python و JS/TS و PHP و Go و Java و C#) + **مدقق مسارات التوجيه عبر الملفات (Cross-File Route-Graph)** |
| **الإصلاحات التلقائية ووصفات الإصلاح** | **16** إصلاحاً تلقائياً · **17** وصفة | **63** إصلاحاً تلقائياً · **37** وصفة إصلاح موثَّقة |
| **حزم 2026 KEV و 0-Day وسلسلة التوريد** | — | فحوصات CVEs لبيئات التشغيل (PHP2Shell، Linux kernel، glibc، Nginx، Apache، Node، Go، OpenSSH، Java، Postgres، Redis، WordPress/Drupal/Django/Laravel/Next.js) + مؤشرات هجمات سلسلة التوريد لـ npm/PyPI/IDE/MCP/CI |
| **صيغ التقارير** | `brief`, `text`, `json`, `md` | + **تقرير HTML تنفيذي مستقل** (درجة `0–100` وتقدير `A+–F` ورسوم بيانية جاهزة لـ PDF) و **GitHub Code Scanning SARIF 2.1.0** |
| **وضع الفروقات السريع لـ PR و Pre-Commit** | — | `--changed` و `--staged` و `--base-ref` (مراعي لـ merge-base ولقطات فهرس Git الدقيقة) + `--write-baseline` |
| **فرز تقارير SARIF والتحقق من الرقع** | — | `triage` (إزالة التكرار والتحقق من تقارير CodeQL/Semgrep/Trivy/Bandit) + التحقق المعزول ثلاثي البوابات `patch-check` |
| **الفاحص المباشر لسطح HTTP/TLS المصرَّح به (`probe`)** | — | تدقيق بروتوكولات وشفرات وصلاحية TLS، ترويسات HSTS/CSP وكوكيز `__Host-`، انعكاس CORS، طرق `OPTIONS`/`TRACE`، وتدقيق المسارات الحساسة مع كشف soft-404 |
| **تأكيد محلي غير تخريبي للثغرات (`verify`)** | — | يؤكد نتائج التتبّع مقابل `localhost` أو بيئة Staging مصرَّح بها مع إثبات عملي |
| **مهارات وكلاء الذكاء الاصطناعي** | **مهارة واحدة** (`scan-audit-fix` المجانية) | **3 مهارات Pro** (أمر واحد `python3 install.py --ide all`): `scan-audit-fix` Pro (`+ --pqc` و `secscan graph`) + `surface-pentest-harden` + **جديد: `secure-fullstack-architect`** (`14` دليل OWASP Top 10:2025 + `i18n_audit.py`) |
| **الماسح المحلي وواجهة الويب المحلية (`127.0.0.1`)** | سطر أوامر CLI فقط | سطر أوامر مستقل + **واجهة ويب محلية بدون اعتماديات مرتبطة حصراً بـ `127.0.0.1`** مع زر `--pqc` وتصدير بضغطة زر إلى HTML/SARIF/JSON/MD |
| **قوالب CI/CD و Pre-Commit** | — | سير عمل GitHub Actions لـ SARIF + Git pre-commit hook + مثبّت متعدد بيئات IDE |
| **التحديثات الأسبوعية للاستخبارات الأمنية** | إصدارات المجتمع | **أول 100 مؤسس: تحديثات أسبوعية مدى الحياة** (بعد المقعد `#100`: `$100` + رسوم تحديث `$29/سنة`) |
| **الترخيص والتسعير** | MIT · مجانية للأبد | رخصة تجارية دائمة · **$50 دفعة واحدة (لأول 100 فقط)** · يرتفع إلى `$100 + $29/سنة` بعد المقعد `#100` |

</div>

<div align="center">

<h3 dir="rtl">هل أنت مستعد لحزمة الأمان والهندسة الإنتاجية الكاملة؟</h3>

<p dir="rtl"><strong><a href="https://getsecscan.com/ar/">احجز مقعدك الآن في عرض أول 100 مشتري ($50 دفعة واحدة + تحديثات مدى الحياة · يرتفع بعدها إلى $100 + رسوم التحديثات) ← https://getsecscan.com/ar/</a></strong></p>

<p dir="rtl"><em>أول 100 مشتري فقط: 50$ دفعة واحدة + رخصة تجارية دائمة + تحديثات أسبوعية مدى الحياة للقواعد وثغرات CVE. بعد المقعد #100، يرتفع السعر إلى 100$ (يشمل 12 شهراً من التحديثات) + رسوم تجديد سنوية اختيارية ($29/سنة).</em><br>
<a href="https://getsecscan.com/ar/">الموقع بالعربية (getsecscan.com/ar)</a> · <a href="https://getsecscan.com/">English Site (getsecscan.com)</a> · <a href="https://getsecscan.com/ar/affiliate.php">برنامج الشركاء وصنّاع المحتوى</a></p>

</div>

---

<a id="verification"></a>
<div dir="rtl">

## التحقق والاختبار الذاتي

يُختبَر كل تعديل في النسخة المجانية تلقائياً عبر حزمة اختبار شاملة للاستدعاء والدقة وبوابات الميزات والفحص الذاتي:

</div>

```bash
python3 scripts/selftest_free.py
```

---

<a id="license"></a>
<div dir="rtl">

## الترخيص والإسناد

- **الترخيص**: منشور بموجب [رخصة MIT](LICENSE). حقوق النشر © 2026 لشركة **DimaJahiz S.A.R.L.** ([dimajahiz.com](https://dimajahiz.com) · [getsecscan.com/ar](https://getsecscan.com/ar/) · [getsecscan.com](https://getsecscan.com)).
- **إشعارات الطرف الثالث**: صفر اعتماديات خارجية وقت التشغيل. تستفيد مبادئ التحقق المهيكَل للتدقيق من مفاهيم مكيَّفة من مشروع Cloudflare `security-audit-skill` (برخصة MIT) — راجع [THIRD_PARTY_NOTICES.md](THIRD_PARTY_NOTICES.md).

</div>
