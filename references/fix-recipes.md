# Secure Fix Recipes (SecScan Community Edition)

> Generated from `python3 scripts/secscan.py recipes`. Vetted replacement patterns across PHP, JavaScript/Node, Python, and HTML.
> Adapt names to your codebase, apply **one finding at a time** with explicit approval, then re-scan and run tests.

## SQL injection -> prepared statements  [sqli]  (CWE-89)
- Bind VALUES with placeholders. Identifiers (ORDER BY column, table) cannot be bound: map user choice to a hard-coded allow-list.
- PDO: ATTR_EMULATE_PREPARES=false and ERRMODE_EXCEPTION. Never build SQL with ., +, f-strings or template literals.

**PHP**
```php
$stmt = $pdo->prepare('SELECT * FROM users WHERE id = :id AND status = :s');
$stmt->execute([':id' => $id, ':s' => 'active']);
$cols  = ['name' => 'name', 'date' => 'created_at'];
$order = $cols[$_GET['sort'] ?? ''] ?? 'created_at';   // identifier from allow-list only
$rows  = $pdo->query("SELECT * FROM t ORDER BY $order")->fetchAll();
```

**JavaScript / Node**
```javascript
const { rows } = await pool.query('SELECT * FROM users WHERE id = $1', [id]);   // pg
// mysql2: await conn.execute('SELECT * FROM users WHERE id = ?', [id]);
```

**Python**
```python
cur.execute('SELECT * FROM users WHERE id = %s', (user_id,))   # psycopg / mysql
# sqlite3: cur.execute('SELECT * FROM users WHERE id = ?', (user_id,))
```

## XSS -> escape for the output context  [xss]  (CWE-79)
- HTML text/attribute: htmlspecialchars with ENT_QUOTES. JS context: json_encode with JSON_HEX_* flags. URL attribute: allow only http/https/relative.
- If users must submit HTML: allow-list sanitizer (DOMPurify / HTMLPurifier / bleach) + a Content-Security-Policy without unsafe-inline.

**PHP**
```php
function e($v): string { return htmlspecialchars((string)$v, ENT_QUOTES | ENT_SUBSTITUTE, 'UTF-8'); }
echo '<p>Hello ' . e($_GET['name'] ?? '') . '</p>';
echo '<script>const cfg = ' . json_encode($cfg, JSON_HEX_TAG | JSON_HEX_AMP | JSON_HEX_APOS | JSON_HEX_QUOT) . ';</script>';
```

**JavaScript / Node**
```javascript
el.textContent = userValue;                 // never innerHTML with user data
el.innerHTML = DOMPurify.sanitize(userHtml);  // only when HTML is required
// React: avoid dangerouslySetInnerHTML; Express: res.json(...) for data, auto-escaping templates for pages
```

**Python**
```python
# Jinja2/Django templates auto-escape: never use |safe / mark_safe / Markup() on user data
from markupsafe import escape
return f'<p>Hello {escape(name)}</p>'
```

## LFI / RFI / path traversal -> allow-list or realpath check  [path]  (CWE-22, CWE-73, CWE-98)
- Best: map a short key to a fixed file. Otherwise basename + realpath and verify the result stays inside the base directory.
- php.ini: allow_url_include=0, allow_url_fopen=0 when possible, open_basedir. Block php://, phar://, data:// by never passing user input to file functions.

**PHP**
```php
$pages = ['home' => 'pages/home.php', 'about' => 'pages/about.php'];
$key = $_GET['p'] ?? 'home';
include __DIR__ . '/' . ($pages[$key] ?? $pages['home']);

$base = realpath(__DIR__ . '/files');
$path = realpath($base . '/' . basename($_GET['f'] ?? ''));
if ($path === false || strncmp($path, $base . DIRECTORY_SEPARATOR, strlen($base) + 1) !== 0) { http_response_code(404); exit; }
readfile($path);
```

**JavaScript / Node**
```javascript
const base = path.resolve(__dirname, 'files');
const target = path.resolve(base, path.basename(String(req.query.name)));
if (!target.startsWith(base + path.sep)) return res.sendStatus(404);
res.sendFile(target);
```

**Python**
```python
from pathlib import Path
BASE = Path('files').resolve()
p = (BASE / Path(name).name).resolve()
if not p.is_relative_to(BASE):   # Python 3.9+
    abort(404)
return send_file(p)   # or werkzeug.utils.safe_join(BASE, name)
```

## Command injection -> no shell, validated arguments  [cmd]  (CWE-78, CWE-88)
- Prefer a library/API over spawning a process. If you must: fixed binary, argument ARRAY (no shell), strict validation, '--' before user values.

**PHP**
```php
$ip = filter_var($_GET['ip'] ?? '', FILTER_VALIDATE_IP);
if ($ip === false) { http_response_code(400); exit; }
$out = shell_exec('ping -c 1 ' . escapeshellarg($ip));   // validation first, escapeshellarg as second layer
```

**JavaScript / Node**
```javascript
import { execFile } from 'node:child_process';
import net from 'node:net';
if (!net.isIP(ip)) return res.sendStatus(400);
execFile('ping', ['-c', '1', ip], (err, stdout) => res.send(stdout));   // no shell
```

**Python**
```python
import ipaddress, subprocess
ip = str(ipaddress.ip_address(ip))   # raises ValueError if invalid
out = subprocess.run(['ping', '-c', '1', ip], capture_output=True, text=True, check=True).stdout   # shell=False
```

## SSRF -> allow-listed hosts + block private ranges  [ssrf]  (CWE-918)
- https only, host allow-list, resolve DNS and reject private/loopback/link-local/metadata addresses, no redirects, short timeout.
- To beat DNS rebinding, connect to the IP you validated (CURLOPT_RESOLVE / custom agent).

**PHP**
```php
function safe_fetch(string $url): string|false {
  $p = parse_url($url);
  if (($p['scheme'] ?? '') !== 'https' || !in_array($p['host'] ?? '', ['api.example.com'], true)) return false;
  $ip = gethostbyname($p['host']);
  if (!filter_var($ip, FILTER_VALIDATE_IP, FILTER_FLAG_NO_PRIV_RANGE | FILTER_FLAG_NO_RES_RANGE)) return false;
  $ch = curl_init($url);
  curl_setopt_array($ch, [CURLOPT_RETURNTRANSFER => true, CURLOPT_FOLLOWLOCATION => false, CURLOPT_TIMEOUT => 5,
    CURLOPT_PROTOCOLS => CURLPROTO_HTTPS, CURLOPT_RESOLVE => [$p['host'] . ':443:' . $ip]]);
  return curl_exec($ch);
}
```

**JavaScript / Node**
```javascript
const ALLOWED = new Set(['api.example.com']);
const u = new URL(input);
if (u.protocol !== 'https:' || !ALLOWED.has(u.hostname)) return res.sendStatus(400);
const r = await fetch(u, { redirect: 'error', signal: AbortSignal.timeout(5000) });
```

**Python**
```python
from urllib.parse import urlparse
import ipaddress, socket, requests
u = urlparse(url)
if u.scheme != 'https' or u.hostname not in {'api.example.com'}: abort(400)
ip = ipaddress.ip_address(socket.gethostbyname(u.hostname))
if ip.is_private or ip.is_loopback or ip.is_link_local or ip.is_reserved: abort(400)
r = requests.get(url, timeout=5, allow_redirects=False)
```

## Open redirect -> relative paths or allow-list  [redirect]  (CWE-601)
- Accept only same-site relative paths (start with a single '/'), or look the destination up from a fixed map.

**PHP**
```php
$next = $_GET['next'] ?? '/';
if (!preg_match('~^/(?![/\\\\])[^\r\n]*$~', $next)) { $next = '/'; }
header('Location: ' . $next);
exit;
```

**JavaScript / Node**
```javascript
const next = String(req.query.next || '/');
const ok = /^\/(?![\/\\])[^\r\n]*$/.test(next);
res.redirect(ok ? next : '/');
```

**Python**
```python
from django.utils.http import url_has_allowed_host_and_scheme
next_url = request.GET.get('next', '/')
if not url_has_allowed_host_and_scheme(next_url, allowed_hosts={request.get_host()}):
    next_url = '/'
return redirect(next_url)
```

## Unsafe deserialization -> JSON or signed data  [deser]  (CWE-502)
- Use JSON. If native serialization is unavoidable: verify an HMAC BEFORE decoding and forbid classes.

**PHP**
```php
$data = json_decode($raw, true, 512, JSON_THROW_ON_ERROR);
// legacy: $obj = unserialize($signedPayload, ['allowed_classes' => false]);   // only after hash_equals() on the HMAC
```

**JavaScript / Node**
```javascript
const data = JSON.parse(raw);   // never node-serialize / yaml.load on untrusted input
```

**Python**
```python
data = json.loads(raw)
cfg = yaml.safe_load(text)   # never pickle.loads / yaml.load on untrusted data
```

## File upload -> verify content, random name, no execution  [upload]  (CWE-434)
- Check size and real MIME (finfo), allow-list extensions from that MIME, random server-side name, store outside the web root and serve via a script, disable script execution in any upload folder.
- Re-encode images (GD/Imagick) to strip embedded payloads.

**PHP**
```php
$f = $_FILES['file'] ?? null;
if (!$f || $f['error'] !== UPLOAD_ERR_OK || $f['size'] > 2 * 1024 * 1024) { http_response_code(400); exit; }
$mime = (new finfo(FILEINFO_MIME_TYPE))->file($f['tmp_name']);
$ext  = ['image/jpeg' => 'jpg', 'image/png' => 'png', 'image/webp' => 'webp'][$mime] ?? null;
if ($ext === null) { http_response_code(415); exit; }
$name = bin2hex(random_bytes(16)) . '.' . $ext;
move_uploaded_file($f['tmp_name'], '/var/app/uploads/' . $name);   // outside the web root
```

**JavaScript / Node**
```javascript
// multer: limits + fileFilter on file-type detection (not the client mimetype), random filename, storage outside public/
```

**Python**
```python
from werkzeug.utils import secure_filename  # plus magic-byte check (python-magic/Pillow), random name, size limit, storage outside static/
```

## CSRF -> POST + token + SameSite cookies  [csrf]  (CWE-352)
- State-changing actions only via POST/PUT/DELETE with a per-session token, SameSite=Lax cookies, require current password for credential changes.

**PHP**
```php
session_set_cookie_params(['httponly' => true, 'secure' => true, 'samesite' => 'Lax']);
session_start();
if (empty($_SESSION['csrf'])) { $_SESSION['csrf'] = bin2hex(random_bytes(32)); }
// in the form: <input type="hidden" name="csrf" value="<?= e($_SESSION['csrf']) ?>">
if ($_SERVER['REQUEST_METHOD'] === 'POST' && !hash_equals($_SESSION['csrf'], $_POST['csrf'] ?? '')) { http_response_code(403); exit; }
```

**JavaScript / Node**
```javascript
// Express: csurf replacement (e.g. csrf-csrf) or SameSite=Lax/Strict cookies + Origin header check on state-changing routes
```

**Python**
```python
# Django: keep CsrfViewMiddleware, {% csrf_token %}; Flask: Flask-WTF CSRFProtect
```

## IDOR / BOLA -> scope every lookup to the authenticated user  [idor]  (CWE-639, CWE-862)
- Never trust an id from the URL/body alone. Add the owner (user_id/tenant_id) to the WHERE clause, the ORM query, or the where-object itself - do not fetch first and check after.
- Return 404 (not 403) when the row exists but belongs to someone else, so an attacker cannot use the status code to enumerate valid ids.
- Child resources (comments on a post, items in an order) need the SAME check on the parent id, not just the child id.

**PHP**
```php
// PDO: bind the owner, don't fetch-then-check
$stmt = $pdo->prepare('SELECT * FROM invoices WHERE id = :id AND user_id = :uid');
$stmt->execute([':id' => $_GET['id'], ':uid' => $_SESSION['user_id']]);
$row = $stmt->fetch();
if (!$row) { http_response_code(404); exit; }

// Eloquent: scope before fetching, never ::find($request->id) alone
$invoice = Invoice::where('user_id', auth()->id())->findOrFail($request->id);
```

**JavaScript / Node**
```javascript
// Mongoose: filter by owner in the same query
const doc = await Document.findOne({ _id: req.params.id, userId: req.user.id });
if (!doc) return res.sendStatus(404);

// Prisma: owner in the same where clause
const order = await prisma.order.findFirst({ where: { id: req.params.id, userId: req.user.id } });
if (!order) return res.sendStatus(404);

// Child resource: check the parent's owner first
const post = await Post.findOne({ _id: req.params.postId, userId: req.user.id });
if (!post) return res.sendStatus(404);
const comments = await Comment.find({ postId: post._id });
```

**Python**
```python
# Django ORM: filter by owner, don't fetch then compare
obj = get_object_or_404(Invoice, id=invoice_id, user=request.user)

# SQLAlchemy
row = db.session.query(Invoice).filter_by(id=invoice_id, user_id=current_user.id).first()
if row is None: abort(404)
```

## Webhook / IPN / signed data -> verify signature, amount and replay  [webhook]  (CWE-345, CWE-347)
- Never trust a 'payment confirmed' request without verifying the provider signature with a timing-safe compare.
- Then verify order id, amount and currency against YOUR database, make processing idempotent (store event id), and never rely on the browser redirect.
- Stripe: Webhook::constructEvent. NOWPayments: HMAC-SHA512 of the key-sorted JSON body with your IPN secret vs the x-nowpayments-sig header (check their current docs).

**PHP**
```php
$payload = file_get_contents('php://input');
$event = \Stripe\Webhook::constructEvent($payload, $_SERVER['HTTP_STRIPE_SIGNATURE'] ?? '', getenv('STRIPE_WEBHOOK_SECRET'));   // throws on bad signature

// generic HMAC provider (NOWPayments-style): sort keys recursively, then compare
function ksort_rec(array &$a): void { ksort($a); foreach ($a as &$v) { if (is_array($v)) ksort_rec($v); } }
$data = json_decode($payload, true); ksort_rec($data);
$calc = hash_hmac('sha512', json_encode($data, JSON_UNESCAPED_SLASHES), getenv('IPN_SECRET'));
if (!hash_equals($calc, $_SERVER['HTTP_X_NOWPAYMENTS_SIG'] ?? '')) { http_response_code(401); exit; }
// then: look up the order, compare amount/currency, ignore duplicates (unique event id), mark paid once
```

**JavaScript / Node**
```javascript
const sig = crypto.createHmac('sha256', process.env.WEBHOOK_SECRET).update(rawBody).digest('hex');   // rawBody = unparsed bytes
if (!crypto.timingSafeEqual(Buffer.from(sig), Buffer.from(req.get('x-signature') || ''))) return res.sendStatus(401);
```

**Python**
```python
import hmac, hashlib
calc = hmac.new(SECRET, raw_body, hashlib.sha256).hexdigest()
if not hmac.compare_digest(calc, request.headers.get('X-Signature', '')): abort(401)
```

## Login / session -> regenerate id, hash passwords, throttle  [session]  (CWE-384, CWE-307, CWE-916, CWE-1004)
- password_hash/password_verify (argon2id or bcrypt), session_regenerate_id(true) after login, generic error text, per-IP and per-account throttling/lockout, secure+httponly+samesite cookies.

**PHP**
```php
$row = $stmt->fetch();
if ($row && password_verify($_POST['password'] ?? '', $row['password_hash'])) {
  session_regenerate_id(true);
  $_SESSION['uid'] = (int)$row['id'];
  if (password_needs_rehash($row['password_hash'], PASSWORD_ARGON2ID)) { /* store a fresh hash */ }
} else { usleep(random_int(100000, 300000)); /* record failed attempt, same message for unknown user */ }
```

**JavaScript / Node**
```javascript
const ok = await bcrypt.compare(password, user.hash);   // rate-limit the route (express-rate-limit), regenerate session on success: req.session.regenerate(cb)
```

**Python**
```python
from django.contrib.auth.hashers import check_password  # or argon2-cffi / bcrypt; call login(request, user) (rotates the session key)
```

## Secrets / keys -> environment + rotation  [secrets]  (CWE-798, CWE-321, CWE-200, CWE-312)
- Move to environment variables or a secret manager, keep .env out of git and out of the web root, ROTATE anything already committed (history keeps it).
- Purge history only with the user's approval and explicit command (git filter-repo); rotation matters more than purging.

**PHP**
```php
$key = getenv('APP_KEY') ?: throw new RuntimeException('APP_KEY is not set');   // no literal fallback
$box = sodium_crypto_secretbox($msg, $nonce = random_bytes(SODIUM_CRYPTO_SECRETBOX_NONCEBYTES), $key);
```

**JavaScript / Node**
```javascript
const secret = process.env.JWT_SECRET;
if (!secret) throw new Error('JWT_SECRET is not set');   // no `|| 'default'`
```

**Python**
```python
SECRET_KEY = os.environ['SECRET_KEY']   # KeyError if missing, no default literal
```

## eval / dynamic call / include -> allow-listed actions  [code]  (CWE-94, CWE-95, CWE-1336)
- Map user choices to fixed functions; never eval/assert/create_function strings; never compile templates from user text.

**PHP**
```php
$actions = ['list' => 'action_list', 'show' => 'action_show'];
$fn = $actions[$_GET['a'] ?? ''] ?? null;
if ($fn === null) { http_response_code(404); exit; }
$fn();
```

**JavaScript / Node**
```javascript
const actions = { list: listItems, show: showItem };
const fn = actions[req.query.a];
if (!fn) return res.sendStatus(404);
return fn(req, res);
```

**Python**
```python
ACTIONS = {'list': list_items, 'show': show_item}
fn = ACTIONS.get(request.args.get('a'))
if fn is None: abort(404)
return fn()   # render_template('page.html', name=name) instead of render_template_string(user_text)
```

## Auth / access-control logic: safe compare, exit after redirect, server-side identity, IDOR, tokens, races  [auth-logic]  (CWE-697, CWE-698, CWE-565, CWE-639, CWE-644, CWE-330, CWE-362, CWE-862, CWE-285, CWE-306, CWE-640)
- Identity and role live in the server session (or a signed token) - never in a cookie/GET/POST value or the Referer header.
- Every route checks WHO may do WHAT, including AJAX/export/download routes; every record lookup includes the owner.
- Money/credits/stock: one atomic UPDATE with a guard condition (or SELECT ... FOR UPDATE in a transaction) and check the affected rows.

**PHP**
```php
if (!hash_equals($stored, (string)($_POST['token'] ?? ''))) { http_response_code(403); exit; }   // never ==
header('Location: /login'); exit;                      // ALWAYS stop after a redirect
$uid = $_SESSION['uid'] ?? null;
if ($uid === null) { http_response_code(401); exit; }   // identity from the session only
$st = $pdo->prepare('SELECT * FROM invoices WHERE id = :id AND user_id = :u'); $st->execute([':id' => $id, ':u' => $uid]);   // ownership in the query
$link = rtrim(APP_URL, '/') . '/reset?token=' . urlencode($token);   // never from HTTP_HOST
$token = bin2hex(random_bytes(32)); $stored = hash('sha256', $token);   // email $token, save $stored + expiry, single use
$pdo->beginTransaction();
$u = $pdo->prepare('UPDATE wallets SET balance = balance - :a WHERE id = :id AND balance >= :a'); $u->execute([':a' => $amt, ':id' => $id]);
if ($u->rowCount() !== 1) { $pdo->rollBack(); exit('insufficient funds'); }
$pdo->commit();
// WordPress handler: check_ajax_referer('my_action'); if (!current_user_can('manage_options')) { wp_die('', 403); }
```

**JavaScript / Node**
```javascript
const ok = a.length === b.length && crypto.timingSafeEqual(Buffer.from(a), Buffer.from(b));
if (!req.session.uid) return res.redirect('/login');   // return, or the handler keeps running
const r = await pool.query('UPDATE wallets SET balance = balance - $1 WHERE id = $2 AND balance >= $1', [amt, id]);
if (r.rowCount !== 1) return res.status(409).send('insufficient funds');
```

**Python**
```python
import hmac, secrets
if not hmac.compare_digest(stored, supplied): abort(403)
if 'uid' not in session: return redirect(url_for('login'))   # return stops the view
token = secrets.token_urlsafe(32)   # store only a hash + expiry
invoice = Invoice.query.filter_by(id=inv_id, user_id=session['uid']).first_or_404()   # ownership in the query
```

## Supply chain: pin, verify (SRI), update and trust only known sources  [supply-chain]  (CWE-829, CWE-1104, CWE-506)
- Self-host or pin an exact version AND add Subresource Integrity (integrity + crossorigin) to every third-party script/style.
- Update dependencies named in findings, then run npm audit / composer audit / pip-audit. Remove domains reported as compromised (polyfill.io, bootcss.com, bootcdn.net, staticfile.*).
- Obfuscated, packed or decode-and-eval JavaScript you did not write means compromise: rotate secrets, restore from a clean backup, find the entry point (outdated plugin, stolen FTP/SSH credentials).
- Lock dependencies with lockfiles, verify checksums, and disable untrusted lifecycle scripts in CI.

**HTML**
```html
<script src="https://cdn.jsdelivr.net/npm/bootstrap@5.3.2/dist/js/bootstrap.bundle.min.js"
        integrity="sha384-REPLACE_WITH_REAL_HASH" crossorigin="anonymous"></script>
```

**Shell**
```bash
openssl dgst -sha384 -binary bootstrap.bundle.min.js | openssl base64 -A   # value after 'sha384-'
npm audit && npm update lodash minimist
composer audit && composer update phpmailer/phpmailer
composer install --no-dev --optimize-autoloader   # production: no phpunit in vendor/
```

## CORS / JWT / mass assignment / XXE / NoSQL / errors  [web-hardening]  (CWE-942, CWE-915, CWE-611, CWE-943, CWE-209, CWE-472, CWE-328, CWE-327)
- CORS: explicit origin allow-list. JWT: pin algorithms and verify. Mass assignment: pick fields. XXE: defusedxml / no external entities. NoSQL: cast + schema. Errors: log detail, show generic text. Prices/roles: recompute server-side.

**PHP**
```php
$allowed = ['https://app.example.com'];
$o = $_SERVER['HTTP_ORIGIN'] ?? '';
if (in_array($o, $allowed, true)) { header('Access-Control-Allow-Origin: ' . $o); header('Vary: Origin'); }
$price = $plans[(int)($_POST['plan_id'] ?? 0)]['price'] ?? null;   // never trust a price from the client
error_log($e->getMessage()); echo 'Something went wrong.';
```

**JavaScript / Node**
```javascript
jwt.verify(token, secret, { algorithms: ['HS256'] });
const { name, email } = req.body;   // pick allowed fields, do not spread req.body into models
const user = await User.findOne({ email: String(req.body.email) });   // cast defeats {"$ne": null}
```

**Python**
```python
jwt.decode(token, key, algorithms=['HS256'])
from defusedxml import ElementTree as ET   # instead of xml.etree
data = {k: payload[k] for k in ('name', 'email') if k in payload}   # explicit fields only
```

