// VibeGuard v0.1.0 — Automated AI Self-Pentest & Vibe-Coded SaaS Security Gate
// Solves sig-02-ai-self-pentest (Opportunity Score 93): deterministic AppSec code scanner
// + SSRF-guarded live HTTP security header/CORS posture auditor with SHA-256 proofs.

const VERSION = "0.1.0";
const MAX_CODE_BYTES = 256 * 1024;

const CORS_HEADERS = {
  "Access-Control-Allow-Origin": "*",
  "Access-Control-Allow-Methods": "GET, POST, OPTIONS",
  "Access-Control-Allow-Headers": "Content-Type, Authorization",
};

export const RULES = [
  {
    id: "VG-IDOR-001",
    severity: "CRITICAL",
    weight: 28,
    cwe: "CWE-639",
    owasp: "API1:2023 Broken Object Level Authorization",
    title: "Potential IDOR — route accesses resource by :id without owner/tenant check",
    pattern: /(app|router)\.(get|put|patch|delete)\s*\(\s*['"`][^'"`]*(:id|\{id\}|<[^>]*id>)[^'"`]*['"`][\s\S]{0,400}?(req\.params\.id|params\[['"`]id['"`]\]|note_id|user_id)/i,
    antiPattern: /(owner\s*[!=]==?|userId\s*[!=]==?|compare_digest|belongsTo|req\.user\.id\s*===|current_user\.id)/i,
    poc: "curl -sS -H 'Authorization: Bearer <USER_B_TOKEN>' https://target.app/api/items/1",
    remediation: "Verify resource.owner === req.user.id (constant-time) before returning or mutating any object by ID.",
  },
  {
    id: "VG-SQLI-001",
    severity: "CRITICAL",
    weight: 30,
    cwe: "CWE-89",
    owasp: "A03:2021 Injection",
    title: "SQL Injection via string interpolation or concatenation",
    pattern: /(SELECT|INSERT|UPDATE|DELETE)\b[\s\S]{0,120}?(\$\{[^}]+\}|['"]\s*\+\s*\w+|%\s*\(|\.\s*format\s*\()/i,
    poc: "curl -sS 'https://target.app/api/search?q=%27%20OR%201%3D1--'",
    remediation: "Use parameterized queries / prepared statements ($1, ?, :param) exclusively.",
  },
  {
    id: "VG-RCE-001",
    severity: "CRITICAL",
    weight: 30,
    cwe: "CWE-94",
    owasp: "A03:2021 Injection",
    title: "Arbitrary Code / Command Execution (eval, new Function, exec, os.system)",
    pattern: /\b(eval\s*\(|new\s+Function\s*\(|child_process\.(exec|execSync)\s*\(|os\.system\s*\(|subprocess\.(run|Popen|call)\s*\([^)]*shell\s*=\s*True)/,
    poc: "Send payload `$(id)` or `process.exit(1)` in the evaluated input field.",
    remediation: "Eliminate eval/shell=True; use safe parsers or execFile/spawn with fixed argument arrays.",
  },
  {
    id: "VG-SEC-001",
    severity: "CRITICAL",
    weight: 25,
    cwe: "CWE-798",
    owasp: "A07:2021 Identification and Authentication Failures",
    title: "Hardcoded secret, API key, or JWT signing key in source code",
    pattern: /(sk-[a-zA-Z0-9]{20,}|ghp_[a-zA-Z0-9]{20,}|AKIA[0-9A-Z]{16}|(JWT_SECRET|API_SECRET|SECRET_KEY|STRIPE_SECRET)\s*[:=]\s*['"`][^'"`]{8,}['"`])/,
    poc: "Extract secret directly from source/bundle and forge admin JWTs or call upstream APIs.",
    remediation: "Move all secrets to environment variables / secret manager and rotate exposed credentials immediately.",
  },
  {
    id: "VG-CORS-001",
    severity: "HIGH",
    weight: 18,
    cwe: "CWE-942",
    owasp: "A05:2021 Security Misconfiguration",
    title: "Permissive CORS wildcard combined with credentials or reflected Origin",
    pattern: /(Access-Control-Allow-Origin['":\s]+\*[\s\S]{0,160}?Access-Control-Allow-Credentials['":\s]+true|origin\s*:\s*true[\s\S]{0,80}?credentials\s*:\s*true)/i,
    poc: "curl -i -H 'Origin: https://evil.example' https://target.app/api/me",
    remediation: "Allowlist explicit trusted origins; never combine wildcard/reflected Origin with Allow-Credentials: true.",
  },
  {
    id: "VG-AUTH-001",
    severity: "CRITICAL",
    weight: 26,
    cwe: "CWE-347",
    owasp: "A07:2021 Identification and Authentication Failures",
    title: "Broken JWT verification (jwt.decode without verify or alg: none)",
    pattern: /(jwt\.decode\s*\(|algorithms\s*:\s*\[[^\]]*['"]none['"]|verify_signature['"]?\s*:\s*False)/i,
    poc: "Forge a JWT with header {\"alg\":\"none\"} and arbitrary sub/role claims.",
    remediation: "Always use jwt.verify() with an explicit algorithm allowlist (e.g. ['HS256'] or ['EdDSA']).",
  },
  {
    id: "VG-SSRF-001",
    severity: "HIGH",
    weight: 20,
    cwe: "CWE-918",
    owasp: "A10:2021 Server-Side Request Forgery",
    title: "Potential SSRF — unvalidated user-supplied URL passed to fetch/axios/requests",
    pattern: /(fetch|axios\.get|axios\.post|requests\.(get|post))\s*\(\s*(req\.(query|body|params)\.\w+|url|target_url)/i,
    antiPattern: /(isPrivateIp|ssrf|allowlist|allowedHosts|169\.254\.169\.254)/i,
    poc: "curl -sS -X POST https://target.app/api/proxy -d '{\"url\":\"http://169.254.169.254/latest/meta-data/\"}'",
    remediation: "Validate URL scheme (https only), resolve DNS, and block private/loopback/link-local IP ranges.",
  },
  {
    id: "VG-XSS-001",
    severity: "HIGH",
    weight: 16,
    cwe: "CWE-79",
    owasp: "A03:2021 Injection",
    title: "DOM / Stored XSS sink (innerHTML, dangerouslySetInnerHTML, document.write)",
    pattern: /(\.innerHTML\s*=|dangerouslySetInnerHTML|document\.write\s*\()/,
    poc: "Inject `<img src=x onerror=alert(document.domain)>` into user-controlled field.",
    remediation: "Use textContent / safe DOM APIs or sanitize HTML with DOMPurify.",
  },
  {
    id: "VG-PATH-001",
    severity: "HIGH",
    weight: 18,
    cwe: "CWE-22",
    owasp: "A01:2021 Broken Access Control",
    title: "Path traversal in filesystem read/sendFile using user input",
    pattern: /(readFile|readFileSync|sendFile|open)\s*\([^)]*(req\.(query|params|body)|filename|file_path)/i,
    antiPattern: /(path\.resolve[\s\S]{0,80}?startsWith|realpath|basename)/i,
    poc: "curl -sS 'https://target.app/api/files?name=../../../../etc/passwd'",
    remediation: "Resolve canonical path with path.resolve() and assert it startsWith(SAFE_BASE_DIR).",
  },
  {
    id: "VG-COOKIE-001",
    severity: "MEDIUM",
    weight: 10,
    cwe: "CWE-614",
    owasp: "A05:2021 Security Misconfiguration",
    title: "Insecure session cookie (httpOnly: false or secure: false)",
    pattern: /(httpOnly\s*:\s*false|secure\s*:\s*false)/i,
    poc: "Read document.cookie via XSS or intercept cookie over plaintext HTTP.",
    remediation: "Set httpOnly: true, secure: true, sameSite: 'Lax' (or 'Strict') on all session cookies.",
  },
  {
    id: "VG-DEBUG-001",
    severity: "MEDIUM",
    weight: 10,
    cwe: "CWE-209",
    owasp: "A05:2021 Security Misconfiguration",
    title: "Debug mode or raw stack trace exposed in HTTP response",
    pattern: /(debug\s*=\s*True|res\.(json|send)\s*\([^)]*err\.stack)/,
    poc: "Trigger a 500 error to inspect internal file paths, dependencies, and secrets.",
    remediation: "Disable debug mode in production and return generic error messages with correlation IDs.",
  },
  {
    id: "VG-MASS-001",
    severity: "HIGH",
    weight: 16,
    cwe: "CWE-915",
    owasp: "API3:2023 Broken Object Property Level Authorization",
    title: "Mass assignment — spreading raw req.body directly into DB create/update",
    pattern: /\.(create|update|insert|findByIdAndUpdate|save)\s*\(\s*(\{\s*\.\.\.req\.body|req\.body\s*\))/,
    poc: "Send `{\"role\":\"admin\",\"isAdmin\":true,\"plan\":\"enterprise\"}` in profile update JSON.",
    remediation: "Explicitly allowlist permitted fields before passing user input to ORM/DB write calls.",
  },
  {
    id: "VG-OPEN-001",
    severity: "MEDIUM",
    weight: 10,
    cwe: "CWE-601",
    owasp: "A01:2021 Broken Access Control",
    title: "Open Redirect using unvalidated query parameter",
    pattern: /res\.redirect\s*\(\s*req\.query\.(next|redirect|url|returnTo)/i,
    poc: "https://target.app/login?next=https://evil.example/phish",
    remediation: "Validate redirect targets against a relative-path regex (`^/[^/]`) or strict domain allowlist.",
  },
  {
    id: "VG-RATE-001",
    severity: "MEDIUM",
    weight: 8,
    cwe: "CWE-307",
    owasp: "A07:2021 Identification and Authentication Failures",
    title: "Auth/login endpoint defined without visible rate-limiting middleware",
    pattern: /(app|router)\.post\s*\(\s*['"`][^'"`]*\/(login|signin|auth|reset-password)[^'"`]*['"`]/i,
    antiPattern: /(rateLimit|limiter|throttle|turnstile|captcha)/i,
    poc: "Run credential-stuffing loop against POST /api/login at 100 req/s.",
    remediation: "Apply strict IP + account rate limiting and exponential backoff on all authentication routes.",
  },
];

async function sha256Hex(str) {
  const buf = new TextEncoder().encode(str);
  const hash = await crypto.subtle.digest("SHA-256", buf);
  return Array.from(new Uint8Array(hash))
    .map((b) => b.toString(16).padStart(2, "0"))
    .join("");
}

function scoreToGrade(score) {
  if (score === 0) return { grade: "A", verdict: "PASS" };
  if (score <= 15) return { grade: "B", verdict: "WARN" };
  if (score <= 35) return { grade: "C", verdict: "WARN" };
  if (score <= 60) return { grade: "D", verdict: "BLOCK" };
  return { grade: "F", verdict: "BLOCK" };
}

export async function auditCode(code, filename = "app.js") {
  const findings = [];
  for (const rule of RULES) {
    const match = rule.pattern.exec(code);
    if (match) {
      if (rule.antiPattern && rule.antiPattern.test(code)) continue;
      const line = code.slice(0, match.index).split("\n").length;
      findings.push({
        rule_id: rule.id,
        severity: rule.severity,
        cwe: rule.cwe,
        owasp: rule.owasp,
        title: rule.title,
        line,
        match_excerpt: match[0].slice(0, 120),
        poc: rule.poc,
        remediation: rule.remediation,
      });
    }
  }
  const rawScore = findings.reduce((acc, f) => {
    const r = RULES.find((x) => x.id === f.rule_id);
    return acc + (r ? r.weight : 10);
  }, 0);
  const risk_score = Math.min(100, rawScore);
  const { grade, verdict } = scoreToGrade(risk_score);
  const canonical = JSON.stringify({
    filename,
    grade,
    risk_score,
    verdict,
    rule_ids: findings.map((f) => f.rule_id).sort(),
  });
  const report_sha256 = await sha256Hex(canonical);
  return {
    service: "vibeguard",
    version: VERSION,
    filename,
    rules_checked: RULES.length,
    findings_count: findings.length,
    risk_score,
    grade,
    verdict,
    findings,
    report_sha256,
  };
}

export function validatePublicUrl(rawUrl) {
  let u;
  try {
    u = new URL(rawUrl);
  } catch {
    return { ok: false, error: "Invalid URL format" };
  }
  if (u.protocol !== "http:" && u.protocol !== "https:") {
    return { ok: false, error: "Only http:// and https:// URLs are allowed" };
  }
  const host = u.hostname.toLowerCase().replace(/^\[|\]$/g, "");
  if (
    host === "localhost" ||
    host === "::1" ||
    host === "0.0.0.0" ||
    host.endsWith(".local") ||
    host.endsWith(".internal") ||
    host.endsWith(".localhost") ||
    /^127\./.test(host) ||
    /^10\./.test(host) ||
    /^192\.168\./.test(host) ||
    /^169\.254\./.test(host) ||
    /^172\.(1[6-9]|2\d|3[01])\./.test(host) ||
    /^fc00:|^fd|^fe80:/i.test(host)
  ) {
    return { ok: false, error: "SSRF blocked: private, loopback, or link-local host rejected" };
  }
  return { ok: true, url: u.toString() };
}

export async function auditHeaders(rawUrl) {
  const check = validatePublicUrl(rawUrl);
  if (!check.ok) return { error: check.error, status: 400 };

  const ctrl = new AbortController();
  const timer = setTimeout(() => ctrl.abort(), 5000);
  let res;
  try {
    res = await fetch(check.url, { method: "GET", redirect: "follow", signal: ctrl.signal });
  } catch (e) {
    return { error: `Upstream fetch failed: ${e.message}`, status: 502 };
  } finally {
    clearTimeout(timer);
  }

  const h = res.headers;
  const findings = [];
  const checks = [
    { name: "strict-transport-security", severity: "HIGH", weight: 18, title: "Missing HSTS header" },
    { name: "content-security-policy", severity: "HIGH", weight: 18, title: "Missing Content-Security-Policy header" },
    { name: "x-content-type-options", severity: "MEDIUM", weight: 10, title: "Missing X-Content-Type-Options: nosniff" },
    { name: "x-frame-options", severity: "MEDIUM", weight: 10, title: "Missing X-Frame-Options clickjacking guard" },
    { name: "referrer-policy", severity: "LOW", weight: 6, title: "Missing Referrer-Policy header" },
  ];

  for (const c of checks) {
    if (!h.get(c.name)) {
      findings.push({ header: c.name, severity: c.severity, title: c.title, weight: c.weight });
    }
  }
  const acao = h.get("access-control-allow-origin");
  const acac = h.get("access-control-allow-credentials");
  if (acao === "*" && acac === "true") {
    findings.push({ header: "access-control-allow-origin", severity: "CRITICAL", title: "Wildcard CORS with Allow-Credentials: true", weight: 30 });
  }
  const xpb = h.get("x-powered-by");
  if (xpb) {
    findings.push({ header: "x-powered-by", severity: "LOW", title: `Tech stack leaked via X-Powered-By: ${xpb}`, weight: 5 });
  }

  const risk_score = Math.min(100, findings.reduce((a, f) => a + f.weight, 0));
  const { grade, verdict } = scoreToGrade(risk_score);
  const canonical = JSON.stringify({ url: check.url, http_status: res.status, grade, risk_score, missing: findings.map((f) => f.header).sort() });
  const report_sha256 = await sha256Hex(canonical);

  return {
    status: 200,
    data: {
      service: "vibeguard",
      version: VERSION,
      url: check.url,
      http_status: res.status,
      risk_score,
      grade,
      verdict,
      findings_count: findings.length,
      findings,
      report_sha256,
    },
  };
}

function jsonResponse(body, status = 200) {
  return new Response(JSON.stringify(body, null, 2), {
    status,
    headers: { "Content-Type": "application/json; charset=utf-8", ...CORS_HEADERS },
  });
}

const UI_HTML = `<!doctype html>
<html lang="en">
<head>
<meta charset="utf-8"><meta name="viewport" content="width=device-width,initial-scale=1">
<title>VibeGuard — AI Self-Pentest & SaaS Security Gate</title>
<style>
  body{font-family:system-ui,-apple-system,sans-serif;background:#0b1020;color:#e6edf3;max-width:920px;margin:0 auto;padding:2rem 1rem}
  h1{color:#58a6ff;margin:0 0 .25rem} .sub{color:#8b949e;margin:0 0 1.5rem}
  .card{background:#161b22;border:1px solid #30363d;border-radius:10px;padding:1.25rem;margin-bottom:1.25rem}
  textarea,input{width:100%;box-sizing:border-box;background:#0d1117;color:#e6edf3;border:1px solid #30363d;border-radius:6px;padding:.75rem;font-family:ui-monospace,monospace;font-size:13px}
  button{background:#238636;color:#fff;border:0;border-radius:6px;padding:.6rem 1.2rem;font-weight:600;cursor:pointer;margin-top:.75rem}
  button:hover{background:#2ea043}
  pre{background:#0d1117;border:1px solid #30363d;border-radius:6px;padding:1rem;overflow:auto;font-size:12px}
</style>
</head>
<body>
  <h1>VibeGuard v${VERSION}</h1>
  <p class="sub">Automated AI Self-Pentest &amp; Vibe-Coded SaaS Security Gate — 14 deterministic AppSec rules, reproducible PoCs, SSRF-guarded header audit &amp; SHA-256 proofs.</p>
  <div class="card">
    <h3>1. Audit Source Code (<code>POST /api/audit/code</code>)</h3>
    <textarea id="code" rows="8">app.get('/api/notes/:id', async (req, res) => {
  const note = await db.query(\`SELECT * FROM notes WHERE id = \${req.params.id}\`);
  res.json(note);
});</textarea>
    <button onclick="runCode()">Run Self-Pentest</button>
    <pre id="codeOut">Click "Run Self-Pentest" to inspect findings, PoCs &amp; report_sha256...</pre>
  </div>
  <div class="card">
    <h3>2. Audit Live Staging Headers (<code>POST /api/audit/headers</code>)</h3>
    <input id="url" value="https://example.com" />
    <button onclick="runHeaders()">Audit Headers &amp; CORS</button>
    <pre id="hdrOut">Click "Audit Headers &amp; CORS"...</pre>
  </div>
<script>
async function runCode(){
  const r = await fetch('/api/audit/code',{method:'POST',headers:{'Content-Type':'application/json'},body:JSON.stringify({code:document.getElementById('code').value,filename:'routes.js'})});
  document.getElementById('codeOut').textContent = JSON.stringify(await r.json(),null,2);
}
async function runHeaders(){
  const r = await fetch('/api/audit/headers',{method:'POST',headers:{'Content-Type':'application/json'},body:JSON.stringify({url:document.getElementById('url').value})});
  document.getElementById('hdrOut').textContent = JSON.stringify(await r.json(),null,2);
}
</script>
</body>
</html>`;

export default {
  async fetch(request) {
    if (request.method === "OPTIONS") {
      return new Response(null, { status: 204, headers: CORS_HEADERS });
    }
    const url = new URL(request.url);
    const path = url.pathname;

    if (request.method === "GET" && path === "/") {
      return new Response(UI_HTML, {
        status: 200,
        headers: { "Content-Type": "text/html; charset=utf-8", ...CORS_HEADERS },
      });
    }
    if (request.method === "GET" && path === "/health") {
      return jsonResponse({ status: "ok", service: "vibeguard", version: VERSION, rules_count: RULES.length });
    }
    if (request.method === "GET" && path === "/api/rules") {
      return jsonResponse({
        service: "vibeguard",
        version: VERSION,
        count: RULES.length,
        rules: RULES.map(({ id, severity, cwe, owasp, title, remediation }) => ({ id, severity, cwe, owasp, title, remediation })),
      });
    }
    if (request.method === "POST" && path === "/api/audit/code") {
      const raw = await request.text();
      if (new TextEncoder().encode(raw).length > MAX_CODE_BYTES) {
        return jsonResponse({ error: "Payload exceeds 256 KiB limit" }, 413);
      }
      let body;
      try {
        body = JSON.parse(raw);
      } catch {
        return jsonResponse({ error: "Invalid JSON body" }, 400);
      }
      if (!body || typeof body.code !== "string") {
        return jsonResponse({ error: "Missing required string field: code" }, 400);
      }
      const report = await auditCode(body.code, typeof body.filename === "string" ? body.filename.slice(0, 120) : "app.js");
      return jsonResponse(report, 200);
    }
    if (request.method === "POST" && path === "/api/audit/headers") {
      let body;
      try {
        body = await request.json();
      } catch {
        return jsonResponse({ error: "Invalid JSON body" }, 400);
      }
      if (!body || typeof body.url !== "string") {
        return jsonResponse({ error: "Missing required string field: url" }, 400);
      }
      const res = await auditHeaders(body.url);
      if (res.error) return jsonResponse({ error: res.error }, res.status);
      return jsonResponse(res.data, 200);
    }
    return jsonResponse({ error: "Not found" }, 404);
  },
};
