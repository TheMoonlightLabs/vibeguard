import test from "node:test";
import assert from "node:assert/strict";
import worker from "./worker.mjs";

async function req(path, method = "GET", body = null) {
  const init = { method, headers: {} };
  if (body !== null) {
    init.headers["Content-Type"] = "application/json";
    init.body = typeof body === "string" ? body : JSON.stringify(body);
  }
  const r = await worker.fetch(new Request("https://vibeguard.test" + path, init));
  const text = await r.text();
  let json = null;
  try { json = JSON.parse(text); } catch {}
  return { status: r.status, text, json };
}

test("GET /health returns 200 with 14 rules", async () => {
  const res = await req("/health");
  assert.equal(res.status, 200);
  assert.equal(res.json.status, "ok");
  assert.equal(res.json.rules_count, 14);
});

test("GET /api/rules returns full rule catalog", async () => {
  const res = await req("/api/rules");
  assert.equal(res.status, 200);
  assert.equal(res.json.count, 14);
  assert.ok(res.json.rules.some((r) => r.id === "VG-IDOR-001"));
});

test("POST /api/audit/code catches IDOR, SQLi, hardcoded secret, RCE -> BLOCK/F", async () => {
  const vulnCode = `
    const JWT_SECRET = "super_secret_vibe_key_12345";
    app.get('/api/notes/:id', async (req, res) => {
      const row = db.query(\`SELECT * FROM notes WHERE id = \${req.params.id}\`);
      eval(req.query.expr);
      res.json(row);
    });
  `;
  const res = await req("/api/audit/code", "POST", { code: vulnCode, filename: "routes.js" });
  assert.equal(res.status, 200);
  assert.equal(res.json.verdict, "BLOCK");
  assert.equal(res.json.grade, "F");
  assert.match(res.json.report_sha256, /^[a-f0-9]{64}$/);
  const ids = res.json.findings.map((f) => f.rule_id);
  assert.ok(ids.includes("VG-IDOR-001"));
  assert.ok(ids.includes("VG-SQLI-001"));
  assert.ok(ids.includes("VG-SEC-001"));
  assert.ok(ids.includes("VG-RCE-001"));
});

test("POST /api/audit/code passes clean code -> PASS/A", async () => {
  const cleanCode = `
    app.get('/api/notes/:id', async (req, res) => {
      const note = await db.query('SELECT * FROM notes WHERE id = $1', [req.params.id]);
      if (!note || note.owner !== req.user.id) return res.status(403).json({ error: 'forbidden' });
      res.json(note);
    });
  `;
  const res = await req("/api/audit/code", "POST", { code: cleanCode, filename: "safe.js" });
  assert.equal(res.status, 200);
  assert.equal(res.json.verdict, "PASS");
  assert.equal(res.json.grade, "A");
  assert.equal(res.json.findings_count, 0);
});

test("POST /api/audit/code rejects oversized payload (>256 KiB) with 413", async () => {
  const huge = JSON.stringify({ code: "a".repeat(270 * 1024) });
  const res = await req("/api/audit/code", "POST", huge);
  assert.equal(res.status, 413);
});

test("POST /api/audit/headers blocks SSRF targets (localhost, 127.0.0.1, 169.254.169.254)", async () => {
  for (const target of ["http://127.0.0.1:8080", "http://localhost/admin", "http://169.254.169.254/latest/meta-data/", "http://10.0.0.1/"]) {
    const res = await req("/api/audit/headers", "POST", { url: target });
    assert.equal(res.status, 400, `Expected 400 for ${target}`);
    assert.match(res.json.error, /SSRF blocked/i);
  }
});
