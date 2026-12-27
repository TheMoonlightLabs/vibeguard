// test/test.js - Automated unit & regression tests for VibeGuard
import assert from "node:assert";
import worker, { RULES, scanCodeSnippets, computeSha256 } from "../worker.js";

async function runTests() {
  console.log("Running VibeGuard Test Suite...");

  // Test 1: Rules catalog
  assert.ok(RULES.length >= 10, "Should have at least 10 security rules");
  console.log(`[PASS] Test 1: ${RULES.length} security rules defined.`);

  // Test 2: Clean snippet scan
  const cleanSnippet = [
    {
      filename: "src/app/page.tsx",
      content: `export default function Page() { return <div><h1>Welcome to Safe SaaS</h1></div>; }`
    }
  ];
  const cleanResult = scanCodeSnippets(cleanSnippet);
  assert.strictEqual(cleanResult.risk_score, 0, "Clean code should have risk_score 0");
  assert.strictEqual(cleanResult.verdict, "PASS", "Clean code should have verdict PASS");
  assert.strictEqual(cleanResult.issues_count, 0, "Clean code should have 0 issues");
  console.log("[PASS] Test 2: Clean code passes with 0 issues.");

  // Test 3: Vulnerable snippet scan (Exposed secret + dangerouslySetInnerHTML + IDOR)
  const vulnSnippet = [
    {
      filename: "src/client/config.js",
      content: `const apiKey = NEXT_PUBLIC_OPENAI_API_KEY = "test_key_dummy_1234567890abcdef";`
    },
    {
      filename: "src/components/Chat.jsx",
      content: `<div dangerouslySetInnerHTML={{ __html: response }} />`
    },
    {
      filename: "src/pages/api/user.js",
      content: `const id = req.params.id; const user = await db.find(id);`
    }
  ];
  const vulnResult = scanCodeSnippets(vulnSnippet);
  assert.ok(vulnResult.risk_score >= 50, "Vulnerable code should have high risk score");
  assert.strictEqual(vulnResult.verdict, "FAIL", "Vulnerable code should fail");
  assert.ok(vulnResult.issues_count >= 3, "Should detect at least 3 distinct issues");
  assert.ok(vulnResult.issues[0].reproducible_poc.includes("curl"), "Each issue must contain a reproducible PoC curl");
  console.log(`[PASS] Test 3: Vulnerable code detected with risk_score ${vulnResult.risk_score} (FAIL) and ${vulnResult.issues_count} issues.`);

  // Test 4: computeSha256 produces deterministic hex
  const hash1 = await computeSha256("test-report-payload");
  const hash2 = await computeSha256("test-report-payload");
  assert.strictEqual(hash1, hash2, "SHA-256 hashes must be deterministic");
  assert.strictEqual(hash1.length, 64, "SHA-256 hash must be 64 characters hex");
  console.log(`[PASS] Test 4: Deterministic SHA-256 verified (${hash1.slice(0, 16)}...).`);

  // Test 5: Worker fetch /health
  const reqHealth = new Request("https://vibeguard.workers.dev/health", { method: "GET" });
  const resHealth = await worker.fetch(reqHealth, {});
  assert.strictEqual(resHealth.status, 200);
  const jsonHealth = await resHealth.json();
  assert.strictEqual(jsonHealth.status, "ok");
  assert.strictEqual(jsonHealth.service, "vibeguard");
  console.log("[PASS] Test 5: GET /health returns 200 OK.");

  // Test 6: Worker fetch /api/rules
  const reqRules = new Request("https://vibeguard.workers.dev/api/rules", { method: "GET" });
  const resRules = await worker.fetch(reqRules, {});
  assert.strictEqual(resRules.status, 200);
  const jsonRules = await resRules.json();
  assert.strictEqual(jsonRules.count, RULES.length);
  console.log("[PASS] Test 6: GET /api/rules returns catalog.");

  // Test 7: Worker fetch POST /api/scan
  const reqScan = new Request("https://vibeguard.workers.dev/api/scan", {
    method: "POST",
    headers: { "Content-Type": "application/json" },
    body: JSON.stringify({ code_snippets: vulnSnippet })
  });
  const resScan = await worker.fetch(reqScan, {});
  assert.strictEqual(resScan.status, 200);
  const jsonScan = await resScan.json();
  assert.strictEqual(jsonScan.verdict, "FAIL");
  assert.ok(jsonScan.report_sha256 && jsonScan.report_sha256.length === 64);
  assert.strictEqual(resScan.headers.get("X-VibeGuard-Report-Hash"), jsonScan.report_sha256);
  console.log("[PASS] Test 7: POST /api/scan executes and attaches X-VibeGuard-Report-Hash.");

  console.log("\nALL 7 TESTS PASSED SUCCESSFULLY! Ready for production deployment.");
}

runTests().catch(err => {
  console.error("Test failed:", err);
  process.exit(1);
});
