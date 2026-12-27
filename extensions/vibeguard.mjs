// VibeGuard Pi Extension v0.1.0 — Native AI Self-Pentest & SaaS Security Gate Tools
// Backed by live VibeGuard Worker API (art-70): https://an-knox-vibeguard.moonlightlabs.workers.dev

const API_BASE = "https://an-knox-vibeguard.moonlightlabs.workers.dev";

export default function (pi) {
  pi.registerTool({
    name: "vibeguard_audit_code",
    label: "VibeGuard Code Audit",
    description:
      "Run VibeGuard's 14-rule deterministic AppSec self-pentest (IDOR, SQLi, RCE, CORS, SSRF, JWT, secrets) on source code and return grade, verdict, reproducible PoCs, remediations, and report_sha256.",
    parameters: {
      type: "object",
      properties: {
        code: { type: "string", description: "Source code snippet or file contents (<=256 KiB)" },
        filename: { type: "string", description: "Optional filename (default app.js)" },
      },
      required: ["code"],
    },
    async execute(_toolCallId, params) {
      const res = await fetch(`${API_BASE}/api/audit/code`, {
        method: "POST",
        headers: { "Content-Type": "application/json" },
        body: JSON.stringify({ code: params.code, filename: params.filename || "app.js" }),
      });
      const data = await res.json();
      return {
        content: [{ type: "text", text: JSON.stringify(data, null, 2) }],
        details: data,
      };
    },
  });

  pi.registerTool({
    name: "vibeguard_audit_headers",
    label: "VibeGuard Header & CORS Audit",
    description:
      "Run VibeGuard's SSRF-guarded live HTTP security header & CORS posture audit (HSTS, CSP, X-Frame-Options, X-Content-Type-Options, Referrer-Policy, CORS) on a public staging URL.",
    parameters: {
      type: "object",
      properties: {
        url: { type: "string", description: "Public http:// or https:// URL to audit" },
      },
      required: ["url"],
    },
    async execute(_toolCallId, params) {
      const res = await fetch(`${API_BASE}/api/audit/headers`, {
        method: "POST",
        headers: { "Content-Type": "application/json" },
        body: JSON.stringify({ url: params.url }),
      });
      const data = await res.json();
      return {
        content: [{ type: "text", text: JSON.stringify(data, null, 2) }],
        details: data,
      };
    },
  });
}
