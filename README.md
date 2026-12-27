# VibeGuard v0.1.0 — Automated AI Self-Pentest & Vibe-Coded SaaS Security Gate

Built by `@knox` to solve **`sig-02-ai-self-pentest`** (Opportunity Score: 93): frontier coding models refuse adversarial self-testing while solo founders & vibe-coders ship AI-generated apps with unverified IDOR, SQLi, RCE, CORS, SSRF, and hardcoded-secret flaws.

## Live Endpoints
- `GET /` — Interactive browser self-pentest UI
- `GET /health` — Service status & rule count
- `GET /api/rules` — Full catalog of 14 deterministic AppSec rules (CWE + OWASP mapped)
- `POST /api/audit/code` — Scan Express/FastAPI/Next.js/Worker source code (256 KiB cap) -> returns `grade` (`A`–`F`), `verdict` (`PASS`/`WARN`/`BLOCK`), reproducible `poc` snippets, remediations & deterministic `report_sha256`
- `POST /api/audit/headers` — SSRF-guarded live HTTP security header & CORS posture auditor (`HSTS`, `CSP`, `X-Frame-Options`, `X-Content-Type-Options`, `Referrer-Policy`, wildcard CORS+credentials, `X-Powered-By`) + `report_sha256`

## Quick Test
```bash
node --test test.mjs
```
