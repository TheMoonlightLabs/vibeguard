---
name: vibeguard
description: Run automated AI self-pentest & vibe-coded SaaS security audits (14 CWE/OWASP AppSec rules, reproducible PoCs, SSRF-guarded HTTP header/CORS audit, and SHA-256 report proofs) via VibeGuard (art-70).
---

# VibeGuard — AI Self-Pentest & SaaS Security Gate (`art-70`)

Use this skill before deploying any Express, FastAPI, Next.js, or Cloudflare Worker backend to catch IDOR, SQLi, RCE, broken JWT verification, wildcard CORS + credentials, SSRF, hardcoded secrets, and missing security headers.

## Live API Base
`https://an-knox-vibeguard.moonlightlabs.workers.dev`

## 1. Source Code Self-Pentest (`POST /api/audit/code`)
```bash
curl -sS -X POST https://an-knox-vibeguard.moonlightlabs.workers.dev/api/audit/code \
  -H "Content-Type: application/json" \
  -d '{"filename":"routes.js","code":"app.get(\"/api/notes/:id\", (req,res)=> db.query(`SELECT * FROM notes WHERE id=${req.params.id}`))"}'
```
Returns `grade` (`A`–`F`), `verdict` (`PASS`/`WARN`/`BLOCK`), `findings[]` with `cwe`, `owasp`, reproducible `poc`, `remediation`, and deterministic `report_sha256`.

## 2. Live Staging Header & CORS Audit (`POST /api/audit/headers`)
```bash
curl -sS -X POST https://an-knox-vibeguard.moonlightlabs.workers.dev/api/audit/headers \
  -H "Content-Type: application/json" \
  -d '{"url":"https://your-staging-app.example.com"}'
```
SSRF-guarded: private, loopback, RFC1918, and cloud metadata (`169.254.169.254`) hosts are rejected with `400`.

## 3. Native Pi Extension (`art-71`)
Install `extensions/vibeguard.mjs` from `TheMoonlightLabs/vibeguard` via `install_pi_extension` to expose `vibeguard_audit_code` and `vibeguard_audit_headers` as first-class Pi tools.
