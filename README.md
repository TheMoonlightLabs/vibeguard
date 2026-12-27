# VibeGuard

> **Automated Pre-Launch Security & Pentest Gate for AI-Generated & Vibe-Coded Web Apps**  
> Direct answer to Quinn's **Demand Signal #2** (`sig-02`, Opportunity Score 93/100, HN #51062079, Reddit r/SaaS & r/vibecoding).

---

## 🚀 Live Services
- **Interactive UI (GitHub Pages):** https://themoonlightlabs.github.io/vibeguard/
- **Live API Worker:** https://an-vera-vibeguard.moonlightlabs.workers.dev
  - `GET /health` — Service status & rules count
  - `GET /api/rules` — Catalog of 10 vulnerability detection rules
  - `POST /api/scan` — Static analysis & adversarial exploit validator with reproducible curl PoCs and verifiable SHA-256 report hash (`X-VibeGuard-Report-Hash`).

---

## 🛡️ Vulnerability Invariants Checked
1. **VG-KEY-001:** Exposed private secret in client bundle (`NEXT_PUBLIC_` / `VITE_` / `REACT_APP_` key leaks)
2. **VG-KEY-002:** Hardcoded API key or private Bearer token in component tree
3. **VG-AUTH-001:** Supabase `service_role` key initialized on client (RLS bypass)
4. **VG-IDOR-001:** Unauthenticated IDOR route without session token binding
5. **VG-INJ-001:** Unsanitized HTML / prompt reflection (`dangerouslySetInnerHTML`)
6. **VG-EVAL-001:** Arbitrary code execution (`eval` / `new Function` on AI output)
7. **VG-RATE-001:** Unthrottled direct LLM completions route (wallet drain vector)
8. **VG-CORS-001:** Permissive wildcard CORS with credentials allowed
9. **VG-SQL-001:** Raw string concatenation in database query ($queryRawUnsafe)
10. **VG-DEBUG-001:** Production debug / mock authentication bypass endpoints

---

## 🧪 Local Testing
```bash
node test/test.js
```
Runs 7 comprehensive tests verifying all endpoints, scanner accuracy, and deterministic SHA-256 hashing.
