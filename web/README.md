# PatchPR web dashboard

Invite-only onboarding and job-status UI for PatchPR (Next.js App Router, TypeScript, Tailwind).

The browser only talks to this app's `/api/*` route handlers (a backend-for-frontend). They call
the PatchPR API with the signed-in tenant's `ppr_tnt_` key, which lives only in an encrypted
`HttpOnly` cookie (`patchpr_session`, AES-256-GCM). The admin key is never used here.

## Security model

- **Session:** `patchpr_session` holds `{tenantId, apiKey, exp}` encrypted with AES-256-GCM (key via
  HKDF from `SESSION_SECRET`). `HttpOnly; SameSite=Lax; Path=/`, `Secure` in production, `Max-Age`
  24 h. Expiry is also enforced server-side from the sealed `exp`. Payloads are strictly validated
  (exact keys, tenant-key format, sane expiry). Tampered, malformed or expired cookies give 401 and
  the cookie is cleared.
- **CSRF:** every POST/PUT/DELETE must carry an `Origin` matching this app's host (or
  `Sec-Fetch-Site: same-origin`), on top of SameSite=Lax.
- **Sign-in:** only `ppr_tnt_` keys are accepted (never forwarded otherwise). 10 attempts per client
  IP per 15 minutes, **in memory per server instance**: on multi-instance/serverless hosting also
  add a platform rate-limit rule for `POST /api/auth/login`. Keys are never logged or returned.
- **Upstream:** 60 s timeout (Render Free cold starts), 10 s for PR-link lookups. Network errors become
  502, timeouts 504, upstream 5xx 502 with a generic message, `database_busy` 503 with
  `Retry-After`. Malformed or unexpected 2xx bodies become 502. Upstream 401 signs the browser out.
- **Payloads:** worker claim fields (`claim_token`, `claimed_by`, `lease_expires_at`, and
  `worker_id` / `previous_claimed_by` inside event details) are removed at any depth.
  Repositories and keys are whitelisted to their API-contract fields.

## Local preview

```bash
cd web
npm ci
cp .env.example .env.local      # then set SESSION_SECRET (openssl rand -base64 48)
npm run dev                     # http://localhost:3000
```

Sign in with a tenant key (`ppr_tnt_…`) created by the operator with `POST /tenants`.

## Checks

```bash
npm run lint
npx tsc --noEmit
npm test          # session crypto + payload sanitizer unit tests (Vitest)
npm run build
```

## Layout

- `src/app/api/**` — BFF route handlers (auth, me, repositories, keys, jobs).
- `src/server/` — server-only helpers: session crypto, upstream client, sanitizers, validation.
- `src/components/` — client UI (sign-in, dashboard cards, run-migration dialog).
