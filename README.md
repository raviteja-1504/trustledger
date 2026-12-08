# TrustLedger Dashboard

AI code provenance, attestation, and compliance for every pull request.

---

## Quick Start (Demo Mode)

No backend required — runs entirely from localStorage.

```bash
npm install
npm run dev
```

Open http://localhost:3000/seed → Click **"Seed data"** → http://localhost:3000/dashboard

---

## Production Setup

### 1. Supabase (Database + Auth)

1. Create a project at [supabase.com](https://supabase.com)
2. Run every migration in `supabase/migrations`, in filename order:
   ```bash
   npm run migrate:status   # what this database has not run yet
   npm run migrate          # run them (records each one, so it runs once)

   # Or with the Supabase CLI
   supabase db push
   ```
   A migration file runs once per database. To change something an applied migration created (a function, a
   table list), add a NEW migration that redefines it; editing the old file does not reach databases that ran it.
3. Enable GitHub OAuth in Supabase Auth → Providers

### 2. GitHub App

1. Go to https://github.com/settings/apps/new (or use the one-click manifest at `/api/github-app/manifest`)
2. Set webhook URL: `https://your-domain.com/api/webhook/github`
3. Set permissions: Pull Requests (read), Contents (read), Checks (write)
4. Subscribe to events: pull_request, check_run (the check's "Re-run" button)

### 3. Environment Variables

Copy `.env.example` to `.env.local` and fill in:

```bash
# Required
NEXT_PUBLIC_SUPABASE_URL=https://xxx.supabase.co
NEXT_PUBLIC_SUPABASE_ANON_KEY=eyJ...
SUPABASE_SERVICE_ROLE_KEY=eyJ...
NEXT_PUBLIC_APP_URL=https://your-domain.com
NEXT_PUBLIC_ORG=your-org-slug

# GitHub App
GITHUB_APP_ID=123456
GITHUB_APP_PRIVATE_KEY="-----BEGIN RSA PRIVATE KEY-----\n..."
GITHUB_WEBHOOK_SECRET=your-random-secret

# Scan queue (Upstash QStash) — without it scans run inline in the webhook request
QSTASH_TOKEN=...
QSTASH_CURRENT_SIGNING_KEY=...
QSTASH_NEXT_SIGNING_KEY=...

# Encryption of stored secrets (2FA secrets, each org's Jira/Linear token) — `openssl rand -hex 32`.
# Required for ticket integrations: without it TrustLedger refuses to store a tracker token.
# Never change or remove it once set: values sealed with it could no longer be read.
DATA_ENCRYPTION_KEY=

# Ed25519 key for signing attestations (optional; without it attestations are hash-only)
ATTESTATION_SIGNING_KEY=

# Optional — alerts
SLACK_WEBHOOK_URL=https://hooks.slack.com/...
SENDGRID_API_KEY=SG.xxx
ALERT_FROM_EMAIL=alerts@your-domain.com

# Optional — billing
STRIPE_SECRET_KEY=sk_live_...
STRIPE_WEBHOOK_SECRET=whsec_...

# Optional — rate limiting
UPSTASH_REDIS_REST_URL=https://...
UPSTASH_REDIS_REST_TOKEN=...

# Cron jobs
CRON_SECRET=a-long-random-secret
```

### 4. Deploy

**Vercel (recommended):**
```bash
npm install -g vercel
vercel --prod
```

**Docker:**
```bash
docker compose up -d
```

**Manual build:**
```bash
npm run build
npm start
```

---

## Development

```bash
npm run dev          # Start dev server (port 3000)
npm test             # Unit tests
npm run test:e2e     # Playwright E2E tests
npm run lint         # ESLint
npx tsc --noEmit     # TypeScript check
```

---

## Architecture

```
src/
├── app/
│   ├── api/          # API routes (Next.js Route Handlers)
│   │   ├── scans/    # POST /api/scans — submit files for scanning
│   │   ├── attest/   # POST /api/attest — record attestation
│   │   ├── webhook/  # GitHub, GitLab, Bitbucket webhooks
│   │   └── ...
│   ├── dashboard/    # Main dashboard page
│   ├── violations/   # Violations management
│   └── ...
├── components/       # React components
├── lib/
│   ├── scanner.ts    # Static analysis engine
│   ├── supabase.ts   # Database client
│   ├── auth.tsx      # Supabase Auth provider
│   ├── validation.ts # Zod schemas
│   └── ...
└── ...
```

---

## Key Features

- **Security scanning** — pattern rules plus data-flow (taint) analysis for 11 languages, across files; secrets; dependencies
- **AI evidence** — an evidence score from stylistic and tool signals (commit trailers, AI tool config). It is a score for
  ranking and review, not a calibrated probability, and model names are a resemblance, not proof
- **Review policy and attestation** — server-enforced merge gate (CRITICAL / HIGH / MEDIUM), N distinct reviewers per
  risk level, optional ban on authors signing off their own PRs; immutable, Ed25519-signed sign-offs
- **Compliance reports** — SOC 2, EU AI Act, PCI-DSS PDF reports
- **GitHub** — PR check runs and comments. GitLab and Bitbucket receivers are off unless enabled
  (`ENABLE_GITLAB_WEBHOOK` / `ENABLE_BITBUCKET_WEBHOOK`); each organisation then connects its own group/workspace and
  token in Settings → Integrations and gets its own webhook secret. They apply the same triage, merge gate, SLA, alert
  and incident rules as GitHub, but scan inside the webhook request (no queue, at most 50 files read) and post a commit
  status rather than a check run or comment
- **Ticket integrations** — each organisation connects its own Jira or Linear; tokens are stored encrypted
- **SSO and SCIM 2.0** — Okta/Azure AD provisioning
- **Stripe billing**, **rate limiting** (Upstash Redis)

---

## API

Every feature is available over the REST API with an API key (`X-TrustLedger-Key`). The OpenAPI document is served at
`/api/docs`. There is no packaged SDK, CLI or IDE extension yet.

---

## License

Proprietary — © 2026 TrustLedger
