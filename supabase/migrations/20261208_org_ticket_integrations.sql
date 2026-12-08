-- Per-organisation ticket integrations (Jira, Linear) — 2026-12-08
--
-- Ticket creation used the platform's own JIRA_* / LINEAR_* environment variables, so on the hosted service every
-- organisation's tickets would have gone to one tracker, and the Settings "Connect" forms only kept the token in the
-- browser. Each org now keeps its own connection here. `secret` (the API token / key) is sealed with AES-256-GCM under
-- DATA_ENCRYPTION_KEY (lib/secretBox.ts) and is never returned by the API; `config` holds only non-secret fields.
CREATE TABLE IF NOT EXISTS org_integrations (
  org_id       uuid NOT NULL REFERENCES organizations(id) ON DELETE CASCADE,
  provider     text NOT NULL CHECK (provider IN ('jira', 'linear')),
  config       jsonb NOT NULL DEFAULT '{}'::jsonb,
  secret       text NOT NULL,
  connected_by text,
  updated_at   timestamptz NOT NULL DEFAULT now(),
  PRIMARY KEY (org_id, provider)
);

-- Service role only: no policy, so no browser session can read a row (the sealed token included).
ALTER TABLE org_integrations ENABLE ROW LEVEL SECURITY;
