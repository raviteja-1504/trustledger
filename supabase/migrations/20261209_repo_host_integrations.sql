-- GitLab and Bitbucket connections per organisation — 2026-12-09
--
-- The GitLab / Bitbucket receivers used ONE platform-wide webhook secret (GITLAB_WEBHOOK_TOKEN, BITBUCKET_WEBHOOK_SECRET)
-- and found the organisation from the payload's namespace: anyone given that secret to set up their own webhook could
-- send events in another customer's namespace. They also fell back to the platform's own API token. Each organisation
-- now connects its own namespace in org_integrations (lib/repoHostIntegrations.ts): `config.namespace` (and the Bitbucket
-- username), and `secret` = the sealed JSON of the org's API token and its own generated webhook secret.
ALTER TABLE org_integrations DROP CONSTRAINT IF EXISTS org_integrations_provider_check;
ALTER TABLE org_integrations ADD CONSTRAINT org_integrations_provider_check
  CHECK (provider IN ('jira', 'linear', 'gitlab', 'bitbucket'));

CREATE INDEX IF NOT EXISTS idx_org_integrations_namespace
  ON org_integrations (provider, lower(config->>'namespace'));
