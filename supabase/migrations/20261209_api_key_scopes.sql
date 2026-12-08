-- API key scopes — 2026-12-09
--
-- Every org API key could do the same fixed set of things (lib/permissions.ts API_KEY_PERMISSIONS): a CI key that only
-- submits scans could also resolve violations and close incidents. A key now carries the permissions it was created
-- with. NULL (every key made before this) keeps the old fixed set, so nothing that works today stops working.
ALTER TABLE api_keys ADD COLUMN IF NOT EXISTS scopes text[];
