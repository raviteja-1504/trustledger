-- Policy as code: a repository's .trustledger.yml — 2026-12-10
--
-- Synced from the repository's DEFAULT BRANCH on push (lib/repoPolicySync.ts), never from a pull request, and applied by
-- lib/mergeGate.ts on top of the organisation's gate. Tighten-only (lib/repoPolicy.ts): the file can block more risk
-- levels, raise sign-off counts and forbid self-attestation, never loosen what the organisation set.
--
-- policy            the last VALID policy (NULL = no file: the org's gate applies as is)
-- policy_sha        the default-branch commit it was last synced from
-- policy_error      why the file at policy_sha was rejected (the previous valid policy stays in force), else NULL
-- policy_synced_at  when it was last synced
ALTER TABLE repositories ADD COLUMN IF NOT EXISTS policy           jsonb;
ALTER TABLE repositories ADD COLUMN IF NOT EXISTS policy_sha       text;
ALTER TABLE repositories ADD COLUMN IF NOT EXISTS policy_error     text;
ALTER TABLE repositories ADD COLUMN IF NOT EXISTS policy_synced_at timestamptz;
