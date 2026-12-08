-- Server-enforced review policy — 2026-12-08
--
-- The Settings page offered "block MEDIUM", "N sign-offs per risk level" and a "two reviewers" rule, but only
-- block_on_critical / block_on_high reached the server: the rest lived in the browser and nothing enforced them.
-- These columns make them org settings the merge gate and the attestation path read (lib/mergeGate.ts,
-- lib/attestation.ts), plus separation of duties: whether a PR's author may sign off their own files.
ALTER TABLE organizations ADD COLUMN IF NOT EXISTS block_on_medium      boolean  NOT NULL DEFAULT false;
ALTER TABLE organizations ADD COLUMN IF NOT EXISTS signoffs_critical    smallint NOT NULL DEFAULT 1 CHECK (signoffs_critical BETWEEN 1 AND 3);
ALTER TABLE organizations ADD COLUMN IF NOT EXISTS signoffs_high        smallint NOT NULL DEFAULT 1 CHECK (signoffs_high     BETWEEN 1 AND 3);
ALTER TABLE organizations ADD COLUMN IF NOT EXISTS signoffs_medium      smallint NOT NULL DEFAULT 1 CHECK (signoffs_medium   BETWEEN 1 AND 3);
ALTER TABLE organizations ADD COLUMN IF NOT EXISTS allow_self_attestation boolean NOT NULL DEFAULT true;

-- A sign-off that does not yet complete a file's quorum. The attestation itself (immutable, signed) is written only by
-- the sign-off that reaches the required number, and its signed payload names every approver -- so every reader of
-- `attestations` keeps meaning "this file is signed off".
CREATE TABLE IF NOT EXISTS attestation_approvals (
  id              uuid PRIMARY KEY DEFAULT gen_random_uuid(),
  org_id          uuid NOT NULL REFERENCES organizations(id) ON DELETE CASCADE,
  scan_id         uuid NOT NULL REFERENCES scans(id) ON DELETE CASCADE,
  file_path       text NOT NULL,
  reviewer_id     uuid REFERENCES auth.users(id),
  reviewer_email  text NOT NULL,
  reviewer_github text,
  created_at      timestamptz NOT NULL DEFAULT now(),
  UNIQUE (scan_id, file_path, reviewer_email)
);
CREATE INDEX IF NOT EXISTS idx_attestation_approvals_org ON attestation_approvals (org_id, created_at DESC);

ALTER TABLE attestation_approvals ENABLE ROW LEVEL SECURITY;
DROP POLICY IF EXISTS "attestation_approvals_own_org" ON attestation_approvals;
CREATE POLICY "attestation_approvals_own_org" ON attestation_approvals
  FOR SELECT USING (org_id = current_org_id());
