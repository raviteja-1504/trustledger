-- Default-branch baseline scans — 2026-12-10
--
-- A push to a repository's default branch is scanned (lib/baselineScan.ts) so the organisation sees the security debt
-- that branch carries and how it moves over time, apart from what each pull request adds. Kept out of `scans` on
-- purpose: a baseline is not a pull-request scan, must not count toward the plan's monthly scans, and must not show up
-- as "PR #0" in scan lists, analytics or the merge gate.
--
-- `summary`: security-finding counts at that commit ({critical, high, medium, low, total, open, suppressed}).
-- `files`:   compact per-file findings, kept only on a repository's latest row, so the next push re-scans just the
--            files it changed and carries the rest over. Older rows are cleared to '[]' when a newer one is saved.
CREATE TABLE IF NOT EXISTS baseline_scans (
  id              uuid PRIMARY KEY DEFAULT gen_random_uuid(),
  org_id          uuid NOT NULL REFERENCES organizations(id) ON DELETE CASCADE,
  repo_full_name  text NOT NULL,
  branch          text NOT NULL,
  commit_sha      text NOT NULL,
  files_scanned   integer NOT NULL DEFAULT 0,
  files_inherited integer NOT NULL DEFAULT 0,
  complete        boolean NOT NULL DEFAULT true,
  summary         jsonb NOT NULL DEFAULT '{}'::jsonb,
  files           jsonb NOT NULL DEFAULT '[]'::jsonb,
  created_at      timestamptz NOT NULL DEFAULT now(),
  UNIQUE (org_id, repo_full_name, commit_sha)
);
CREATE INDEX IF NOT EXISTS baseline_scans_repo_time ON baseline_scans (org_id, repo_full_name, created_at DESC);

-- Service role only (read through /api/security-debt): no policy, so no browser session reads rows directly.
ALTER TABLE baseline_scans ENABLE ROW LEVEL SECURITY;

-- delete_org_cascade, redefined with baseline_scans added (same function as 20261208_delete_org_cascade_v2.sql).
CREATE OR REPLACE FUNCTION delete_org_cascade(target_org_id uuid)
RETURNS void
LANGUAGE plpgsql
SET search_path = public
AS $$
DECLARE
  -- org-scoped tables whose rows are deleted (everything with an org_id except the retained set below)
  tbls      text[] := ARRAY[
    'alerts', 'api_keys', 'compliance_exceptions', 'control_owners', 'custom_roles', 'developer_baselines',
    'evidence_log', 'finding_triage', 'github_installations', 'incidents', 'integration_tokens', 'notification_log',
    'notification_preferences', 'ops_events', 'org_members', 'report_generations', 'repositories', 'risk_register',
    'scan_files', 'scan_schedules', 'scans', 'scim_tokens', 'secret_findings', 'shadow_ai_triage', 'sso_connections',
    'sso_domains', 'trust_score_history', 'violation_overrides', 'violations', 'webhook_configs',
    'webhook_deliveries', 'webhook_delivery_log',
    'webhook_failed_deliveries', 'scan_jobs',
    'attestation_approvals', 'org_integrations', 'baseline_scans'
  ];
  remaining text[];
  t         text;
  progressed boolean;
  last_err  text;
BEGIN
  IF NOT EXISTS (SELECT 1 FROM organizations WHERE id = target_org_id AND deleted_at IS NULL) THEN
    RAISE EXCEPTION 'org_not_found' USING ERRCODE = 'P0002';
  END IF;

  -- scans an attestation refers to are kept; free them from the repository that is about to go
  UPDATE scans s SET repo_id = NULL
   WHERE s.org_id = target_org_id AND s.repo_id IS NOT NULL
     AND EXISTS (SELECT 1 FROM attestations a WHERE a.scan_id = s.id);

  remaining := tbls;
  WHILE COALESCE(array_length(remaining, 1), 0) > 0 LOOP
    progressed := false;
    FOREACH t IN ARRAY remaining LOOP
      BEGIN
        IF t = 'scans' THEN
          DELETE FROM scans s WHERE s.org_id = target_org_id
            AND NOT EXISTS (SELECT 1 FROM attestations a WHERE a.scan_id = s.id);
        ELSE
          EXECUTE format('DELETE FROM %I WHERE org_id = $1', t) USING target_org_id;
        END IF;
        remaining  := array_remove(remaining, t);
        progressed := true;
      EXCEPTION
        WHEN foreign_key_violation THEN
          GET STACKED DIAGNOSTICS last_err = MESSAGE_TEXT;   -- something still references it: retry after the others
        WHEN undefined_table THEN
          -- a table from a migration this database never ran holds no data of this organisation: nothing to delete
          remaining  := array_remove(remaining, t);
          progressed := true;
      END;
    END LOOP;
    IF NOT progressed THEN
      RAISE EXCEPTION 'org_delete_blocked: % (%)', array_to_string(remaining, ', '), last_err;
    END IF;
  END LOOP;

  -- anonymised tombstone: the retained evidence rows keep a valid organizations reference
  UPDATE organizations SET
    name          = 'Deleted organization',
    slug          = 'deleted-' || replace(id::text, '-', ''),
    github_org    = NULL,
    teams_webhook = NULL,
    slack_webhook = NULL,
    ai_tool_policy = NULL,
    deleted_at    = now()
  WHERE id = target_org_id;
END;
$$;

-- Only the server (service role) may call it: it deletes an entire organisation.
REVOKE ALL ON FUNCTION delete_org_cascade(uuid) FROM PUBLIC;
REVOKE ALL ON FUNCTION delete_org_cascade(uuid) FROM anon, authenticated;
GRANT EXECUTE ON FUNCTION delete_org_cascade(uuid) TO service_role;
