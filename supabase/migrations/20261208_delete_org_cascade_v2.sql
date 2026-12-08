-- ============================================================
-- delete_org_cascade(target_org_id), redefined — 2026-12-08
--
-- The same function as 20261127_delete_org_cascade.sql (its header has the retention policy), with the table list
-- brought up to date. A migration file runs once per database (scripts/migrate.ts records it by name), so a table
-- added to the 2026-11-27 file after it ran -- scan_jobs -- never reached those databases: this file carries it, and
-- the 2026-12-08 tables attestation_approvals (quorum approvals) and org_integrations (sealed tracker tokens).
--
-- The newest migration that defines this function is the one src/__tests__/lib/deleteOrgCascade.test.ts checks:
-- add a new org-scoped table to a NEW redefinition like this one, not to an old file.
-- ============================================================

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
    'attestation_approvals', 'org_integrations'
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
