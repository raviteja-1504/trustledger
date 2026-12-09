/**
 * Change-control evidence for one audit period: the part of the auditor package (GET /api/evidence/export) that shows
 * HOW changes were controlled, in a form an auditor can check offline (scripts/verify-evidence-export.cjs):
 *
 *   - attestations   every reviewer sign-off in the period, with its canonical payload and Ed25519 signature, and the
 *                    public keys to check them (retired and revoked ones included, marked);
 *   - policy         the merge gate in force now, every repository's .trustledger.yml, and every policy change in the
 *                    period as it stands in the audit log;
 *   - exceptions     triage decisions (accepted risk, false positive) in force at any point in the period, and the
 *                    exception events of the period;
 *   - audit          the organisation's whole audit chain with its signed checkpoints (lib/auditCheckpoint.ts), so the
 *                    policy and exception events above can be found in a chain whose integrity is checked.
 *
 * It is evidence of what TrustLedger recorded, not a compliance verdict. Fails closed: an audit log that can't be read
 * in full throws (the export then fails) rather than shipping a package that looks complete.
 */
import type { SupabaseClient } from "@supabase/supabase-js";
import { exportAuditBundle, loadCheckpointKeys, type AuditBundle, type CheckpointKey } from "./auditCheckpoint";
import { allRows } from "./allRows";
import { loadGate, type GateSettings } from "./mergeGate";
import type { ChainRow } from "./audit";

// eslint-disable-next-line @typescript-eslint/no-explicit-any
type Db = SupabaseClient<any>;

export const POLICY_EVENT_TYPES = ["policy_change", "org_settings_changed", "ai_tool_policy_changed", "repo_policy_changed"] as const;
export const EXCEPTION_EVENT_TYPES = ["finding_triaged", "finding_reopened", "findings_baselined", "exception_created", "exception_resolved"] as const;

export interface AttestationEvidence {
  id: string; scan_id: string; file_path: string;
  reviewer_email: string | null; reviewer_github: string | null; created_at: string;
  payload_hash: string | null;
  /** Canonical payload and its base64 Ed25519 signature; null for hash-only sign-offs (no signing key configured then). */
  payload_json: Record<string, unknown> | null; signature: string | null; signing_key_id: string | null;
}

export interface TriageEvidence {
  repo: string; fingerprint: string; rule_id: string | null; status: string; reason: string | null;
  set_by_email: string | null; set_at: string; expires_at: string | null;
}

export interface PolicyEvent { id: number; event_type: string; actor_email: string | null; resource_type: string | null; resource_id: string | null; payload: unknown; created_at: string; entry_hash: string }

export interface ChangeControlEvidence {
  summary: {
    attestations: number; attestations_signed: number; attestations_hash_only: number;
    policy_changes: number; exceptions_in_force: number; exception_events: number;
    audit_entries: number; audit_checkpoints: number;
  };
  attestations: AttestationEvidence[];
  signing_keys: CheckpointKey[];
  policy: {
    org_gate: GateSettings;
    repositories: Array<{ repo: string; policy: unknown; policy_sha: string | null; synced_at: string | null }>;
    changes: PolicyEvent[];
  };
  exceptions: { in_force: TriageEvidence[]; events: PolicyEvent[] };
  audit: AuditBundle;
}

const inPeriod = (iso: string, start: string, end: string) => {
  const t = Date.parse(iso);
  return t >= Date.parse(start) && t <= Date.parse(end);
};

/** Audit entries of the given types inside the period, in chain order. */
export function eventsInPeriod(entries: readonly ChainRow[], types: readonly string[], start: string, end: string): PolicyEvent[] {
  const want = new Set(types);
  return entries.filter(e => want.has(e.event_type) && inPeriod(e.created_at, start, end)).map(e => ({
    id: e.id, event_type: e.event_type, actor_email: e.actor_email, resource_type: e.resource_type ?? null,
    resource_id: e.resource_id ?? null, payload: e.payload, created_at: e.created_at, entry_hash: e.entry_hash,
  }));
}

/** Decisions in force at some point in [start, end]: set by the end, and not expired before the start. */
export function exceptionsInForce(rows: readonly TriageEvidence[], start: string, end: string): TriageEvidence[] {
  const s = Date.parse(start), e = Date.parse(end);
  return rows
    .filter(r => Date.parse(r.set_at) <= e && (r.expires_at == null || Date.parse(r.expires_at) >= s))
    .sort((a, b) => a.set_at.localeCompare(b.set_at) || a.fingerprint.localeCompare(b.fingerprint));
}

export function buildChangeControl(input: {
  start: string; end: string;
  attestations: AttestationEvidence[]; keys: CheckpointKey[];
  orgGate: GateSettings; repoPolicies: ChangeControlEvidence["policy"]["repositories"];
  triage: TriageEvidence[]; audit: AuditBundle;
}): ChangeControlEvidence {
  const attestations = [...input.attestations].sort((a, b) => a.created_at.localeCompare(b.created_at) || a.id.localeCompare(b.id));
  const changes = eventsInPeriod(input.audit.entries, POLICY_EVENT_TYPES, input.start, input.end);
  const events = eventsInPeriod(input.audit.entries, EXCEPTION_EVENT_TYPES, input.start, input.end);
  const inForce = exceptionsInForce(input.triage, input.start, input.end);
  const signed = attestations.filter(a => a.signature && a.payload_json).length;
  // Keys: those the attestations name plus the checkpoints' (deduplicated by id).
  const keys = [...new Map([...input.keys, ...input.audit.keys].map(k => [k.id, k])).values()].sort((a, b) => a.id.localeCompare(b.id));
  return {
    summary: {
      attestations: attestations.length, attestations_signed: signed, attestations_hash_only: attestations.length - signed,
      policy_changes: changes.length, exceptions_in_force: inForce.length, exception_events: events.length,
      audit_entries: input.audit.entries.length, audit_checkpoints: input.audit.checkpoints.length,
    },
    attestations,
    signing_keys: keys,
    policy: { org_gate: input.orgGate, repositories: [...input.repoPolicies].sort((a, b) => a.repo.localeCompare(b.repo)), changes },
    exceptions: { in_force: inForce, events },
    audit: input.audit,
  };
}

/** Reads everything for the period. Throws when the audit log can't be read in full (exportAuditBundle). */
export async function loadChangeControl(db: Db, orgId: string, start: string, end: string): Promise<ChangeControlEvidence> {
  const audit = await exportAuditBundle(db, orgId);
  const [{ data: atts, error: attErr }, orgGate, repos, triage] = await Promise.all([
    allRows((f, t) => db.from("attestations")
      .select("id, scan_id, file_path, reviewer_email, reviewer_github, payload_hash, payload_json, signature, signing_key_id, created_at")
      .eq("org_id", orgId).gte("created_at", start).lte("created_at", end)
      .order("created_at", { ascending: true }).order("id", { ascending: true }).range(f, t)),
    loadGate(db, orgId),
    // eslint-disable-next-line @typescript-eslint/no-explicit-any
    (db.from("repositories") as any).select("repo_full_name, policy, policy_sha, policy_synced_at").eq("org_id", orgId).not("policy", "is", null)
      .then((r: { data: Array<{ repo_full_name: string; policy: unknown; policy_sha: string | null; policy_synced_at: string | null }> | null; error: unknown }) => {
        if (r.error) throw r.error;
        return (r.data ?? []).map(x => ({ repo: x.repo_full_name, policy: x.policy, policy_sha: x.policy_sha ?? null, synced_at: x.policy_synced_at ?? null }));
      }),
    // eslint-disable-next-line @typescript-eslint/no-explicit-any
    (db.from("finding_triage" as any) as any).select("repo_full_name, fingerprint, rule_id, status, reason, expires_at, set_by_email, set_at").eq("org_id", orgId)
      .then((r: { data: Array<Record<string, unknown>> | null; error: unknown }) => {
        if (r.error) throw r.error;
        return (r.data ?? []).map(x => ({
          repo: String(x.repo_full_name), fingerprint: String(x.fingerprint), rule_id: (x.rule_id as string | null) ?? null,
          status: String(x.status), reason: (x.reason as string | null) ?? null, set_by_email: (x.set_by_email as string | null) ?? null,
          set_at: String(x.set_at), expires_at: (x.expires_at as string | null) ?? null,
        }));
      }),
  ]);
  if (attErr) throw attErr;   // a partial list of sign-offs must not be signed as the whole period's
  const attestations = (atts as Array<Record<string, unknown>>).map(a => ({
    id: String(a.id), scan_id: String(a.scan_id), file_path: String(a.file_path),
    reviewer_email: (a.reviewer_email as string | null) ?? null, reviewer_github: (a.reviewer_github as string | null) ?? null,
    created_at: String(a.created_at), payload_hash: (a.payload_hash as string | null) ?? null,
    payload_json: (a.payload_json as Record<string, unknown> | null) ?? null, signature: (a.signature as string | null) ?? null,
    signing_key_id: (a.signing_key_id as string | null) ?? null,
  }));
  const keys = await loadCheckpointKeys(db, attestations.map(a => a.signing_key_id).filter((x): x is string => !!x));
  return buildChangeControl({ start, end, attestations, keys, orgGate, repoPolicies: repos, triage, audit });
}
