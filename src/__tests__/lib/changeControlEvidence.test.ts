/**
 * @jest-environment node
 *
 * Change-control evidence (lib/changeControlEvidence.ts) and its offline check in scripts/verify-evidence-export.cjs:
 * signed attestations verify under their keys, the audit chain and checkpoints verify, and every policy / exception
 * event listed is the same entry in that chain.
 */
import { auditEntryHash, type ChainRow } from "@/lib/audit";
import { generateSigningKeyPair, signCanonicalPayload, type CanonicalAttestationPayload } from "@/lib/attestationSigning";
import { buildCheckpointPayload, signCheckpoint, type AuditBundle, type CheckpointKey } from "@/lib/auditCheckpoint";
import { buildChangeControl, eventsInPeriod, exceptionsInForce, type AttestationEvidence, type TriageEvidence } from "@/lib/changeControlEvidence";

// eslint-disable-next-line @typescript-eslint/no-var-requires
const verifier = require("../../../scripts/verify-evidence-export.cjs") as {
  verifyExport: (doc: unknown, pem?: string, allowUnsigned?: boolean, keys?: CheckpointKey[]) => { problems: string[]; change_control?: Record<string, unknown> & { attestation_failures: Array<{ reason: string }>; events_not_in_chain: number[] } };
};

const ORG = "org-1";
const START = "2026-11-01T00:00:00.000Z", END = "2026-11-30T23:59:59.000Z";
const key = generateSigningKeyPair();
const other = generateSigningKeyPair();
const keyRow = (status: CheckpointKey["status"] = "active", pem = key.publicKeyPem): CheckpointKey => ({ id: "key-1", public_key_pem: pem, status });

function chain(): ChainRow[] {
  const spec: Array<[string, string, Record<string, unknown>]> = [
    ["repo_policy_changed", "2026-10-20T00:00:00.000Z", { repo: "acme/app", action: "updated" }],   // before the period
    ["attestation", "2026-11-02T00:00:00.000Z", { file: "a.ts" }],
    ["repo_policy_changed", "2026-11-03T00:00:00.000Z", { repo: "acme/app", action: "updated" }],
    ["finding_triaged", "2026-11-04T00:00:00.000Z", { fingerprint: "fp1", status: "accepted" }],
    ["org_settings_changed", "2026-12-05T00:00:00.000Z", { block_on_high: false }],                   // after the period
  ];
  const rows: ChainRow[] = [];
  let prev: string | null = null;
  spec.forEach(([type, at, payload], i) => {
    const h = auditEntryHash(prev, type, "admin@acme.dev", payload, at);
    rows.push({ id: i + 1, event_type: type, actor_email: "admin@acme.dev", payload, prev_hash: prev, entry_hash: h, created_at: at });
    prev = h;
  });
  return rows;
}

function bundle(rows = chain()): AuditBundle {
  const cp = signCheckpoint(buildCheckpointPayload(ORG, rows, 1, null, "key-1", new Date("2026-12-06T00:00:00Z")), key.privateKeyPem);
  return { format: "trustledger.audit-bundle", version: 1, org_id: ORG, exported_at: "2026-12-07T00:00:00Z", checkpoints: [cp], keys: [keyRow()], entries: rows };
}

function attestation(over: Partial<CanonicalAttestationPayload> = {}, priv = key.privateKeyPem): AttestationEvidence {
  const payload: CanonicalAttestationPayload = {
    schema_version: 1, reviewer_email: "rev@acme.dev", reviewer_id: "u1", org_id: ORG, repo: "acme/app", commit_sha: "a".repeat(40),
    file_path: "src/a.ts", content_hash: null, scan_id: "scan-1", findings_digest: "d", decision: "attested", policy_version: "p",
    timestamp: "2026-11-02T00:00:00.000Z", key_id: "key-1", ...over,
  };
  return {
    id: "att-1", scan_id: "scan-1", file_path: "src/a.ts", reviewer_email: "rev@acme.dev", reviewer_github: null,
    created_at: "2026-11-02T00:00:00.000Z", payload_hash: "h", payload_json: payload as unknown as Record<string, unknown>,
    signature: signCanonicalPayload(payload, priv), signing_key_id: "key-1",
  };
}

const triage: TriageEvidence[] = [
  { repo: "acme/app", fingerprint: "fp1", rule_id: "xss", status: "accepted", reason: "r", set_by_email: "a", set_at: "2026-11-04T00:00:00.000Z", expires_at: null },
  { repo: "acme/app", fingerprint: "fp0", rule_id: "xss", status: "false_positive", reason: "r", set_by_email: "a", set_at: "2026-09-01T00:00:00.000Z", expires_at: "2026-10-01T00:00:00.000Z" },
  { repo: "acme/app", fingerprint: "fp9", rule_id: "xss", status: "accepted", reason: "r", set_by_email: "a", set_at: "2026-12-10T00:00:00.000Z", expires_at: null },
  { repo: "acme/app", fingerprint: "fp2", rule_id: "xss", status: "accepted", reason: "r", set_by_email: "a", set_at: "2026-10-01T00:00:00.000Z", expires_at: "2026-11-15T00:00:00.000Z" },
];

function cc(over: { attestations?: AttestationEvidence[]; audit?: AuditBundle } = {}) {
  return buildChangeControl({
    start: START, end: END, attestations: over.attestations ?? [attestation(), { ...attestation(), id: "att-0", signature: null, payload_json: null }],
    keys: [keyRow()], orgGate: { block_on_critical: true, block_on_high: true },
    repoPolicies: [{ repo: "acme/app", policy: { version: 1 }, policy_sha: "abc", synced_at: "2026-11-03T00:00:00Z" }],
    triage, audit: over.audit ?? bundle(),
  });
}
const doc = (change_control: unknown) => ({ org_id: ORG, framework: { id: "soc2" }, evidence_records: [], change_control });

describe("building the section", () => {
  it("policy and exception events of the period only", () => {
    expect(eventsInPeriod(chain(), ["repo_policy_changed", "org_settings_changed"], START, END).map(e => e.id)).toEqual([3]);
    expect(eventsInPeriod(chain(), ["finding_triaged"], START, END).map(e => e.id)).toEqual([4]);
  });

  it("exceptions in force at any point of the period", () => {
    expect(exceptionsInForce(triage, START, END).map(t => t.fingerprint)).toEqual(["fp2", "fp1"]);
  });

  it("summary counts and one copy of each key", () => {
    const s = cc();
    expect(s.summary).toEqual({
      attestations: 2, attestations_signed: 1, attestations_hash_only: 1, policy_changes: 1, exceptions_in_force: 2,
      exception_events: 1, audit_entries: 5, audit_checkpoints: 1,
    });
    expect(s.signing_keys).toHaveLength(1);
  });
});

describe("offline verification (scripts/verify-evidence-export.cjs)", () => {
  it("an intact section passes", () => {
    const r = verifier.verifyExport(doc(cc()), undefined, true);
    expect(r.problems).toEqual([]);
    expect(r.change_control).toMatchObject({ attestations: 2, attestations_valid: 1, attestations_hash_only: 1, audit_status: "VALID", events_checked: 2 });
  });

  it("an edited attestation payload fails", () => {
    const s = cc();
    (s.attestations.find(a => a.id === "att-1")!.payload_json as Record<string, unknown>).reviewer_email = "someone-else@acme.dev";
    const r = verifier.verifyExport(doc(s), undefined, true);
    expect(r.change_control!.attestation_failures).toEqual([expect.objectContaining({ reason: "signature does not verify" })]);
    expect(r.problems.join(" ")).toMatch(/attestation/);
  });

  it("a payload that names another file than its row fails", () => {
    const r = verifier.verifyExport(doc(cc({ attestations: [attestation({ file_path: "src/other.ts" })] })), undefined, true);
    expect(r.change_control!.attestation_failures[0].reason).toBe("payload does not match the attestation row");
  });

  it("a revoked key, or pinned keys that don't match, fail", () => {
    const s = cc();
    s.signing_keys = [keyRow("revoked")];
    expect(verifier.verifyExport(doc(s), undefined, true).change_control!.attestation_failures[0].reason).toMatch(/revoked/);
    const pinned = verifier.verifyExport(doc(cc()), undefined, true, [keyRow("active", other.publicKeyPem)]);
    expect(pinned.change_control!.attestation_failures[0].reason).toBe("signature does not verify");
    expect(pinned.problems.join(" ")).toMatch(/audit chain: CHECKPOINT_INVALID/);
  });

  it("a policy event that differs from the chain entry fails", () => {
    const s = JSON.parse(JSON.stringify(cc())) as ReturnType<typeof cc>;   // as exported: no objects shared with the chain
    (s.policy.changes[0].payload as Record<string, unknown>).action = "removed";
    const r = verifier.verifyExport(doc(s), undefined, true);
    expect(r.change_control!.events_not_in_chain).toEqual([3]);
  });

  it("a policy event claiming another entry's position fails", () => {
    const s = JSON.parse(JSON.stringify(cc())) as ReturnType<typeof cc>;
    s.policy.changes[0].id = 99;
    expect(verifier.verifyExport(doc(s), undefined, true).change_control!.events_not_in_chain).toEqual([99]);
  });

  it("a rewritten audit chain fails", () => {
    const s = cc();
    (s.audit.entries[1].payload as Record<string, unknown>).file = "b.ts";
    expect(verifier.verifyExport(doc(s), undefined, true).problems.join(" ")).toMatch(/audit chain: HISTORY_MODIFIED/);
  });

  it("an audit chain of another organisation fails", () => {
    const s = cc();
    s.audit = { ...s.audit, org_id: "org-2" };
    expect(verifier.verifyExport(doc(s), undefined, true).problems).toContain("the audit chain belongs to another organisation");
  });

  it("exports before 1.2 (no change_control) are checked as before", () => {
    expect(verifier.verifyExport(doc(undefined), undefined, true)).not.toHaveProperty("change_control");
  });
});
