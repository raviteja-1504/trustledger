/**
 * @jest-environment node
 *
 * loadChangeControl fails closed: an audit log or a sign-off list that can't be read in full throws, so the evidence
 * export never signs a partial period as if it were complete.
 */
const exportAuditBundle = jest.fn();
jest.mock("@/lib/auditCheckpoint", () => ({
  ...jest.requireActual("@/lib/auditCheckpoint"),
  exportAuditBundle: (...a: unknown[]) => exportAuditBundle(...a),
  loadCheckpointKeys: jest.fn(async () => []),
}));
jest.mock("@/lib/mergeGate", () => ({ ...jest.requireActual("@/lib/mergeGate"), loadGate: jest.fn(async () => ({ block_on_critical: true, block_on_high: true })) }));

import { loadChangeControl } from "@/lib/changeControlEvidence";

function db(errors: Record<string, unknown> = {}, data: Record<string, unknown[]> = {}) {
  return {
    from: (name: string) => {
      // eslint-disable-next-line @typescript-eslint/no-explicit-any
      const c: any = new Proxy({}, {
        get: (_t, k) => k === "then"
          ? (res: (v: unknown) => void, rej?: (e: unknown) => void) => Promise.resolve({ data: errors[name] ? null : (data[name] ?? []), error: errors[name] ?? null }).then(res, rej)
          : () => c,
      });
      return c;
    },
  };
}
const BUNDLE = { format: "trustledger.audit-bundle", version: 1, org_id: "o", exported_at: "x", checkpoints: [], keys: [], entries: [] };
const S = "2026-11-01T00:00:00Z", E = "2026-11-30T00:00:00Z";

beforeEach(() => { exportAuditBundle.mockReset(); exportAuditBundle.mockResolvedValue(BUNDLE); });

it("reads a complete period", async () => {
  const cc = await loadChangeControl(db({}, {
    attestations: [{ id: "a1", scan_id: "s", file_path: "f", reviewer_email: "r", reviewer_github: null, payload_hash: "h", payload_json: null, signature: null, signing_key_id: null, created_at: "2026-11-02T00:00:00Z" }],
    repositories: [{ repo_full_name: "acme/app", policy: { version: 1 }, policy_sha: "x", policy_synced_at: null }],
  }) as never, "o", S, E);
  expect(cc.summary).toMatchObject({ attestations: 1, attestations_hash_only: 1 });
  expect(cc.policy.repositories).toEqual([{ repo: "acme/app", policy: { version: 1 }, policy_sha: "x", synced_at: null }]);
});

it.each([
  ["the audit log", () => exportAuditBundle.mockRejectedValue(new Error("audit_unreadable")), {}],
  ["the attestations", () => {}, { attestations: new Error("db") }],
  ["the repository policies", () => {}, { repositories: new Error("db") }],
  ["the triage decisions", () => {}, { finding_triage: new Error("db") }],
])("%s unreadable: throws", async (_n, setup, errors) => {
  setup();
  await expect(loadChangeControl(db(errors) as never, "o", S, E)).rejects.toBeTruthy();
});
