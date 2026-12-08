/**
 * @jest-environment node
 */
import type { SupabaseClient } from "@supabase/supabase-js";

// The review policy the Settings page offers is enforced on the server: N distinct reviewers per risk level, and
// (optionally) no sign-off by the pull request's own author. A sign-off short of the quorum is an approval, not an
// attestation -- every reader of `attestations` keeps meaning "signed off".

jest.mock("@/lib/repoViolations", () => ({ hasOpenRepoViolations: jest.fn().mockResolvedValue(true) }));
jest.mock("@/lib/audit", () => ({ writeAuditLog: jest.fn().mockResolvedValue(undefined) }));
jest.mock("@/lib/cache", () => ({
  cacheDel: jest.fn().mockResolvedValue(undefined),
  cacheKeys: { dashboard: (orgId: string, days: number) => `dash:${orgId}:${days}` },
}));
jest.mock("@/lib/autoIncidents", () => ({ syncAutoIncidents: jest.fn().mockResolvedValue(undefined) }));
jest.mock("@/lib/github", () => ({ getInstallationToken: jest.fn().mockResolvedValue({ token: "t" }), updateCheckRun: jest.fn().mockResolvedValue(undefined) }));

import { performAttestation } from "@/lib/attestation";
import { ALL_PERMISSIONS } from "@/lib/permissions";
import { writeAuditLog } from "@/lib/audit";
import { blockingRisks, blocksMerge, gateFromRow, requiredSignoffs } from "@/lib/mergeGate";
import { inheritedViolations } from "@/lib/inheritedViolations";
import { OrgSettingsSchema } from "@/lib/validation";
import { withOrgSettings, DEFAULT_POLICY } from "@/lib/policy";

const mockAudit = writeAuditLog as jest.MockedFunction<typeof writeAuditLog>;

type Read = { data: unknown; error?: unknown };
function makeDb(reads: Record<string, Read[]>) {
  const idx: Record<string, number> = {};
  const inserts: Array<{ table: string; payload: unknown }> = [];
  const updates: Array<{ table: string; payload: Record<string, unknown> }> = [];
  const next = (t: string): Read => { const i = idx[t] ?? 0; idx[t] = i + 1; return (reads[t] ?? [])[i] ?? { data: null }; };
  // eslint-disable-next-line @typescript-eslint/no-explicit-any
  const chain = (t: string, write?: Read): any => {
    // eslint-disable-next-line @typescript-eslint/no-explicit-any
    const self: any = {
      select: () => chain(t, write), eq: () => self, neq: () => self, in: () => self, order: () => self, limit: () => self,
      insert: (payload: unknown) => { inserts.push({ table: t, payload }); return chain(t, { data: { id: "att-1", created_at: "2026-12-08T00:00:00Z" }, error: null }); },
      update: (payload: Record<string, unknown>) => { updates.push({ table: t, payload }); return chain(t, { data: null, error: null }); },
      single: () => Promise.resolve(write ?? next(t)),
      maybeSingle: () => Promise.resolve(write ?? next(t)),
      then: (res: (v: unknown) => void) => res(write ?? next(t)),
    };
    return self;
  };
  return { db: { from: (t: string) => chain(t) } as unknown as SupabaseClient, inserts, updates };
}

const PARAMS = { org_id: "org-1", user_id: "user-1", scan_id: "scan-1", file_path: "src/db.ts", reviewer_email: "alice@acme.com", permissions: ALL_PERMISSIONS };
const SCAN = { id: "scan-1", repo_full_name: "acme/repo", overall_risk: "CRITICAL", check_run_id: null, installation_id: null, pr_author: "bob" };

function reads(org: Record<string, unknown>, extra: Record<string, Read[]> = {}): Record<string, Read[]> {
  return {
    scans: [{ data: SCAN }, { data: [] }],
    scan_files: [{ data: { risk_score: "CRITICAL" } }],
    attestations: [{ data: null }],
    organizations: [{ data: org }],
    violations: [{ data: null }],
    ...extra,
  };
}
const attestationInserts = (ins: Array<{ table: string }>) => ins.filter(i => i.table === "attestations");

beforeEach(() => mockAudit.mockClear());

describe("quorum: a file that needs two reviewers", () => {
  const org = { block_on_critical: true, block_on_high: true, signoffs_critical: 2 };

  it("the first sign-off is an approval: no attestation, nothing resolved", async () => {
    const { db, inserts, updates } = makeDb(reads(org, { attestation_approvals: [{ data: [] }] }));
    const r = await performAttestation(db, PARAMS);
    expect(r).toEqual({ ok: true, pending: true, approvals: 1, required: 2 });
    expect(attestationInserts(inserts)).toHaveLength(0);
    expect(inserts.some(i => i.table === "attestation_approvals")).toBe(true);
    expect(updates.some(u => u.table === "violations")).toBe(false);
    expect(mockAudit.mock.calls[0][1].payload).toMatchObject({ approval: true, approvals: 1, required: 2 });
  });

  it("a second, different reviewer completes it: the attestation names both", async () => {
    const { db, inserts, updates } = makeDb(reads(org, { attestation_approvals: [{ data: [{ reviewer_email: "carol@acme.com" }] }] }));
    const r = await performAttestation(db, PARAMS);
    expect(r.ok && !r.pending).toBe(true);
    expect(attestationInserts(inserts)).toHaveLength(1);
    expect(updates.some(u => u.table === "violations" && u.payload.status === "resolved")).toBe(true);
    expect(mockAudit.mock.calls[0][1].payload).toMatchObject({ approvers: ["carol@acme.com", "alice@acme.com"] });
  });

  it("the same reviewer approving twice is still one reviewer", async () => {
    const { db, inserts } = makeDb(reads(org, { attestation_approvals: [{ data: [{ reviewer_email: "Alice@acme.com" }] }] }));
    const r = await performAttestation(db, PARAMS);
    expect(r).toMatchObject({ pending: true, approvals: 1, required: 2 });
    expect(attestationInserts(inserts)).toHaveLength(0);
  });

  it("a caller with no member identity (an API key) cannot count toward a quorum", async () => {
    const { db, inserts } = makeDb(reads(org, { attestation_approvals: [{ data: [] }] }));
    const r = await performAttestation(db, { ...PARAMS, user_id: null });
    expect(r).toMatchObject({ ok: false, reason: "reviewer_unverified" });
    expect(inserts).toHaveLength(0);
  });

  it("a file the gate does not block needs one sign-off, whatever its count says", async () => {
    const { db, inserts } = makeDb(reads({ block_on_critical: true, block_on_high: true, block_on_medium: false, signoffs_medium: 3 }, {
      scan_files: [{ data: { risk_score: "MEDIUM" } }],
    }));
    const r = await performAttestation(db, PARAMS);
    expect(r.ok && !r.pending).toBe(true);
    expect(attestationInserts(inserts)).toHaveLength(1);
  });

  it("the older 'two reviewers' switch also requires two", async () => {
    const { db } = makeDb(reads({ block_on_critical: true, block_on_high: true, require_two_reviewers: true }, { attestation_approvals: [{ data: [] }] }));
    expect(await performAttestation(db, PARAMS)).toMatchObject({ pending: true, required: 2 });
  });
});

describe("separation of duties: authors may not sign off their own PR", () => {
  const org = { block_on_critical: true, block_on_high: true, allow_self_attestation: false };

  it("refuses the PR's author (logins compared case-insensitively)", async () => {
    const { db, inserts } = makeDb(reads(org, { org_members: [{ data: { github_login: "Bob" } }] }));
    expect(await performAttestation(db, PARAMS)).toEqual({ ok: false, reason: "self_attestation" });
    expect(inserts).toHaveLength(0);
  });

  it("lets anyone else sign off", async () => {
    const { db, inserts } = makeDb(reads(org, { org_members: [{ data: { github_login: "alice" } }] }));
    const r = await performAttestation(db, PARAMS);
    expect(r.ok && !r.pending).toBe(true);
    expect(attestationInserts(inserts)).toHaveLength(1);
  });

  it("a reviewer with no linked GitHub login cannot be told apart from the author", async () => {
    const { db, inserts } = makeDb(reads(org, { org_members: [{ data: { github_login: null } }] }));
    expect(await performAttestation(db, PARAMS)).toMatchObject({ ok: false, reason: "reviewer_unverified" });
    expect(inserts).toHaveLength(0);
  });

  it("is off by default: the author may sign off (the behaviour before the setting)", async () => {
    const { db, inserts } = makeDb(reads({ block_on_critical: true, block_on_high: true }, { org_members: [{ data: { github_login: "bob" } }] }));
    const r = await performAttestation(db, PARAMS);
    expect(r.ok).toBe(true);
    expect(attestationInserts(inserts)).toHaveLength(1);
  });
});

describe("merge gate settings", () => {
  it("MEDIUM blocks only when the org turns it on", () => {
    expect(blockingRisks(gateFromRow({}))).toEqual(["CRITICAL", "HIGH"]);
    expect(blockingRisks(gateFromRow({ block_on_medium: true }))).toEqual(["CRITICAL", "HIGH", "MEDIUM"]);
    expect(blocksMerge("MEDIUM", gateFromRow({ block_on_medium: true }))).toBe(true);
  });
  it("sign-off counts are bounded to 1..3 and apply only to blocking risks", () => {
    const g = gateFromRow({ signoffs_critical: 3, signoffs_high: 2, block_on_high: false });
    expect(requiredSignoffs("CRITICAL", g)).toBe(3);
    expect(requiredSignoffs("HIGH", g)).toBe(1);   // HIGH does not block here
    expect(requiredSignoffs("LOW", g)).toBe(1);
    expect(requiredSignoffs("CRITICAL", { ...g, signoffs: { CRITICAL: 9 } })).toBe(3);
  });
  it("an org row that cannot be read fails closed (CRITICAL and HIGH block)", () => {
    expect(blockingRisks(gateFromRow(null))).toEqual(["CRITICAL", "HIGH"]);
  });
});

describe("inherited files under a MEDIUM gate", () => {
  const files = [{ file_path: "a.ts", risk_score: "MEDIUM" }, { file_path: "b.ts", risk_score: "HIGH" }];
  it("MEDIUM files are violations only when the gate blocks them", () => {
    expect(inheritedViolations(files, new Set(), f => f.risk_score, new Map(), "d").map(v => v.file_path)).toEqual(["b.ts"]);
    expect(inheritedViolations(files, new Set(), f => f.risk_score, new Map(), "d", true).map(v => [v.file_path, v.risk_score]))
      .toEqual([["a.ts", "MEDIUM"], ["b.ts", "HIGH"]]);
  });
});

describe("settings input", () => {
  it("refuses a wrong type or an out-of-range count instead of writing it", () => {
    expect(OrgSettingsSchema.safeParse({ signoffs_critical: 4 }).success).toBe(false);
    expect(OrgSettingsSchema.safeParse({ block_on_medium: "yes" }).success).toBe(false);
    expect(OrgSettingsSchema.safeParse({ signoffs_high: 2, allow_self_attestation: false }).success).toBe(true);
  });
  it("the PR page judges MEDIUM by the server's gate, not this browser's copy", () => {
    expect(withOrgSettings({ ...DEFAULT_POLICY, block_on_medium: true }, { block_on_medium: false }).block_on_medium).toBe(false);
    expect(withOrgSettings({ ...DEFAULT_POLICY, block_on_medium: false }, { block_on_medium: true }).block_on_medium).toBe(true);
  });
});
