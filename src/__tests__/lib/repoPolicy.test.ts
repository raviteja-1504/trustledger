/**
 * @jest-environment node
 *
 * Policy as code (lib/repoPolicy.ts, lib/repoPolicySync.ts, lib/mergeGate.ts): the strict YAML subset, validation,
 * tighten-only merging with the org's gate, and the default-branch sync with its audit trail.
 */
import { fakeSupabase } from "../helpers/fakeSupabase";
import {
  parsePolicyYaml, policyFromYaml, applyRepoPolicy, ignoredLoosenings, readStoredPolicy, PolicyParseError,
} from "@/lib/repoPolicy";
import { syncRepoPolicy, pushTouchesPolicy, repoPolicyView } from "@/lib/repoPolicySync";
import { loadGate, loadRepoGates, blockingRisks, requiredSignoffs, type GateSettings } from "@/lib/mergeGate";

const writeAuditLog = jest.fn(async () => undefined);
jest.mock("@/lib/audit", () => ({ ...jest.requireActual("@/lib/audit"), writeAuditLog: (...a: unknown[]) => writeAuditLog(...(a as [])) }));

const FILE = `# TrustLedger policy
version: 1
gate:
  block_on: [critical, high, medium]   # medium too
  signoffs:
    critical: 2
    high: 2
  allow_self_attestation: false
`;

describe("parsePolicyYaml / policyFromYaml", () => {
  it("reads the documented file", () => {
    expect(policyFromYaml(FILE)).toEqual({ block_on: ["CRITICAL", "HIGH", "MEDIUM"], signoffs: { CRITICAL: 2, HIGH: 2 }, allow_self_attestation: false });
    expect(policyFromYaml("")).toEqual({});
    expect(policyFromYaml("gate:\n")).toEqual({});
  });

  it.each([
    ["gate:\n  block_on: high", /must be a list/],
    ["gate:\n  block_on: [critical, low]", /only critical, high, medium/],
    ["gate:\n  signoffs:\n    critical: 5", /must be 1, 2 or 3/],
    ["gate:\n  signoffs:\n    urgent: 2", /unknown risk level/],
    ["gate:\n  allow_self_attestation: maybe", /true or false/],
    ["gate:\n  block_on_hgih: true", /unknown key "gate.block_on_hgih"/],
    ["gates:\n  block_on: [high]", /unknown top-level key/],
    ["version: 2", /version: 1/],
    ["gate:\n\tblock_on: [high]", /tabs/],
    ["gate:\n  block_on: [high", /close on the same line/],
    ["gate:\n  block_on: [high]\n  block_on: [critical]", /appears twice/],
    ["gate:\n  - high", /expected `key: value`/],
    ["gate:\n    block_on: [high]\n  signoffs: 1", /indentation/],
    ["gate: {block_on: [high]}", /unsupported value/],
  ])("rejects %j", (text, msg) => {
    expect(() => policyFromYaml(text)).toThrow(PolicyParseError);
    expect(() => policyFromYaml(text)).toThrow(msg);
  });

  it("errors carry the line number; oversized files are rejected", () => {
    expect(() => parsePolicyYaml("version: 1\ngate:\n  - x")).toThrow(/^line 3:/);
    expect(() => parsePolicyYaml("a: b\n".repeat(5000))).toThrow(/larger than/);
  });
});

describe("applyRepoPolicy: tighten-only", () => {
  const org: GateSettings = { block_on_critical: true, block_on_high: true, block_on_medium: false, signoffs: { CRITICAL: 2, HIGH: 1, MEDIUM: 1 }, allow_self_attestation: true };

  it("adds blocking, raises sign-offs, forbids self-attestation", () => {
    const g = applyRepoPolicy(org, { block_on: ["MEDIUM"], signoffs: { HIGH: 3 }, allow_self_attestation: false });
    expect(blockingRisks(g)).toEqual(["CRITICAL", "HIGH", "MEDIUM"]);
    expect(requiredSignoffs("HIGH", g)).toBe(3);
    expect(requiredSignoffs("CRITICAL", g)).toBe(2);
    expect(g.allow_self_attestation).toBe(false);
  });

  it("never loosens: leaving a level out, fewer sign-offs or allowing self-attestation have no effect (and are reported)", () => {
    const strict: GateSettings = { ...org, allow_self_attestation: false };
    const p = { block_on: ["CRITICAL" as const], signoffs: { CRITICAL: 1 }, allow_self_attestation: true };
    const g = applyRepoPolicy(strict, p);
    expect(blockingRisks(g)).toEqual(["CRITICAL", "HIGH"]);
    expect(requiredSignoffs("CRITICAL", g)).toBe(2);
    expect(g.allow_self_attestation).toBe(false);
    expect(ignoredLoosenings(strict, p)).toEqual([
      "block_on leaves out high, but the organisation blocks it",
      "signoffs.critical is 1, but the organisation requires 2",
      "allow_self_attestation is true, but the organisation forbids it",
    ]);
  });

  it("no policy: the org's gate unchanged; stored policy of the wrong shape is cleaned", () => {
    expect(applyRepoPolicy(org, null)).toBe(org);
    expect(readStoredPolicy({ block_on: ["HIGH", "LOW", 3], signoffs: { HIGH: 9, CRITICAL: 2 }, allow_self_attestation: "no" })).toEqual({ block_on: ["HIGH"], signoffs: { CRITICAL: 2 } });
    expect(readStoredPolicy("x")).toBeNull();
  });
});

describe("loadGate / loadRepoGates with a repository", () => {
  const tables = () => ({
    organizations: [{ id: "org-1", block_on_critical: true, block_on_high: true, block_on_medium: false }],
    repositories: [
      { org_id: "org-1", repo_full_name: "acme/strict", policy: { block_on: ["MEDIUM"], signoffs: { HIGH: 2 } } },
      { org_id: "org-1", repo_full_name: "acme/plain", policy: null },
      { org_id: "org-2", repo_full_name: "acme/other-org", policy: { block_on: ["MEDIUM"] } },
    ],
  });

  it("the repository's policy tightens the org's gate; other repositories and other orgs' rows are unaffected", async () => {
    const db = fakeSupabase(tables());
    expect(blockingRisks(await loadGate(db.client, "org-1", "acme/strict"))).toEqual(["CRITICAL", "HIGH", "MEDIUM"]);
    expect(requiredSignoffs("HIGH", await loadGate(db.client, "org-1", "acme/strict"))).toBe(2);
    expect(blockingRisks(await loadGate(db.client, "org-1", "acme/plain"))).toEqual(["CRITICAL", "HIGH"]);
    expect(blockingRisks(await loadGate(db.client, "org-1", "acme/other-org"))).toEqual(["CRITICAL", "HIGH"]);
    expect(blockingRisks(await loadGate(db.client, "org-1"))).toEqual(["CRITICAL", "HIGH"]);
    const gateFor = await loadRepoGates(db.client, "org-1", ["acme/strict", "acme/plain"]);
    expect(blockingRisks(gateFor("acme/strict"))).toContain("MEDIUM");
    expect(blockingRisks(gateFor("acme/plain"))).not.toContain("MEDIUM");
  });

  it("a policy read that fails leaves the org's gate in force", async () => {
    const db = fakeSupabase(tables(), { errorFor: t => (t === "repositories" ? { code: "42703" } : null) });
    expect(blockingRisks(await loadGate(db.client, "org-1", "acme/strict"))).toEqual(["CRITICAL", "HIGH"]);
  });
});

describe("pushTouchesPolicy", () => {
  it("added / modified / removed in any commit; 20+ commits (list truncated) counts as touched", () => {
    expect(pushTouchesPolicy({ commits: [{ added: [], modified: ["src/a.ts"], removed: [] }] })).toBe(false);
    expect(pushTouchesPolicy({ commits: [{ modified: [".trustledger.yml"] }] })).toBe(true);
    expect(pushTouchesPolicy({ commits: [{ removed: [".trustledger.yml"] }] })).toBe(true);
    expect(pushTouchesPolicy({ commits: [{ modified: ["sub/.trustledger.yml"] }] })).toBe(false);
    expect(pushTouchesPolicy({ commits: Array.from({ length: 20 }, () => ({ modified: [] })) })).toBe(true);
    expect(pushTouchesPolicy({})).toBe(false);
  });
});

describe("syncRepoPolicy", () => {
  const SHA = "f".repeat(40);
  const args = { orgId: "org-1", repo: "acme/app", sha: SHA, pusher: "dev" };
  const repoTable = (policy: unknown = null, policy_error: string | null = null) => fakeSupabase({
    repositories: [{ id: "r1", org_id: "org-1", repo_full_name: "acme/app", policy, policy_error }],
    organizations: [{ id: "org-1", block_on_critical: true, block_on_high: true }],
  });
  beforeEach(() => writeAuditLog.mockReset().mockResolvedValue(undefined));

  it("a new file: audited (strict) with before/after, then saved", async () => {
    const db = repoTable();
    expect(await syncRepoPolicy(db.client as never, args, async () => FILE)).toEqual({ status: "changed" });
    expect(writeAuditLog).toHaveBeenCalledWith(expect.anything(), expect.objectContaining({
      org_id: "org-1", event_type: "repo_policy_changed",
      payload: expect.objectContaining({ repo: "acme/app", commit: SHA, pusher: "dev", change: "updated", before: null, after: expect.objectContaining({ block_on: ["CRITICAL", "HIGH", "MEDIUM"] }) }),
    }), { strict: true });
    expect(db.tables.repositories[0]).toMatchObject({ policy: expect.objectContaining({ allow_self_attestation: false }), policy_sha: SHA, policy_error: null });
  });

  it("the audit entry can't be written: nothing changes (the next push retries)", async () => {
    writeAuditLog.mockRejectedValueOnce(new Error("audit_write_failed"));
    const db = repoTable();
    await expect(syncRepoPolicy(db.client as never, args, async () => FILE)).rejects.toThrow("audit_write_failed");
    expect(db.tables.repositories[0].policy).toBeNull();
    expect(db.tables.repositories[0].policy_sha).toBeUndefined();
  });

  it("an invalid file keeps the last valid policy, records the error, audits each distinct error once", async () => {
    const prev = { block_on: ["MEDIUM"] };
    const db = repoTable(prev);
    const out = await syncRepoPolicy(db.client as never, args, async () => "gate:\n  block_on: high");
    expect(out).toMatchObject({ status: "invalid", error: expect.stringMatching(/must be a list/) });
    expect(db.tables.repositories[0].policy).toEqual(prev);
    expect(db.tables.repositories[0].policy_error).toMatch(/must be a list/);
    expect(writeAuditLog).toHaveBeenCalledTimes(1);
    await syncRepoPolicy(db.client as never, args, async () => "gate:\n  block_on: high");
    expect(writeAuditLog).toHaveBeenCalledTimes(1);
  });

  it("the file removed: back to the org's gate, audited; unchanged file: no audit", async () => {
    let db = repoTable({ block_on: ["MEDIUM"] });
    expect(await syncRepoPolicy(db.client as never, args, async () => null)).toEqual({ status: "removed" });
    expect(db.tables.repositories[0].policy).toBeNull();
    expect(writeAuditLog).toHaveBeenCalledWith(expect.anything(), expect.objectContaining({ payload: expect.objectContaining({ change: "removed" }) }), { strict: true });

    writeAuditLog.mockClear();
    db = repoTable(policyFromYaml(FILE));
    expect(await syncRepoPolicy(db.client as never, args, async () => FILE)).toEqual({ status: "unchanged" });
    expect(writeAuditLog).not.toHaveBeenCalled();
  });

  it("the file could not be read, or the repository is unknown / the columns are missing: nothing changes", async () => {
    const db = repoTable({ block_on: ["MEDIUM"] });
    expect(await syncRepoPolicy(db.client as never, args, async () => undefined)).toEqual({ status: "unreadable" });
    expect(db.tables.repositories[0].policy).toEqual({ block_on: ["MEDIUM"] });
    expect(await syncRepoPolicy(db.client as never, { ...args, repo: "acme/none" }, async () => FILE)).toEqual({ status: "unavailable" });
    const noCols = fakeSupabase({}, { errorFor: t => (t === "repositories" ? { code: "42703" } : null) });
    expect(await syncRepoPolicy(noCols.client as never, args, async () => FILE)).toEqual({ status: "unavailable" });
    expect(writeAuditLog).not.toHaveBeenCalled();
  });

  it("repoPolicyView: the effective gate and what has no effect", async () => {
    const db = fakeSupabase({
      repositories: [{ org_id: "org-1", repo_full_name: "acme/app", policy: { block_on: ["CRITICAL", "MEDIUM"] }, policy_sha: SHA, policy_error: null, policy_synced_at: "2026-12-10T00:00:00Z" }],
      organizations: [{ id: "org-1", block_on_critical: true, block_on_high: true }],
    });
    const v = await repoPolicyView(db.client as never, "org-1", "acme/app");
    expect(v).toMatchObject({ sha: SHA, effective: { block_on: ["CRITICAL", "HIGH", "MEDIUM"], allow_self_attestation: true }, ignored: ["block_on leaves out high, but the organisation blocks it"] });
  });
});
