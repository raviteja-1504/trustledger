/**
 * @jest-environment node
 *
 * GET /api/repos/inventory: each repository's latest COMPLETED scan's findings, sign-off and open secrets; its
 * default-branch baselines; switched-off repositories listed; a developer's scans scoped to their own pull requests.
 */
import { NextRequest } from "next/server";
import { fakeSupabase } from "../helpers/fakeSupabase";
import type { RepoRow, InventorySummary } from "@/lib/repoInventory";

let db: ReturnType<typeof fakeSupabase>;
let auth: Record<string, unknown> = { org_id: "org-1", role: "admin", user_id: "u1" };
jest.mock("@/lib/supabase", () => ({ createServiceClient: () => db.client }));
jest.mock("@/app/api/_middleware", () => ({ verifyApiKey: async () => auth }));

import { GET } from "@/app/api/repos/inventory/route";

const get = async () => {
  const res = await GET(new NextRequest(new URL("/api/repos/inventory", "https://app.example")));
  return { res, body: await res.json() as { repos: RepoRow[]; summary: InventorySummary; scope: string; baselines: boolean } };
};
const iso = (d: number) => new Date(Date.now() - d * 86_400_000).toISOString();
const scan = (id: string, repo: string, d: number, o: Record<string, unknown> = {}) => ({ id, org_id: "org-1", repo_full_name: repo, created_at: iso(d), status: "completed", pr_author: "dev1", ...o });
const ind = (id: string, o: Record<string, unknown> = {}) => ({ id, label: id, severity: "high", cwe: "CWE-89", reachability: "reachable", confidence: 90, ...o });
const file = (scan_id: string, path: string, risk_score: string, indicators: unknown[] = [], org_id = "org-1") => ({ org_id, scan_id, file_path: path, risk_score, indicators });

function seed(extra: Record<string, Record<string, unknown>[]> = {}) {
  db = fakeSupabase({
    repositories: [
      { org_id: "org-1", repo_full_name: "o/api", is_active: true, default_branch: "main", created_at: iso(100) },
      { org_id: "org-1", repo_full_name: "o/web", is_active: true, default_branch: "main", created_at: iso(100) },
      { org_id: "org-1", repo_full_name: "o/off", is_active: false, default_branch: "main", created_at: iso(100) },
      { org_id: "org-2", repo_full_name: "x/other", is_active: true, default_branch: "main", created_at: iso(100) },
    ],
    org_members: [{ org_id: "org-1", user_id: "u-dev", github_login: "dev2" }],
    scans: [
      scan("a-run", "o/api", 0.1, { status: "analyzing" }),
      scan("a2", "o/api", 1, { pr_author: "dev2" }),
      scan("a1", "o/api", 3),
      scan("off1", "o/off", 2),
    ],
    scan_files: [
      file("a2", "db.py", "CRITICAL", [ind("sqli", { severity: "critical" })]),
      file("a2", "ok.py", "HIGH", [ind("xss")]),
      file("a2", "fine.py", "LOW"),
      file("a2", "med.py", "MEDIUM"),
      file("a1", "old.py", "CRITICAL", [ind("old")]),
      file("a2", "leak.py", "CRITICAL", [ind("leak")], "org-2"),
    ],
    attestations: [{ org_id: "org-1", scan_id: "a2", file_path: "ok.py" }, { org_id: "org-1", scan_id: "a1", file_path: "old.py" }, { org_id: "org-2", scan_id: "a2", file_path: "db.py" }],
    secret_findings: [
      { org_id: "org-1", scan_id: "a2", status: "open" }, { org_id: "org-1", scan_id: "a2", status: "resolved" },
      { org_id: "org-1", scan_id: "a1", status: "open" }, { org_id: "org-2", scan_id: "a2", status: "open" },
    ],
    baseline_scans: [
      { org_id: "org-1", repo_full_name: "o/api", created_at: iso(2), complete: true, summary: { critical: 1, high: 0, medium: 0, low: 0, total: 1, open: 1 } },
      { org_id: "org-1", repo_full_name: "o/api", created_at: iso(20), complete: true, summary: { open: 3 } },
      { org_id: "org-2", repo_full_name: "o/web", created_at: iso(1), complete: true, summary: { open: 50 } },
    ],
    ...extra,
  });
}

beforeEach(() => { auth = { org_id: "org-1", role: "admin", user_id: "u1" }; seed(); });

describe("GET /api/repos/inventory", () => {
  it("findings, sign-off and secrets from the latest completed scan; baselines; gaps; summary", async () => {
    const { res, body } = await get();
    expect(res.status).toBe(200);
    expect(res.headers.get("Cache-Control")).toBe("private, no-store");
    expect(body.baselines).toBe(true);
    expect(body.scope).toBe("org");
    const api = body.repos.find(r => r.repo === "o/api")!;
    expect(api.lastScan).toMatchObject({ id: "a-run", status: "analyzing" });
    expect(api.scanId).toBe("a2");
    expect(api.findings).toMatchObject({ total: 2, bySeverity: { critical: 1, high: 1, medium: 0, low: 0 } });
    expect(api.signoff).toEqual({ required: 2, attested: 1 });
    expect(api.secrets).toBe(1);
    expect(api.debt).toMatchObject({ open: 1, critical: 1, delta: -2 });
    expect(api.contributors).toEqual(["dev1", "dev2"]);
    const web = body.repos.find(r => r.repo === "o/web")!;
    expect(web).toMatchObject({ lastScan: null, debt: null, gaps: ["never_scanned"] });
    expect(body.repos.map(r => r.repo).sort()).toEqual(["o/api", "o/off", "o/web"]);
    expect(body.repos.find(r => r.repo === "o/off")).toMatchObject({ active: false, lastScan: null, gaps: [] });   // its scans aren't read
    expect(body.summary).toMatchObject({ monitored: 2, off: 1, recent: 1, withGaps: 1 });
  });

  it("findings accepted in triage don't count", async () => {
    seed({
      scan_files: [file("a2", "db.py", "CRITICAL", [ind("sqli", { severity: "critical", fingerprint: "fp-1" }), ind("xss", { fingerprint: "fp-2" })])],
      finding_triage: [{ org_id: "org-1", repo_full_name: "o/api", fingerprint: "fp-1", status: "accepted", reason: null, expires_at: null, set_by_email: null, set_at: "2026-10-06" }],
    });
    const { body } = await get();
    expect(body.repos.find(r => r.repo === "o/api")!.findings).toMatchObject({ total: 1, bySeverity: { critical: 0, high: 1 } });
  });

  it("developers: their own pull requests' scans", async () => {
    auth = { org_id: "org-1", role: "developer", user_id: "u-dev" };
    const { body } = await get();
    expect(body.scope).toBe("own");
    const api = body.repos.find(r => r.repo === "o/api")!;
    expect([api.scanId, api.contributors]).toEqual(["a2", ["dev2"]]);
  });

  it("without the baselines table: no default-branch column and no 'not scanned' gap", async () => {
    seed();
    const real = db.client.from.bind(db.client);
    (db.client as { from: (t: string) => unknown }).from = (t: string) => {
      if (t !== "baseline_scans") return real(t);
      const q = { select: () => q, eq: () => q, order: () => q, range: () => Promise.resolve({ data: null, error: { message: "relation does not exist" } }) };
      return q;
    };
    const { body } = await get();
    expect(body.baselines).toBe(false);
    expect(body.repos.find(r => r.repo === "o/api")!.debt).toBeNull();
  });

  it("a failed repositories read is an error; 401 without a valid key", async () => {
    const real = db.client.from.bind(db.client);
    (db.client as { from: (t: string) => unknown }).from = (t: string) => {
      if (t !== "repositories") return real(t);
      const q = { select: () => q, eq: () => q, order: () => Promise.resolve({ data: null, error: { message: "boom" } }) };
      return q;
    };
    expect((await get()).res.status).toBe(500);
    auth = { error: "unauthorized" };
    expect((await get()).res.status).toBe(401);
  });
});
