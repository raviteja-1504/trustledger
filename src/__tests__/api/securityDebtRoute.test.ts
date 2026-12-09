/**
 * @jest-environment node
 *
 * GET /api/repos/security-debt: the organisation's own baselines only, oldest-first trend, the worst files for every role
 * but developer, and `available: false` before the migration.
 */
import { NextRequest } from "next/server";
import { fakeSupabase } from "../helpers/fakeSupabase";

let db = fakeSupabase({});
let auth: Record<string, unknown> = { org_id: "org-1", role: "admin" };
jest.mock("@/lib/supabase", () => ({ createServiceClient: () => db.client }));
jest.mock("@/app/api/_middleware", () => ({ verifyApiKey: async () => auth }));

import { GET } from "@/app/api/repos/security-debt/route";

const get = async (repo = "acme/app") => {
  const res = await GET(new NextRequest(new URL(`/api/repos/security-debt?repo=${encodeURIComponent(repo)}`, "https://app.example")));
  return { status: res.status, body: await res.json() as Record<string, any> }; // eslint-disable-line @typescript-eslint/no-explicit-any
};
const day = (d: number) => new Date(Date.now() - d * 86_400_000).toISOString();
const sum = (open: number, critical = 0) => ({ critical, high: 0, medium: 0, low: open - critical, total: open, open, suppressed: 0, files: 1 });

beforeEach(() => {
  auth = { org_id: "org-1", role: "admin" };
  db = fakeSupabase({ baseline_scans: [
    { id: "b1", org_id: "org-1", repo_full_name: "acme/app", branch: "main", commit_sha: "1".repeat(40), created_at: day(10), complete: true, summary: sum(9), files: [] },
    { id: "b2", org_id: "org-1", repo_full_name: "acme/app", branch: "main", commit_sha: "2".repeat(40), created_at: day(1), complete: true, summary: sum(4, 1),
      files: [{ p: "src/low.ts", f: [{ id: "r", s: "low" }] }, { p: "src/bad.ts", f: [{ id: "r", s: "critical" }, { id: "r", s: "low" }] }] },
    { id: "x1", org_id: "org-2", repo_full_name: "acme/app", branch: "main", commit_sha: "3".repeat(40), created_at: day(0), complete: true, summary: sum(99), files: [{ p: "secret/other-org.ts", f: [{ id: "r", s: "critical" }] }] },
    { id: "old", org_id: "org-1", repo_full_name: "acme/app", branch: "main", commit_sha: "4".repeat(40), created_at: day(200), complete: true, summary: sum(50), files: [] },
  ] });
});

describe("GET /api/repos/security-debt", () => {
  it("latest point, oldest-first trend within the window, worst files first, other organisations never included", async () => {
    const r = await get();
    expect(r.status).toBe(200);
    expect(r.body.available).toBe(true);
    expect(r.body.latest).toMatchObject({ commit_sha: "2".repeat(40), summary: { open: 4, critical: 1 } });
    expect(r.body.trend.map((t: { open: number }) => t.open)).toEqual([9, 4]);
    expect(r.body.top_files.map((f: { path: string }) => f.path)).toEqual(["src/bad.ts", "src/low.ts"]);
    expect(JSON.stringify(r.body)).not.toContain("other-org");
  });

  it("developers get the counts and trend, not the branch's file list", async () => {
    auth = { org_id: "org-1", role: "developer" };
    const r = await get();
    expect(r.body.latest.summary.open).toBe(4);
    expect(r.body.top_files).toEqual([]);
  });

  it("bad repo name: 400; no table yet: available false", async () => {
    expect((await get("not a repo")).status).toBe(400);
    db = fakeSupabase({}, { errorFor: t => (t === "baseline_scans" ? { code: "42P01" } : null) });
    expect((await get()).body).toEqual({ available: false, latest: null, trend: [], top_files: [] });
  });
});
