/**
 * @jest-environment node
 *
 * GET /api/alerts: a PR's policy alert reports live progress instead of the count frozen at scan time, and closes
 * itself once its scan is clear or a newer push of the PR replaced it.
 */
import { NextRequest } from "next/server";
import { fakeSupabase } from "../helpers/fakeSupabase";

let db: ReturnType<typeof fakeSupabase>;
jest.mock("@/lib/supabase", () => ({ createServiceClient: () => db.client }));
jest.mock("@/app/api/_middleware", () => ({
  ...jest.requireActual("@/app/api/_middleware"),
  verifyApiKey: async () => ({ org_id: "org-1", user_id: "u1", role: "admin" }),
}));
// the repo-wide check: something is still open in the repo, so only the per-PR rules decide
jest.mock("@/lib/repoViolations", () => ({ hasOpenRepoViolations: async () => true }));

import { GET } from "@/app/api/alerts/route";

const ORG = "org-1";
const alert = (id: string, scan_id: string) => ({ id, org_id: ORG, alert_type: "policy", severity: "P1", status: "firing", repo: "acme/sast",
  scan_id, title: "6 unattested files in sast PR #12", body: "", fired_at: "2026-10-02T00:00:00Z" });
const vio = (scan_id: string, file_path: string, status: string) => ({ id: `${scan_id}-${file_path}`, org_id: ORG, scan_id, file_path, risk_score: "HIGH", status });
const rows = (t: string) => (db.client.from(t) as unknown as { rows: Record<string, unknown>[] }).rows;

beforeEach(() => {
  db = fakeSupabase({
    scans: [
      { id: "s1", org_id: ORG, repo_full_name: "acme/sast", pr_number: 12, created_at: "2026-10-01T00:00:00Z" },
      { id: "s2", org_id: ORG, repo_full_name: "acme/sast", pr_number: 12, created_at: "2026-10-02T00:00:00Z" },
      { id: "s3", org_id: ORG, repo_full_name: "acme/sast", pr_number: 13, created_at: "2026-10-02T00:00:00Z" },
    ],
    alerts: [alert("a1", "s1"), alert("a2", "s2"), alert("a3", "s3")],
    organizations: [],
    violations: [
      vio("s1", "x.ts", "open"),
      ...["a", "b", "c", "d", "e"].map(f => vio("s2", `${f}.ts`, "resolved")), vio("s2", "f.ts", "open"),
      vio("s3", "y.ts", "resolved"),
    ],
  });
});

it("live progress in the title; done when the scan is clear or a newer push replaced it", async () => {
  const res = await GET(new NextRequest(new URL("/api/alerts?limit=200", "https://app.example")));
  const { alerts } = await res.json() as { alerts: Array<{ id: string; title: string; status: string; pr_number?: number; progress?: { open: number; total: number } }> };
  const byId = Object.fromEntries(alerts.map(a => [a.id, a]));
  // each alert names its PR, so the page can open it with all its files
  expect([byId.a1.pr_number, byId.a2.pr_number, byId.a3.pr_number]).toEqual([12, 12, 13]);
  // PR #12's latest push: 5 of 6 signed off
  expect(byId.a2).toMatchObject({ status: "firing", title: "1 of 6 files still needs sign-off in sast PR #12", progress: { open: 1, total: 6 } });
  // PR #12's older push: replaced by s2
  expect(byId.a1.status).toBe("resolved");
  // PR #13: everything signed off
  expect(byId.a3).toMatchObject({ status: "resolved", progress: { open: 0, total: 1 } });
  // and the closures are stored, not just shown
  expect(rows("alerts").filter(a => a.status === "resolved").map(a => a.id).sort()).toEqual(["a1", "a3"]);
});

it("with \"Block HIGH\" off, only the files that block the merge count: the PR's alert closes with a HIGH file still open", async () => {
  rows("organizations").push({ id: ORG, block_on_critical: true, block_on_high: false });
  rows("violations").push({ id: "s2-crit", org_id: ORG, scan_id: "s2", file_path: "crit.ts", risk_score: "CRITICAL", status: "resolved" });
  const res = await GET(new NextRequest(new URL("/api/alerts?limit=200", "https://app.example")));
  const { alerts } = await res.json() as { alerts: Array<{ id: string; status: string; progress?: { open: number; total: number } }> };
  expect(alerts.find(a => a.id === "a2")).toMatchObject({ status: "resolved", progress: { open: 0, total: 1 } });
  // the HIGH file itself is still open to review
  expect(rows("violations").find(v => v.id === "s2-f.ts")?.status).toBe("open");
});

it("with it on, the HIGH files count as before", async () => {
  rows("organizations").push({ id: ORG, block_on_critical: true, block_on_high: true });
  rows("violations").push({ id: "s2-crit", org_id: ORG, scan_id: "s2", file_path: "crit.ts", risk_score: "CRITICAL", status: "resolved" });
  const { alerts } = await (await GET(new NextRequest(new URL("/api/alerts?limit=200", "https://app.example")))).json() as { alerts: Array<{ id: string; status: string; progress?: { open: number; total: number } }> };
  expect(alerts.find(a => a.id === "a2")).toMatchObject({ status: "firing", progress: { open: 1, total: 7 } });
});

it("a repository whose .trustledger.yml blocks MEDIUM: its MEDIUM files count toward the PR's progress", async () => {
  rows("organizations").push({ id: ORG, block_on_critical: true, block_on_high: true });
  db.tables.repositories = [{ org_id: ORG, repo_full_name: "acme/sast", policy: { block_on: ["MEDIUM"] } }];
  rows("violations").push({ id: "s2-med", org_id: ORG, scan_id: "s2", file_path: "med.ts", risk_score: "MEDIUM", status: "open" });
  const { alerts } = await (await GET(new NextRequest(new URL("/api/alerts?limit=200", "https://app.example")))).json() as { alerts: Array<{ id: string; status: string; progress?: { open: number; total: number } }> };
  expect(alerts.find(a => a.id === "a2")).toMatchObject({ status: "firing", progress: { open: 2, total: 7 } });
});

it("each PR by its own repository's gate: MEDIUM blocks in the repository that asked for it, not in another one", async () => {
  rows("organizations").push({ id: ORG, block_on_critical: true, block_on_high: true });
  db.tables.repositories = [{ org_id: ORG, repo_full_name: "acme/sast", policy: { block_on: ["MEDIUM"] } }];
  rows("scans").push({ id: "p1", org_id: ORG, repo_full_name: "acme/plain", pr_number: 30, created_at: "2026-10-02T00:00:00Z" });
  rows("alerts").push({ ...alert("a4", "p1"), repo: "acme/plain" });
  rows("violations").push(
    { id: "p1-h", org_id: ORG, scan_id: "p1", file_path: "h.ts", risk_score: "HIGH", status: "resolved" },
    { id: "p1-m", org_id: ORG, scan_id: "p1", file_path: "m.ts", risk_score: "MEDIUM", status: "open" },
  );
  const { alerts } = await (await GET(new NextRequest(new URL("/api/alerts?limit=200", "https://app.example")))).json() as { alerts: Array<{ id: string; status: string; progress?: { open: number; total: number } }> };
  expect(alerts.find(a => a.id === "a4")).toMatchObject({ status: "resolved", progress: { open: 0, total: 1 } });
});
