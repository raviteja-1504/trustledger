/**
 * @jest-environment node
 *
 * GET /api/fix-first: findings from the latest scan of each ACTIVE repository, ranked, without the ones triaged away
 * (in any repository of the org), and scoped to a developer's own pull requests.
 */
import { NextRequest } from "next/server";
import { fakeSupabase } from "../helpers/fakeSupabase";

let db: ReturnType<typeof fakeSupabase>;
let auth: Record<string, unknown> = { org_id: "org-1", role: "admin", user_id: "u1" };
jest.mock("@/lib/supabase", () => ({ createServiceClient: () => db.client }));
jest.mock("@/app/api/_middleware", () => ({ verifyApiKey: async () => auth }));

import { GET } from "@/app/api/fix-first/route";

interface Body { items: Array<{ repo: string; file_path: string; ruleId: string; score: number }>; total: number; repos: number; scannedAt: Record<string, string>; scope: string; error?: string }
const get = async () => {
  const res = await GET(new NextRequest(new URL("/api/fix-first", "https://app.example")));
  return { res, body: await res.json() as Body };
};
const scan = (id: string, repo: string, at: string, author = "dev1") => ({ id, org_id: "org-1", repo_full_name: repo, created_at: at, pr_author: author });
const ind = (id: string, o: Record<string, unknown> = {}) => ({ id, label: id, severity: "high", cwe: "CWE-89", reachability: "reachable", confidence: 90, ...o });
const file = (scan_id: string, path: string, indicators: unknown[], org_id = "org-1") => ({ org_id, scan_id, file_path: path, indicators });

function seed(triage: Record<string, unknown>[] = [], extraScans: Record<string, unknown>[] = []) {
  db = fakeSupabase({
    repositories: [{ org_id: "org-1", repo_full_name: "o/api", is_active: true }, { org_id: "org-1", repo_full_name: "o/web", is_active: true }, { org_id: "org-1", repo_full_name: "o/off", is_active: false }],
    org_members: [{ org_id: "org-1", user_id: "u-dev", github_login: "dev1" }],
    scans: [scan("a1", "o/api", "2026-10-01"), scan("a2", "o/api", "2026-10-05", "dev2"), scan("w1", "o/web", "2026-10-03"), scan("x1", "o/off", "2026-10-06"), ...extraScans],
    scan_files: [
      file("a1", "old.py", [ind("old")]),
      file("a2", "db.py", [ind("sqli", { severity: "critical", fingerprint: "fp1" }), ind("eval", { fingerprint: "fp2" })]),
      file("w1", "q.ts", [ind("xss", { severity: "medium", reachability: "unreachable" })]),
      file("x1", "off.py", [ind("off")]),
      file("w1", "leak.ts", [ind("leak")], "org-2"),
    ],
    finding_triage: triage,
  });
}

beforeEach(() => { auth = { org_id: "org-1", role: "admin", user_id: "u1" }; seed(); });

describe("GET /api/fix-first", () => {
  it("ranks the latest scan of each active repository, highest first", async () => {
    const { res, body } = await get();
    expect(res.status).toBe(200);
    expect(body.items.map(i => `${i.repo}/${i.file_path}#${i.ruleId}`)).toEqual(["o/api/db.py#sqli", "o/api/db.py#eval", "o/web/q.ts#xss"]);
    expect(body).toMatchObject({ total: 3, repos: 2, scope: "org", scannedAt: { "o/api": "2026-10-05", "o/web": "2026-10-03" } });
    expect(res.headers.get("Cache-Control")).toBe("private, no-store");
  });

  it("leaves out findings accepted or marked false positive in that repository", async () => {
    seed([
      { org_id: "org-1", repo_full_name: "o/api", fingerprint: "fp1", status: "accepted", reason: null, expires_at: null, set_by_email: null, set_at: "2026-10-06" },
      { org_id: "org-1", repo_full_name: "o/web", fingerprint: "fp2", status: "accepted", reason: null, expires_at: null, set_by_email: null, set_at: "2026-10-06" },
      { org_id: "org-2", repo_full_name: "o/api", fingerprint: "fp2", status: "accepted", reason: null, expires_at: null, set_by_email: null, set_at: "2026-10-06" },
    ]);
    const { body } = await get();
    expect(body.items.map(i => i.ruleId)).toEqual(["eval", "xss"]);    // fp2's decisions are for another repo / org
  });

  it("developers see their own pull requests' latest scans; unlinked developers see nothing", async () => {
    auth = { org_id: "org-1", role: "developer", user_id: "u-dev" };
    const { body } = await get();
    expect(body.scope).toBe("own");
    expect(body.items.map(i => i.ruleId)).toEqual(["old", "xss"]);     // dev1's latest api scan is a1
    auth = { org_id: "org-1", role: "developer", user_id: "u-nobody" };
    const none = (await get()).body;
    expect(none).toMatchObject({ items: [], total: 0, repos: 0, scope: "own" });
  });

  it("a newer queued, running or failed scan doesn't hide the last completed one", async () => {
    seed([], [
      { ...scan("a3", "o/api", "2026-10-07"), status: "failed" },
      { ...scan("w2", "o/web", "2026-10-08"), status: "queued" },
      { ...scan("w3", "o/web", "2026-10-09"), status: "analyzing" },
    ]);
    const { body } = await get();
    expect(body.items.map(i => i.ruleId)).toEqual(["sqli", "eval", "xss"]);
    expect(body.scannedAt).toEqual({ "o/api": "2026-10-05", "o/web": "2026-10-03" });
  });

  it("401 without a valid key", async () => {
    auth = { error: "unauthorized" };
    expect((await get()).res.status).toBe(401);
  });
});
