/**
 * @jest-environment node
 *
 * Reviewer routing routes: GET /api/scans/:id/reviewers routes only the unattested files that block the merge, using the
 * default branch's CODEOWNERS, history and workload, never to the PR author; POST requests a review on GitHub only from
 * an org member, with permission, and audits it; GET /api/reviewers/workload is for reviewers and admins only.
 */
import { NextRequest } from "next/server";
import { fakeSupabase } from "../helpers/fakeSupabase";

let db = fakeSupabase({});
let auth: Record<string, unknown> = { org_id: "org-1", user_id: "u-admin", actor_email: "admin@acme.dev" };
let perms: Record<string, boolean> = { can_resolve_violations: true, can_manage_team: true };
jest.mock("@/lib/supabase", () => ({ createServiceClient: () => db.client }));
jest.mock("@/app/api/_middleware", () => ({
  verifyApiKey: async () => auth,
  permissionsFor: async () => perms,
  requirePermission: async (_a: unknown, ...keys: string[]) => (keys.every(k => perms[k]) ? null : "insufficient_permissions"),
}));
jest.mock("@/lib/permissionResolver", () => ({ permissionsFor: async () => perms }));
jest.mock("@/lib/mergeGate", () => ({ ...jest.requireActual("@/lib/mergeGate"), loadGate: jest.fn(async () => ({ block_on_critical: true, block_on_high: true })) }));
jest.mock("@/lib/cache", () => ({ cacheGet: jest.fn(async () => null), cacheSet: jest.fn(async () => {}) }));
const writeAuditLog = jest.fn(async () => {});
jest.mock("@/lib/audit", () => ({ ...jest.requireActual("@/lib/audit"), writeAuditLog: (...a: unknown[]) => (writeAuditLog as (...x: unknown[]) => Promise<void>)(...a) }));
let codeowners: string | null | undefined = "/src/pay/ @owner\n";
const fetchRepoFile = jest.fn(async (_t: string, _o: string, _r: string, path: string, ref: string) => (path === ".github/CODEOWNERS" && ref === "" ? codeowners : null));
const requestPullReviewers = jest.fn(async () => 201);
jest.mock("@/lib/github", () => ({
  ...jest.requireActual("@/lib/github"),
  getInstallationToken: jest.fn(async () => ({ token: "t" })),
  fetchRepoFile: (...a: unknown[]) => (fetchRepoFile as unknown as (...x: unknown[]) => unknown)(...a),
  requestPullReviewers: (...a: unknown[]) => (requestPullReviewers as unknown as (...x: unknown[]) => unknown)(...a),
}));

import { GET, POST } from "@/app/api/scans/[id]/reviewers/route";
import { GET as WORKLOAD } from "@/app/api/reviewers/workload/route";

const ctx = { params: Promise.resolve({ id: "scan-1" }) };
const get = async () => { const r = await GET(new NextRequest("https://app.example/api/scans/scan-1/reviewers"), ctx); return { status: r.status, body: await r.json() as any }; }; // eslint-disable-line @typescript-eslint/no-explicit-any
const post = async (body: unknown) => { const r = await POST(new NextRequest("https://app.example/api/scans/scan-1/reviewers", { method: "POST", body: JSON.stringify(body) }), ctx); return { status: r.status, body: await r.json() as any }; }; // eslint-disable-line @typescript-eslint/no-explicit-any
const day = (d: number) => new Date(Date.now() - d * 86_400_000).toISOString();

beforeEach(() => {
  auth = { org_id: "org-1", user_id: "u-admin", actor_email: "admin@acme.dev" };
  perms = { can_resolve_violations: true, can_manage_team: true };
  codeowners = "/src/pay/ @owner\n";
  writeAuditLog.mockClear(); requestPullReviewers.mockClear(); requestPullReviewers.mockResolvedValue(201);
  db = fakeSupabase({
    scans: [
      { id: "scan-1", org_id: "org-1", repo_full_name: "acme/app", pr_number: 7, pr_author: "author", installation_id: 9, created_at: day(0) },
      { id: "scan-0", org_id: "org-1", repo_full_name: "acme/app", pr_number: 6, pr_author: "x", installation_id: 9, created_at: day(20) },
      { id: "scan-other", org_id: "org-1", repo_full_name: "acme/other", pr_number: 1, pr_author: "x", installation_id: 9, created_at: day(3) },
    ],
    scan_files: [
      { scan_id: "scan-1", org_id: "org-1", file_path: "src/pay/charge.ts", risk_score: "CRITICAL" },
      { scan_id: "scan-1", org_id: "org-1", file_path: "src/pay/refund.ts", risk_score: "HIGH" },
      { scan_id: "scan-1", org_id: "org-1", file_path: "src/ui/button.ts", risk_score: "MEDIUM" },
      { scan_id: "scan-1", org_id: "org-1", file_path: "src/api/done.ts", risk_score: "HIGH" },
    ],
    attestations: [
      { id: "a1", org_id: "org-1", scan_id: "scan-1", file_path: "src/api/done.ts", reviewer_email: "expert@acme.dev", created_at: day(0) },
      { id: "a0", org_id: "org-1", scan_id: "scan-0", file_path: "src/pay/charge.ts", reviewer_email: "expert@acme.dev", created_at: day(20) },
      // Same path, another repository: not history for acme/app.
      { id: "a9", org_id: "org-1", scan_id: "scan-other", file_path: "src/pay/charge.ts", reviewer_email: "expert@acme.dev", created_at: day(3) },
    ],
    org_members: [
      { org_id: "org-1", email: "owner@acme.dev", name: "Owner", role: "security_reviewer", github_login: "owner", custom_role_id: null },
      { org_id: "org-1", email: "expert@acme.dev", name: "Expert", role: "security_reviewer", github_login: "expert", custom_role_id: null },
      { org_id: "org-1", email: "author@acme.dev", name: "Author", role: "admin", github_login: "author", custom_role_id: null },
      { org_id: "org-1", email: "dev@acme.dev", name: "Dev", role: "developer", github_login: "dev", custom_role_id: null },
      { org_id: "org-2", email: "outsider@other.dev", name: "Out", role: "admin", github_login: "outsider", custom_role_id: null },
    ],
    violations: [
      { id: "v1", org_id: "org-1", status: "open", assigned_email: "owner@acme.dev", risk_score: "CRITICAL", created_at: day(2), sla_deadline: day(1) },
      { id: "v2", org_id: "org-1", status: "resolved", assigned_email: "expert@acme.dev", risk_score: "HIGH", created_at: day(2), sla_deadline: null },
    ],
  });
});

describe("GET /api/scans/:id/reviewers", () => {
  it("routes only unattested blocking files, riskiest first, CODEOWNER then history; never the author or a developer", async () => {
    const r = await get();
    expect(r.status).toBe(200);
    expect(r.body.codeowners).toEqual({ status: "found", path: ".github/CODEOWNERS" });
    expect(r.body.files.map((f: { file_path: string }) => f.file_path)).toEqual(["src/pay/charge.ts", "src/pay/refund.ts"]);
    const charge = r.body.files[0];
    expect(charge.owners).toEqual(["@owner"]);
    expect(charge.suggestions.map((s: { email: string }) => s.email)).toEqual(["owner@acme.dev", "expert@acme.dev"]);
    expect(charge.suggestions[0].reasons).toEqual(["CODEOWNER", "1 open item, 1 overdue"]);
    expect(charge.suggestions[1].reasons[0]).toBe("signed off this file 1×");
    expect(r.body.can_request).toBe(true);
  });

  it("CODEOWNERS is read from the default branch (no ref); missing or unreadable is said so", async () => {
    expect(fetchRepoFile.mock.calls.every(c => c[4] === "")).toBe(true);
    codeowners = null;
    expect((await get()).body.codeowners).toEqual({ status: "none" });
    codeowners = undefined;
    expect((await get()).body.codeowners).toEqual({ status: "unreadable" });
  });

  it("another org's scan is not found", async () => {
    auth = { org_id: "org-2" };
    expect((await get()).status).toBe(404);
  });

  it("can_request is false without permission to route", async () => {
    perms = { can_resolve_violations: false };
    expect((await get()).body.can_request).toBe(false);
  });
});

describe("POST /api/scans/:id/reviewers", () => {
  it("requests a member's review on GitHub and audits it", async () => {
    const r = await post({ github_login: "@Expert", file_path: "src/pay/charge.ts", reasons: ["signed off this file 1×"] });
    expect(r).toEqual({ status: 200, body: { ok: true, requested: "expert" } });
    expect(requestPullReviewers).toHaveBeenCalledWith("t", "acme", "app", 7, ["expert"]);
    expect(writeAuditLog).toHaveBeenCalledWith(expect.anything(), expect.objectContaining({
      event_type: "reviewer_requested", resource_id: "scan-1",
      payload: expect.objectContaining({ reviewer: "expert", reviewer_email: "expert@acme.dev", pr_number: 7, file_path: "src/pay/charge.ts" }),
    }));
  });

  it("never requests someone who isn't a member of this org", async () => {
    expect((await post({ github_login: "outsider" })).status).toBe(404);
    expect((await post({ github_login: "random-user" })).body.error).toBe("not_an_org_member");
    expect(requestPullReviewers).not.toHaveBeenCalled();
  });

  it("needs permission, a valid login, and reports GitHub's refusal without auditing", async () => {
    perms = { can_resolve_violations: false };
    expect((await post({ github_login: "expert" })).status).toBe(403);
    perms = { can_resolve_violations: true };
    expect((await post({ github_login: "bad login!" })).status).toBe(400);
    requestPullReviewers.mockResolvedValue(422);
    expect(await post({ github_login: "expert" })).toEqual({ status: 422, body: { error: "github_rejected" } });
    expect(writeAuditLog).not.toHaveBeenCalled();
  });
});

describe("GET /api/reviewers/workload", () => {
  it("reviewers' open work and recent sign-offs; developers aren't listed", async () => {
    const r = await WORKLOAD(new NextRequest("https://app.example/api/reviewers/workload"));
    const body = await r.json() as { reviewers: Array<{ email: string; open: number; overdue: number; signed_off_30d: number }>; unassignable: number };
    expect(r.status).toBe(200);
    expect(body.reviewers.map(x => x.email)).toEqual(["owner@acme.dev", "author@acme.dev", "expert@acme.dev"]);
    expect(body.reviewers[0]).toMatchObject({ open: 1, overdue: 1 });
    expect(body.reviewers.find(x => x.email === "expert@acme.dev")).toMatchObject({ open: 0, signed_off_30d: 3 });   // workload counts sign-offs in every repository
    expect(body.unassignable).toBe(0);
  });

  it("is refused to members who can't route reviews", async () => {
    perms = { can_resolve_violations: false, can_manage_team: false };
    expect((await WORKLOAD(new NextRequest("https://app.example/api/reviewers/workload"))).status).toBe(403);
  });
});
