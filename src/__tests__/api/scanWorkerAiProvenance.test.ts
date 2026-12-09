/**
 * @jest-environment node
 *
 * The scan worker records verifiable AI provenance: each commit's declarations graded by GitHub's signature check, with
 * the changed files fetched only for declaring commits, saved in its own write to scans.ai_provenance.
 */
import { NextRequest } from "next/server";

const updates: Array<{ table: string; payload: Record<string, unknown> }> = [];
function table(name: string) {
  let op = "select";
  // eslint-disable-next-line @typescript-eslint/no-explicit-any
  const c: any = new Proxy({}, {
    get: (_t, k) => {
      if (k === "then") return (res: (v: unknown) => void) => res({ data: name === "scans" && op === "insert" ? { id: "scan-1" } : null, error: null });
      return (...args: unknown[]) => {
        if (k === "insert") op = "insert";
        if (k === "update") { op = "update"; updates.push({ table: name, payload: args[0] as Record<string, unknown> }); }
        return c;
      };
    },
  });
  return c;
}
// eslint-disable-next-line @typescript-eslint/no-explicit-any
const db: any = new Proxy({}, { get: (_t, k) => (k === "from" ? (n: string) => table(n) : () => table(String(k))) });
jest.mock("@/lib/supabase", () => ({ createServiceClient: () => db }));
jest.mock("@/lib/opsEvents", () => ({ recordEvent: jest.fn(async () => {}) }));
jest.mock("@/lib/engineWarmup", () => ({ ensureTaintEngines: jest.fn(async () => ({ ready: true, ms: 0 })) }));

const fetchFileContents = jest.fn();
jest.mock("@/lib/github", () => ({
  ...jest.requireActual("@/lib/github"),
  getInstallationToken: jest.fn(async () => ({ token: "t" })),
  getPRHeadSha: jest.fn(async () => "abc"),
  getPRFiles: jest.fn(async () => [
    { filename: "src/a.js", status: "added", additions: 1, deletions: 0 },
    { filename: "src/b.js", status: "added", additions: 1, deletions: 0 },
  ]),
  fetchFileContents: (...a: unknown[]) => fetchFileContents(...a),
  updateCheckRun: jest.fn(async () => {}),
}));

import { POST } from "@/app/api/scan-worker/route";

const JOB = { org_id: "org-1", installation_id: 1, repo_full_name: "acme/app", pr_number: 1, head_sha: "abc", branch: "main",
  pr_author: null, before_sha: null, action: "opened", check_run_id: 5, delivery_id: null };
const run = () => POST(new NextRequest(new URL("https://app.example/api/scan-worker"), {
  method: "POST", headers: { "x-internal-secret": "dev" }, body: JSON.stringify(JOB),
}));
const SRC = "export const add = (a, b) => a + b;\n";

const COMMITS = [
  { sha: "bot1", commit: { author: { name: "Copilot", email: "x", date: "2026-12-01T00:00:00Z" }, message: "agent change", verification: { verified: true } }, author: { login: "copilot-swe-agent[bot]", type: "Bot" } },
  { sha: "dev1", commit: { author: { name: "Dev", email: "d", date: "2026-12-01T01:00:00Z" }, message: "tweak\n\nCo-authored-by: Cursor Agent <c@c>", verification: { verified: false } }, author: { login: "dev", type: "User" } },
  { sha: "dev2", commit: { author: { name: "Dev", email: "d", date: "2026-12-01T02:00:00Z" }, message: "docs" }, author: { login: "dev", type: "User" } },
];

const realFetch = global.fetch;
const fetched: string[] = [];
beforeEach(() => {
  delete process.env.VERCEL_ENV; delete process.env.INTERNAL_SECRET;
  updates.length = 0; fetched.length = 0;
  fetchFileContents.mockResolvedValue([{ path: "src/a.js", content: SRC }, { path: "src/b.js", content: SRC }]);
  global.fetch = (async (url: string) => {
    const u = String(url);
    fetched.push(u);
    if (u.includes("/pulls/1/commits")) return new Response(JSON.stringify(COMMITS), { status: 200 });
    if (u.endsWith("/commits/bot1")) return new Response(JSON.stringify({ files: [{ filename: "src/a.js" }, { filename: "old/removed.js" }] }), { status: 200 });
    if (u.endsWith("/commits/dev1")) return new Response(JSON.stringify({ files: [{ filename: "src/b.js" }] }), { status: 200 });
    return new Response("", { status: 404 });
  }) as typeof fetch;
});
afterEach(() => { global.fetch = realFetch; });

it("grades each declaration, maps it to the PR's files and saves it on the scan", async () => {
  expect((await run()).status).toBe(200);
  const saved = updates.find(u => u.table === "scans" && "ai_provenance" in u.payload)?.payload.ai_provenance as Record<string, unknown> | undefined;
  expect(saved).toMatchObject({
    version: 1, commits_examined: 3, ai_commits: 2, commits_truncated: false, files_known: true,
    declarations: [
      { sha: "bot1", tool: "github-copilot", strength: "verified", sources: ["bot_author"], files: ["src/a.js"] },
      { sha: "dev1", tool: "cursor", strength: "declared", sources: ["co_author_trailer"], files: ["src/b.js"] },
    ],
  });
});

it("fetches file lists only for the commits that declare AI use", async () => {
  await run();
  expect(fetched.filter(u => /\/commits\/[^/?]+$/.test(u)).map(u => u.split("/").pop()).sort()).toEqual(["bot1", "dev1"]);
});

it("a failed commits lookup saves no provenance and the scan still completes", async () => {
  global.fetch = (async () => new Response("", { status: 404 })) as typeof fetch;
  expect((await run()).status).toBe(200);
  expect(updates.some(u => "ai_provenance" in u.payload)).toBe(false);
});
