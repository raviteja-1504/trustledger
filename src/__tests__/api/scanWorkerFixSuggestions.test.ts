/**
 * @jest-environment node
 *
 * One-click fixes: the scan worker posts GitHub suggested changes for mechanically fixable findings on lines the PR
 * added -- once (a later push finds the marker and doesn't repeat it), never when existing comments can't be read, and
 * never for a scan without an org.
 */
import { NextRequest } from "next/server";
import { suggestionMarker } from "@/lib/prFixSuggestions";
import { runScan } from "@/lib/scanner";

let triageRows: unknown[] | null = null;
function table(name: string) {
  let op = "select";
  // eslint-disable-next-line @typescript-eslint/no-explicit-any
  const c: any = new Proxy({}, {
    get: (_t, k) => {
      if (k === "then") return (res: (v: unknown) => void) => res({
        data: name === "scans" && op === "insert" ? { id: "scan-1" } : name === "finding_triage" ? triageRows : null, error: null,
      });
      return () => { if (k === "insert") op = "insert"; return c; };
    },
  });
  return c;
}
// eslint-disable-next-line @typescript-eslint/no-explicit-any
const db: any = new Proxy({}, { get: (_t, k) => (k === "from" ? (n: string) => table(n) : () => table(String(k))) });
jest.mock("@/lib/supabase", () => ({ createServiceClient: () => db }));
jest.mock("@/lib/opsEvents", () => ({ recordEvent: jest.fn(async () => {}) }));
jest.mock("@/lib/engineWarmup", () => ({ ensureTaintEngines: jest.fn(async () => ({ ready: true, ms: 0 })) }));

const SRC = "import requests\n\ndef fetch(u):\n    return requests.get(u, verify=False)\n\ndef old(u):\n    return requests.get(u, verify=False)\n";
// Line 4 is added by the PR; line 7 was already there.
const PATCH = "@@ -1,6 +1,7 @@\n import requests\n \n def fetch(u):\n+    return requests.get(u, verify=False)\n \n def old(u):\n     return requests.get(u, verify=False)";
jest.mock("@/lib/github", () => ({
  ...jest.requireActual("@/lib/github"),
  getInstallationToken: jest.fn(async () => ({ token: "t" })),
  getPRHeadSha: jest.fn(async () => "abc"),
  getPRFiles: jest.fn(async () => [{ filename: "app/net.py", status: "modified", additions: 1, deletions: 0, patch: PATCH }]),
  fetchFileContents: jest.fn(async () => [{ path: "app/net.py", content: SRC }]),
  updateCheckRun: jest.fn(async () => {}),
}));

import { POST } from "@/app/api/scan-worker/route";

const JOB = { org_id: "org-1", installation_id: 1, repo_full_name: "acme/app", pr_number: 1, head_sha: "abc", branch: "main",
  pr_author: null, before_sha: null, action: "opened", check_run_id: 5, delivery_id: null };
const run = (job: Record<string, unknown> = JOB) => POST(new NextRequest(new URL("https://app.example/api/scan-worker"), {
  method: "POST", headers: { "x-internal-secret": "dev" }, body: JSON.stringify(job),
}));

const realFetch = global.fetch;
let existing: Response | (() => Response);
const reviews: Array<{ commit_id: string; event: string; comments: Array<{ path: string; line: number; side: string; body: string }> }> = [];
beforeEach(() => {
  delete process.env.VERCEL_ENV; delete process.env.INTERNAL_SECRET;
  reviews.length = 0;
  existing = () => new Response("[]", { status: 200 });
  global.fetch = (async (url: string, init?: RequestInit) => {
    const u = String(url);
    if (u.includes("/pulls/1/comments") && (!init?.method || init.method === "GET")) return typeof existing === "function" ? existing() : existing;
    if (u.endsWith("/pulls/1/reviews") && init?.method === "POST") { reviews.push(JSON.parse(String(init.body))); return new Response("{}", { status: 200 }); }
    return new Response("", { status: 404 });
  }) as typeof fetch;
});
afterEach(() => { global.fetch = realFetch; });

it("posts one COMMENT review with a suggestion for the added line only", async () => {
  expect((await run()).status).toBe(200);
  expect(reviews).toHaveLength(1);
  expect(reviews[0]).toMatchObject({ commit_id: "abc", event: "COMMENT" });
  expect(reviews[0].comments).toHaveLength(1);
  expect(reviews[0].comments[0]).toMatchObject({ path: "app/net.py", line: 4, side: "RIGHT" });
  expect(reviews[0].comments[0].body).toContain("```suggestion\n    return requests.get(u, verify=True)\n```");
});

it("a suggestion already on the PR is not posted again", async () => {
  const marker = suggestionMarker("app/net.py", "tls-verification-disabled", "    return requests.get(u, verify=False)");
  existing = () => new Response(JSON.stringify([{ body: `earlier\n${marker}` }]), { status: 200 });
  await run();
  expect(reviews).toHaveLength(0);
});

it("existing comments unreadable: posts nothing", async () => {
  existing = () => new Response("", { status: 500 });
  await run();
  expect(reviews).toHaveLength(0);
});

it("a finding triaged as a false positive gets no suggestion", async () => {
  const scan = runScan({ repo: "acme/app", pr_number: 1, commit_sha: "abc", files: [{ path: "app/net.py", content: SRC }] });
  const fp = scan.files[0].indicators.find(i => i.id === "tls-verification-disabled" && i.line === 4)?.fingerprint;
  expect(fp).toBeTruthy();
  triageRows = [{ fingerprint: fp, status: "false_positive", reason: "test", expires_at: null, set_by_email: "a@b", set_at: "2026-12-01T00:00:00Z" }];
  try { await run(); } finally { triageRows = null; }
  expect(reviews).toHaveLength(0);
});

it("no org: no suggestions", async () => {
  await run({ ...JOB, org_id: null });
  expect(reviews).toHaveLength(0);
});
