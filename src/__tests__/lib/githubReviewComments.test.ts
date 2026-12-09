/**
 * @jest-environment node
 */
import { listPullReviewCommentBodies, postPullReviewComments } from "@/lib/github";

const realFetch = global.fetch;
afterEach(() => { global.fetch = realFetch; });

const C = [{ path: "a.py", line: 2, body: "x" }, { path: "a.py", line: 9, body: "y" }];

describe("postPullReviewComments", () => {
  it("one review when GitHub accepts the batch", async () => {
    const calls: string[] = [];
    global.fetch = (async (u: string) => { calls.push(String(u)); return new Response("{}", { status: 200 }); }) as typeof fetch;
    expect(await postPullReviewComments("t", "o", "r", 3, "sha", "b", C)).toBe(2);
    expect(calls).toEqual(["https://api.github.com/repos/o/r/pulls/3/reviews"]);
  });

  it("a 422 batch falls back to one comment each, counting only those that land", async () => {
    const calls: string[] = [];
    global.fetch = (async (u: string, init?: RequestInit) => {
      calls.push(String(u));
      if (String(u).endsWith("/reviews")) return new Response("{}", { status: 422 });
      return new Response("{}", { status: JSON.parse(String(init?.body)).line === 2 ? 201 : 422 });
    }) as typeof fetch;
    expect(await postPullReviewComments("t", "o", "r", 3, "sha", "b", C)).toBe(1);
    expect(calls.filter(u => u.endsWith("/pulls/3/comments"))).toHaveLength(2);
  });

  it("another failure posts nothing more; no comments makes no request", async () => {
    let n = 0;
    global.fetch = (async () => { n++; return new Response("", { status: 403 }); }) as typeof fetch;
    expect(await postPullReviewComments("t", "o", "r", 3, "sha", "b", C)).toBe(0);
    expect(await postPullReviewComments("t", "o", "r", 3, "sha", "b", [])).toBe(0);
    expect(n).toBe(1);
  });
});

describe("listPullReviewCommentBodies", () => {
  it("pages until a short page; null on any failure", async () => {
    global.fetch = (async (u: string) => {
      const page = Number(new URL(String(u)).searchParams.get("page"));
      return new Response(JSON.stringify(Array.from({ length: page === 1 ? 100 : 3 }, (_, i) => ({ body: `${page}-${i}` }))), { status: 200 });
    }) as typeof fetch;
    expect(await listPullReviewCommentBodies("t", "o", "r", 3)).toHaveLength(103);
    global.fetch = (async () => new Response("", { status: 500 })) as typeof fetch;
    expect(await listPullReviewCommentBodies("t", "o", "r", 3)).toBeNull();
  });
});
