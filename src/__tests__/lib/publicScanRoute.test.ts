/**
 * @jest-environment node
 *
 * POST /api/public-scan: validation, the per-IP and global limits, and error mapping. The scan itself is covered in publicRepoScan.test.ts.
 */
const scanPublicRepo = jest.fn();
const checkRateLimit = jest.fn();
jest.mock("@/lib/publicRepoScan", () => ({ scanPublicRepo: (...a: unknown[]) => scanPublicRepo(...a) }));
jest.mock("@/lib/rateLimit", () => ({ checkRateLimit: (...a: unknown[]) => checkRateLimit(...a) }));

import { POST } from "@/app/api/public-scan/route";

const req = (body: unknown, raw?: string) => new Request("https://app.example/api/public-scan", { method: "POST", headers: { "content-type": "application/json", "x-real-ip": "1.2.3.4" }, body: raw ?? JSON.stringify(body) });

beforeEach(() => { scanPublicRepo.mockReset().mockResolvedValue({ repo: "a/b", files: [] }); checkRateLimit.mockReset().mockResolvedValue({ success: true, headers: {} }); });

describe("/api/public-scan", () => {
  it("scans a valid repository and never caches the response", async () => {
    scanPublicRepo.mockResolvedValue({ repo: "a/b", files: [] });
    const res = await POST(req({ repo: "a/b" }));
    expect(res.status).toBe(200);
    expect(res.headers.get("Cache-Control")).toBe("no-store");
    expect(await res.json()).toEqual({ repo: "a/b", files: [] });
    expect(scanPublicRepo).toHaveBeenCalledWith("a/b");
  });
  it("limits each address hard, and the whole endpoint on top", async () => {
    await POST(req({ repo: "a/b" }));
    const calls = checkRateLimit.mock.calls;
    expect(calls[0][1]).toEqual(expect.objectContaining({ limit: 8, windowMs: 3_600_000, prefix: "public-scan" }));
    expect(calls[1][1]).toEqual(expect.objectContaining({ prefix: "public-scan-global" }));
  });
  it("answers 429 and does no work when the address is over its limit", async () => {
    checkRateLimit.mockResolvedValueOnce({ success: false, headers: {} });
    const res = await POST(req({ repo: "a/b" }));
    expect(res.status).toBe(429);
    expect(scanPublicRepo).not.toHaveBeenCalled();
  });
  it("answers 429 'busy' and does no work when the global ceiling is hit", async () => {
    checkRateLimit.mockResolvedValueOnce({ success: true, headers: {} }).mockResolvedValueOnce({ success: false, headers: {} });
    const res = await POST(req({ repo: "a/b" }));
    expect(res.status).toBe(429);
    expect(await res.json()).toEqual({ error: "busy" });
    expect(scanPublicRepo).not.toHaveBeenCalled();
  });
  it.each([[{}], [{ repo: 5 }], [{ repo: "" }], [{ repo: "x".repeat(500) }]])("rejects a bad body %j", async body => {
    const res = await POST(req(body));
    expect(res.status).toBe(400);
    expect(scanPublicRepo).not.toHaveBeenCalled();
  });
  it("rejects invalid JSON", async () => {
    expect((await POST(req(null, "{nope"))).status).toBe(400);
  });
  it("passes the scan's own error and status through", async () => {
    scanPublicRepo.mockResolvedValue({ error: "repo_not_found", status: 404 });
    const res = await POST(req({ repo: "a/private" }));
    expect(res.status).toBe(404);
    expect(await res.json()).toEqual({ error: "repo_not_found" });
  });
});
