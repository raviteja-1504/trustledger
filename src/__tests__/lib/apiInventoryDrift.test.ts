import { inventoryDrift, sensitiveKind, sensitiveUnprotected } from "@/lib/api/apiInventoryDrift";
import type { InventoryEndpoint } from "@/lib/api/apiSecurityReport";

const ep = (repo: string, method: string, path: string, o: Partial<InventoryEndpoint> = {}): InventoryEndpoint => ({
  method, path, file: "src/r.ts", line: 1, framework: "express", auth: "required", repo, scan_id: "s", source: "code", flagged: false,
  key: `${repo}|${method}|${path.replace(/\{(\w+)\}/g, ":$1")}`, ...o,
});

describe("inventoryDrift", () => {
  it("per repository with a spec: code the spec doesn't document, and spec operations no code serves", () => {
    const d = inventoryDrift([
      ep("o/api", "GET", "/users/:id"), ep("o/api", "GET", "/users/{id}", { source: "spec" }),          // same endpoint
      ep("o/api", "POST", "/users"), ep("o/api", "POST", "/users"),                                       // undocumented, once
      ep("o/api", "DELETE", "/users/{id}", { source: "spec" }),                                           // spec only
      ep("o/api", "ANY", "/proxy"),                                                                        // catch-all: ignored
      ep("o/web", "GET", "/a"), ep("o/web", "GET", "/b"), ep("o/web", "GET", "/a", { source: "spec" }), // 1 undocumented
      ep("o/nospec", "GET", "/x"),                                                                         // no spec: no contract
      ep("o/speconly", "GET", "/y", { source: "spec" }),                                                   // no code
      ep("o/clean", "GET", "/z"), ep("o/clean", "GET", "/z", { source: "spec" }),                          // agrees
    ]);
    expect(d.map(r => [r.repo, r.undocumented.map(e => `${e.method} ${e.path}`), r.specOnly.map(e => `${e.method} ${e.path}`)])).toEqual([
      ["o/api", ["POST /users"], ["DELETE /users/{id}"]],
      ["o/web", ["GET /b"], []],
    ]);
  });

  it("orders by undocumented, then spec-only, then name; a missing key falls back to repo + method + path", () => {
    const d = inventoryDrift([
      ep("o/b", "GET", "/1"), ep("o/b", "GET", "/s", { source: "spec" }),
      ep("o/a", "GET", "/1"), ep("o/a", "GET", "/s", { source: "spec" }),
      ep("o/c", "GET", "/1"), ep("o/c", "GET", "/2"), ep("o/c", "GET", "/s", { source: "spec" }),
      ep("o/d", "GET", "/1"), ep("o/d", "GET", "/s", { source: "spec" }), ep("o/d", "GET", "/t", { source: "spec" }),
    ]);
    expect(d.map(r => r.repo)).toEqual(["o/c", "o/d", "o/a", "o/b"]);
    const noKey = inventoryDrift([ep("o/x", "GET", "/a", { key: "" }), ep("o/x", "GET", "/a", { key: "", source: "spec" }), ep("o/x", "get", "/b", { key: "" })]);
    expect(noKey.map(r => r.undocumented.map(e => e.path))).toEqual([["/b"]]);
  });
});

describe("sensitive routes", () => {
  it("by path segment, never a substring or a parameter", () => {
    expect(sensitiveKind("/api/v1/admin/users")).toBe("admin");
    expect(sensitiveKind("/internal/health")).toBe("admin");
    expect(sensitiveKind("/actuator")).toBe("admin");
    expect(sensitiveKind("/users/:id/api-keys")).toBe("credentials");
    expect(sensitiveKind("/auth/password-reset")).toBe("credentials");
    expect(sensitiveKind("/billing/invoices")).toBe("payments");
    expect(sensitiveKind("/reports/export?format=csv")).toBe("export");
    expect(sensitiveKind("/administrators-guide")).toBeNull();
    expect(sensitiveKind("/users/{admin}")).toBeNull();
    expect(sensitiveKind("/users/:token/[export]")).toBeNull();
    expect(sensitiveKind("/login")).toBeNull();
    expect(sensitiveKind("/webhooks/stripe")).toBeNull();
  });

  it("only open endpoints with no auth visible, once each, admin first", () => {
    const got = sensitiveUnprotected([
      ep("o/api", "GET", "/export", { auth: "none" }),
      ep("o/api", "POST", "/admin/users", { auth: "none" }),
      ep("o/api", "POST", "/admin/users", { auth: "none" }),
      ep("o/api", "GET", "/admin/stats", { auth: "required" }),
      ep("o/api", "GET", "/admin/ping", { auth: "public" }),
      ep("o/api", "GET", "/admin/old", { auth: "none", resolution: { status: "accepted", reason: "gateway", by: "a", at: "2026-01-01", expires_at: null } as unknown as InventoryEndpoint["resolution"] }),
      ep("o/api", "POST", "/payments", { auth: "none" }),
      ep("o/api", "GET", "/orders", { auth: "none" }),
      ep("o/zz", "GET", "/admin/a", { auth: "none" }),
    ]);
    expect(got.map(e => [e.sensitive, e.repo, e.method, e.path])).toEqual([
      ["admin", "o/api", "POST", "/admin/users"], ["admin", "o/zz", "GET", "/admin/a"], ["payments", "o/api", "POST", "/payments"], ["export", "o/api", "GET", "/export"],
    ]);
  });
});
