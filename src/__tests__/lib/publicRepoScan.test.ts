/**
 * @jest-environment node
 *
 * The no-account public repository scan: input parsing (nothing but github.com owner/repo gets through), the tar reader,
 * which files are chosen, the download guards (fixed host, size caps, private = 404), and a real scan of a synthetic archive.
 */
import { gzipSync } from "zlib";
import { demoSample } from "@/lib/demoSamples";
import {
  parseRepoInput, readTar, selectFiles, scanArchive, scanPublicRepo, clearPublicScanCache, PUBLIC_SCAN_LIMITS,
} from "@/lib/publicRepoScan";

// ── a tiny tar writer ────────────────────────────────────────────────────────
function header(name: string, size: number, type = "0", prefix = ""): Buffer {
  const h = Buffer.alloc(512);
  h.write(name, 0, "utf8"); h.write("0000644\0", 100); h.write("0000000\0", 108); h.write("0000000\0", 116);
  h.write(size.toString(8).padStart(11, "0") + "\0", 124); h.write("00000000000\0", 136);
  h.write("        ", 148); h.write(type, 156); h.write("ustar\0", 257); h.write("00", 263);
  if (prefix) h.write(prefix, 345, "utf8");
  let sum = 0; for (const b of h) sum += b;
  h.write(sum.toString(8).padStart(6, "0") + "\0 ", 148);
  return h;
}
const pad = (b: Buffer) => Buffer.concat([b, Buffer.alloc((512 - (b.length % 512)) % 512)]);
function tar(files: { path: string; content: string | Buffer; type?: string; prefix?: string }[]): Buffer {
  const parts: Buffer[] = [];
  for (const f of files) {
    const body = Buffer.isBuffer(f.content) ? f.content : Buffer.from(f.content, "utf8");
    parts.push(header(f.path, body.length, f.type ?? "0", f.prefix), pad(body));
  }
  parts.push(Buffer.alloc(1024));
  return Buffer.concat(parts);
}
const SHA = "0123456789abcdef0123456789abcdef01234567";
const top = (p: string) => `repo-${SHA}/${p}`;

describe("parseRepoInput", () => {
  it.each([
    ["owner/repo", "owner", "repo"],
    ["  owner/repo  ", "owner", "repo"],
    ["https://github.com/owner/repo", "owner", "repo"],
    ["http://www.github.com/owner/repo.git", "owner", "repo"],
    ["github.com/owner/repo/tree/main/src", "owner", "repo"],
    ["https://github.com/Owner-1/my.repo_x?tab=readme", "Owner-1", "my.repo_x"],
  ])("accepts %s", (input, owner, repo) => { expect(parseRepoInput(input)).toEqual({ owner, repo }); });

  it.each([
    "", "owner", "https://gitlab.com/owner/repo", "https://evil.example/owner/repo", "evil.com/owner/repo",
    "../etc/passwd", "owner/..", "owner/.", "-owner/repo", "own er/repo", "owner/re po", "https://github.com/owner",
    "https://github.com@evil.com/owner/repo", "file:///etc/passwd", "a".repeat(300),
  ])("rejects %j", input => { expect(parseRepoInput(input)).toBeNull(); });
});

describe("readTar", () => {
  it("reads regular files, skips directories, and lets the caller choose by path and size", () => {
    const t = tar([
      { path: top(""), content: "", type: "5" },
      { path: top("a.ts"), content: "const a = 1;\n" },
      { path: top("b.txt"), content: "text" },
      { path: top("src/c.py"), content: "x = 1\n" },
    ]);
    const { entries, total } = readTar(t, p => !p.endsWith(".txt"));
    expect(total).toBe(3);
    expect(entries.map(e => e.path)).toEqual([top("a.ts"), top("src/c.py")]);
    expect(entries[0].content.toString()).toBe("const a = 1;\n");
  });
  it("honours the ustar prefix, pax path records and GNU long names", () => {
    const pax = Buffer.from("40 path=repo-x/very/long/pax/name/file.ts\n");
    const t = tar([
      { path: "name.ts", prefix: "repo-x/dir", content: "1" },
      { path: "PaxHeader", content: pax, type: "x" },
      { path: "short", content: "2" },
      { path: "././@LongLink", content: "repo-x/gnu/long/name.go\0", type: "L" },
      { path: "short2", content: "3" },
      { path: "global", content: "52 comment=abc\n", type: "g" },
      { path: "after.py", content: "4" },
    ]);
    expect(readTar(t, () => true).entries.map(e => e.path)).toEqual(["repo-x/dir/name.ts", "repo-x/very/long/pax/name/file.ts", "repo-x/gnu/long/name.go", "after.py"]);
  });
  it("survives a truncated archive", () => {
    const t = tar([{ path: top("a.ts"), content: "x".repeat(2000) }]).subarray(0, 700);
    expect(() => readTar(t, () => true)).not.toThrow();
  });
});

describe("selectFiles", () => {
  const f = (path: string, content = "const x = 1;\n") => ({ path, content: Buffer.from(content) });
  it("keeps source files and skips dependencies, tests, minified, generated, binary and oversized ones", () => {
    const { files } = selectFiles([
      f("src/app.ts"), f("node_modules/x/index.js"), f("vendor/lib.go"), f("test/a.ts"), f("src/a.test.ts"), f("dist/b.js"), f("lib/c.min.js"),
      f("README.md"), f("types/d.d.ts"), f("src/bin.ts", "a\0b"), f("src/huge.ts", "x".repeat(PUBLIC_SCAN_LIMITS.maxFileBytes + 1)), f("pkg/z_test.go"),
    ]);
    expect(files.map(x => x.path)).toEqual(["src/app.ts"]);
  });
  it("prefers the places attackers reach (routes, auth, data access), then shallow files", () => {
    const entries = [f("lib/deep/nested/util.ts"), f("src/db/query.ts"), f("src/routes/users.ts"), f("main.ts"), f("src/helpers.ts")];
    const order = selectFiles(entries).files.map(x => x.path);
    expect(order.slice(0, 2).sort()).toEqual(["src/db/query.ts", "src/routes/users.ts"]);
    expect(order.indexOf("main.ts")).toBeLessThan(order.indexOf("lib/deep/nested/util.ts"));
  });
  it("caps the number of files and reports that it did", () => {
    const many = Array.from({ length: PUBLIC_SCAN_LIMITS.maxFiles + 30 }, (_, i) => f(`src/m${i}.ts`));
    const r = selectFiles(many);
    expect(r.files).toHaveLength(PUBLIC_SCAN_LIMITS.maxFiles);
    expect(r.eligible).toBe(many.length);
  });
});

describe("scanArchive: the real engine on a synthetic repository", () => {
  const sample = demoSample("sqli-ts")!;
  const archive = (extra: { path: string; content: string }[] = []) => gzipSync(tar([
    ...sample.files.map(s => ({ path: top(s.path), content: s.vulnerable })),
    ...extra.map(e => ({ path: top(e.path), content: e.content })),
  ]));

  it("finds the cross-file SQL injection, with a trace, and reports the scope honestly", async () => {
    const r = await scanArchive("acme/shop", archive([{ path: "README.md", content: "# hi" }]));
    if ("error" in r) throw new Error(r.error);
    expect(r.repo).toBe("acme/shop");
    expect(r.sha).toBe(SHA);
    expect(r.filesScanned).toBe(sample.files.length);
    expect(r.truncated).toBe(false);
    const findings = r.files.flatMap(x => x.findings);
    expect(findings.some(x => /sql/i.test(x.id) && x.cwe === "CWE-89")).toBe(true);
    expect(findings.some(x => x.trace.length > 1)).toBe(true);
    expect(r.counts.critical + r.counts.high + r.counts.medium).toBe(findings.length);
    expect(r.mergeBlocked).toBe(true);
  });
  it("returns no findings for the fixed version", async () => {
    const fixed = gzipSync(tar(sample.files.map(s => ({ path: top(s.path), content: s.fixed }))));
    const r = await scanArchive("acme/shop", fixed);
    if ("error" in r) throw new Error(r.error);
    expect(r.files.flatMap(x => x.findings).filter(x => /sql/i.test(x.id))).toEqual([]);
    expect(r.mergeBlocked).toBe(false);
  });
  it("says so when there is nothing it can scan", async () => {
    const r = await scanArchive("acme/docs", gzipSync(tar([{ path: top("README.md"), content: "# docs" }])));
    expect(r).toEqual({ error: "no_supported_source", status: 422 });
  });
  it("refuses an archive that unpacks to far more than the cap (a zip-bomb shape)", async () => {
    const bomb = gzipSync(Buffer.alloc(PUBLIC_SCAN_LIMITS.maxUnpackedBytes + 1024 * 1024));
    expect(await scanArchive("a/b", bomb)).toEqual({ error: "repo_too_large", status: 413 });
  });
  it("refuses something that is not an archive", async () => {
    expect(await scanArchive("a/b", Buffer.from("not gzip"))).toEqual({ error: "repo_too_large", status: 413 });
  });
});

describe("scanPublicRepo: the download", () => {
  const realFetch = global.fetch;
  afterEach(() => { global.fetch = realFetch; clearPublicScanCache(); jest.restoreAllMocks(); });
  const body = (buf: Buffer) => new Response(new Uint8Array(buf), { status: 200, headers: { "content-length": String(buf.length) } });
  const okArchive = () => gzipSync(tar(demoSample("sqli-ts")!.files.map(s => ({ path: top(s.path), content: s.vulnerable }))));

  it("rejects an invalid repository before any network call", async () => {
    const f = jest.fn(); global.fetch = f as unknown as typeof fetch;
    expect(await scanPublicRepo("https://evil.example/a/b")).toEqual({ error: "invalid_repo", status: 400 });
    expect(f).not.toHaveBeenCalled();
  });
  it("only ever fetches codeload.github.com, built from the validated owner and repo", async () => {
    const f = jest.fn().mockResolvedValue(body(okArchive())); global.fetch = f as unknown as typeof fetch;
    await scanPublicRepo("https://github.com/acme/shop.git");
    expect(f).toHaveBeenCalledTimes(1);
    expect(f.mock.calls[0][0]).toBe("https://codeload.github.com/acme/shop/tar.gz/HEAD");
    expect(JSON.stringify(f.mock.calls[0][1])).not.toMatch(/authorization|token/i);   // never a credential
  });
  it("a private or missing repository is a plain 404", async () => {
    for (const status of [404, 403, 401]) {
      global.fetch = jest.fn().mockResolvedValue(new Response("", { status })) as unknown as typeof fetch;
      expect(await scanPublicRepo("acme/private")).toEqual({ error: "repo_not_found", status: 404 });
    }
  });
  it("refuses a download that declares or streams more than the cap", async () => {
    global.fetch = jest.fn().mockResolvedValue(new Response("x", { status: 200, headers: { "content-length": String(PUBLIC_SCAN_LIMITS.maxDownloadBytes + 1) } })) as unknown as typeof fetch;
    expect(await scanPublicRepo("acme/big")).toEqual({ error: "repo_too_large", status: 413 });
  });
  it("maps network failure and timeout to 502 / 504", async () => {
    global.fetch = jest.fn().mockRejectedValue(new Error("down")) as unknown as typeof fetch;
    expect(await scanPublicRepo("acme/a")).toEqual({ error: "upstream_failed", status: 502 });
    const t = new Error("t"); t.name = "TimeoutError";
    global.fetch = jest.fn().mockRejectedValue(t) as unknown as typeof fetch;
    expect(await scanPublicRepo("acme/b")).toEqual({ error: "upstream_timeout", status: 504 });
  });
  it("a successful scan is cached, so a shared link does not re-download", async () => {
    const f = jest.fn().mockImplementation(async () => body(okArchive())); global.fetch = f as unknown as typeof fetch;
    const a = await scanPublicRepo("acme/shop"); const b = await scanPublicRepo("ACME/Shop");
    expect(f).toHaveBeenCalledTimes(1);
    expect(b).toBe(a);
  });
  it("a failure is not cached", async () => {
    const f = jest.fn().mockResolvedValueOnce(new Response("", { status: 500 })).mockImplementation(async () => body(okArchive()));
    global.fetch = f as unknown as typeof fetch;
    expect(await scanPublicRepo("acme/flaky")).toEqual({ error: "upstream_failed", status: 502 });
    expect("error" in (await scanPublicRepo("acme/flaky"))).toBe(false);
  });
});
