import { runScan } from "@/lib/scanner";

/**
 * Interprocedural gaps found by probing (JS/TS): the request object passed whole to a helper in another file, an object filled in
 * by a callee, a value resolved by `new Promise`, and a middleware that hangs input on `req`. Each has a safe twin that must stay quiet.
 */
type F = { path: string; content: string };
const scan = (files: F[]) => runScan({ repo: "t", pr_number: 1, commit_sha: "a", branch: "main", files });
const traced = (files: F[], id = "command-injection") =>
  scan(files).files.flatMap(f => f.indicators).filter(i => i.id === id && i.sourceExpr !== undefined && (i.confidence ?? 0) >= 85);
const H = (body: string, pre = "") => `import express from "express";\nimport { exec } from "child_process";\n${pre}\nconst app = express();\napp.get("/x", async (req, res) => {\n${body}\n});\n`;

describe("the request passed whole to a helper in another file", () => {
  const lib = (body: string) => ({ path: "src/lib.ts", content: body });
  const page = (call: string) => ({ path: "src/a.ts", content: H(call, "import { pick } from \"./lib\";") });
  it("a helper that reads a parameter named something else returns request input", () => {
    expect(traced([lib("export function pick(r: any) { return r.query.cmd; }\n"), page("  exec(pick(req));")]).length).toBeGreaterThan(0);
  });
  it("through a wrapper in the same helper file", () => {
    expect(traced([lib("function inner(r: any) { return r.query.cmd; }\nexport function pick(r: any) { return inner(r).trim(); }\n"), page("  exec(pick(req));")]).length).toBeGreaterThan(0);
  });
  it("inside an object, async, and a class method", () => {
    expect(traced([lib("export function pick(r: any) { return { cmd: r.query.cmd }; }\n"), page("  exec(String(pick(req).cmd));")]).length).toBeGreaterThan(0);
    expect(traced([lib("export async function pick(r: any) { return r.query.cmd; }\n"), page("  exec(String(await pick(req)));")]).length).toBeGreaterThan(0);
  });
  it("a helper that reads something that is not request input stays quiet", () => {
    expect(traced([lib("export function pick(r: any) { return r.method; }\n"), page("  exec(pick(req));")])).toHaveLength(0);
  });
  it("a helper that makes the value numeric stays quiet", () => {
    expect(traced([lib("export function pick(r: any) { return Number(r.query.n); }\n"), page("  exec(String(pick(req)));")])).toHaveLength(0);
  });
  it("passing something other than the request does not trigger it", () => {
    expect(traced([lib("export function pick(r: any) { return r.query.cmd; }\n"), page("  const cfg = { query: { cmd: \"ls\" } };\n  exec(pick(cfg));")])).toHaveLength(0);
  });
});

describe("an object filled in by a callee", () => {
  const FILL = "function fill(o: any, v: any) { o.cmd = v; }";
  it("the callee writes its second parameter into the first", () => {
    expect(traced([{ path: "src/a.ts", content: H("  const o: any = {};\n  fill(o, req.query.cmd);\n  exec(String(o.cmd));", FILL) }]).length).toBeGreaterThan(0);
  });
  it("a push into a parameter array", () => {
    expect(traced([{ path: "src/a.ts", content: H("  const list: any[] = [];\n  add(list, req.query.cmd);\n  exec(String(list[0]));", "function add(a: any[], v: any) { a.push(v); }") }]).length).toBeGreaterThan(0);
  });
  it("the same call with a constant value stays quiet", () => {
    expect(traced([{ path: "src/a.ts", content: H("  const o: any = {};\n  fill(o, \"ls\");\n  exec(String(o.cmd));", FILL) }])).toHaveLength(0);
  });
  it("a callee that writes a constant, whatever it was given, stays quiet", () => {
    expect(traced([{ path: "src/a.ts", content: H("  const o: any = {};\n  fill(o, req.query.cmd);\n  exec(String(o.cmd));", "function fill(o: any, v: any) { o.cmd = \"ls\"; void v; }") }])).toHaveLength(0);
  });
  it("reading a field the callee wrote is reported; reading a different field of the same object is not", () => {
    const pre = "function fill2(o: any, v: any) { o.note = v; }";
    const read = (field: string) => traced([{ path: "src/a.ts", content: H(`  const o: any = { cmd: "ls" };\n  fill2(o, req.query.cmd);\n  exec(String(o.${field}));`, pre) }]);
    expect(read("note").length).toBeGreaterThan(0);
    expect(read("cmd")).toHaveLength(0);
  });
});

describe("new Promise resolved with request input", () => {
  it("await on a promise that resolves with the input", () => {
    expect(traced([{ path: "src/a.ts", content: H("  const v = await new Promise(r => r(req.query.cmd));\n  exec(String(v));") }]).length).toBeGreaterThan(0);
  });
  it("then on it", () => {
    expect(traced([{ path: "src/a.ts", content: H("  new Promise(r => r(req.query.cmd)).then(v => exec(String(v)));") }]).length).toBeGreaterThan(0);
  });
  it("a promise that resolves with a constant stays quiet", () => {
    expect(traced([{ path: "src/a.ts", content: H("  const v = await new Promise(r => r(\"ls\"));\n  exec(String(v));") }])).toHaveLength(0);
  });
  it("a promise whose resolve is given a sanitized number stays quiet", () => {
    expect(traced([{ path: "src/a.ts", content: H("  const v = await new Promise(r => r(Number(req.query.n)));\n  exec(String(v));") }])).toHaveLength(0);
  });
});

describe("a property a middleware hangs on the request", () => {
  const app = (store: string) => ({ path: "src/a.ts", content: `import express from "express";\nimport { exec } from "child_process";\nconst app = express();\napp.use((req: any, res, next) => { ${store} next(); });\napp.get("/x", (req: any, res) => { exec(String(req.cmd)); });\n` });
  it("req.cmd = req.query.cmd in one handler, exec(req.cmd) in another", () => {
    expect(traced([app("req.cmd = req.query.cmd;")]).length).toBeGreaterThan(0);
  });
  it("a middleware that stores a constant stays quiet", () => {
    expect(traced([app("req.cmd = \"ls\";")])).toHaveLength(0);
  });
  it("a middleware that stores a number stays quiet", () => {
    expect(traced([app("req.cmd = Number(req.query.n);")])).toHaveLength(0);
  });
});
