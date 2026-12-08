import { runScan } from "@/lib/scanner";
import { ensureTaintEngines } from "@/lib/engineWarmup";

// A helper that runs `exec(cmd)` on its own parameter is the shell-command pattern rule's finding. When every call of it
// in the scan passes a literal, nothing reaches the shell: the finding stays, as information. Any other call keeps it.

beforeAll(async () => { await ensureTaintEngines(120000); }, 150000);

type F = [string, string];
const scan = (files: F[]) => runScan({ repo: "a/b", pr_number: 1, commit_sha: "x", files: files.map(([path, content]) => ({ path, content })) });
const sev = (files: F[], path: string): string[] =>
  (scan(files).files.find(f => f.file_path === path)!.indicators as any[]).filter(i => i.id === "command-injection" && i.line != null).map(i => i.severity);

// a command-injection finding that is not information, in ANY file (a variable call is reported where the input enters)
const live = (files: F[]): string[] =>
  scan(files).files.flatMap(f => (f.indicators as any[]).filter(i => i.id === "command-injection" && i.line != null && i.severity !== "info").map(i => f.file_path));

const jsUtil: F = ["lib/util.js", `const { exec } = require("child_process");\nfunction run(cmd) { exec(cmd); }\nmodule.exports = { run };\n`];
const jsApp = (...calls: string[]): F => ["app.js", `const express = require("express");\nconst { run } = require("./lib/util");\nconst app = express();\n${calls.map((c, i) => `app.get("/x${i}", (req, res) => { ${c}; res.send("ok"); });`).join("\n")}\n`];

describe("a shell helper whose every caller passes a literal (JS)", () => {
  it("is information, with the reason", () => {
    const r = scan([jsUtil, jsApp('run("ls")', 'run("pwd")')]);
    const ind = (r.files.find(f => f.file_path === "lib/util.js")!.indicators as any[]).find(i => i.id === "command-injection");
    expect(ind.severity).toBe("info");
    expect(ind.detail).toMatch(/Every call of run\(\) in this scan passes a literal/);
  });
  it("stays critical when no caller is in the scan", () => {
    expect(sev([jsUtil], "lib/util.js")).toEqual(["critical"]);
  });
  it("stays critical when one call passes a variable", () => {
    expect(live([jsUtil, jsApp('run("ls")', "run(req.query.c)")]).length).toBeGreaterThan(0);
  });
  it("stays critical when a call passes a parameter of its own (no request input to report at the call)", () => {
    const other: F = ["other.js", `const { run } = require("./lib/util");
function wrap(name) { run("ls " + name); }
module.exports = { wrap };
`];
    expect(sev([jsUtil, jsApp('run("ls")'), other], "lib/util.js")).toEqual(["critical"]);
  });
  it("stays critical when a call passes an expression built from a literal", () => {
    expect(live([jsUtil, jsApp('run("ls " + req.query.c)')]).length).toBeGreaterThan(0);
  });
  it("stays critical when a caller in another file passes a variable", () => {
    const other: F = ["other.js", `const { run } = require("./lib/util");\nmodule.exports = (cmd) => run(cmd);\n`];
    expect(sev([jsUtil, jsApp('run("ls")'), other], "lib/util.js")).toEqual(["critical"]);
  });
  it("judges the parameter the shell command uses, not another one", () => {
    const two: F = ["lib/util.js", `const { exec } = require("child_process");\nfunction run(label, cmd) { exec(cmd); }\nmodule.exports = { run };\n`];
    const app = jsApp('run("job", "ls")');
    expect(sev([two, app], "lib/util.js")).toEqual(["info"]);
    const app2 = jsApp('run("ls", req.query.c)');
    expect(live([two, app2]).length).toBeGreaterThan(0);
  });
});

describe("a shell helper whose every caller passes a literal (Python)", () => {
  const pyUtil: F = ["util.py", `import os\n\ndef run(cmd):\n    os.system(cmd)\n`];
  const pyApp = (call: string): F => ["app.py", `from flask import Flask, request\nfrom util import run\napp = Flask(__name__)\n\n@app.route("/x")\ndef x():\n    ${call}\n    return "ok"\n`];
  it("is information", () => {
    expect(sev([pyUtil, pyApp('run("ls")')], "util.py")).toEqual(["info"]);
  });
  it("a keyword argument is read by name", () => {
    expect(sev([pyUtil, pyApp('run(cmd="ls")')], "util.py")).toEqual(["info"]);
    expect(live([pyUtil, pyApp('run(cmd=request.args.get("c"))')]).length).toBeGreaterThan(0);
  });
  it("stays critical when the call passes request input", () => {
    expect(live([pyUtil, pyApp('run(request.args.get("c"))')]).length).toBeGreaterThan(0);
  });
});

describe("a JVM process call whose own arguments are constants", () => {
  const handler = (call: string): F => ["src/H.kt", `import org.springframework.web.bind.annotation.*\n@RestController\nclass H {\n    @GetMapping("/x")\n    fun x(@RequestParam c: String): String {\n        ${call}\n        return "ok"\n    }\n}\n`];
  it("a call on a constant is not 'user input flows into a process call'", () => {
    expect(sev([handler('Runtime.getRuntime().exec(Clean.trim("ls"))')], "src/H.kt")).toEqual([]);
  });
  it("a call with the request parameter still is", () => {
    expect(sev([handler("Runtime.getRuntime().exec(Clean.trim(c))")], "src/H.kt").length).toBeGreaterThan(0);
  });
  it("a string that interpolates the parameter still is", () => {
    expect(sev([handler('Runtime.getRuntime().exec("ls $c")')], "src/H.kt").length).toBeGreaterThan(0);
  });
});
