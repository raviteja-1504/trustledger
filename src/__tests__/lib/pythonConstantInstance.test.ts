import { runScan } from "@/lib/scanner";
import { ensureTaintEngines } from "@/lib/engineWarmup";

// `h = Holder("ls"); os.system(h.v)`: an instance built only from constants, whose fields nothing else writes and which is
// only read as `h.field`, holds no input -- the shell-command pattern finding on that line is vetoed. Anything that could
// put input into the instance keeps the finding.

beforeAll(async () => { await ensureTaintEngines(120000); }, 150000);

const HOLDER = `class Holder:\n    def __init__(self, v):\n        self.v = v\n`;
const scan = (classes: string, body: string) => {
  const content = `import os\nfrom flask import Flask, request\napp = Flask(__name__)\n\n${classes}\n@app.route("/x")\ndef x():\n${body.split("\n").map(l => "    " + l).join("\n")}\n    return "ok"\n`;
  const r = runScan({ repo: "a/b", pr_number: 1, commit_sha: "x", files: [{ path: "app.py", content }] });
  return (r.files[0].indicators as any[]).filter(i => i.id === "command-injection" && i.line != null && i.severity !== "info");
};

describe("instance built from constants", () => {
  it("is not reported when its field reaches a shell command", () => {
    expect(scan(HOLDER, 'h = Holder("ls")\nos.system(h.v)')).toEqual([]);
  });
  it("is reported when built from request input", () => {
    expect(scan(HOLDER, 'h = Holder(request.args.get("c"))\nos.system(h.v)').length).toBeGreaterThan(0);
  });
  it("is reported when a method of the class rewrites the field", () => {
    const cls = HOLDER + `\n    def reset(self, v):\n        self.v = v\n`;
    expect(scan(cls, 'h = Holder("ls")\nh.reset(request.args.get("c"))\nos.system(h.v)').length).toBeGreaterThan(0);
  });
  it("is reported when the field is assigned from outside", () => {
    expect(scan(HOLDER, 'h = Holder("ls")\nh.v = request.args.get("c")\nos.system(h.v)').length).toBeGreaterThan(0);
  });
  it("is reported when the instance is rebound", () => {
    expect(scan(HOLDER, 'h = Holder("ls")\nh = Holder(request.args.get("c"))\nos.system(h.v)').length).toBeGreaterThan(0);
  });
  it("is reported when the instance is handed to another function first", () => {
    const cls = HOLDER + `\ndef taint(o):\n    o.v = request.args.get("c")\n`;
    expect(scan(cls, 'h = Holder("ls")\ntaint(h)\nos.system(h.v)').length).toBeGreaterThan(0);
  });
});
