import { runScan } from "@/lib/scanner";

// A bundled or minified line pasted into a hand-written file is library code, not the repo's own.

const scan = (content: string) => runScan({ repo: "a/b", pr_number: 1, commit_sha: "x", files: [{ path: "web/assets/app.js", content }] }).files[0] as any;
const HAND = (n: number) => Array.from({ length: n }, (_, i) => `function helper${i}(a, b) {\n  return a + b + ${i};\n}\n`).join("\n");
const MINIFIED = "var K={};K.run=function(b){return eval(b.code)};" + "K.pad=function(a){return a};".repeat(120);

describe("findings on bundled lines", () => {
  it("are third-party evidence and do not drive the file's risk", () => {
    const f = scan(`${HAND(40)}\n${MINIFIED}\n`);
    const evals = (f.indicators as any[]).filter(i => i.id === "eval-exec");
    expect(evals.length).toBeGreaterThan(0);
    expect(evals.every(i => i.codeCategory === "third_party")).toBe(true);
    expect(f.risk_score).not.toBe("CRITICAL");
  });
  it("are still the repo's own when the line is ordinary length", () => {
    const f = scan(`${HAND(40)}\nvar K = {};\nK.run = function (b) { return eval(b.code); };\n`);
    const evals = (f.indicators as any[]).filter(i => i.id === "eval-exec");
    expect(evals.length).toBeGreaterThan(0);
    expect(evals.some(i => i.codeCategory === "application")).toBe(true);
  });
});
