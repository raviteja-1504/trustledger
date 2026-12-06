import { runScan } from "@/lib/scanner";

// A Python docstring documents code; an example inside it (Flask's Config docstring shows DEBUG = True and a
// SECRET_KEY) is not code that runs. A triple-quoted string that is data is still read.

const ids = (content: string) =>
  (runScan({ repo: "a/b", pr_number: 1, commit_sha: "x", files: [{ path: "app/config.py", content }] }).files[0].risk_indicators ?? []);

const EXAMPLE = `        DEBUG = True
        SECRET_KEY = 'development key'`;

describe("python docstrings", () => {
  it("do not count as live code (class docstring)", () => {
    const r = ids(`class Config:\n    """Load config, for example::\n\n${EXAMPLE}\n    """\n    pass\n`);
    expect(r).not.toContain("debug-mode-enabled");
    expect(r).not.toContain("weak-signing-secret");
  });
  it("do not count as live code (function and module docstrings, single-line form)", () => {
    expect(ids(`def f():\n    '''${"x"}\n${EXAMPLE}\n    '''\n    return 1\n`)).not.toContain("debug-mode-enabled");
    expect(ids(`"""Module notes.\n${EXAMPLE}\n"""\nimport os\n`)).not.toContain("debug-mode-enabled");
  });
  it("still flag the same lines as real code", () => {
    const r = ids(`DEBUG = True\nSECRET_KEY = 'development key'\n`);
    expect(r).toContain("debug-mode-enabled");
    expect(r).toContain("weak-signing-secret");
  });
  it("still flag code that follows a docstring, and a triple-quoted string that is data", () => {
    expect(ids(`def f():\n    """Doc."""\n    DEBUG = True\n`)).toContain("debug-mode-enabled");
    expect(ids(`settings = load(
    """
${EXAMPLE}
    """
)
`)).toContain("debug-mode-enabled");
    expect(ids(`CONFIG = """\n${EXAMPLE}\n"""\n`)).toContain("debug-mode-enabled");
  });
});
