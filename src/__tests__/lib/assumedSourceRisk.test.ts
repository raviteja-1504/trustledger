import { runScan } from "@/lib/scanner";
import { ensureTaintEngines } from "@/lib/engineWarmup";

// A flow whose source is only assumed (a parameter of a function nothing here calls) is shown at its own severity, but it
// cannot by itself make the file CRITICAL or block a merge. A flow that starts at a real request read still does.

beforeAll(async () => { await ensureTaintEngines(120000); }, 150000);

const scan = (path: string, content: string) => runScan({ repo: "a/b", pr_number: 1, commit_sha: "x", files: [{ path, content }] }).files[0] as any;

const HELPER = `package store

import (
\t"os"

\t"github.com/gin-gonic/gin"
)

var _ = gin.Default

func Save(dst string, data []byte) error {
\tf, err := os.Create(dst)
\tif err != nil {
\t\treturn err
\t}
\tdefer f.Close()
\t_, err = f.Write(data)
\treturn err
}
`;

const HANDLER = `package store

import (
\t"os"

\t"github.com/gin-gonic/gin"
)

func Upload(c *gin.Context) {
\tname := c.Query("name")
\tf, _ := os.Create(name)
\tdefer f.Close()
}
`;

describe("assumed-source findings and file risk", () => {
  it("a helper's assumed parameter is reported, at its own severity, but does not make the file CRITICAL", () => {
    const f = scan("store/save.go", HELPER);
    const hit = (f.indicators as any[]).find(i => i.id === "path-traversal");
    expect(hit?.sourceAssumed).toBe(true);
    expect(hit?.severity).toBe("critical");
    expect(f.risk_score).not.toBe("CRITICAL");
  });
  it("a real request read into the same sink still makes the file CRITICAL", () => {
    const f = scan("store/upload.go", HANDLER);
    expect((f.indicators as any[]).some(i => i.id === "path-traversal" && !i.sourceAssumed)).toBe(true);
    expect(f.risk_score).toBe("CRITICAL");
  });
});
