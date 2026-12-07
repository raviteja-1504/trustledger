import { runScan } from "@/lib/scanner";
import { ensureTaintEngines } from "@/lib/engineWarmup";

// A flow whose source is only ASSUMED (a public method's parameter, no request read seen) is kept in an application's
// own service code and dropped in a library, where every public parameter is the caller's own value.

beforeAll(async () => { await ensureTaintEngines(120000); }, 150000);

const scan = (path: string, content: string) => runScan({ repo: "a/b", pr_number: 1, commit_sha: "x", files: [{ path, content }] }).files[0] as any;
const assumedHits = (f: any) => (f.indicators as any[]).filter(i => i.sourceAssumed);

const BODY = (cls: string, annotation: string, imports: string) => `package app;

${imports}
import java.io.File;
import java.nio.file.Files;

${annotation}
public class ${cls} {
    public byte[] load(String name) throws Exception {
        return Files.readAllBytes(new File("/data/" + name).toPath());
    }
}
`;

describe("assumed-source gate", () => {
  it("a Spring @Service's public method keeps its assumed-source finding", () => {
    const f = scan("src/main/java/app/CatService.java", BODY("CatService", "@Service", "import org.springframework.stereotype.Service;"));
    expect(assumedHits(f).length).toBeGreaterThan(0);
  });
  it("the same method in a plain library class is not reported", () => {
    const f = scan("src/main/java/app/Loader.java", BODY("Loader", "", ""));
    expect(assumedHits(f).length).toBe(0);
  });
  it("a Go helper in a file with no web framework is not reported", () => {
    const f = scan("store/save.go", `package store

import "os"

func Save(dst string, data []byte) error {
\tf, err := os.Create(dst)
\tif err != nil {
\t\treturn err
\t}
\tdefer f.Close()
\t_, err = f.Write(data)
\treturn err
}
`);
    expect(assumedHits(f).length).toBe(0);
  });
  it("a Go helper in a file that imports gin keeps its assumed-source finding", () => {
    const f = scan("store/save.go", `package store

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
`);
    expect(assumedHits(f).length).toBeGreaterThan(0);
  });
});
