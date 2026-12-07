import { runScan } from "@/lib/scanner";

const ids = (path: string, content: string) =>
  (runScan({ repo: "a/b", pr_number: 1, commit_sha: "x", files: [{ path, content }] }).files[0].risk_indicators ?? []);

describe("prototype pollution is a JavaScript/TypeScript finding", () => {
  const PY = `from typing import Any\n\ndef f(params: Any):\n    BodyFieldInfo: type[params.Body] = params.File\n    return BodyFieldInfo\n`;
  it("is not reported for a Python annotation that looks like an index assignment", () => {
    expect(ids("app/utils.py", PY)).not.toContain("prototype-pollution");
  });
  it("is still reported for a request-keyed index assignment in JavaScript", () => {
    expect(ids("app/h.js", `app.post('/x', function (req, res) {\n  settings[req.body] = 1\n  res.end()\n})\n`)).toContain("prototype-pollution");
  });
});

describe("test files named by suffix", () => {
  const SECRET = `<?php\nclass FtpTest {\n  public function t() { $password = 'hunter2hunter2'; }\n}\n`;
  it("do not report a generic hardcoded password (FooTest.php)", () => {
    expect(ids("src/Ftp/FtpConnectionProviderTest.php", SECRET)).not.toContain("hardcoded-secret");
  });
  it("still report it in production code", () => {
    expect(ids("src/Ftp/FtpConnectionProvider.php", SECRET)).toContain("hardcoded-secret");
  });
});
