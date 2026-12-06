import { runScan } from "@/lib/scanner";

// "No session check before a file write" only means something in a script that serves a web request.

const has = (content: string) =>
  (runScan({ repo: "a/b", pr_number: 1, commit_sha: "x", files: [{ path: "app/save.php", content }] }).files[0].risk_indicators ?? []).includes("php-missing-session-guard");

describe("php-missing-session-guard", () => {
  it("is not reported for a library class that writes a file and reads no request data", () => {
    expect(has(`<?php\nnamespace Lib;\nclass Jar {\n  public function save(string $f, string $json): void {\n    file_put_contents($f, $json, LOCK_EX);\n  }\n}\n`)).toBe(false);
  });
  it("is still reported for a request-handling script with no session check", () => {
    expect(has(`<?php\n$name = $_POST['name'];\nfile_put_contents('notes/' . basename($name), $_POST['body']);\n`)).toBe(true);
  });
});
