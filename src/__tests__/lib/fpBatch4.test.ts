import { runScan } from "@/lib/scanner";

const ids = (path: string, content: string) =>
  (runScan({ repo: "a/b", pr_number: 1, commit_sha: "x", files: [{ path, content }] }).files[0].risk_indicators ?? []);

describe("Laravel validation rules are not passwords", () => {
  const RULES = `<?php\nreturn [\n  'username' => 'required|max:50|alpha_num',\n  'password' => 'required|string|min:6|confirmed',\n];\n`;
  it("are not reported as a hardcoded password", () => {
    expect(ids("app/Http/Requests/RegisterUser.php", RULES)).not.toContain("hardcoded-secret");
  });
  it("a real literal password in the same shape of file is still reported", () => {
    expect(ids("app/Http/Requests/RegisterUser.php", `<?php\nreturn [\n  'password' => 'Sup3rS3cretValue!',\n];\n`)).toContain("hardcoded-secret");
  });
});

describe("Java regex sinks", () => {
  const code = (call: string) => `package a;\nimport org.springframework.web.bind.annotation.*;\n@RestController\npublic class U {\n  @PostMapping("/login")\n  public Object login(@RequestBody Login p) {\n    return ${call};\n  }\n}\n`;
  it("passwordEncoder.matches(raw, hash) is a hash comparison, not a user-built regex", () => {
    expect(ids("src/U.java", code("passwordEncoder.matches(p.getPassword(), stored)"))).not.toContain("redos");
  });
  it("String.matches(userRegex) is still ReDoS", () => {
    expect(ids("src/U.java", code("\"abc\".matches(p.getPattern())"))).toContain("redos");
  });
});

describe("C++ command injection", () => {
  const has = (body: string) => ids("src/db.cc", body).includes("command-injection");
  it("is not reported for a database method named execSync", () => {
    expect(has(`class Builder {\n public:\n  inline ResultType execSync(const DbClientPtr &client)\n  {\n    return client->execSqlSync(sql_);\n  }\n};\n`)).toBe(false);
  });
});
