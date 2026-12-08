import { runScan } from "@/lib/scanner";
import { ensureTaintEngines } from "@/lib/engineWarmup";

// A function or method of ANOTHER file that returns request input (it reads the request itself) or passes an argument
// through to its return value: the caller's use of that value at a sink is a real data-flow finding.

beforeAll(async () => { await ensureTaintEngines(120000); }, 150000);

type F = [string, string];
const hits = (files: F[], id: string) => {
  const r = runScan({ repo: "a/b", pr_number: 1, commit_sha: "x", files: files.map(([path, content]) => ({ path, content })) });
  return r.files.flatMap(f => (f.indicators as any[]).filter(i => i.id === id && i.sourceExpr != null).map(i => `${f.file_path}:${i.line}`));
};

describe("PHP: functions of an included file", () => {
  const src: F = ["src.php", `<?php\nfunction get_cmd() { return $_GET['c']; }\nfunction clean($v) { return trim($v); }\n`];
  it("a function that reads the request itself is a source at the includer's call", () => {
    expect(hits([src, ["app.php", `<?php\nrequire "src.php";\nsystem(get_cmd());\n`]], "command-injection")).toEqual(["app.php:3"]);
  });
  it("a function that returns its argument carries the argument's taint", () => {
    expect(hits([src, ["app.php", `<?php\nrequire "src.php";\nsystem(clean($_GET['c']));\n`]], "command-injection")).toEqual(["app.php:3"]);
  });
  it("...and a constant passed through it stays safe", () => {
    expect(hits([src, ["app.php", `<?php\nrequire "src.php";\nsystem(clean("ls"));\n`]], "command-injection")).toEqual([]);
  });
  it("a function that is not defined in an included file is not a source", () => {
    expect(hits([["app.php", `<?php\nrequire "other.php";\nsystem(get_cmd());\n`], ["other.php", `<?php\nfunction other() { return 1; }\n`]], "command-injection")).toEqual([]);
  });
});

describe("C#: static methods of another file", () => {
  const ctl = (call: string): F => ["Ctl.cs", `using System.Diagnostics;\nusing Microsoft.AspNetCore.Mvc;\npublic class C : Controller {\n    public IActionResult X(string c) { Process.Start("sh", "-c " + ${call}); return Ok(); }\n}\n`];
  const src: F = ["Src.cs", `using System.Web;\npublic static class Src {\n    public static string GetCmd() { return HttpContext.Current.Request.QueryString["c"]; }\n    public static string Clean(string v) { return v.Trim(); }\n}\n`];
  it("a method that reads the request itself is a source at the caller", () => {
    expect(hits([src, ctl("Src.GetCmd()")], "command-injection")).toEqual(["Ctl.cs:4"]);
  });
  it("a method that returns its argument carries the argument's taint", () => {
    expect(hits([src, ctl("Src.Clean(c)")], "command-injection")).toEqual(["Ctl.cs:4"]);
  });
  it("...and a constant passed through it stays safe", () => {
    expect(hits([src, ctl('Src.Clean("ls")')], "command-injection")).toEqual([]);
  });
  it("a class of another name is not confused with it", () => {
    expect(hits([src, ctl("Other.GetCmd()")], "command-injection")).toEqual([]);
  });
});

describe("Rust: pub functions of another module", () => {
  const main = (call: string): F => ["src/main.rs", `mod src;\nuse actix_web::{get, web, HttpResponse};\nuse std::collections::HashMap;\n\n#[get("/x")]\nasync fn x(q: web::Query<HashMap<String, String>>) -> HttpResponse {\n    std::process::Command::new("sh").arg("-c").arg(${call}).status().unwrap();\n    HttpResponse::Ok().finish()\n}\n`];
  const src: F = ["src/src.rs", `use std::collections::HashMap;\npub fn cmd(q: &HashMap<String, String>) -> String {\n    q["c"].clone()\n}\npub fn clean(v: &str) -> String {\n    v.trim().to_string()\n}\nfn hidden(q: &HashMap<String, String>) -> String {\n    q["c"].clone()\n}\n`];
  it("a function that reads the request it is handed is a source at the caller", () => {
    expect(hits([src, main("src::cmd(&q)")], "command-injection")).toEqual(["src/main.rs:7"]);
  });
  it("a function that returns its argument carries the argument's taint", () => {
    expect(hits([src, main('src::clean(&q["c"])')], "command-injection")).toEqual(["src/main.rs:7"]);
  });
  it("...and a constant passed through it stays safe", () => {
    expect(hits([src, main('src::clean("ls")')], "command-injection")).toEqual([]);
  });
  it("a function that is not pub is not published to other modules", () => {
    expect(hits([src, main("src::hidden(&q)")], "command-injection")).toEqual([]);
  });
});
