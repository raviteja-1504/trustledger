import fs from "fs";
import { runScan } from "@/lib/scanner";
import { ensureTaintEngines } from "@/lib/engineWarmup";

// False-positive classes found by scanning 38 well-maintained libraries (gin, echo, requests, fastapi, starlette,
// guzzle, javalin, hono ...). Each case must stay quiet; the "still reported" case proves the guard is narrow.

beforeAll(async () => { await ensureTaintEngines(120000); }, 150000);

const scan = (path: string, content: string) => runScan({ repo: "a/b", pr_number: 1, commit_sha: "x", files: [{ path, content }] }).files[0] as any;
const ids = (f: any) => (f.indicators as any[]).map(i => i.id);

describe("library false positives", () => {
  it("gin/echo c.Set(key, value) stores a context value, it does not write a header", () => {
    const f = scan("ctx/ctx.go", `package ctx

import "github.com/gin-gonic/gin"

func Store(c *gin.Context) {
\tname := c.Query("name")
\tc.Set("user", name)
}
`);
    expect(ids(f)).not.toContain("header-injection");
  });
  it("gin c.Header(key, value) with request input is still header injection", () => {
    const f = scan("ctx/hdr.go", `package ctx

import "github.com/gin-gonic/gin"

func Echo(c *gin.Context) {
\tname := c.Query("name")
\tc.Header("X-Name", name)
}
`);
    expect(ids(f)).toContain("header-injection");
  });
  it("fiber c.Set(key, value) is a header setter and is still reported", () => {
    const f = scan("ctx/fiber.go", `package ctx

import "github.com/gofiber/fiber/v2"

func Echo(c *fiber.Ctx) error {
\tname := c.Query("name")
\tc.Set("X-Name", name)
\treturn nil
}
`);
    expect(ids(f)).toContain("header-injection");
  });
  it("a library helper with a parameter named request is not an HTML response handler", () => {
    const f = scan("lib/e.py", fs.readFileSync("src/__tests__/fixtures/libraryPyHelper.txt", "utf8"));
    expect((f.indicators as any[]).some(i => i.id === "xss" && /handler return/.test(i.detail))).toBe(false);
  });
  it("a Flask view that returns request input is still reflected XSS", () => {
    const f = scan("app/views.py", `from flask import request

def hello(request):
    name = request.args.get("name")
    return "<h1>Hello " + name + "</h1>"
`);
    expect(ids(f)).toContain("xss");
  });
  it("a Kotlin Regex-taking matches() call is not a ReDoS sink", () => {
    const f = scan("src/Router.kt", `class Router {
    fun find(path: String): Boolean {
        return entries.any { it.matches(path) }
    }
}
`);
    expect(ids(f)).not.toContain("redos");
  });
  it("a typeof check against a type name is not a hardcoded credential comparison", () => {
    const f = scan("src/auth.ts", `export function check(user: any) {
  if (typeof user.password !== 'string') return false
  return true
}
`);
    expect(ids(f)).not.toContain("hardcoded-credential-check");
  });
  it("a password compared with a real literal is still reported", () => {
    const f = scan("src/login.ts", `export function check(password: string) {
  return password === 'hunter2hunter2'
}
`);
    expect(ids(f).some(i => i === "hardcoded-credential-check" || i === "hardcoded-secret")).toBe(true);
  });
  it("innerHTML set to a constant '+' is not XSS", () => {
    const f = scan("src/page.js", `const element = document.getElementById("x");
element.innerHTML = "+";
`);
    expect(ids(f)).not.toContain("xss");
  });
  it("innerHTML set from a variable is still XSS", () => {
    const f = scan("src/page2.js", `const q = new URLSearchParams(location.search).get("q");
document.getElementById("x").innerHTML = q;
`);
    expect(ids(f)).toContain("xss");
  });
  it("a PHP cache->find() in a file with no MongoDB is not NoSQL injection", () => {
    const f = scan("src/b.php", fs.readFileSync("src/__tests__/fixtures/libraryPhpCache.txt", "utf8"));
    expect(ids(f)).not.toContain("nosql-injection");
  });
});
