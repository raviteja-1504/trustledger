import { runScan } from "@/lib/scanner";
import { ensureTaintEngines } from "@/lib/engineWarmup";

// Checks found missing by comparing against Semgrep on the deliberately vulnerable apps.

beforeAll(async () => { await ensureTaintEngines(120000); }, 150000);

const ids = (path: string, content: string) =>
  ((runScan({ repo: "a/b", pr_number: 1, commit_sha: "x", files: [{ path, content }] }).files[0] as any).indicators as Array<{ id: string; line?: number }>)
    .filter(i => i.line != null).map(i => i.id);

describe("Jinja / Django / Twig |safe on a variable", () => {
  it("is reported", () => {
    expect(ids("templates/lab.html", `<div class="alert">{{ username|safe }}</div>\n`)).toContain("xss");
    expect(ids("templates/lab.html", `<p>{{ form.username | safe }}</p>\n`)).toContain("xss");
    expect(ids("templates/lab.twig", `<p>{{ comment|raw }}</p>\n`)).toContain("xss");
  });
  it("is not reported for literals, the csrf token, JSON blobs or escaped values", () => {
    expect(ids("t.html", `{{ "<b>bold</b>"|safe }}\n`)).not.toContain("xss");
    expect(ids("t.html", `<script>var t = "{{ csrf_token|safe }}";</script>\n`)).not.toContain("xss");
    expect(ids("t.html", `<script>var d = {{ data|tojson|safe }};</script>\n`)).not.toContain("xss");
    expect(ids("t.html", `<p>{{ name }}</p>\n`)).not.toContain("xss");
  });
  it("is only read in template files", () => {
    expect(ids("notes/readme.txt", `{{ username|safe }}\n`)).not.toContain("xss");
  });
});

describe("express-session with a literal secret", () => {
  const code = (secret: string) => `var session = require('express-session');\napp.use(session({\n  secret: ${secret},\n  resave: true,\n  saveUninitialized: true\n}))\n`;
  it("is reported", () => {
    expect(ids("server.js", code("'keyboard cat'"))).toContain("hardcoded-secret");
  });
  it("is not reported when the secret comes from the environment", () => {
    expect(ids("server.js", code("process.env.SESSION_SECRET"))).not.toContain("hardcoded-secret");
  });
});

describe("Flask set_cookie on an auth cookie", () => {
  const code = (call: string) => `from flask import make_response\ndef f(token):\n    response = make_response('ok')\n    ${call}\n    return response\n`;
  it("without httponly is reported", () => {
    expect(ids("app.py", code(`response.set_cookie("token", token)`))).toContain("cookie-no-httponly");
  });
  it("with the key= form and a decoded value is reported", () => {
    expect(ids("app.py", code(`response.set_cookie(key="token", value=token.decode("utf-8"))`))).toContain("cookie-no-httponly");
  });
  it("with httponly, or on a preference cookie, is not", () => {
    expect(ids("app.py", code(`response.set_cookie("token", token, httponly=True)`))).not.toContain("cookie-no-httponly");
    expect(ids("app.py", code(`response.set_cookie("theme", "dark")`))).not.toContain("cookie-no-httponly");
  });
});

describe("java.util.Random for a PIN or one-time code", () => {
  it("is reported", () => {
    expect(ids("B.java", `class B {\n  public static final int PINCODE = new java.util.Random().nextInt(10000);\n}\n`)).toContain("insecure-randomness");
    expect(ids("B.java", `class B {\n  String pick() { return SECRETS[new Random().nextInt(SECRETS.length)]; }\n}\n`)).toContain("insecure-randomness");
  });
  it("is not reported for an unrelated value", () => {
    expect(ids("B.java", `class B {\n  int shuffleSeed = new java.util.Random().nextInt(10);\n}\n`)).not.toContain("insecure-randomness");
  });
});
