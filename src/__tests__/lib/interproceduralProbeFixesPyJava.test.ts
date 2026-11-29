import { runScan } from "@/lib/scanner";
import { warmPythonTaintEngine } from "@/lib/astTaintPython";

/**
 * Interprocedural gaps found by probing the Python and Java engines. Each fix has a safe twin that must stay quiet.
 * (The JS/TS counterparts are in interproceduralProbeFixes.test.ts.)
 */
beforeAll(async () => { await warmPythonTaintEngine(); }, 180000);

type F = { path: string; content: string };
const found = (files: F[], id = "command-injection", minConf = 70) =>
  runScan({ repo: "t", pr_number: 1, commit_sha: "a", branch: "main", files }).files.flatMap(f => f.indicators)
    .filter(i => i.id === id && i.sourceExpr !== undefined && (i.confidence ?? 0) >= minConf);

const PY = (body: string, pre = "") => `import os\nfrom flask import Flask, request\napp = Flask(__name__)\n${pre}\n@app.route("/x")\ndef x():\n${body}\n    return "ok"\n`;
const JV = (body: string, members = "") => `import javax.servlet.http.*;\npublic class A extends HttpServlet {\n${members}\n  protected void doGet(HttpServletRequest request, HttpServletResponse response) throws Exception {\n${body}\n  }\n}\n`;

describe("Python: the request passed whole to a helper", () => {
  it("in the same file, the parameter has any name", () => {
    expect(found([{ path: "app.py", content: PY("    os.system(pick(request))", "def pick(r):\n    return r.args.get('cmd')") }]).length).toBeGreaterThan(0);
  });
  it("from another file", () => {
    expect(found([
      { path: "lib.py", content: "def pick(r):\n    return r.args.get('cmd')\n" },
      { path: "app.py", content: PY("    os.system(pick(request))", "from lib import pick") }]).length).toBeGreaterThan(0);
  });
  it("a helper that reads something that is not request input stays quiet", () => {
    expect(found([
      { path: "lib.py", content: "def pick(r):\n    return r.method\n" },
      { path: "app.py", content: PY("    os.system(pick(request))", "from lib import pick") }])).toHaveLength(0);
  });
  it("a helper that makes the value numeric stays quiet", () => {
    expect(found([{ path: "app.py", content: PY("    os.system(str(pick(request)))", "def pick(r):\n    return int(r.args.get('n'))") }])).toHaveLength(0);
  });
  it("passing something other than the request does not trigger it", () => {
    expect(found([{ path: "app.py", content: PY("    cfg = {'args': {}}\n    os.system(pick(cfg))", "def pick(r):\n    return r.args.get('cmd')") }])).toHaveLength(0);
  });
});

describe("Python: unpacking an unparenthesised tuple", () => {
  it("a, b = request value, other", () => {
    expect(found([{ path: "app.py", content: PY("    a, b = request.args.get('cmd'), request.args.get('o')\n    os.system(a)") }]).length).toBeGreaterThan(0);
  });
  it("constants on the right stay quiet", () => {
    expect(found([{ path: "app.py", content: PY("    a, b = 'ls', 'pwd'\n    os.system(a)") }])).toHaveLength(0);
  });
});

describe("Python: a container filled in by a callee", () => {
  it("a dict written by the callee", () => {
    expect(found([{ path: "app.py", content: PY("    d = {}\n    fill(d, request.args.get('cmd'))\n    os.system(d['cmd'])", "def fill(d, v):\n    d['cmd'] = v") }]).length).toBeGreaterThan(0);
  });
  it("a list appended to by the callee", () => {
    expect(found([{ path: "app.py", content: PY("    a = []\n    add(a, request.args.get('cmd'))\n    os.system(a[0])", "def add(a, v):\n    a.append(v)") }]).length).toBeGreaterThan(0);
  });
  it("the same call with a constant stays quiet", () => {
    expect(found([{ path: "app.py", content: PY("    d = {}\n    fill(d, 'ls')\n    os.system(d['cmd'])", "def fill(d, v):\n    d['cmd'] = v") }])).toHaveLength(0);
  });
  it("a callee that writes a constant, whatever it is given, stays quiet", () => {
    expect(found([{ path: "app.py", content: PY("    d = {}\n    fill(d, request.args.get('cmd'))\n    os.system(d['cmd'])", "def fill(d, v):\n    d['cmd'] = 'ls'") }])).toHaveLength(0);
  });
});

describe("Java: a field written through this", () => {
  it("this.cmd = input; exec(this.cmd) in one method", () => {
    expect(found([{ path: "A.java", content: JV("    this.cmd = request.getParameter(\"cmd\");\n    Runtime.getRuntime().exec(this.cmd);", "  private String cmd;") }]).length).toBeGreaterThan(0);
  });
  it("stored by one handler, read by another", () => {
    const code = "import javax.servlet.http.*;\npublic class A extends HttpServlet {\n  private String cmd;\n  protected void doPost(HttpServletRequest request, HttpServletResponse response) throws Exception {\n    this.cmd = request.getParameter(\"cmd\");\n  }\n  protected void doGet(HttpServletRequest request, HttpServletResponse response) throws Exception {\n    Runtime.getRuntime().exec(this.cmd);\n  }\n}\n";
    expect(found([{ path: "A.java", content: code }]).length).toBeGreaterThan(0);
  });
  it("a field assigned a constant stays quiet", () => {
    expect(found([{ path: "A.java", content: JV("    this.cmd = \"ls\";\n    Runtime.getRuntime().exec(this.cmd);", "  private String cmd;") }])).toHaveLength(0);
  });
  it("a local variable named like the field is not the field", () => {
    expect(found([{ path: "A.java", content: JV("    String cmd = \"ls\";\n    Runtime.getRuntime().exec(cmd);", "  private String cmd;") }])).toHaveLength(0);
  });
});

describe("Java: state carried by a setter and read by a getter", () => {
  const GS = "  private String cmd; void setCmd(String c) { this.cmd = c; } String getCmd() { return cmd; }";
  it("a setter stores input, a getter in the same class returns it", () => {
    expect(found([{ path: "A.java", content: JV("    setCmd(request.getParameter(\"cmd\"));\n    Runtime.getRuntime().exec(getCmd());", GS) }]).length).toBeGreaterThan(0);
  });
  it("on a bean held in a variable", () => {
    expect(found([{ path: "A.java", content: JV("    Holder h = new Holder();\n    h.setCmd(request.getParameter(\"cmd\"));\n    Runtime.getRuntime().exec(h.getCmd());", "  static class Holder { private String cmd; void setCmd(String c) { this.cmd = c; } String getCmd() { return cmd; } }") }]).length).toBeGreaterThan(0);
  });
  it("a getter that returns this.field", () => {
    expect(found([{ path: "A.java", content: JV("    this.cmd = request.getParameter(\"cmd\");\n    Runtime.getRuntime().exec(getCmd());", "  private String cmd; String getCmd() { return this.cmd; }") }]).length).toBeGreaterThan(0);
  });
  it("a getter that returns a constant stays quiet", () => {
    expect(found([{ path: "A.java", content: JV("    this.cmd = request.getParameter(\"cmd\");\n    Runtime.getRuntime().exec(other());", "  private String cmd; String other() { return \"ls\"; }") }])).toHaveLength(0);
  });
  it("a local variable that hides the field stays quiet", () => {
    expect(found([{ path: "A.java", content: JV("    this.cmd = request.getParameter(\"cmd\");\n    Runtime.getRuntime().exec(local());", "  private String cmd; String local() { String cmd = \"ls\"; return cmd; }") }])).toHaveLength(0);
  });
  it("a parameter that hides the field stays quiet", () => {
    expect(found([{ path: "A.java", content: JV("    this.cmd = request.getParameter(\"cmd\");\n    Runtime.getRuntime().exec(echo(\"ls\"));", "  private String cmd; String echo(String cmd) { return cmd; }") }])).toHaveLength(0);
  });
  it("a setter given a constant stays quiet", () => {
    expect(found([{ path: "A.java", content: JV("    setCmd(\"ls\");\n    Runtime.getRuntime().exec(getCmd());", GS) }])).toHaveLength(0);
  });
});

describe("Java: a collection filled in by a callee, and a lambda handed to a callee", () => {
  it("a list the callee adds to", () => {
    expect(found([{ path: "A.java", content: JV("    java.util.List<String> l = new java.util.ArrayList<>();\n    fill(l, request.getParameter(\"cmd\"));\n    Runtime.getRuntime().exec(l.get(0));", "  static void fill(java.util.List<String> l, String v) { l.add(v); }") }]).length).toBeGreaterThan(0);
  });
  it("a map and a StringBuilder", () => {
    expect(found([{ path: "A.java", content: JV("    java.util.Map<String,String> m = new java.util.HashMap<>();\n    fill(m, request.getParameter(\"cmd\"));\n    Runtime.getRuntime().exec(m.get(\"k\"));", "  static void fill(java.util.Map<String,String> m, String v) { m.put(\"k\", v); }") }]).length).toBeGreaterThan(0);
    expect(found([{ path: "A.java", content: JV("    StringBuilder sb = new StringBuilder(\"ls \");\n    fill(sb, request.getParameter(\"cmd\"));\n    Runtime.getRuntime().exec(sb.toString());", "  static void fill(StringBuilder sb, String v) { sb.append(v); }") }]).length).toBeGreaterThan(0);
  });
  it("a callee that adds a constant, or is given one, stays quiet", () => {
    expect(found([{ path: "A.java", content: JV("    java.util.List<String> l = new java.util.ArrayList<>();\n    fill(l, request.getParameter(\"cmd\"));\n    Runtime.getRuntime().exec(l.get(0));", "  static void fill(java.util.List<String> l, String v) { l.add(\"ls\"); }") }])).toHaveLength(0);
    expect(found([{ path: "A.java", content: JV("    java.util.List<String> l = new java.util.ArrayList<>();\n    fill(l, \"ls\");\n    Runtime.getRuntime().exec(l.get(0));", "  static void fill(java.util.List<String> l, String v) { l.add(v); }") }])).toHaveLength(0);
  });
  const WV = "  static void withValue(String v, java.util.function.Consumer<String> cb) { cb.accept(v); }";
  const run = "{ try { Runtime.getRuntime().exec(v); } catch (Exception e) {} }";
  it("a lambda the callee calls with the input", () => {
    expect(found([{ path: "A.java", content: JV(`    withValue(request.getParameter("cmd"), v -> ${run});`, WV) }]).length).toBeGreaterThan(0);
  });
  it("a lambda given a constant, a callee that passes a constant, or a lambda that ignores its argument stays quiet", () => {
    expect(found([{ path: "A.java", content: JV(`    withValue("ls", v -> ${run});`, WV) }])).toHaveLength(0);
    expect(found([{ path: "A.java", content: JV(`    withValue(request.getParameter("cmd"), v -> ${run});`, "  static void withValue(String v, java.util.function.Consumer<String> cb) { cb.accept(\"ls\"); }") }])).toHaveLength(0);
    expect(found([{ path: "A.java", content: JV("    withValue(request.getParameter(\"cmd\"), v -> { try { Runtime.getRuntime().exec(\"ls\"); } catch (Exception e) {} });", WV) }])).toHaveLength(0);
  });
});

describe("Python: lambdas", () => {
  it("a lambda held in a variable and called with input", () => {
    expect(found([{ path: "app.py", content: PY("    f = lambda v: os.system(v)\n    f(request.args.get('cmd'))") }]).length).toBeGreaterThan(0);
  });
  it("called with a constant stays quiet", () => {
    expect(found([{ path: "app.py", content: PY("    f = lambda v: os.system(v)\n    f('ls')") }])).toHaveLength(0);
  });
  it("a lambda handed to a function that calls it with the input", () => {
    expect(found([{ path: "app.py", content: PY("    with_value(request.args.get('cmd'), lambda v: os.system(v))", "def with_value(v, cb):\n    cb(v)") }]).length).toBeGreaterThan(0);
  });
  it("a constant argument, a callee that passes a constant, or a lambda that ignores its argument stays quiet", () => {
    expect(found([{ path: "app.py", content: PY("    with_value('ls', lambda v: os.system(v))", "def with_value(v, cb):\n    cb(v)") }])).toHaveLength(0);
    expect(found([{ path: "app.py", content: PY("    with_value(request.args.get('cmd'), lambda v: os.system(v))", "def with_value(v, cb):\n    cb('ls')") }])).toHaveLength(0);
    expect(found([{ path: "app.py", content: PY("    with_value(request.args.get('cmd'), lambda v: os.system('ls'))", "def with_value(v, cb):\n    cb(v)") }])).toHaveLength(0);
  });
});

describe("Python: Flask g across handlers", () => {
  const head = "import os\nfrom flask import Flask, request, g\napp = Flask(__name__)\n";
  it("a before_request hook stores input on g, a view reads it", () => {
    expect(found([{ path: "app.py", content: head + "@app.before_request\ndef cap():\n    g.cmd = request.args.get('cmd')\n@app.route('/x')\ndef x():\n    os.system(g.cmd)\n    return 'ok'\n" }]).length).toBeGreaterThan(0);
  });
  it("a constant on g stays quiet", () => {
    expect(found([{ path: "app.py", content: head + "@app.before_request\ndef cap():\n    g.cmd = 'ls'\n@app.route('/x')\ndef x():\n    os.system(g.cmd)\n    return 'ok'\n" }])).toHaveLength(0);
  });
  it("a variable named g that is not Flask's stays quiet", () => {
    expect(found([{ path: "app.py", content: "import os\nfrom flask import Flask, request\napp = Flask(__name__)\ng = type('G', (), {})()\n@app.before_request\ndef cap():\n    g.cmd = request.args.get('cmd')\n@app.route('/x')\ndef x():\n    os.system('ls')\n    return 'ok'\n" }])).toHaveLength(0);
  });
});

describe("Python: a class imported from another file", () => {
  const LIB = "class R:\n    def read(self, v):\n        return v\n    def other(self, v):\n        return 'ls'\n";
  const lib = { path: "lib.py", content: LIB };
  it("R().read(input)", () => {
    expect(found([lib, { path: "app.py", content: PY("    os.system(R().read(request.args.get('cmd')))", "from lib import R") }]).length).toBeGreaterThan(0);
  });
  it("an instance held in a variable", () => {
    expect(found([lib, { path: "app.py", content: PY("    r = R()\n    os.system(r.read(request.args.get('cmd')))", "from lib import R") }]).length).toBeGreaterThan(0);
  });
  it("a method that returns a constant, a constant argument, and constructing the class stay quiet", () => {
    expect(found([lib, { path: "app.py", content: PY("    os.system(R().other(request.args.get('cmd')))", "from lib import R") }])).toHaveLength(0);
    expect(found([lib, { path: "app.py", content: PY("    os.system(R().read('ls'))", "from lib import R") }])).toHaveLength(0);
    expect(found([lib, { path: "app.py", content: PY("    os.system(str(R()))", "from lib import R") }])).toHaveLength(0);
  });
  it("a different class with the same method name stays quiet", () => {
    expect(found([lib, { path: "app.py", content: PY("    os.system(Q().read(request.args.get('cmd')))", "class Q:\n    def read(self, v):\n        return 'ls'") }])).toHaveLength(0);
  });
});
