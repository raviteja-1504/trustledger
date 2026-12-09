import { buildFixSuggestions, mechanicalFix, postedMarkers, suggestionMarker, MAX_SUGGESTIONS_PER_PUSH } from "@/lib/prFixSuggestions";

describe("mechanicalFix", () => {
  it.each([
    ["tls-verification-disabled", "    r = requests.get(url, verify=False)", "    r = requests.get(url, verify=True)"],
    ["tls-verification-disabled", "const agent = new https.Agent({ rejectUnauthorized: false });", "const agent = new https.Agent({ rejectUnauthorized: true });"],
    ["tls-verification-disabled", "\tTLSClientConfig: &tls.Config{InsecureSkipVerify: true},", "\tTLSClientConfig: &tls.Config{InsecureSkipVerify: false},"],
    ["weak-crypto", "const h = crypto.createHash('md5').update(x).digest('hex');", "const h = crypto.createHash('sha256').update(x).digest('hex');"],
    ["weak-crypto", "const h = createHash(\"SHA1\")", "const h = createHash(\"sha256\")"],
    ["weak-crypto", "digest = hashlib.md5(data).hexdigest()", "digest = hashlib.sha256(data).hexdigest()"],
    ["weak-crypto", "MessageDigest md = MessageDigest.getInstance(\"SHA-1\");", "MessageDigest md = MessageDigest.getInstance(\"SHA-256\");"],
  ])("%s: %s", (rule, line, fixed) => {
    expect(mechanicalFix(rule, line)?.fixed).toBe(fixed);
  });

  it("no fix for another rule, an unrelated line, or a pattern that appears twice", () => {
    expect(mechanicalFix("sql-injection", "requests.get(url, verify=False)")).toBeNull();
    expect(mechanicalFix("weak-crypto", "const c = crypto.createCipher('des', k)")).toBeNull();
    expect(mechanicalFix("weak-crypto", "a = hashlib.md5(x); b = hashlib.sha1(y)")).toBeNull();
  });
});

describe("buildFixSuggestions", () => {
  const content = [
    "import requests",
    "r = requests.get(u, verify=False)",
    "old = requests.get(v, verify=False)",
    "h = hashlib.md5(d)",
  ].join("\n");
  const findings = [
    { id: "tls-verification-disabled", line: 2 },
    { id: "tls-verification-disabled", line: 3 },
    { id: "weak-crypto", line: 4 },
    { id: "sql-injection", line: 1 },
  ];

  it("only lines this PR added, as GitHub suggestion blocks with a marker", () => {
    const out = buildFixSuggestions({ files: [{ path: "app.py", content, findings }], added: new Map([["app.py", new Set([2, 4])]]), posted: new Set() });
    expect(out.map(s => s.line)).toEqual([2, 4]);
    expect(out[0].body).toContain("```suggestion\nr = requests.get(u, verify=True)\n```");
    expect(out[0].body).toContain(out[0].marker);
    expect(out[0].marker).toBe(suggestionMarker("app.py", "tls-verification-disabled", "r = requests.get(u, verify=False)"));
  });

  it("a new file: every line is eligible; a file not in the diff: none", () => {
    expect(buildFixSuggestions({ files: [{ path: "app.py", content, findings }], added: new Map([["app.py", "all"]]), posted: new Set() })).toHaveLength(3);
    expect(buildFixSuggestions({ files: [{ path: "app.py", content, findings }], added: new Map(), posted: new Set() })).toHaveLength(0);
  });

  it("never reposts a suggestion already on the PR", () => {
    const first = buildFixSuggestions({ files: [{ path: "app.py", content, findings }], added: new Map([["app.py", "all"]]), posted: new Set() });
    const posted = postedMarkers(first.slice(0, 2).map(s => s.body));
    const again = buildFixSuggestions({ files: [{ path: "app.py", content, findings }], added: new Map([["app.py", "all"]]), posted });
    expect(again.map(s => s.line)).toEqual([4]);
  });

  it("caps the number per push", () => {
    const many = Array.from({ length: 30 }, (_, i) => `x${i} = hashlib.md5(d${i})`).join("\n");
    const out = buildFixSuggestions({
      files: [{ path: "m.py", content: many, findings: Array.from({ length: 30 }, (_, i) => ({ id: "weak-crypto", line: i + 1 })) }],
      added: new Map([["m.py", "all"]]), posted: new Set(),
    });
    expect(out).toHaveLength(MAX_SUGGESTIONS_PER_PUSH);
  });

  it("skips a line that would break the suggestion fence, and CRLF lines keep no \\r", () => {
    const crlf = "r = requests.get(u, verify=False)\r\nx = '```' ; requests.get(u, verify=False)\r\n";
    const out = buildFixSuggestions({
      files: [{ path: "a.py", content: crlf, findings: [{ id: "tls-verification-disabled", line: 1 }, { id: "tls-verification-disabled", line: 2 }] }],
      added: new Map([["a.py", "all"]]), posted: new Set(),
    });
    expect(out.map(s => s.line)).toEqual([1]);
    expect(out[0].body).not.toContain("\r");
  });
});
