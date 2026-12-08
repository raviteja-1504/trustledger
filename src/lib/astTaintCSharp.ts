/**
 * Real AST-based taint engine for C# — parity phase, closing the last gap
 * among this codebase's 5 scanned OOP/scripting languages (see astTaint.ts
 * for JS/TS, astTaintPython.ts for Python, astTaintJava.ts for Java,
 * astTaintGo.ts for Go, whose five-stage architecture -- sources, sinks,
 * propagation, interprocedural, findings -- this file mirrors).
 *
 * Two templates, deliberately split, confirmed by direct empirical probing
 * of tree-sitter-c-sharp's real grammar (not assumed):
 *  - PARSING MECHANICS follow astTaintGo.ts: web-tree-sitter +
 *    tree-sitter-wasms' prebuilt tree-sitter-c_sharp.wasm grammar (already
 *    bundled in this repo's existing tree-sitter-wasms dependency -- no new
 *    package needed), the same async warm-cache contract.
 *  - The TAINT-WALKER SHAPE also follows Go's/Python's recursive-descent
 *    design, NOT Java's flat primarySuffix fold -- confirmed directly: a
 *    C# fluent chain like `db.Query(sql).Execute()` nests RECURSIVELY
 *    (`invocation_expression -> function: member_access_expression ->
 *    expression: invocation_expression -> ...`), the same shape
 *    astTaintGo.ts's calleeTextGo/isTainted already recurse through, unlike
 *    Chevrotain's flat primarySuffix array Java's walkPrimaryChain exists
 *    specifically to fold over.
 *  - SOURCE/SINK/AUTHORIZATION VOCABULARY follows astTaintJava.ts: C# is an
 *    attribute-driven ASP.NET Core OOP language, the closest match to
 *    Java's annotation-driven Spring vocabulary ([FromRoute]/[FromQuery]/
 *    [FromBody]/[FromHeader] mirror @PathVariable/@RequestParam/
 *    @RequestBody/@RequestHeader; [HttpGet]/[HttpPost]/etc mirror
 *    @GetMapping/@PostMapping/etc; [Authorize]/[AllowAnonymous] mirror
 *    @PreAuthorize/@Secured/@RolesAllowed).
 *
 * Built directly to this session's CURRENT target state (not the earlier,
 * less-capable shape the first four engines originally shipped with, later
 * upgraded) -- field-sensitive taint, sanitizer/de-taint recognition,
 * bounded (MAX_PROPAGATION_ROUNDS = 3) same-file interprocedural
 * propagation, and a structural BOLA/authorization detector are all here
 * from the start.
 *
 * Runs ADDITIVELY alongside every existing C# regex/named-taint detector in
 * scanner.ts (findInsecureDeserializationCSharp(JsonNet),
 * findNamedTaintPathTraversalCSharp, findNamedTaintSSRFCSharp/
 * findSSRFCSharpNewRequest, findNamedTaintXSSCSharp, findNamedTaintIDORCSharp,
 * findXXECSharp, findInsecureFileUploadCSharp, findSQLInjectionCSharpTainted,
 * etc.) -- none of those are touched, removed, or replaced. Reuses existing
 * finding ids (sql-injection, command-injection, xss, ssrf, path-traversal,
 * open-redirect, insecure-deserialization, ldap-injection, xpath-injection,
 * bola-missing-ownership-check), all already wired through cweMap.ts/
 * sarif.ts/githubComment.ts (confirmed zero csharp-specific logic needed in
 * any of the three -- all purely id-keyed), so no new UI wiring is needed.
 *
 * Deliberately excludes, matching every prior engine's own precedent of
 * leaving "hardening-absence" checks to the regex layer: weak-crypto,
 * insecure-randomness, cookie security, verbose errors. Also out of scope
 * this phase: Razor (.cshtml) template-syntax parsing (tree-sitter-c_sharp
 * parses C#, not Razor's mixed HTML/C# syntax -- .cshtml stays on its
 * existing regex coverage), branch/CFG-aware authorization analysis (the
 * same accepted gap astTaintJava.ts's own BOLA detector documents), and
 * cross-file propagation (same-file only, matching every other engine here).
 */

// eslint-disable-next-line @typescript-eslint/no-var-requires
const { Parser, Language } = require("web-tree-sitter") as typeof import("web-tree-sitter");
import { recordEngineFailure } from "./taint/engineFailures";
import type { Node as SyntaxNode, Language as LanguageT, Parser as ParserT } from "web-tree-sitter";
import { ensureTreeSitterInit, rootIfShallowEnough } from "./treeSitterRuntime";
import {
  ALL, FIXED_POINT_CAP, INJECTION, SHADOW, SinkClass, applyClears, applyGuards, buildBackwardTraceGeneric, classOf, cloneEnv, walkIfChain, walkLoop, walkSwitch, walkTry, wasCleared,
  mergeSinkFacts, crossFileTrace, displayFnName, factStepsFromTrace, dropOnPathDuplicates,
  type Branch, type Guard, type ParamSinkFact, type SuppressedSink, type TaintEnv, type TraceResolver, type TraceStep,
} from "./taint/taintCore";
import { NodeCache } from "./taint/nodeCache";
import { anchoredPatternClears } from "./taint/charClass";
import { constLocalsFromText, evalConstExpr, recordPrunedArm, type ConstVal } from "./taint/constEval";
import { sanitizerClears, NUMERIC_CLEARS } from "./taint/sanitizers";
import { propagatorNames } from "./taint/models/propagators";
import { sinkModelFor } from "./taint/models/sinks";
import { authzVerdict, classifyGuardName, type AuthzKind } from "./taint/principal";

// See astTaintPython.ts's/astTaintGo.ts's identical helper for why:
// require.resolve(...) from inside webpack-bundled code doesn't do real
// filesystem resolution, even for an externalized package -- it returns
// webpack's internal numeric module id instead of a path.
// __non_webpack_require__ escapes that, giving a real on-disk path to read
// raw .wasm bytes from.
declare const __non_webpack_require__: NodeJS.Require | undefined;
function nodeRequire(): NodeJS.Require {
  // eslint-disable-next-line no-undef
  return typeof __non_webpack_require__ !== "undefined" ? __non_webpack_require__ : require;
}

export type AstTaintCSharpId =
  | "sql-injection" | "command-injection" | "xss" | "ssrf" | "path-traversal"
  | "open-redirect" | "insecure-deserialization" | "ldap-injection" | "xpath-injection"
  | "header-injection" | "nosql-injection" | "mass-assignment" | "redos" | "timing-attack" | "jwt-none-alg"
  | "eval-exec" | "ssti" | "argument-injection"
  | "bola-missing-ownership-check" | "log-injection" | "integer-overflow";

export interface AstTaintCSharpFinding {
  id:         AstTaintCSharpId;
  line:       number;
  detail:     string;
  sourceExpr: string;
  sinkExpr:   string;
  // Only set for bola-missing-ownership-check (read vs write endpoint
  // severity) -- every other id keeps using the constant SEVERITY table.
  severityOverride?: "critical" | "high" | "medium";
  // Source -> sink trace (best-effort, see taintCore.ts's TraceStep/buildBackwardTraceGeneric docblocks).
  trace?: TraceStep[];
  // Set when the sink is inside another class's method (a cross-file call): where that sink really is.
  calleeSink?: { file: string; line: number; sinkExpr: string; via: string[] };
}

// ── Parser lifecycle (warm-cache pattern -- see astTaintGo.ts's identical docblock) ──

let langPromise: Promise<LanguageT> | null = null;
let parserPool: ParserT | null = null;

function initCSharpParser(): Promise<LanguageT> {
  if (!langPromise) {
    langPromise = (async () => {
      // Never call Parser.init() directly here -- see treeSitterRuntime.ts's
      // docblock for the concurrent-init race this sidesteps.
      await ensureTreeSitterInit();
      // eslint-disable-next-line @typescript-eslint/no-var-requires
      const fs = require("fs") as typeof import("fs");
      // eslint-disable-next-line @typescript-eslint/no-var-requires
      const path = require("path") as typeof import("path");
      const webTreeSitterEntry = nodeRequire().resolve("web-tree-sitter");
      const nodeModulesDir = path.dirname(path.dirname(webTreeSitterEntry));
      // Note the underscore, not a hyphen -- confirmed directly against the
      // actual bundled filename in tree-sitter-wasms/out/.
      const wasmPath = path.join(nodeModulesDir, "tree-sitter-wasms", "out", "tree-sitter-c_sharp.wasm");
      const lang = await Language.load(new Uint8Array(fs.readFileSync(wasmPath)));
      const p = new Parser();
      p.setLanguage(lang);
      parserPool = p;
      console.log("[astTaintCSharp] C# AST taint engine ready");
      return lang;
    })().catch(err => {
      console.error("[astTaintCSharp] WASM init failed -- C# AST taint scanning disabled, regex detectors unaffected:", err);
      throw err;
    });
  }
  return langPromise;
}
// Fire at module import time, skipped under Jest for the same reason
// astTaintGo.ts/astTaintPython.ts skip it: dozens of unrelated test files
// transitively import this module via scanner.ts, none of which await this
// promise. astTaintCSharp.test.ts calls warmCSharpTaintEngine() explicitly
// in beforeAll instead.
if (!process.env.JEST_WORKER_ID) {
  void initCSharpParser().catch(() => { /* already logged above */ });
}

export function isCSharpParserReady(): boolean {
  return parserPool !== null;
}

/** Awaits WASM readiness. Call from instrumentation.ts (prod) or a test beforeAll. */
export async function warmCSharpTaintEngine(): Promise<void> {
  await initCSharpParser().catch(() => { /* already logged; callers just proceed regex-only */ });
}

export function parseCSharpSourceSync(content: string, filePath: string): SyntaxNode | null {
  if (!parserPool) return null;
  try {
    return rootIfShallowEnough(parserPool.parse(content)?.rootNode, "astTaintCSharp", filePath);
  } catch (err) {
    console.error(`[astTaintCSharp] parse threw for ${filePath}:`, err);
    recordEngineFailure(filePath, "parse-failed");
    return null;
  }
}

// ── Enclosing-method lookup (shared with reachability.ts's resolver) ────────

/** Deepest tree-sitter node whose source range spans 0-based row `row`. */
export function findNodeAtRowCSharp(root: SyntaxNode, row: number): SyntaxNode {
  let node = root;
  for (;;) {
    const child = node.namedChildren.find(c => c && row >= c.startPosition.row && row <= c.endPosition.row);
    if (!child) return node;
    node = child;
  }
}

export function findEnclosingFunctionNameCSharp(node: SyntaxNode): string {
  let cur: SyntaxNode | null = node;
  while (cur) {
    if (cur.type === "method_declaration") {
      const nameNode = cur.childForFieldName("name");
      if (nameNode) return nameNode.text;
    }
    cur = cur.parent;
  }
  return "unknown";
}

// ── CST helpers ──────────────────────────────────────────────────────────

/** Resolves a member_access_expression/identifier chain to dotted text, e.g.
 * `Request.Query` -> "Request.Query". Recursive, NOT a flat fold -- see this
 * module's own docblock for why C#'s grammar nests this way (confirmed
 * directly), unlike Java's flat primarySuffix array. Mirrors calleeTextGo/
 * calleeText exactly. */
function calleeTextCSharp(node: SyntaxNode): string | null {
  if (node.type === "identifier" || node.type === "predefined_type") return node.text;
  if (node.type === "this_expression" || node.type === "base_expression") return "this";
  if (node.type === "generic_name") return node.namedChildren.find(c => c?.type === "identifier")?.text ?? null;
  if (node.type === "member_access_expression") {
    const expr = node.childForFieldName("expression");
    const name = node.childForFieldName("name");
    if (!expr || !name) return null;
    const base = calleeTextCSharp(expr);
    // `JsonConvert.DeserializeObject<T>` -> `JsonConvert.DeserializeObject`
    return base ? `${base}.${stripGenerics(name.text)}` : null;
  }
  return null;
}

function argListOfCSharp(call: SyntaxNode): SyntaxNode[] {
  const args = call.childForFieldName("arguments");
  if (!args) return [];
  // `argument` nodes wrap the real expression (confirmed: `argument ->
  // identifier`/`string_literal`/etc as a single named child, no field
  // name) -- unwrap one level so callers see the real expression directly,
  // matching every other engine's argListOf* convention. A named argument (`conn: x`) holds its name first and its
  // value last, so the value is the LAST named child.
  return args.namedChildren
    .filter((n): n is SyntaxNode => !!n && n.type === "argument")
    .map(a => a.namedChildren[a.namedChildren.length - 1])
    .filter((n): n is SyntaxNode => !!n);
}

/** Every `modifier` node under `node` (public/private/static/async/etc) --
 * confirmed these are plain positional children, not exposed under any
 * named field, for BOTH class_declaration and method_declaration. */
function modifiersOf(node: SyntaxNode): string[] {
  return node.namedChildren.filter((c): c is SyntaxNode => !!c && c.type === "modifier").map(c => c.text);
}

/** Attribute names from an `attribute_list`-bearing node (method_declaration
 * OR parameter -- confirmed identical shape for both, unlike Java where
 * method vs. parameter modifiers are different CST productions). */
function attributeNamesOf(node: SyntaxNode): string[] {
  const names: string[] = [];
  for (const list of node.namedChildren) {
    if (!list || list.type !== "attribute_list") continue;
    for (const attr of list.namedChildren) {
      if (!attr || attr.type !== "attribute") continue;
      const name = attr.childForFieldName("name");
      if (name) names.push(name.text);
    }
  }
  return names;
}

function findAllNodes(root: SyntaxNode, type: string, acc: SyntaxNode[] = []): SyntaxNode[] {
  if (root.type === type) acc.push(root);
  for (const c of root.namedChildren) if (c) findAllNodes(c, type, acc);
  return acc;
}

function lineOf(node: SyntaxNode): number {
  return node.startPosition.row + 1;
}

// ── C# recall helpers (sources, carriers, string shapes, sinks) ──────────────

/** `JsonConvert.DeserializeObject<Dictionary<string, string>>` -> `JsonConvert.DeserializeObject` */
function stripGenerics(text: string): string {
  let prev = "";
  let cur = text;
  while (cur !== prev) { prev = cur; cur = cur.replace(/<[^<>]*>/g, ""); }
  return cur;
}

// Static/utility calls whose RESULT carries the taint of their arguments (string, path, URL, JSON and
// container plumbing that neither validates nor neutralizes anything). Opaque calls stay untainted.
const CS_PASSTHROUGH = propagatorNames("cs", "call-args");
const CS_ENCODING_RE = /^Encoding\.\w+\.(?:GetString|GetBytes)$|^Convert\.(?:FromBase64String|ToBase64String)$/;
const CS_DECODERS = propagatorNames("cs", "decoder");
// Receiver methods whose result also includes their ARGUMENTS (replacement text, joined items).
const CS_ARG_CARRYING_METHODS = propagatorNames("cs", "method-args");
const CS_MUTATORS = propagatorNames("cs", "mutator");
const CS_BUILTIN_METHOD_NAMES = new Set([
  "Add", "Remove", "Get", "Set", "Append", "Insert", "Contains", "Find", "First", "Select", "Where", "ToString", "Trim", "Split",
  "Replace", "Join", "Format", "Concat", "Equals", "Parse", "Write", "Read", "Close", "Execute", "Invoke", "Run", "Send", "Delete", "Create",
]);
const CS_SECRET_NAME_RE = /^(?:[A-Za-z_]*(?:secret|token|password|passwd|apikey|api_key|hmac|signature)[A-Za-z_0-9]*)$/i;
const CS_SENSITIVE_PROP_RE = /^(?:role|roles|isadmin|is_admin|admin|permissions?|privileges?|scope|scopes|isstaff|issuperuser|groups?)$/i;
const CS_SQL_COMMAND_TYPES = new Set(["SqlCommand", "OleDbCommand", "MySqlCommand", "NpgsqlCommand", "SqliteCommand", "OracleCommand", "SqlDataAdapter", "OdbcCommand"]);
const CS_WEAK_CRYPTO_TYPES = new Set(["MD5CryptoServiceProvider", "SHA1CryptoServiceProvider", "DESCryptoServiceProvider", "RC2CryptoServiceProvider", "TripleDESCryptoServiceProvider", "SHA1Managed", "MD5Cng"]);
const CS_TEMPLATE_ROOT_RE = /(?:Template|Handlebars|Razor|Engine|Liquid|Scriban|Fluid|Mustache)/;
const CS_NOSQL_RECEIVER_RE = /coll|mongo|\bdb\b|users?\b|orders?\b|accounts?\b/i;
const CS_NOSQL_TAILS = new Set(["Find", "FindAsync", "FindOne", "FindOneAsync", "FindSync", "DeleteOne", "DeleteMany", "UpdateOne", "UpdateMany", "ReplaceOne", "Aggregate", "CountDocuments", "FindOneAndUpdate", "FindOneAndDelete"]);
const CS_SQL_START_RE = /^\s*(?:select|insert|update|delete|with|call|exec(?:ute)?|merge|replace)\b/i;
const CS_LDAP_SHAPE_RE = /\(\s*[&|!]?\s*(?:\(\s*)?[\w.-]+\s*(?:=|~=|>=|<=)\s*$/;
const CS_XPATH_SHAPE_RE = /\/\/?[\w*@.:-]+(?:\/[\w*@.:()-]+)*\[[^\]]*=\s*['"]?$/;
const CS_SCRIPT_CONTEXT_RE = /<script\b[^>]*>(?:(?!<\/script>)[\s\S])*$/i;
// See astTaint.ts's identical JS/TS check's own docblock for the full reasoning: HTML-encoding
// doesn't add the quotes an unquoted attribute value needs.
const CS_UNQUOTED_ATTR_CONTEXT_RE = /<[a-zA-Z][-\w]*(?:\s+[-\w]+(?:=(?:"[^"]*"|'[^']*'|[^\s>]*))?)*\s+[-\w]+=\s*$/;

/** A C# string literal's value (regular or verbatim), or null. */
function csStringValue(n: SyntaxNode): string | null {
  if (n.type === "string_literal") return n.text.replace(/^"|"$/g, "");
  if (n.type === "verbatim_string_literal") return n.text.replace(/^@"|"$/g, "");
  if (n.type === "parenthesized_expression" && n.namedChildren[0]) return csStringValue(n.namedChildren[0]);
  return null;
}
/** Flatten a `a + b + c` chain into its operands, or null when it is not a pure `+` chain. */
function csConcatOperands(n: SyntaxNode): SyntaxNode[] | null {
  if (n.type !== "binary_expression" || n.childForFieldName("operator")?.type !== "+") return null;
  const l = n.childForFieldName("left");
  const r = n.childForFieldName("right");
  if (!l || !r) return null;
  const left = l.type === "binary_expression" ? csConcatOperands(l) : [l];
  return left ? [...left, r] : null;
}

/** Field/property names declared in the file (class-level state visible to every method). */
function collectClassFieldNamesCS(root: SyntaxNode): Set<string> {
  const names = new Set<string>();
  for (const decl of [...findAllNodes(root, "field_declaration"), ...findAllNodes(root, "property_declaration")]) {
    if (decl.type === "property_declaration") { const nm = decl.childForFieldName("name"); if (nm) names.add(nm.text); continue; }
    for (const d of findAllNodes(decl, "variable_declarator")) {
      const nm = d.namedChildren.find(c => c?.type === "identifier");
      if (nm) names.add(nm.text);
    }
  }
  return names;
}

const localNamesCacheCS = new NodeCache<Set<string>>();
/** Parameters and locals declared inside a method / lambda / local function (nested functions' own locals excluded). */
function localNamesOfCS(fn: SyntaxNode): Set<string> {
  const cached = localNamesCacheCS.get(fn);
  if (cached) return cached;
  const names = new Set<string>();
  for (const p of paramNamesOfCS(fn)) names.add(p);
  const params = fn.childForFieldName("parameters");
  if (params) for (const p of params.namedChildren) { const nm = p?.childForFieldName("name"); if (nm) names.add(nm.text); }
  const visit = (n: SyntaxNode) => {
    if (n.type === "variable_declarator") { const nm = n.namedChildren.find(c => c?.type === "identifier"); if (nm) names.add(nm.text); }
    else if (n.type === "for_each_statement") { const l = n.childForFieldName("left"); if (l?.type === "identifier") names.add(l.text); }
    else if (n.type === "declaration_expression" || n.type === "declaration_pattern") { const nm = n.childForFieldName("name"); if (nm) names.add(nm.text); }
    else if (n.type === "catch_declaration") { const nm = n.childForFieldName("name"); if (nm) names.add(nm.text); }
    for (const c of n.namedChildren) if (c) visit(c);
  };
  visit(fn);
  localNamesCacheCS.set(fn, names);
  return names;
}
function isLocalNameCS(id: SyntaxNode): boolean {
  for (let cur: SyntaxNode | null = id.parent; cur; cur = cur.parent) {
    if ((cur.type === "method_declaration" || cur.type === "lambda_expression" || cur.type === "local_function_statement" ||
         cur.type === "anonymous_method_expression" || cur.type === "constructor_declaration") && localNamesOfCS(cur).has(id.text)) return true;
  }
  return false;
}
function enclosingMethodCS(n: SyntaxNode): SyntaxNode | null {
  for (let cur: SyntaxNode | null = n.parent; cur; cur = cur.parent) if (cur.type === "method_declaration" || cur.type === "constructor_declaration") return cur;
  return null;
}

// Source -> sink trace resolver (see taintCore.ts's buildBackwardTraceGeneric docblock). No
// cross-file support here (C#'s is explicitly out of scope -- see crossFile.ts's own docblock), so
// the slice always stays inside this one file. FUNCTION_NODES_CS is declared further down this file;
// referenced here only inside function bodies (called after module init), so the forward reference is fine.
function enclosingScopeCS(node: SyntaxNode): SyntaxNode | null {
  for (let cur: SyntaxNode | null = node.parent; cur; cur = cur.parent) {
    if (cur.type === "method_declaration" || cur.type === "constructor_declaration" || FUNCTION_NODES_CS.has(cur.type)) return cur;
  }
  return null;
}
function assignmentsInCS(scope: SyntaxNode): Array<{ name: string; position: number; rhsText: string; line: number }> {
  const out: Array<{ name: string; position: number; rhsText: string; line: number }> = [];
  const visit = (n: SyntaxNode) => {
    if (n !== scope && (n.type === "method_declaration" || n.type === "constructor_declaration" || FUNCTION_NODES_CS.has(n.type))) return;
    if (n.type === "variable_declaration") {
      for (const d of n.namedChildren) {
        if (d?.type !== "variable_declarator") continue;
        const nameTok = d.namedChildren.find(c => c?.type === "identifier");
        const init = d.namedChildren.find(c => c?.type === "equals_value_clause")?.namedChildren[0];
        if (nameTok && init) out.push({ name: nameTok.text, position: n.startIndex, rhsText: init.text, line: lineOf(init) });
      }
    }
    if (n.type === "assignment_expression") {
      const opNode = n.namedChildren.find(c => c?.type === "assignment_operator");
      const left = n.childForFieldName("left");
      const right = n.childForFieldName("right");
      if (opNode?.text === "=" && left?.type === "identifier" && right) out.push({ name: left.text, position: n.startIndex, rhsText: right.text, line: lineOf(right) });
    }
    for (const c of n.namedChildren) if (c) visit(c);
  };
  visit(scope);
  return out;
}
const rootOfCS = (n: SyntaxNode): SyntaxNode => { let c = n; while (c.parent) c = c.parent; return c; };
const findAllCS = (root: SyntaxNode, type: string): SyntaxNode[] => { const out: SyntaxNode[] = []; const v = (n: SyntaxNode) => { if (n.type === type) out.push(n); for (const c of n.namedChildren) if (c) v(c); }; v(root); return out; };
const paramNamesCS = (m: SyntaxNode): string[] =>
  (m.childForFieldName("parameters")?.namedChildren ?? []).filter((p): p is SyntaxNode => p?.type === "parameter")
    .map(p => p.childForFieldName("name")?.text ?? p.namedChildren.filter(c => c?.type === "identifier").pop()?.text ?? "");
/** The file the trace being built belongs to (set at each trace build: the resolver is shared across files). */
let csTraceRoot: SyntaxNode | null = null;
/** Source -> sink trace resolver, with the interprocedural hooks: a parameter continues at a caller's argument, a call
 * of a method of this file continues at its `return`. */
const csTraceResolver: TraceResolver<SyntaxNode> = {
  enclosingScope: enclosingScopeCS, assignmentsIn: assignmentsInCS,
  position: n => n.startIndex, line: lineOf, text: n => n.text,
  scopeInfo: scope => {
    const name = scope.type === "method_declaration" ? scope.childForFieldName("name")?.text : undefined;
    return name ? { name, params: paramNamesCS(scope), line: lineOf(scope) } : null;
  },
  functionInfo: name => {
    const m = csTraceRoot ? findAllCS(csTraceRoot, "method_declaration").find(d => d.childForFieldName("name")?.text === name) : undefined;
    const body = m?.childForFieldName("body");
    if (!m || !body) return null;
    const returns: Array<{ text: string; position: number; line: number }> = [];
    const visit = (n: SyntaxNode) => {
      if (n !== body && (FUNCTION_NODES_CS.has(n.type) || n.type === "method_declaration")) return;
      if (n.type === "return_statement" && n.namedChildren[0]) { const e = n.namedChildren[0]; returns.push({ text: e.text, position: e.startIndex, line: lineOf(e) }); }
      for (const c of n.namedChildren) if (c) visit(c);
    };
    visit(body);
    return { scope: m, params: paramNamesCS(m), line: lineOf(m), returns };
  },
  callSitesOf: name => (csTraceRoot ? findAllCS(csTraceRoot, "invocation_expression") : [])
    .filter(c => { const f = c.childForFieldName("function"); return (f?.type === "identifier" ? f.text : f?.childForFieldName("name")?.text) === name; })
    .map(c => ({ scope: enclosingScopeCS(c), position: c.startIndex, line: lineOf(c), text: c.text })),
};
function isParamOfEnclosingCS(id: SyntaxNode): boolean {
  for (let cur: SyntaxNode | null = id.parent; cur; cur = cur.parent) {
    if (cur.type === "method_declaration" || cur.type === "lambda_expression" || cur.type === "local_function_statement") {
      const params = cur.childForFieldName("parameters");
      const names = params ? params.namedChildren.map(p => p?.childForFieldName("name")?.text) : [];
      if (names.includes(id.text) || paramNamesOfCS(cur).includes(id.text)) return true;
    }
  }
  return false;
}
function rootIdentCS(n: SyntaxNode | null | undefined): SyntaxNode | null {
  let cur: SyntaxNode | null | undefined = n;
  while (cur) {
    if (cur.type === "identifier") return cur;
    if (cur.type === "member_access_expression") cur = cur.childForFieldName("expression");
    else if (cur.type === "element_access_expression") cur = cur.childForFieldName("expression") ?? cur.namedChildren[0];
    else if (cur.type === "parenthesized_expression" || cur.type === "cast_expression") cur = cur.namedChildren[cur.namedChildren.length - 1] ?? null;
    else if (cur.type === "invocation_expression") cur = cur.childForFieldName("function");
    else if (cur.type === "object_creation_expression") return null;
    else return null;
  }
  return null;
}

/** Record taint written into a class field/static container (visible to every method). Main scan only. */
function recordFieldStickyCS(name: string | null, mask: number, ctx: EngineCtx, node: SyntaxNode): void {
  if (!name || !ctx.recordSticky || !(mask & ALL) || !ctx.classFieldNames.has(name)) return;
  const id = rootIdentCS(node);
  if (id && isLocalNameCS(id)) return;
  const next = (ctx.sticky.get(name) ?? 0) | (mask & ALL);
  if (next !== (ctx.sticky.get(name) ?? 0)) { ctx.sticky.set(name, next); ctx.stickyDirty = true; }
}

// EF Core APIs that take a FormattableString and turn each {hole} into a DbParameter.
const EF_PARAMETERIZED_SQL_METHODS = new Set([
  "FromSql", "FromSqlInterpolated", "SqlQuery", "ExecuteSql", "ExecuteSqlAsync", "ExecuteSqlInterpolated", "ExecuteSqlInterpolatedAsync",
]);

/** `db.Database.ExecuteSqlInterpolated($"... {x}")`: the interpolated string is handed to EF as a
 * FormattableString, so its holes become parameters -- not SQL text. Only when passed DIRECTLY: once assigned to
 * a `string` or concatenated, it is plain text again. */
function isEfParameterizedInterpolationCS(node: SyntaxNode): boolean {
  const arg = node.parent;
  const call = arg?.type === "argument" ? arg.parent?.parent : null;
  if (!call || call.type !== "invocation_expression") return false;
  const fn = call.childForFieldName("function");
  const name = fn?.type === "member_access_expression" ? fn.childForFieldName("name")?.text
    : fn?.type === "generic_name" ? fn.namedChildren[0]?.text : fn?.text;
  const bare = name?.replace(/<.*$/, "");
  return !!bare && EF_PARAMETERIZED_SQL_METHODS.has(bare);
}

/** A string built around an untrusted operand: SQL / LDAP / XPath text, or an escaped value inside <script>. */
function checkShapesCS(
  node: SyntaxNode, parts: Array<{ lit?: string; expr?: SyntaxNode }>, env: Env, ctx: EngineCtx, mask: TaintMaskFnCS,
): void {
  let prefix = "";
  for (const p of parts) {
    if (p.lit !== undefined) { prefix += p.lit; continue; }
    const m = mask(p.expr!, env);
    const src = p.expr!.text.replace(/\s+/g, " ").slice(0, 60);
    if ((m & classOf("sql-injection")) && CS_SQL_START_RE.test(prefix)) {
      emit(ctx, "sql-injection", node, src, "SQL string construction", undefined,
        `Untrusted '${src}' is concatenated into a SQL statement — use parameterized commands (SqlParameter)`);
    }
    if ((m & classOf("ldap-injection")) && CS_LDAP_SHAPE_RE.test(prefix)) {
      emit(ctx, "ldap-injection", node, src, "LDAP filter construction", undefined,
        `Untrusted '${src}' is concatenated into an LDAP filter — escape it (RFC 4515) before use`);
    }
    if ((m & classOf("xpath-injection")) && CS_XPATH_SHAPE_RE.test(prefix)) {
      emit(ctx, "xpath-injection", node, src, "XPath expression construction", undefined,
        `Untrusted '${src}' is concatenated into an XPath expression — use XPathExpression with variables`);
    }
    if (wasCleared(m, classOf("xss")) && CS_SCRIPT_CONTEXT_RE.test(prefix)) {
      emit(ctx, "xss", node, src, "HTML string", undefined,
        `HTML-encoded value '${src}' is placed inside a <script> block — HTML encoding does not neutralize JavaScript string context`);
    }
    if (wasCleared(m, classOf("xss")) && CS_UNQUOTED_ATTR_CONTEXT_RE.test(prefix)) {
      emit(ctx, "xss", node, src, "HTML string", undefined,
        `HTML-encoded value '${src}' is interpolated into an UNQUOTED HTML attribute — HTML encoding doesn't add the missing quotes, so a space still starts a new attribute (e.g. ' onmouseover=alert(1)')`);
    }
    prefix += "";
  }
}

/** `$"...{x}..."` -> literal/expression parts. */
function interpolatedPartsCS(n: SyntaxNode): Array<{ lit?: string; expr?: SyntaxNode }> {
  const parts: Array<{ lit?: string; expr?: SyntaxNode }> = [];
  for (const c of n.namedChildren) {
    if (!c) continue;
    if (c.type === "interpolation") { const e = c.namedChildren[0]; if (e) parts.push({ expr: e }); }
    else if (c.type === "string_content" || c.type === "interpolated_string_text" || c.type === "string_literal_content") parts.push({ lit: c.text });
  }
  return parts;
}

// ── Taint sources ────────────────────────────────────────────────────────

const ASP_SOURCE_ATTRIBUTES = new Set(["FromRoute", "FromQuery", "FromBody", "FromHeader", "FromForm", "FromUri"]);
/** Properties the framework fills from the request: MVC / Razor Pages model binding and Blazor query / form parameters. */
const SOURCE_MEMBER_ATTRS_CS = new Set(["SupplyParameterFromQuery", "SupplyParameterFromForm", "BindProperty", "FromQuery", "FromRoute", "FromForm", "FromHeader", "FromUri"]);
/** What this file is about, read once per parse: types it declares and the web libraries it uses. */
const csFile = { localTypes: new Set<string>(), serviceStack: false, nancy: false };
/** Types a model-bound parameter is never: injected services and framework objects. */
const SERVICE_TYPE_RE_CS = /(?:Service|Repository|Repo|Context|Options|Settings|Config|Configuration|Logger|Manager|Provider|Factory|Client|Handler|Mediator|Accessor|Helper|Store|Cache|Hub)$/;
/** A bound parameter that is not a scalar: a DTO this file declares (or a collection of scalars / DTOs) is filled from the request body, form or query. */
function isBoundComplexTypeCS(typeText: string): boolean {
  const base = typeText.replace(/\s+/g, "").replace(/\?$/, "").replace(/\[\]$/, "");
  const m = /^(?:List|IList|IEnumerable|ICollection|IReadOnlyList|HashSet|Dictionary)<(?:string,)?([\w.]+)>$/.exec(base);
  const inner = m ? m[1] : base;
  return CSHARP_SIMPLE_TYPE_RE.test(inner) || (csFile.localTypes.has(inner) && !SERVICE_TYPE_RE_CS.test(inner));
}
function readCsFile(root: SyntaxNode): void {
  const text = root.text;
  csFile.localTypes = new Set([...text.matchAll(/\b(?:class|record|struct)\s+([A-Z]\w*)/g)].map(m => m[1]));
  csFile.serviceStack = /\bServiceStack\b/.test(text);
  csFile.nancy = /\bNancy\b/.test(text);
}
// A bound parameter is only a RESOURCE id -- the thing a BOLA check must own -- when its name looks like
// one. Without this, `[FromQuery] string person`, an implicitly-bound `int destId`-shaped-but-unrelated
// param, etc. were all treated as object identifiers, matching any Map access or `new X(...)` that took
// them as an argument -- same convention astTaint.ts/astTaintPython.ts/astTaintPHP.ts already use.
const RESOURCE_ID_NAME_RE = /^(?:id|ID|pk|.*_id|.*Id)$/;
// ASP.NET Core binds a simple-type action-method parameter from the route
// template or query string IMPLICITLY, by convention, with no [From*]
// attribute at all -- `GetUser(int id)` is exactly as attacker-controlled
// as `GetUser([FromRoute] int id)`. Used only to gate implicit-binding
// taint seeding (extractMethodInfo below), never as a general "is this
// type safe" check -- a complex type with no attribute is NOT covered by
// this convention and is deliberately left untainted (out of scope, see
// astTaintCSharp.ts's own docblock).
const NON_TEXT_PARAM_TYPE_RE_CS = /^(?:int|long|short|byte|sbyte|uint|ulong|ushort|bool|double|float|decimal|Guid|DateTime|DateTimeOffset|TimeSpan)\??$/;
const CSHARP_SIMPLE_TYPE_RE = /^(?:string|int|long|short|byte|bool|double|float|decimal|char|Guid|DateTime|byte\[\])\??$/;
// Raw HttpContext/HttpRequest access -- the ASP.NET Core Servlet-API analog.
// System.Web's Params / ServerVariables merge query, form, cookies and server variables.
const RAW_SOURCE_MEMBER_TAILS = new Set(["Query", "Form", "Headers", "Cookies", "QueryString", "Params", "ServerVariables"]);
// `HttpRequest req` / `HttpRequestBase request` (System.Web, MVC 5) / `HttpRequest request` (ASP.NET Core)
const REQUEST_DECL_RE = /\b(?:HttpRequest|HttpRequestBase|HttpRequestWrapper)\s+([A-Za-z_]\w*)\s*[,)=;]/g;
const RESPONSE_DECL_RE = /\b(?:HttpResponse|HttpResponseBase|HttpResponseWrapper)\s+([A-Za-z_]\w*)\s*[,)=;]/g;

const REQUEST_READ_CALL_RE_CS = /^(?:[\w.]*\.)?Request\.(?:Content\.ReadAs\w+|GetQueryNameValuePairs|ReadFormAsync|ReadFromJsonAsync)$/;
function isTaintSourceExprCSharp(node: SyntaxNode, requestNames?: ReadonlySet<string>): boolean {
  // `await Request.Content.ReadAsStringAsync()` (Web API), `Request.ReadFormAsync()`, `Request.ReadFromJsonAsync<T>()`, `Request.GetQueryNameValuePairs()`
  if (node.type === "invocation_expression") {
    const f = node.childForFieldName("function");
    const ft = f ? calleeTextCSharp(f) : null;
    return !!ft && REQUEST_READ_CALL_RE_CS.test(ft.replace(/<[^>]*>/g, ""));
  }
  // The receiver: the Web Forms / controller `Request` property, or a name declared as a request
  const isRequest = (text: string): boolean => {
    const parts = text.split(".");
    const recv = parts[parts.length - 2];
    return recv === "Request" || (parts.length === 2 && !!requestNames?.has(recv));
  };
  if (node.type === "member_access_expression") {
    const text = calleeTextCSharp(node);
    if (!text) return false;
    // Request.QueryString / Request.Path / Request.Body ... (bare, no indexer); Query/Form/Headers/
    // Cookies are usually indexed, handled below.
    return /\.(?:QueryString|Path|PathBase|Body|Host|Query|Form|Headers|Cookies|Params|RawUrl|PathInfo)$/.test(text) && isRequest(text);
  }
  if (node.type === "element_access_expression") {
    const expr = node.childForFieldName("expression") ?? node.namedChildren[0];
    const text = expr ? calleeTextCSharp(expr) : null;
    if (!text) return false;
    // MVC 5 `Request["name"]`: the merged query / form / cookie collection
    if (text === "Request" || !!requestNames?.has(text)) return true;
    const tail = text.split(".").pop() ?? "";
    return RAW_SOURCE_MEMBER_TAILS.has(tail) && isRequest(text);
  }
  return false;
}

// ── Sanitizer/de-taint recognition ──────────────────────────────────────
// Now lives in taint/sanitizers.ts, keyed by the sink classes each one
// actually neutralizes (HtmlEncode clears XSS, not SQL/command/path); the
// bare `Encode` tail is receiver-aware there (only the web encoders count).
// Numeric CASTS -- `(int)x` -- are modeled in makeTaintMaskCSharp below.
const CSHARP_NUMERIC_CAST_TYPES = new Set([
  "int", "long", "short", "byte", "sbyte", "uint", "ulong", "ushort", "double", "float", "decimal", "bool",
]);

// ── Sink dispatch table ──────────────────────────────────────────────────

const SEVERITY: Record<AstTaintCSharpId, "critical" | "high" | "medium"> = {
  "sql-injection": "critical", "command-injection": "critical", "xss": "critical",
  "ssrf": "critical", "path-traversal": "critical", "insecure-deserialization": "critical",
  "ldap-injection": "critical", "xpath-injection": "critical", "open-redirect": "medium",
  "header-injection": "high", "nosql-injection": "critical", "mass-assignment": "high", "redos": "high",
  "timing-attack": "medium", "jwt-none-alg": "critical", "eval-exec": "critical", "ssti": "critical",
  "argument-injection": "high", "log-injection": "medium", "integer-overflow": "high",
  // Fallback only -- collectBolaFindings always passes a severityOverride
  // (medium for read endpoints, high for write/unknown).
  "bola-missing-ownership-check": "high",
};
const LABEL: Record<AstTaintCSharpId, string> = {
  "sql-injection": "SQL Injection", "command-injection": "Command Injection", "xss": "Reflected XSS",
  "ssrf": "Server-Side Request Forgery", "path-traversal": "Path Traversal",
  "insecure-deserialization": "Insecure Deserialization", "ldap-injection": "LDAP Injection",
  "xpath-injection": "XPath Injection", "open-redirect": "Open Redirect",
  "header-injection": "HTTP Header Injection", "nosql-injection": "NoSQL Injection", "mass-assignment": "Mass Assignment",
  "redos": "ReDoS — Regex DoS", "timing-attack": "Timing Attack", "jwt-none-alg": "JWT Signature Not Verified",
  "eval-exec": "Arbitrary Code Execution", "ssti": "Server-Side Template Injection",
  "argument-injection": "Argument Injection", "log-injection": "Log Injection", "integer-overflow": "Uncontrolled Size",
  "bola-missing-ownership-check": "Broken Object Level Authorization (AST-verified)",
};

// ── Taint environment / propagation ─────────────────────────────────────
// Flat, OR-shaped, no de-tainting (aside from the sanitizer table above) --
// same explicit design as every other engine here.

type Env = TaintEnv;
// method name -> (param index -> sink classes that survive to its return value)
type PropagatingCS = Map<string, Map<number, number>>;
type VarTypes = Map<string, string>;
interface ParamShape {
  name: string; index: number;
  /** Declared type (simple text), for overload resolution. */
  type?: string;
  /** `T x = default`: a call may leave it out. */
  hasDefault?: boolean;
  /** `params T[] x`: takes every trailing argument. */
  isParams?: boolean;
}
interface LocalMethod {
  name: string;
  /**
   * Canonical identity: `Namespace.Class.Name<arity>(ParamType,...)` (static methods marked `static `). The local-methods
   * map is keyed by this, so overloads and same-named methods of different classes are separate entries; `name` is the
   * secondary (conservative) index.
   */
  key: string;
  cls?: string;
  ns?: string;
  isStatic: boolean;
  decl: SyntaxNode;
  paramShapes: ParamShape[];
  sourceParamNames: Set<string>;      // [FromRoute]/[FromQuery]/[FromBody]/[FromHeader]/[FromForm]
  /** Bound number / bool / Guid parameters: no injection payload, but the request chose the value (an allocation size). */
  numericParamNames: Set<string>;
  resourceIdParamNames: Set<string>;  // [FromRoute]/[FromQuery] subset -- "which resource" (BOLA)
  authMeta: MethodAuthMeta;
  body: SyntaxNode | null;
}

interface EngineCtx {
  filePath: string;
  content: string;
  lines: string[];
  /** Keyed by canonical identity (LocalMethod.key). */
  localMethods: Map<string, LocalMethod>;
  /** Secondary index by simple name -- the conservative fallback when a call cannot be tied to one method. */
  methodsByName: Map<string, LocalMethod[]>;
  /** Simple name of the class whose method is being walked. */
  currentClass?: string;
  propagatingParams: PropagatingCS;
  // method name -> (tainted param index -> classes tainted at the call site)
  seededParams: Map<string, Map<number, number>>;
  varTypes: VarTypes;
  // File root -- lets guards resolve a literal-collection identifier declared elsewhere in the file.
  root?: SyntaxNode;
  findings: AstTaintCSharpFinding[];
  seen: Set<string>;
  // Parameter -> sink facts for methods of OTHER classes in the batch, keyed `Type.Method` (see
  // computeCSharpMethodSinkFacts) -- a call through an injected/typed receiver is checked against these.
  crossFileFacts?: ReadonlyMap<string, readonly ParamSinkFact[]>;
  // Sinks whose argument was tainted for the sink's class but positively
  // cleared by a sanitizer (see astTaint.ts) -- lets scanner.ts drop the
  // regex layer's duplicate for a flow this engine proved safe.
  suppressed?: SuppressedSink[];
  // Taint written into class fields / static containers, visible to every method (second pass).
  sticky: Map<string, number>;
  stickyDirty: boolean;
  recordSticky: boolean;
  classFieldNames: Set<string>;
  /** Names declared with a request type (`HttpRequest req`): their QueryString / Form / Params / Cookies are input. */
  requestNames?: Set<string>;
  /** Properties bound from the request (see collectSourceMembersCS). */
  sourceMembers?: Set<string>;
  /** Libraries this file uses (the model is only applied where the library is imported). */
  facts?: { flurl: boolean; ormlite: boolean; dynLinq: boolean; nhibernate: boolean };
  /** Names declared with a response type (`HttpResponse resp`): Write / AddHeader / StatusDescription are sinks. */
  responseNames?: Set<string>;
  /** method start offset -> its single-assignment constant locals (see constValueCS) */
  constLocals?: Map<number, Map<string, ConstVal>>;
  /** Proof pass only (see proveSinksSafeCS): parameters, fields and unmodelled input assumed tainted, unmodelled
   * calls carrying their arguments -- an injection sink whose argument is STILL clean is proven safe. */
  proof?: { proven: SuppressedSink[] };
  /** Proof pass: `Type.Method` -> param index -> what this file's call sites pass (index -1: unknown, i.e. ALL). */
  callArgsOut?: Map<string, Map<number, number>>;
  /** Proof pass: the batch's converged call-site masks (see computeCSharpCallSiteArgs) -- a non-entry public method
   * other files call receives what they pass rather than anything at all. */
  callerArgMasks?: ReadonlyMap<string, ReadonlyMap<number, number>>;
}

/** Calls that return what a network peer sent, on a socket / TCP client / web client. */
const CS_NETWORK_READS = new Set(["GetStream", "Receive", "ReceiveAsync", "ReceiveFrom", "OpenRead", "OpenReadAsync", "OpenReadTaskAsync",
  "DownloadString", "DownloadStringAsync", "DownloadStringTaskAsync", "DownloadData", "DownloadDataAsync", "DownloadDataTaskAsync"]);
const CS_NETWORK_TYPE_RE = /^(?:System\.Net(?:\.Sockets)?\.)?(?:TcpClient|Socket|NetworkStream|UdpClient|WebClient|SslStream)$/;
/** `tcpConn` declared as a TcpClient / Socket / WebClient (or `listener.AcceptTcpClient()`, `new TcpClient(...)`). */
function isNetworkValueCS(n: SyntaxNode, ctx: EngineCtx): boolean {
  if (n.type === "object_creation_expression") return CS_NETWORK_TYPE_RE.test(stripGenerics(n.childForFieldName("type")?.text ?? ""));
  if (n.type === "invocation_expression") return /\.(?:AcceptTcpClient|AcceptSocket|Accept|AcceptTcpClientAsync|AcceptSocketAsync|EndAccept)$/.test(n.childForFieldName("function")?.text ?? "");
  if (n.type !== "identifier") return false;
  const esc = n.text.replace(/[$]/g, "\\$&");
  return new RegExp(`\\b(?:System\\.Net(?:\\.Sockets)?\\.)?(?:TcpClient|Socket|NetworkStream|UdpClient|WebClient|SslStream)\\s+${esc}\\b|\\bvar\\s+${esc}\\s*=\\s*(?:new\\s+(?:TcpClient|Socket|WebClient|UdpClient)\\b|\\w+\\.Accept(?:TcpClient|Socket)\\b)`).test(ctx.content);
}

/** Proof pass: an unmodelled call with one of these names may return outside input (`sr.ReadLine()`). */
const CS_PROOF_INPUT_RE = /^(?:Get|Read|Fetch|Load|Receive|Recv|Input|Next|Poll|Take|Lookup|Find|Query|Download)/;
/** Sinks the proof pass can clear: a value proven independent of every input can't inject into them. */
const CS_PROOF_IDS: ReadonlySet<string> = new Set(["sql-injection", "command-injection", "ldap-injection", "xpath-injection", "path-traversal", "open-redirect", "ssrf"]);

function emit(
  ctx: EngineCtx, id: AstTaintCSharpId, node: SyntaxNode, sourceExpr: string, sinkExpr: string,
  severityOverride?: "critical" | "high" | "medium", detailOverride?: string,
) {
  const line = lineOf(node);
  // One finding per sink CALL: two calls of one class on a line are two findings (the scanner folds them into one record
  // per id+line and keeps both flows in its detail). A shape-based finding (a string built around the value) and a call
  // finding on the same line are one flow seen twice, and stay one.
  const isCall = node.type === "invocation_expression" || node.type === "object_creation_expression";
  const lineKey = `${id}:${line}`;
  if (isCall) {
    const callKey = `${lineKey}:${node.startIndex}`;
    if (ctx.seen.has(callKey) || ctx.seen.has(`${lineKey}:shape`)) return;
    ctx.seen.add(callKey);
    ctx.seen.add(`${lineKey}:call`);
  } else {
    if (ctx.seen.has(`${lineKey}:shape`) || ctx.seen.has(`${lineKey}:call`)) return;
    ctx.seen.add(`${lineKey}:shape`);
  }
  ctx.findings.push({
    id, line, sinkExpr, sourceExpr, severityOverride,
    detail: detailOverride ?? `Tainted expression '${sourceExpr}' flows into ${sinkExpr}(...) — real data-flow match, not a line-pattern guess`,
    trace: (csTraceRoot = rootOfCS(node), buildBackwardTraceGeneric(ctx.filePath, node, sourceExpr, sinkExpr, csTraceResolver)),
  });
}

type TaintMaskFnCS = (node: SyntaxNode, env: Env) => number;

// `typeof(T).GetProperty(name)` / `type.GetMethod(name)` -- the looked-up member is chosen by the argument.
const CS_REFLECTION_LOOKUPS = new Set(["GetProperty", "GetField", "GetMethod", "GetMember", "GetConstructor", "GetEvent"]);

/** The name written `name: value` for a named argument (argListOfCSharp hands back the value; its parent holds the name). */
function argNameCS(a: SyntaxNode): string | null {
  return a.parent?.type === "argument" ? /^\s*@?([A-Za-z_]\w*)\s*:(?!:)/.exec(a.parent.text)?.[1] ?? null : null;
}

/**
 * The call-site expressions bound to one parameter, by C#'s rules: positional arguments by order, named arguments by
 * name (in any order), a `params` parameter takes every trailing positional argument. A parameter the call leaves
 * out binds nothing: its default is the callee's own constant, not caller-controlled.
 */
function boundArgsCS(args: readonly SyntaxNode[], shape: ParamShape): SyntaxNode[] {
  const positional: SyntaxNode[] = [];
  let named: SyntaxNode | undefined;
  for (const a of args) {
    const n = argNameCS(a);
    if (n === null) positional.push(a);
    else if (n === shape.name) named = a;
  }
  if (shape.isParams) return positional.slice(shape.index);
  const byPosition = positional[shape.index];
  return byPosition ? [byPosition] : named ? [named] : [];
}

/** Can a call with these arguments be a call of `m`? (arity with optional / params, and every named argument names a parameter) */
function callFitsCS(m: LocalMethod, args: readonly SyntaxNode[]): boolean {
  const names = new Set(m.paramShapes.map(p => p.name));
  const positional = args.filter(a => argNameCS(a) === null);
  for (const a of args) { const n = argNameCS(a); if (n !== null && !names.has(n)) return false; }
  const hasParams = m.paramShapes.some(p => p.isParams);
  const fixed = m.paramShapes.filter(p => !p.isParams);
  if (!hasParams && positional.length > fixed.length) return false;
  return fixed.every(p => p.hasDefault || p.index < positional.length || args.some(a => argNameCS(a) === p.name));
}

const CS_NUMERIC_RANK: Record<string, number> = { byte: 1, sbyte: 1, short: 2, ushort: 2, char: 2, int: 3, uint: 3, long: 4, ulong: 4, float: 5, double: 6, decimal: 6 };
function csArgStaticType(arg: SyntaxNode, ctx: EngineCtx): string | undefined {
  const t = arg.text.trim();
  if (arg.type === "string_literal" || arg.type === "interpolated_string_expression" || /^\$?@?"/.test(t)) return "string";
  if (/^-?\d+$/.test(t)) return "int";
  if (/^-?\d+[lL]$/.test(t)) return "long";
  if (/^-?\d*\.\d+[fF]$/.test(t)) return "float";
  if (/^-?\d*\.\d+[dD]?$/.test(t)) return "double";
  if (/^(?:true|false)$/.test(t)) return "bool";
  const ctor = /^new\s+([A-Z][\w.]*)/.exec(t);
  if (ctor) return ctor[1].split(".").pop();
  if (/^[A-Za-z_]\w*$/.test(t)) return ctx.varTypes.get(t);
  return undefined;
}
function csFitsParamType(arg: string | undefined, param: string | undefined): boolean {
  if (!arg || !param) return true;
  const a = arg.replace(/\?$/, ""), q = param.replace(/\?$/, "");
  if (a === q || q === "object" || q.length === 1) return true;
  const ar = CS_NUMERIC_RANK[a], pr = CS_NUMERIC_RANK[q];
  if (ar !== undefined && pr !== undefined) return ar <= pr;
  if (a === "bool" || q === "bool") return a === q;
  const prim = (x: string) => x in CS_NUMERIC_RANK;
  if (prim(a) !== prim(q)) return false;
  if (a === "string") return /^(?:IComparable|IEnumerable|ICloneable|IConvertible)/.test(q);   // string is sealed
  return true;                                                                                  // class types: subtyping unknown
}

const csHierarchyCache = new NodeCache<Map<string, string[]>>();
/** type simple name -> the simple names in its base list. */
function csSupersOf(root: SyntaxNode): Map<string, string[]> {
  let out = csHierarchyCache.get(root);
  if (out) return out;
  out = new Map();
  for (const kind of ["class_declaration", "struct_declaration", "record_declaration", "interface_declaration"]) {
    for (const c of findAllNodes(root, kind)) {
      const name = c.childForFieldName("name")?.text;
      if (!name) continue;
      const bases = c.namedChildren.find(x => x?.type === "base_list");
      out.set(name, (bases?.namedChildren ?? []).map(b => simpleTypeNameCS(b)).filter((n): n is string => !!n));
    }
  }
  csHierarchyCache.set(root, out);
  return out;
}
function csIsSubtype(root: SyntaxNode, cls: string | undefined, owner: string): boolean {
  if (!cls) return false;
  if (cls === owner) return true;
  const supers = csSupersOf(root);
  const seen = new Set([cls]);
  let frontier = [cls];
  for (let depth = 0; depth < 8 && frontier.length; depth++) {
    const next: string[] = [];
    for (const c of frontier) for (const sup of supers.get(c) ?? []) {
      if (sup === owner) return true;
      if (!seen.has(sup)) { seen.add(sup); next.push(sup); }
    }
    frontier = next;
  }
  return false;
}

/**
 * Which same-file methods a call can reach: by name, then the receiver's class (`this`/bare = the current class and its
 * bases; `new X().M()`, a typed variable, `X.M()`), then arity / named / optional / params binding, then argument
 * static types among the remaining overloads. A call that still cannot be tied to one method yields every remaining
 * candidate (a union -- conservative), never one guessed method.
 */
function resolveCalleesCS(fn: SyntaxNode | null | undefined, args: readonly SyntaxNode[], ctx: EngineCtx): LocalMethod[] {
  if (!fn) return [];
  let name = "";
  let receiver: SyntaxNode | null = null;
  if (fn.type === "identifier") name = fn.text;
  else if (fn.type === "generic_name") name = fn.namedChildren.find(c => c?.type === "identifier")?.text ?? "";
  else if (fn.type === "member_access_expression") {
    name = stripGenerics(fn.childForFieldName("name")?.text ?? "");
    receiver = fn.childForFieldName("expression");
  } else return [];
  const all = ctx.methodsByName.get(name);
  if (!all || all.length === 0) return [];
  let c = all.filter(m => callFitsCS(m, args));
  if (c.length === 0) c = [...all];
  // the receiver's class
  let owner: string | undefined;
  if (!receiver || receiver.type === "this_expression") owner = ctx.currentClass;
  else if (receiver.type === "object_creation_expression") owner = receiver.childForFieldName("type") ? stripGenerics(receiver.childForFieldName("type")!.text).split(".").pop() : undefined;
  else if (receiver.type === "identifier") owner = ctx.varTypes.get(receiver.text) ?? (/^[A-Z]/.test(receiver.text) ? receiver.text : undefined);
  else if (receiver.type === "member_access_expression") owner = ctx.varTypes.get(receiver.childForFieldName("name")?.text ?? "");   // this._svc.M()
  // a name like Run / Add / Get on a receiver that is not one of this file's classes is the framework's, not ours
  if (receiver && CS_BUILTIN_METHOD_NAMES.has(name)) {
    const o = owner ? stripGenerics(owner).split(".").pop()! : undefined;
    if (!o || !ctx.root || !csSupersOf(ctx.root).has(o)) return [];
  }
  if (owner && ctx.root) {
    owner = stripGenerics(owner).split(".").pop()!;
    const inOwner = c.filter(m => csIsSubtype(ctx.root!, m.cls, owner!) || (csSupersOf(ctx.root!).get(owner!) ?? []).some(b => m.cls === b));
    if (inOwner.length) c = inOwner;
  }
  if (c.length > 1) {
    const types = args.map(a => csArgStaticType(a, ctx));
    const fit = c.filter(m => m.paramShapes.every(p => p.isParams || p.index >= types.length || argNameCS(args[p.index]) !== null || csFitsParamType(types[p.index], p.type)));
    if (fit.length) c = fit;
  }
  return c;
}

/** Declared types visible inside `m`: its class's fields / properties / primary-constructor parameters, then its parameters. */
const csMethodTypeEnvCache = new WeakMap<LocalMethod, Map<string, string>>();
const csClassMemberTypesCache = new NodeCache<Map<string, Map<string, string>>>();
function classMemberTypesCS(root: SyntaxNode, cls: string | undefined): Map<string, string> {
  let byClass = csClassMemberTypesCache.get(root);
  if (!byClass) {
    byClass = new Map();
    const put = (owner: string | undefined, name: string | undefined, t: string | undefined) => {
      if (!owner || !name || !t) return;
      const m = byClass!.get(owner) ?? byClass!.set(owner, new Map()).get(owner)!;
      if (!m.has(name)) m.set(name, t);
    };
    for (const fd of findAllNodes(root, "field_declaration")) {
      const vd = fd.namedChildren.find(c => c?.type === "variable_declaration");
      const t = simpleTypeNameCS(vd?.childForFieldName("type"));
      for (const d of vd?.namedChildren ?? []) if (d?.type === "variable_declarator") put(declaringTypeNameCS(fd), d.namedChildren.find(c => c?.type === "identifier")?.text, t);
    }
    for (const pd of findAllNodes(root, "property_declaration")) put(declaringTypeNameCS(pd), pd.childForFieldName("name")?.text, simpleTypeNameCS(pd.childForFieldName("type")));
    for (const c of findAllNodes(root, "class_declaration")) {
      const err = c.namedChildren.find(x => x?.type === "ERROR");
      const m = err ? /^\(([^()]*)\)$/.exec(err.text.trim()) : null;
      for (const part of m ? m[1].split(",") : []) {
        const pm = /^([A-Za-z_][\w.]*)(?:<[^>]*>)?\??\s+([A-Za-z_]\w*)\s*(?:=.*)?$/.exec(part.replace(/\[[^\]]*\]/g, "").trim());
        if (pm) put(c.childForFieldName("name")?.text, pm[2], pm[1].split(".").pop());
      }
    }
    csClassMemberTypesCache.set(root, byClass);
  }
  return (cls && byClass.get(cls)) || new Map();
}
function methodTypeEnvCS(ctx: EngineCtx, m: LocalMethod): Map<string, string> {
  let env = csMethodTypeEnvCache.get(m);
  if (!env) {
    env = new Map(ctx.root ? classMemberTypesCache(ctx.root, m.cls) : []);
    for (const p of m.paramShapes) if (p.type) env.set(p.name, p.type.replace(/\?$/, ""));
    csMethodTypeEnvCache.set(m, env);
  }
  return new Map(env);   // a walk records the locals it meets: never into the shared copy
}
function classMemberTypesCache(root: SyntaxNode, cls: string | undefined): Map<string, string> { return classMemberTypesCS(root, cls); }
/** Enter a method for a walk: its class and a type environment of its own (so a name typed one way in one method or class is not typed that way in another). */
function enterMethodCS(ctx: EngineCtx, m: LocalMethod): void {
  ctx.currentClass = m.cls;
  ctx.varTypes = methodTypeEnvCS(ctx, m);
}

function makeTaintMaskCSharp(ctx: EngineCtx): TaintMaskFnCS {
  let localFunctionDepth = 0;
  /** The local_function_statement `name` refers to from `at`: the nearest enclosing method's, else null. */
  const localFunctionNamed = (at: SyntaxNode): SyntaxNode | null => {
    for (let p: SyntaxNode | null = at.parent; p; p = p.parent) {
      if (p.type === "method_declaration" || p.type === "constructor_declaration" || p.type === "local_function_statement" || p.type === "lambda_expression") {
        const found = findAllNodes(p, "local_function_statement").find(f => f.childForFieldName("name")?.text === at.text && f !== p);
        if (found) return found;
        if (p.type === "method_declaration" || p.type === "constructor_declaration") return null;
      }
    }
    return null;
  };
  const localFunctionResultMask = (lf: SyntaxNode, args: readonly SyntaxNode[], env: Env): number => {
    const params = lf.childForFieldName("parameters")?.namedChildren.filter(c => c?.type === "parameter") ?? [];
    const fenv: Env = new Map(env);
    params.forEach((prm, i) => { const nm = prm!.childForFieldName("name")?.text; if (nm) fenv.set(nm, args[i] ? taintMask(args[i], env) : 0); });
    const body = lf.childForFieldName("body") ?? lf.namedChildren.find(c => c?.type === "arrow_expression_clause") ?? null;
    if (!body) return 0;
    if (body.type === "arrow_expression_clause") { const e = body.namedChildren[0]; return e ? taintMask(e, fenv) : 0; }
    let m = 0;
    createWalkerCS({ ...ctx, findings: [], seen: new Set(), suppressed: undefined, seededParams: new Map(), recordSticky: false },
      { descendFunctions: false, onReturn: (expr, e, mask) => { m |= mask(expr, e); } }).walk(body, fenv);
    return m;
  };
  const taintMask = (node: SyntaxNode, env: Env): number => {
    if (isTaintSourceExprCSharp(node, ctx.requestNames)) return ALL;
    if (node.type === "identifier") {
      const m = env.get(node.text);
      if (m !== undefined) return m;
      // proof pass: a field, or any lower-case name that is no local (inherited state), may hold input; a PascalCase
      // non-local is a type / static class name
      if (ctx.proof && !isLocalNameCS(node) && (ctx.classFieldNames.has(node.text) || /^[a-z_]/.test(node.text))) return ALL;
      // Not a local: class fields / static containers carry taint written by OTHER methods.
      if (!ctx.classFieldNames.has(node.text) || isLocalNameCS(node)) return 0;
      return ctx.sticky.get(node.text) ?? 0;
    }
    if (node.type === "tuple_expression") return node.namedChildren.reduce((m, c) => m | (c ? taintMask(c, env) : 0), 0);
    if (node.type === "argument" || node.type === "parenthesized_expression" || node.type === "interpolation") {
      // (a named argument / tuple element `name: value` holds its name first and its value last)
      const inner = node.type === "argument" ? node.namedChildren[node.namedChildren.length - 1] : node.namedChildren[0];
      return inner ? taintMask(inner, env) : 0;
    }
    if (node.type === "cast_expression") {
      // (int)x / (long)x / (bool)x -- a numeric cast neutralizes every
      // injection class (was silently taint-PRESERVING through the generic
      // fallback while int.Parse(x) cleared, an inconsistency within this
      // one engine). Any other cast ((string)x, (MyType)x) passes through.
      const typeNode = node.childForFieldName("type") ?? node.namedChildren[0];
      const valueNode = node.childForFieldName("value") ?? node.namedChildren[node.namedChildren.length - 1];
      const inner = valueNode ? taintMask(valueNode, env) : 0;
      return typeNode && CSHARP_NUMERIC_CAST_TYPES.has(typeNode.text) ? applyClears(inner, NUMERIC_CLEARS) : inner;
    }
    if (node.type === "binary_expression") {
      const op = node.childForFieldName("operator")?.type;
      const left = node.childForFieldName("left");
      const right = node.childForFieldName("right");
      if ((op === "+" || op === "??") && left && right) return taintMask(left, env) | taintMask(right, env);
      // `n * 4` / `n << 2`: still a size the request chose (and no longer a string); comparisons and bitwise tests yield nothing
      if (left && right && op && /^(?:\*|-|\/|%|<<|>>)$/.test(op)) return (taintMask(left, env) | taintMask(right, env)) & SinkClass.CONTROL;
      return 0;
    }
    if (node.type === "conditional_expression") {
      // the condition steers control, it does not flow into the value
      const cons = node.childForFieldName("consequence");
      const alt = node.childForFieldName("alternative");
      // a constant condition: only the arm that runs, the other's taint recorded as cleared
      const c = constValueCS(node.childForFieldName("condition"), ctx);
      if (typeof c === "boolean") {
        const taken = (c ? cons : alt) ? taintMask((c ? cons : alt)!, env) : 0;
        const dead = ((c ? alt : cons) ? taintMask((c ? alt : cons)!, env) : 0) & ALL & ~taken;
        return taken | (dead << SHADOW);
      }
      return (cons ? taintMask(cons, env) : 0) | (alt ? taintMask(alt, env) : 0);
    }
    if (node.type === "switch_expression") {
      // value = union of the arm results; the subject is not part of the value
      let m = 0;
      for (const arm of node.namedChildren) {
        if (arm?.type !== "switch_expression_arm") continue;
        const result = arm.namedChildren[arm.namedChildren.length - 1];
        if (result) m |= taintMask(result, env);
      }
      return m;
    }
    if (node.type === "member_access_expression") {
      // Field-sensitive read: OR the full dotted path composite key (set by
      // the assignment write-side below) with the root/operand's own mask --
      // pure recall gain, never removes a class the fallback alone finds.
      const path = calleeTextCSharp(node);
      const expr = node.childForFieldName("expression");
      // proof pass: `this.x` / `base.x` -- and `OtherClass.field`, a static another method could have filled -- is
      // state that may hold input (a method call's callee is not read here: invocation_expression handles calls)
      if (ctx.proof && expr && (/^(?:this|base)$/.test(expr.text)
          || (expr.type === "identifier" && /^[A-Z]/.test(expr.text) && !isLocalNameCS(expr) && node.parent?.type !== "invocation_expression"))) return ALL;
      return (path ? (env.get(path) ?? 0) : 0) | (expr ? taintMask(expr, env) : 0);
    }
    if (node.type === "element_access_expression") {
      const expr = node.childForFieldName("expression") ?? node.namedChildren[0];
      return expr ? taintMask(expr, env) : 0;
    }
    if (node.type === "object_creation_expression") {
      // A constructor call is tainted if ANY of its arguments are --
      // deliberately the baseline rule from the start (unlike astTaintGo.ts,
      // which needed a later correction pass for the http.NewRequest
      // two-step pattern specifically because it lacked this as a default).
      let m = argListOfCSharp(node).reduce((acc, a) => acc | taintMask(a, env), 0);
      // `new X { A = a, ["k"] = v }` / `new BsonDocument { { "k", v } }` -- initializer values are part of the object
      for (const c of node.namedChildren) if (c?.type === "initializer_expression") m |= taintMask(c, env);
      return m;
    }
    if (node.type === "invocation_expression") {
      const fn = node.childForFieldName("function");
      const args = argListOfCSharp(node);
      const text = fn ? calleeTextCSharp(fn) : null;
      // Known sanitizer: the argument's taint passes THROUGH minus only the
      // classes it neutralizes. Checked BEFORE the propagating-fn/passthrough
      // checks below, so a sanitized value can't be re-tainted by one of
      // them in this same call.
      const calleeName = text ?? (fn?.type === "identifier" ? fn.text : null);
      if (calleeName) {
        const clears = sanitizerClears("cs", calleeName, args.map(a => a.text));
        if (clears !== null) return args[0] ? applyClears(taintMask(args[0], env), clears) : 0;
      }
      // Network input: tcpConn.GetStream() / socket.Receive(buf) / webClient.OpenRead(url) / DownloadString(url) --
      // what the peer sends (Juliet's Connect_tcp / Listen_tcp / NetClient sources)
      if (fn?.type === "member_access_expression") {
        const nm = stripGenerics(fn.childForFieldName("name")?.text ?? "");
        const recvNode = fn.childForFieldName("expression");
        if (CS_NETWORK_READS.has(nm) && recvNode && isNetworkValueCS(recvNode, ctx)) return ALL;
      }
      // Same-file interprocedural, bounded (see buildPropagatingMapCSharp).
      const callees = resolveCalleesCS(fn, args, ctx);
      if (callees.length) {
        let m = 0;
        let summarised = false;
        for (const callee of callees) {
          const propIdx = ctx.propagatingParams.get(callee.key);
          if (!propIdx) continue;
          summarised = true;
          for (const [i, surviving] of propIdx) {
            const shape = callee.paramShapes[i];
            if (shape) for (const a of boundArgsCS(args, shape)) m |= taintMask(a, env) & surviving;
          }
          // index -1, what it returns with no tainted argument: request input it reads itself (and, in the proof pass,
          // a field or an unmodelled input)
          m |= propIdx.get(-1) ?? 0;
        }
        // proof pass: a virtual / abstract / override / interface method may be replaced by a class this file does not
        // show, so its own body proves nothing about what it returns
        if (ctx.proof && callees.some(c => modifiersOf(c.decl).some(x => /^(?:virtual|abstract|override)$/.test(x)) || c.decl.parent?.parent?.type === "interface_declaration")) return ALL;
        if (summarised && (m || ctx.proof)) return m;
        // proof pass: a local method with no summary entry returns nothing the caller gave it
        if (ctx.proof) return 0;
      }
      // A method of another file that returns request input (or passes an argument through): `Src.GetCmd(Request)`
      if (fn?.type === "member_access_expression" && ctx.crossFileFacts?.size && !callees.length) {
        const parts = (text ?? "").split(".");
        const recv = parts[parts.length - 2];
        const type = recv && recv !== "this" ? ctx.varTypes.get(recv) ?? (/^[A-Z]/.test(recv) ? recv : undefined) : undefined;
        const key = type ? csFactKeyForCall(stripGenerics(type), parts[parts.length - 1], ctx.crossFileFacts, ctx) : null;
        const list = key ? ctx.crossFileFacts.get(`src:${key}`) : undefined;
        if (list) {
          let m = 0;
          for (const fact of list) {
            if (fact.param?.arity !== undefined && !(fact.param.varargs ? args.length >= fact.param.arity - 1 : args.length <= fact.param.arity)) continue;
            if (fact.index === -1) m |= fact.sinkClass;
            else if (args[fact.index]) m |= taintMask(args[fact.index], env) & fact.sinkClass;
          }
          if (m) return m;
        }
      }
      // `string Echo(string s) => s; Echo(input)`: a LOCAL function (declared inside the calling method) is judged by its body
      if (fn?.type === "identifier" && !ctx.methodsByName.has(fn.text) && localFunctionDepth < 3) {
        const lf = localFunctionNamed(fn);
        if (lf) {
          localFunctionDepth++;
          try { return localFunctionResultMask(lf, args, env); } finally { localFunctionDepth--; }
        }
      }
      // A reflection lookup returns the member / type its name argument chose: still as attacker-chosen as that name
      // (the Invoke / SetValue / CreateInstance that uses it is where it takes effect)
      if (text && args.length > 0 && (CS_REFLECTION_LOOKUPS.has(text.split(".").pop() ?? "") || /(?:^|\.)(?:Type|Assembly)\.GetType$/.test(text))) {
        return args.reduce((acc, a) => acc | taintMask(a, env), 0);
      }
      // Curated string/path/URL/JSON plumbing: the result carries its arguments' taint. Decoders
      // re-taint what a sanitizer cleared (encode-then-decode).
      if (text && (CS_PASSTHROUGH.has(text) || CS_ENCODING_RE.test(text))) {
        const m = args.reduce((acc, a) => acc | taintMask(a, env), 0);
        return CS_DECODERS.has(text) ? (m & ALL) | ((m >>> SHADOW) & ALL) : m;
      }
      // `MakeRenderer(v)()` -- calling the value another call returned
      if (fn?.type === "invocation_expression") return taintMask(fn, env);
      // `cb(v)` / `render()` -- a delegate held in a parameter or local: its result depends on what it was
      // built from (the variable's own taint) and on what it is called with.
      if (fn?.type === "identifier" && !ctx.methodsByName.has(fn.text) && isLocalNameCS(fn)) {
        return args.reduce((acc, a) => acc | taintMask(a, env), env.get(fn.text) ?? 0);
      }
      const argsAll = () => args.reduce((acc, a) => acc | taintMask(a, env), 0);
      // Generic passthrough: a method call on an already-tainted receiver
      // stays tainted (e.g. dirty.Trim(), dirty.ToLower()); replacement / joined text also carries its arguments.
      if (fn?.type === "member_access_expression") {
        const expr = fn.childForFieldName("expression");
        const name = stripGenerics(fn.childForFieldName("name")?.text ?? "");
        let m = expr ? taintMask(expr, env) : 0;
        if (CS_ARG_CARRYING_METHODS.has(name) || CS_REFLECTION_LOOKUPS.has(name)) m |= argsAll();
        // proof pass: an unmodelled call may return what it is given; a reader / getter with no arguments, or a
        // static one (`Console.ReadLine()`, `Util.GetInput(k)`), may return outside input
        if (ctx.proof) {
          m |= argsAll();
          const isStatic = !!expr && /^[A-Z]/.test(expr.text) && !(expr.type === "identifier" && isLocalNameCS(expr));
          if ((args.length === 0 || isStatic) && CS_PROOF_INPUT_RE.test(name)) m |= ALL;
        }
        return m;
      }
      // proof pass: an unmodelled bare call (`GetInput()` inherited from a base class)
      if (ctx.proof && fn?.type === "identifier") return argsAll() | (CS_PROOF_INPUT_RE.test(fn.text) ? ALL : 0);
      return 0;
    }
    // Generic fallback -- recurse into every named child and OR-combine.
    // Confirmed directly (via probing interpolated strings) that this alone
    // correctly reaches an interpolation's inner expression without any
    // interpolated_string_expression-specific case.
    let m = 0;
    for (const child of node.namedChildren) if (child) m |= taintMask(child, env);
    return m;
  };
  return taintMask;
}

/**
 * For each of `method`'s parameters INDEPENDENTLY, does `method`'s return
 * value become tainted? Returns the set of propagating parameter INDICES --
 * identical reasoning to every other engine's computeReturnTaintPropagating*.
 * Nested calls are resolved using `ctx` AS GIVEN (not a forced-empty
 * shallow copy) -- boundedness comes entirely from buildPropagatingMapCSharp's
 * round cap below, mirroring the other four engines' current (already-
 * upgraded) design, not their original one-shot shape.
 */
function computeReturnTaintPropagatingCSharp(method: LocalMethod, ctx: EngineCtx): Map<number, number> {
  // param index -> sink classes that still survive to the return value
  const propagatingIdx = new Map<number, number>();
  if (!method.body) return propagatingIdx;
  // index -1, nothing seeded: what the method returns whatever it is passed -- a helper that reads the request itself
  // (`return Request.Query["u"];`); in the proof pass also a field or an unmodelled input
  const seeds: Array<{ name: string | null; index: number }> = method.paramShapes.map(s => ({ name: s.name, index: s.index }));
  seeds.push({ name: null, index: -1 });
  for (const shape of seeds) {
    let surviving = 0;
    // Path-sensitive: the mask is taken at EACH return with the env on that
    // path; a return inside a lambda / local function is not this method's.
    // Sink checks would run against a throwaway ctx, so use a sink-free copy (and a summary walk's hypothetical
    // seeds prove nothing).
    const walker = createWalkerCS({ ...ctx, findings: [], seen: new Set(), suppressed: undefined, seededParams: new Map(), recordSticky: false,
      currentClass: method.cls, varTypes: methodTypeEnvCS(ctx, method), proof: ctx.proof && { proven: [] } },
      { descendFunctions: false, onReturn: (expr, env, mask) => { surviving |= mask(expr, env); } });
    const env: Env = new Map();
    if (shape.name !== null) env.set(shape.name, ALL);
    walker.walk(method.body, env);
    // Low bits only: the shadow half is per-scan bookkeeping, not a summary.
    surviving &= ALL;
    if (surviving) propagatingIdx.set(shape.index, surviving);
  }
  return propagatingIdx;
}

const MAX_PROPAGATION_ROUNDS = FIXED_POINT_CAP;

function buildPropagatingMapCSharp(localMethods: Map<string, LocalMethod>, baseCtx: EngineCtx): PropagatingCS {
  const propagating: PropagatingCS = new Map();
  for (let round = 0; round < MAX_PROPAGATION_ROUNDS; round++) {
    let changed = false;
    const roundCtx: EngineCtx = { ...baseCtx, propagatingParams: propagating };
    for (const [name, method] of localMethods) {
      const found = computeReturnTaintPropagatingCSharp(method, roundCtx);
      // Monotonic merge (only ever adds a parameter or adds surviving classes).
      const merged = new Map(propagating.get(name) ?? []);
      let grew = false;
      for (const [idx, m] of found) {
        const next = (merged.get(idx) ?? 0) | m;
        if (next !== (merged.get(idx) ?? 0)) { merged.set(idx, next); grew = true; }
      }
      if (grew) { propagating.set(name, merged); changed = true; }
    }
    if (!changed) break;
  }
  return propagating;
}

/** Seeds ctx.seededParams from a call site whose arguments are tainted --
 * consumed by scanAstTaintCSharp's bounded second pass so a sink INSIDE a
 * local method's own body (not just its return) becomes reachable. */
function seedLocalMethodParams(callees: readonly LocalMethod[], args: SyntaxNode[], env: Env, ctx: EngineCtx) {
  if (callees.length === 0) return;
  const taintMask = makeTaintMaskCSharp(ctx);
  for (const callee of callees) {
    // param index -> classes tainted at THIS call site, for THIS overload and its own bound arguments
    const taintedIdx = new Map<number, number>();
    for (const shape of callee.paramShapes) {
      let m = 0;
      for (const a of boundArgsCS(args, shape)) m |= taintMask(a, env) & ALL;
      if (m) taintedIdx.set(shape.index, m);
    }
    if (taintedIdx.size === 0) continue;
    const existing = ctx.seededParams.get(callee.key) ?? new Map<number, number>();
    for (const [i, m] of taintedIdx) existing.set(i, (existing.get(i) ?? 0) | m);
    ctx.seededParams.set(callee.key, existing);
  }
}

// ── BOLA: authorization metadata extraction ─────────────────────────────

const HTTP_VERB_ATTRIBUTES: Record<string, "read" | "write"> = {
  HttpGet: "read", HttpPost: "write", HttpPut: "write", HttpDelete: "write", HttpPatch: "write",
};
// `[Authorize]` bare (no Roles/Policy) is AUTHENTICATION only -- "some signed-in user", not "THIS user
// owns THIS object" -- and used to fully suppress the check by presence alone regardless. `Roles="Admin"`
// is role evidence. `Policy="..."` is opaque (the policy's own handler, defined elsewhere, decides what it
// checks) -- its NAME is judged the same way a guard function's name is (an ASP.NET Core convention: policy
// names are usually descriptive, e.g. "ResourceOwner", "SameUser", "AdminOnly").
const ROLES_ARG_RE = /\bRoles\s*=\s*"([^"]*)"/;
const POLICY_ARG_RE = /\bPolicy\s*=\s*"([^"]*)"/;

function authorizeEvidenceOf(attrText: string): Set<AuthzKind> {
  const kinds = new Set<AuthzKind>();
  for (const m of attrText.matchAll(/Authorize\s*(?:\(([^)]*)\))?/g)) {
    const args = m[1] ?? "";
    if (ROLES_ARG_RE.test(args)) kinds.add("role");
    const policy = POLICY_ARG_RE.exec(args)?.[1];
    if (policy) {
      const kind = classifyGuardName(policy);
      if (kind) kinds.add(kind);
    }
  }
  return kinds;
}

interface MethodAuthMeta {
  isEndpoint: boolean;
  verbTier: "read" | "write" | "unknown";
  /** Evidence from [Authorize(Roles=...)]/[Authorize(Policy=...)] alone, independent of the method body. */
  annotationEvidence: Set<AuthzKind>;
}

function extractMethodAuthMeta(attrNames: string[], attrText: string): MethodAuthMeta {
  let isEndpoint = false;
  let verbTier: MethodAuthMeta["verbTier"] = "unknown";
  for (const name of attrNames) {
    if (name in HTTP_VERB_ATTRIBUTES) { isEndpoint = true; verbTier = HTTP_VERB_ATTRIBUTES[name]; }
    if (name === "Route") isEndpoint = true;
  }
  return { isEndpoint, verbTier, annotationEvidence: authorizeEvidenceOf(attrText) };
}

function extractMethodInfo(methodDecl: SyntaxNode): LocalMethod | null {
  const nameNode = methodDecl.childForFieldName("name");
  if (!nameNode) return null;
  // Computed BEFORE the param loop (moved up from its original position
  // after it) so implicit-binding seeding below can gate on
  // authMeta.isEndpoint -- authMeta itself never depended on the params.
  const attrNames = attributeNamesOf(methodDecl);
  const attrText = methodDecl.namedChildren.filter(c => c?.type === "attribute_list").map(c => c!.text).join(" ");
  const authMeta = extractMethodAuthMeta(attrNames, attrText);
  const paramList = methodDecl.childForFieldName("parameters");
  const paramShapes: ParamShape[] = [];
  const sourceParamNames = new Set<string>();
  const numericParamNames = new Set<string>();
  const resourceIdParamNames = new Set<string>();
  if (paramList) {
    let index = 0;
    for (const param of paramList.namedChildren) {
      // tree-sitter-c-sharp mis-parses `params T[] name`: the name arrives as a bare identifier sibling
      if (param?.type === "identifier") { paramShapes.push({ name: param.text, index, isParams: /\bparams\b/.test(paramList.text), type: undefined }); index++; continue; }
      if (!param || param.type !== "parameter") continue;
      const pName = param.childForFieldName("name");
      if (!pName) { index++; continue; }
      paramShapes.push({
        name: pName.text, index, type: simpleTypeNameCS(param.childForFieldName("type")) ?? param.childForFieldName("type")?.text,
        hasDefault: param.namedChildren.some(c => c?.type === "equals_value_clause"),
        isParams: param.namedChildren.some(c => c?.type === "modifier" && c.text === "params") || /^params\b/.test(param.text),
      });
      const attrs = attributeNamesOf(param);
      const hasExplicitSource = attrs.some(a => ASP_SOURCE_ATTRIBUTES.has(a));
      // a number / bool / Guid / date cannot carry SQL, a command, a URL or a path: it is an id (BOLA, below), not injectable text
      const isNumericParam = NON_TEXT_PARAM_TYPE_RE_CS.test(param.childForFieldName("type")?.text.replace(/\s+/g, "") ?? "");
      if (hasExplicitSource && !isNumericParam) sourceParamNames.add(pName.text);
      if (hasExplicitSource && isNumericParam) numericParamNames.add(pName.text);
      if ((attrs.includes("FromRoute") || attrs.includes("FromQuery")) && RESOURCE_ID_NAME_RE.test(pName.text)) resourceIdParamNames.add(pName.text);
      // Implicit ASP.NET Core model binding (see CSHARP_SIMPLE_TYPE_RE's
      // docblock): only applies to a genuinely unattributed simple-type
      // param of a real controller action (authMeta.isEndpoint) -- a
      // private helper method's params are never HTTP-bound at all, so
      // this deliberately does NOT apply file-wide.
      if (!hasExplicitSource && attrs.length === 0 && (authMeta.isEndpoint || isConventionalActionCS(methodDecl, attrNames))) {
        const typeText = param.childForFieldName("type")?.text;
        if (typeText && (CSHARP_SIMPLE_TYPE_RE.test(typeText) || isBoundComplexTypeCS(typeText))) {
          if (!isNumericParam) sourceParamNames.add(pName.text);
          else numericParamNames.add(pName.text);
          if (RESOURCE_ID_NAME_RE.test(pName.text)) resourceIdParamNames.add(pName.text);
        }
      }
      index++;
    }
  }
  const body = methodDecl.childForFieldName("body") ?? methodDecl.namedChildren.find(c => c?.type === "arrow_expression_clause") ?? null;
  return {
    name: nameNode.text, key: nameNode.text, isStatic: modifiersOf(methodDecl).includes("static"), decl: methodDecl,
    paramShapes, sourceParamNames, numericParamNames, resourceIdParamNames, authMeta, body: body ?? null,
  };
}

/**
 * A public instance method of an MVC controller (`class HomeController : Controller`) with no verb attribute is
 * still an action: conventional routing (`{controller}/{action}/{id?}`) reaches it, and its simple-type parameters
 * are bound from the query string / form. [NonAction] opts out.
 */
function isConventionalActionCS(methodDecl: SyntaxNode, attrNames: readonly string[]): boolean {
  if (attrNames.includes("NonAction")) return false;
  const mods = methodDecl.namedChildren.filter(c => c?.type === "modifier").map(c => c!.text);
  if (!mods.includes("public") || mods.includes("static") || mods.includes("abstract") || mods.includes("override")) return false;
  const cls = methodDecl.parent?.parent;
  if (!cls || cls.type !== "class_declaration") return false;
  const name = cls.childForFieldName("name")?.text ?? "";
  const bases = cls.namedChildren.find(c => c?.type === "base_list")?.text ?? "";
  const methodName = methodDecl.childForFieldName("name")?.text ?? "";
  if (/Controller$/.test(name) && /\b(?:Controller|ControllerBase)\b/.test(bases)) return true;
  // MVC 5 / Web API 2 / Umbraco controllers, whatever the class is called
  if (/\b(?:ApiController|Controller|ControllerBase|UmbracoApiController\w*|UmbracoAuthorized\w*Controller|SurfaceController|RenderController|UmbracoController|UmbracoPageController)\b/.test(bases)) return true;
  // SignalR: every public hub method is invocable by any connected client
  if (/\b(?:Hub|DynamicHub)\b/.test(bases)) return true;
  // Razor Pages handlers
  if (/\bPageModel\b/.test(bases)) return /^On(?:Get|Post|Put|Delete|Patch)/.test(methodName);
  // ServiceStack: Get / Post / Any ... take the request DTO
  if (csFile.serviceStack && /\bService\b/.test(bases)) return /^(?:Get|Post|Put|Delete|Patch|Any|Options|Head)(?:Async)?$/.test(methodName);
  return false;
}

/** Names of properties the framework fills from the request (see SOURCE_MEMBER_ATTRS_CS): every method of the class reads them as input. */
function collectSourceMembersCS(root: SyntaxNode): Set<string> {
  const out = new Set<string>();
  for (const p of findAllNodes(root, "property_declaration")) {
    const attrs = attributeNamesOf(p);
    if (attrs.length === 0) continue;
    let hit = attrs.some(a => SOURCE_MEMBER_ATTRS_CS.has(a));
    if (!hit && attrs.includes("Parameter")) {
      let cls: SyntaxNode | null = p.parent;
      while (cls && cls.type !== "class_declaration") cls = cls.parent;
      hit = /\b(?:ComponentBase|LayoutComponentBase|IComponent)\b/.test(cls?.namedChildren.find(c => c?.type === "base_list")?.text ?? "");
    }
    const nm = p.childForFieldName("name")?.text;
    if (hit && nm) out.add(nm);
  }
  return out;
}

function collectLocalMethods(root: SyntaxNode): Map<string, LocalMethod> {
  readCsFile(root);
  const methods = new Map<string, LocalMethod>();
  for (const decl of findAllNodes(root, "method_declaration")) {
    const info = extractMethodInfo(decl);
    if (!info) continue;
    info.cls = declaringTypeNameCS(decl);
    info.ns = namespaceOfCS(root, decl);
    const generics = decl.childForFieldName("type_parameters")?.namedChildren.filter(c => c?.type === "type_parameter").length ?? 0;
    // (two methods of one class with identical signatures cannot exist; a duplicate key from a partial class keeps the first)
    info.key = `${info.ns ? info.ns + "." : ""}${info.cls ?? ""}.${info.isStatic ? "static " : ""}${info.name}${generics ? "<" + generics + ">" : ""}(${info.paramShapes.map(p => (p.isParams ? "params " : "") + (p.type ?? "?")).join(",")})`;
    if (!methods.has(info.key)) methods.set(info.key, info);
  }
  return methods;
}

/** Simple name of the class / struct / record / interface that declares `decl`. */
function declaringTypeNameCS(decl: SyntaxNode): string | undefined {
  for (let p: SyntaxNode | null = decl.parent; p; p = p.parent) {
    if (/^(?:class_declaration|struct_declaration|record_declaration|record_struct_declaration|interface_declaration)$/.test(p.type)) return p.childForFieldName("name")?.text;
  }
  return undefined;
}

/** Dotted namespace of `decl`: enclosing `namespace A.B { }` blocks, or the file's `namespace A.B;`. */
function namespaceOfCS(root: SyntaxNode, decl: SyntaxNode): string {
  const parts: string[] = [];
  for (let p: SyntaxNode | null = decl.parent; p; p = p.parent) {
    if (p.type === "namespace_declaration") { const n = p.childForFieldName("name")?.text; if (n) parts.unshift(n); }
  }
  if (parts.length) return parts.join(".");
  return root.namedChildren.find(c => c?.type === "file_scoped_namespace_declaration")?.childForFieldName("name")?.text ?? "";
}

function methodsByNameOf(localMethods: Map<string, LocalMethod>): Map<string, LocalMethod[]> {
  const out = new Map<string, LocalMethod[]>();
  for (const m of localMethods.values()) (out.get(m.name) ?? out.set(m.name, []).get(m.name)!).push(m);
  return out;
}

// ── Sink checks ──────────────────────────────────────────────────────────

const CS_FS_CLASSES = new Set(["Path", "File", "Directory", "FileInfo", "DirectoryInfo"]);
const CS_FS_TAILS = new Set([
  "ReadAllText", "ReadAllTextAsync", "WriteAllText", "WriteAllTextAsync", "ReadAllLines", "ReadLines", "WriteAllLines", "AppendAllText",
  "ReadAllBytes", "WriteAllBytes", "Open", "OpenRead", "OpenWrite", "OpenText", "Create", "CreateText", "Delete", "Copy", "Move",
  "GetFiles", "GetDirectories", "EnumerateFiles", "CreateDirectory",
]);
const CS_DAPPER_TAILS = new Set([
  "Query", "QueryAsync", "QueryFirst", "QueryFirstAsync", "QueryFirstOrDefault", "QueryFirstOrDefaultAsync", "QuerySingle",
  "QuerySingleOrDefault", "Execute", "ExecuteAsync", "ExecuteScalar", "ExecuteScalarAsync", "ExecuteReader",
]);
const CS_EVAL_OWNERS = new Set(["CSharpScript", "CSScript", "Assembly", "Activator", "AppDomain", "Type"]);
// Microsoft.Extensions.Logging / NLog / log4net / Serilog write methods, on a receiver named like a logger
const CS_LOG_TAILS = new Set([
  "Log", "LogInformation", "LogWarning", "LogError", "LogDebug", "LogTrace", "LogCritical",
  "Info", "Warn", "Error", "Debug", "Fatal", "Trace", "Information", "Warning", "Verbose",
  "InfoFormat", "WarnFormat", "ErrorFormat", "DebugFormat", "FatalFormat",
]);
const CS_LOGGER_OWNER_RE = /^_?(?:\w*[Ll]ogger|[Ll]og)$/;
const CS_EVAL_TAILS = new Set([
  "EvaluateAsync", "RunAsync", "Create", "Evaluate", "Load", "LoadFrom", "LoadFile", "UnsafeLoadFrom", "CreateInstance",
  "CreateInstanceFrom", "CreateComInstanceFrom",
]);
const CS_REGEX_STATIC_TAILS = new Set(["IsMatch", "Match", "Matches", "Replace", "Split", "Count", "EnumerateMatches"]);
const CS_SSTI_TAILS = new Set(["Parse", "ParseAsync", "Compile", "CompileRenderAsync", "RunCompile", "RunCompileAsync", "Render", "Process"]);
const CS_JWT_DECODE_RE = /FromBase64String|Base64UrlDecode|Base64UrlEncoder\s*\.\s*Decode|WebEncoders\s*\.\s*Base64UrlDecode/;
const CS_JWT_VERIFY_RE = /ValidateToken|TokenValidationParameters|VerifySignature|SignatureValid|ComputeHash|HMAC|IssuerSigningKey|RSA\b|VerifyData/i;

function lastCallNameCS(call: SyntaxNode | null | undefined): string {
  const fn = call?.childForFieldName("function");
  return fn ? stripGenerics(fn.text.split(".").pop() ?? "") : "";
}

/**
 * A call into ANOTHER class of the batch -- `_svc.Find(id)` / `this._svc.Find(id)` on an injected field or
 * primary-constructor parameter, a typed local/parameter, or a static `SqlUtil.Run(q)` -- whose parameter
 * reaches a sink inside that class (see computeCSharpMethodSinkFacts). Reported at the caller.
 */
const csFactOwnersCache = new WeakMap<object, Map<string, Set<string>>>();
/** simple class name -> the namespaces declaring a class of that name, read off the namespace-qualified fact keys. */
function csFactOwnersOf(facts: ReadonlyMap<string, unknown>): Map<string, Set<string>> {
  let owners = csFactOwnersCache.get(facts);
  if (!owners) {
    owners = new Map();
    for (const key of facts.keys()) {
      if (key.startsWith("src:")) continue;                // a return summary, not a class
      const parts = key.split(".");
      if (parts.length < 3) continue;                       // a simple `Class.Method` key carries no namespace
      const cls = parts[parts.length - 2];
      if (!/^[A-Z]/.test(cls)) continue;
      (owners.get(cls) ?? owners.set(cls, new Set()).get(cls)!).add(parts.slice(0, -2).join("."));
    }
    csFactOwnersCache.set(facts, owners);
  }
  return owners;
}
/**
 * The fact key for `Type.Method` as seen from this file. A class name declared in several namespaces is resolved the way
 * the compiler does -- the file's own namespace (and its parents), then its using directives -- and left UNRESOLVED
 * (null) when none of those picks exactly one.
 */
function csFactKeyForCall(type: string, method: string, facts: ReadonlyMap<string, unknown>, ctx: EngineCtx): string | null {
  const simple = type.split(".").pop() ?? type;
  const nss = csFactOwnersOf(facts).get(simple);
  if (!nss || nss.size <= 1) return `${simple}.${method}`;
  if (type.includes(".")) { const ns = type.split(".").slice(0, -1).join("."); return nss.has(ns) ? `${ns}.${simple}.${method}` : null; }
  const root = ctx.root;
  if (!root) return null;
  const usings = root.namedChildren.filter(c => c?.type === "using_directive").map(c => c!.namedChildren.find(x => x?.type === "qualified_name" || x?.type === "identifier")?.text ?? "").filter(Boolean);
  const own = root.namedChildren.find(c => c?.type === "file_scoped_namespace_declaration")?.childForFieldName("name")?.text
    ?? findAllNodes(root, "namespace_declaration")[0]?.childForFieldName("name")?.text ?? "";
  const matches = new Set<string>();
  for (const ns of nss) if (usings.includes(ns) || ns === own || (own && own.startsWith(ns + "."))) matches.add(ns);
  return matches.size === 1 ? `${[...matches][0]}.${simple}.${method}` : null;
}

function checkCrossFileCallCS(fn: SyntaxNode, args: SyntaxNode[], node: SyntaxNode, env: Env, ctx: EngineCtx, taintMask: TaintMaskFnCS) {
  const facts = ctx.crossFileFacts;
  if (!facts || facts.size === 0 || fn.type !== "member_access_expression") return;
  const text = calleeTextCSharp(fn);
  if (!text) return;
  const parts = text.split(".");
  if (parts.length < 2) return;
  const method = parts[parts.length - 1];
  const recv = parts[parts.length - 2];
  if (recv === "this") return;
  const type = ctx.varTypes.get(recv) ?? (/^[A-Z]/.test(recv) ? recv : undefined);
  if (!type) return;
  const key = csFactKeyForCall(stripGenerics(type), method, facts, ctx);
  if (!key) return;                       // the simple name matches several classes and nothing here says which: unknown
  const list = facts.get(key);
  if (!list) return;
  for (const fact of list) {
    // the summarised overload must be one this call can reach (parameter count with optional / params)
    if (fact.param?.arity !== undefined && !(fact.param.varargs ? args.length >= fact.param.arity - 1 : args.length <= fact.param.arity)) continue;
    // positional by order; a named argument by the parameter's name
    const byName = fact.param?.name ? args.find(a => argNameCS(a) === fact.param!.name) : undefined;
    const bound = byName ? [byName] : fact.isRest ? args.slice(fact.index) : args[fact.index] && argNameCS(args[fact.index]) === null ? [args[fact.index]] : [];
    for (const a of bound) {
      const m = taintMask(a, env);
      if (!(m & fact.sinkClass)) {
        if (wasCleared(m, fact.sinkClass)) ctx.suppressed?.push({ id: fact.id, line: lineOf(node) });
        continue;
      }
      const line = lineOf(node);
      const dedup = `${fact.id}:${line}`;
      if (ctx.seen.has(dedup)) return;
      ctx.seen.add(dedup);
      const source = a.text.replace(/\s+/g, " ");
      const via = fact.via.length > 1 ? ` (${fact.via.map(displayFnName).join(" -> ")})` : "";
      // The caller's path to this call (the generic builder closes on the call itself), then the callee's own.
      csTraceRoot = rootOfCS(node);
      const callerTrace = buildBackwardTraceGeneric(ctx.filePath, node, source, key, csTraceResolver);
      callerTrace[callerTrace.length - 1] = { ...callerTrace[callerTrace.length - 1], snippet: `${recv}.${method}(...)` };
      const trace = crossFileTrace(callerTrace, key, fact);
      ctx.findings.push({
        id: fact.id as AstTaintCSharpId, line, sourceExpr: source, sinkExpr: `${key}() -> ${fact.sinkExpr}`,
        detail: `Tainted expression '${source}' is passed to ${key}(...), which reaches ${fact.sinkExpr}(...) at ${fact.file}:${fact.line} [crosses file boundary via ${type}${via}] — real data-flow match across files, not a line-pattern guess`,
        trace,
        calleeSink: { file: fact.file, line: fact.line, sinkExpr: fact.sinkExpr, via: fact.via },
      });
      return;
    }
  }
}

/** The variable a call's value is bound to, directly or through path wrappers (`var p = Path.GetFullPath(<call>)`), else null. */
function boundVariableOfCS(call: SyntaxNode): string | null {
  let cur: SyntaxNode = call;
  for (let p = cur.parent; p; cur = p, p = p.parent) {
    if (p.type === "argument" || p.type === "argument_list") continue;
    if (p.type === "invocation_expression" && /^Path\.(?:GetFullPath|Combine|Join)$/.test(calleeTextCSharp(p.childForFieldName("function") ?? p) ?? "")) continue;
    if (p.type === "equals_value_clause") return p.parent?.namedChildren.find(c => c?.type === "identifier")?.text ?? null;
    if (p.type === "assignment_expression" && p.childForFieldName("left")?.type === "identifier") return p.childForFieldName("left")!.text;
    return null;
  }
  return null;
}

/** Is `name` later passed to a file operation this engine models (File/Directory/FileInfo calls, ExtractToFile, PhysicalFile)? */
function boundPathReachesFsSinkCS(name: string, after: SyntaxNode): boolean {
  let scope: SyntaxNode | null = after.parent;
  while (scope && !/^(?:method_declaration|constructor_declaration|local_function_statement|lambda_expression)$/.test(scope.type)) scope = scope.parent;
  if (!scope) return false;
  const mentions = new RegExp(`\\b${name}\\b`);
  const calls: SyntaxNode[] = [];
  const visit = (n: SyntaxNode) => { if (n.type === "invocation_expression" && n.startIndex > after.endIndex) calls.push(n); for (const c of n.namedChildren) if (c) visit(c); };
  visit(scope);
  return calls.some(c => {
    const t = calleeTextCSharp(c.childForFieldName("function") ?? c) ?? "";
    const parts = t.split(".");
    const tail = parts[parts.length - 1], owner = parts[parts.length - 2] ?? "";
    const fsCall = (CS_FS_CLASSES.has(owner) && owner !== "Path" && CS_FS_TAILS.has(tail)) || tail === "ExtractToFile" || tail === "PhysicalFile";
    return fsCall && argListOfCSharp(c).some(a => mentions.test(a.text));
  });
}

/** An argument written `name: value` (argListOfCSharp hands back the value; its parent holds the name). */
const isNamedArgCS = (a: SyntaxNode): boolean => a.parent?.type === "argument" && /^\s*@?[A-Za-z_]\w*\s*:(?!:)/.test(a.parent.text);

/** `Base b = new Concrete()` in the call's own method: the class a virtual call on `b` dispatches to, if only one. */
function concreteTypeOfCS(recv: string, at: SyntaxNode): string | undefined {
  let m: SyntaxNode | null = at.parent;
  while (m && !/^(?:method_declaration|constructor_declaration|local_function_statement)$/.test(m.type)) m = m.parent;
  if (!m || !/^[A-Za-z_]\w*$/.test(recv)) return undefined;
  const types = new Set([...m.text.matchAll(new RegExp(`\\b${recv}\\s*=\\s*new\\s+([A-Za-z_][\\w.]*)\\s*[(<{]`, "g"))].map(x => x[1]));
  return types.size === 1 ? [...types][0] : undefined;
}

/** Proof pass: what this call passes to another class's method (`Svc.Run(q)`, `_repo.Find(id)`), by parameter. */
function recordCallArgsCS(fn: SyntaxNode, args: SyntaxNode[], node: SyntaxNode, env: Env, ctx: EngineCtx, taintMask: TaintMaskFnCS) {
  const out = ctx.callArgsOut;
  if (!out || fn.type !== "member_access_expression") return;
  const parts = (calleeTextCSharp(fn) ?? "").split(".");
  if (parts.length < 2) return;
  const method = parts[parts.length - 1], recv = parts[parts.length - 2];
  if (recv === "this" || recv === "base") return;
  const type = concreteTypeOfCS(recv, node) ?? ctx.varTypes.get(recv) ?? (/^[A-Z]/.test(recv) ? recv : undefined);
  if (!type) return;
  const key = `${stripGenerics(type).split(".").pop()}.${method}`;
  const slot = out.get(key) ?? new Map<number, number>();
  // a named argument (`Run(query: q)`) may bind any parameter
  if (args.some(isNamedArgCS)) slot.set(-1, ALL);
  args.forEach((a, i) => slot.set(i, (slot.get(i) ?? 0) | (filledObjectCS(a, node) ? ALL : taintMask(a, env))));
  out.set(key, slot);
}

/** An object variable its method fills in (`box.Field = x`, `list[i] = x`, `list.Add(x)`): the engine does not
 * follow that into the object's own mask, so what it carries to a callee is unknown. */
function filledObjectCS(arg: SyntaxNode, at: SyntaxNode): boolean {
  if (arg.type !== "identifier") return false;
  let m: SyntaxNode | null = at.parent;
  while (m && !/^(?:method_declaration|constructor_declaration|local_function_statement|lambda_expression)$/.test(m.type)) m = m.parent;
  const v = arg.text;
  return !!m && new RegExp(`\\b${v}\\s*(?:\\.\\s*\\w+|\\[[^\\]]*\\])\\s*(?:[+]?=(?!=))|\\b${v}\\s*\\.\\s*(?:Add\\w*|Insert\\w*|Push|Enqueue|Append\\w*|Set\\w*|Put)\\s*\\(`).test(m.text);
}

/**
 * Is `owner` (a variable named like a connection) plausibly a database connection? Its declared type, in the
 * scope being walked, decides when it is known: a class of this file, or any type that is not a connection / DbContext
 * / transaction, is not what Dapper extends. Unknown types keep the name heuristic.
 */
function dapperReceiverPlausibleCS(owner: string, ctx: EngineCtx): boolean {
  const t = ctx.varTypes.get(owner);
  if (!t) return true;
  if (ctx.root && csSupersOf(ctx.root).has(t)) return false;
  return /Connection|IDb|DbContext|Transaction|Database|Sql/i.test(t);
}

/**
 * The expression that chose what a reflective call acts on: the name given to the lookup (`t.GetMethod(method)` ->
 * `method`), or -- when the type itself was looked up from a name (`var t = Type.GetType(cls)`) -- that type name.
 */
function reflectionLookupSourceCS(lookup: SyntaxNode, at: SyntaxNode): string | undefined {
  const fn = lookup.childForFieldName("function");
  const recv = fn?.type === "member_access_expression" ? fn.childForFieldName("expression") : null;
  const typeDef = recv?.type === "identifier" ? lastAssignmentCS(recv.text, at) : recv;
  if (typeDef?.type === "invocation_expression" && /(?:^|\.)GetType$/.test(typeDef.childForFieldName("function")?.text ?? "")) {
    const typeName = argListOfCSharp(typeDef)[0];
    if (typeName) return typeName.text;
  }
  return argListOfCSharp(lookup)[0]?.text;
}

const FLURL_TAILS_CS = new Set(["GetAsync", "GetStringAsync", "GetJsonAsync", "GetBytesAsync", "GetStreamAsync", "PostAsync", "PostJsonAsync", "PostStringAsync",
  "PostUrlEncodedAsync", "PutAsync", "PutJsonAsync", "PatchJsonAsync", "DeleteAsync", "HeadAsync", "DownloadFileAsync", "SendAsync"]);
const DYNAMIC_LINQ_TAILS_CS = new Set(["Where", "OrderBy", "ThenBy", "Select", "SelectMany", "GroupBy", "Any", "All", "Count", "Sum", "Min", "Max", "Average"]);
const ORMLITE_TAILS_CS = new Set(["Select", "SelectLazy", "Single", "Exists", "Count", "SqlList", "SqlColumn", "SqlScalar", "ExecuteSql", "Scalar", "Column", "Lookup", "Dictionary"]);

/** `new XmlSerializer(typeof(T))` (also DataContract*): the type is fixed in the code, the payload cannot choose one. */
function typedSerializerCS(receiver: SyntaxNode | null, at: SyntaxNode): boolean {
  const def = receiver?.type === "identifier" ? lastAssignmentCS(receiver.text, at) : receiver;
  if (def?.type !== "object_creation_expression") return false;
  const type = stripGenerics(def.childForFieldName("type")?.text ?? "").split(".").pop() ?? "";
  return /^(?:XmlSerializer|DataContractSerializer|DataContractJsonSerializer)$/.test(type) && /^typeof\s*\(/.test(argListOfCSharp(def)[0]?.text ?? "");
}

function checkCallSink(
  fn: SyntaxNode, args: SyntaxNode[], node: SyntaxNode, env: Env, ctx: EngineCtx, taintMask: TaintMaskFnCS,
) {
  recordCallArgsCS(fn, args, node, env, ctx, taintMask);
  checkCrossFileCallCS(fn, args, node, env, ctx, taintMask);
  // A call chained off another call (`t.GetMethod(m).Invoke(...)`, `new HttpClient().GetStringAsync(u)`) has no
  // dotted root; it still has a method name to match.
  const text = calleeTextCSharp(fn)
    ?? (fn.type === "member_access_expression" ? "_." + stripGenerics(fn.childForFieldName("name")?.text ?? "") : null);
  if (!text) return;
  const parts = text.split(".");
  const tail = parts[parts.length - 1];
  const rootVar = parts[0];
  // The class the static call is made on: `System.IO.File.ReadAllText` -> File, `Regex.IsMatch` -> Regex.
  const owner = parts.length >= 2 ? parts[parts.length - 2] : "";
  const sinkModel = sinkModelFor("cs", owner ? `${owner}.${tail}` : tail);
  const argMasks = args.map(a => taintMask(a, env));
  // ArrayPool.Shared.Rent(n) / GC.AllocateUninitializedArray<T>(n) / Array.CreateInstance(T, n) / Enumerable.Repeat(x, n) / s.PadLeft(n)
  const sizeAtCS = /^(?:Rent|AllocateUninitializedArray|AllocateArray|PadLeft|PadRight)$/.test(tail) ? 0
    : (tail === "CreateInstance" && owner === "Array") || (tail === "Repeat" && owner === "Enumerable") || (tail === "Resize" && owner === "Array") ? 1 : -1;
  if (sizeAtCS >= 0 && args[sizeAtCS] && isSizeTaint(argMasks[sizeAtCS])) {
    emit(ctx, "integer-overflow", node, args[sizeAtCS].text, text, undefined, sizeDetailCS(args[sizeAtCS].text, `${text}(...)`));
  }
  const combined = argMasks.reduce((m, x) => m | x, 0);
  const firstIdx = argMasks.findIndex(m => (m & ALL) !== 0);
  const sourceExpr = firstIdx >= 0 ? args[firstIdx].text : text;
  // Each sink is gated on ITS OWN class (an HtmlEncode no longer hides a
  // SQL/command/path sink); a value tainted-then-positively-cleared for the
  // sink's class records a suppression instead (regex-layer veto).
  const fire = (id: AstTaintCSharpId, mask: number = combined, source: string = sourceExpr) => {
    const cls = classOf(id);
    if (mask & cls) emit(ctx, id, node, source, text);
    else if (wasCleared(mask, cls)) ctx.suppressed?.push({ id, line: lineOf(node) });
    if (ctx.proof && !(mask & ALL)) recordProofCS(ctx, id, node, args);
  };
  // Only the argument(s) that can be exploited: the SQL text (not the parameters array), the URL of a
  // request (not its content), the path(s) of a file operation (not the contents or content type).
  const fireArgs = (id: AstTaintCSharpId, idxs: readonly number[]) => {
    const present = idxs.filter(i => i < args.length);
    if (present.length === 0) return;
    const mask = present.reduce((m, i) => m | argMasks[i], 0);
    const culprit = present.find(i => argMasks[i] & ALL) ?? present[0];
    fire(id, mask, args[culprit].text);
  };
  const receiver = fn.type === "member_access_expression" ? fn.childForFieldName("expression") : null;
  // Looking a member up (GetMethod / GetProperty / GetField, Type.GetType) runs and writes nothing: the finding is at the
  // Invoke / SetValue on what was looked up -- directly (`t.GetMethod(n).Invoke(...)`) or through the variable it was kept in
  // (`var m = t.GetMethod(n); m.Invoke(...)`).
  const lookedUp = receiver?.type === "identifier" ? lastAssignmentCS(receiver.text, node) : receiver;
  const reflective = lookedUp?.type === "invocation_expression" && CS_REFLECTION_LOOKUPS.has(lastCallNameCS(lookedUp));

  // sql-injection: EF Core raw-SQL calls (arg-tainted) and ADO.NET
  // SqlCommand receiver-tainted (tracked via env at the SqlCommand-typed
  // local declaration site, mirroring astTaintJava.ts's ObjectInputStream
  // readObject pattern).
  if (ctx.facts?.flurl && receiver && FLURL_TAILS_CS.has(tail)) {
    // Flurl extends string: `url.GetStringAsync()` -- the receiver is the URL requested
    fire("ssrf", taintMask(receiver, env), receiver.text);
  } else if (tail === "FromSqlRaw" || tail === "ExecuteSqlRaw" || tail === "ExecuteSqlRawAsync" || tail === "SqlQueryRaw") {
    // (sql, params object[] parameters): the parameters are bound, the parameterised form is the safe one.
    fireArgs("sql-injection", [0]);
  } else if (ctx.facts?.dynLinq && DYNAMIC_LINQ_TAILS_CS.has(tail) && args[0] && args[0].type !== "lambda_expression") {
    // System.Linq.Dynamic.Core: the string is a query expression, parsed and run
    fireArgs("sql-injection", [0]);
  } else if (ctx.facts?.nhibernate && /^(?:Restrictions|Expression|Projections)$/.test(owner) && /^(?:Sql|SqlProjection|SqlGroupProjection)$/.test(tail) && args[0]) {
    fireArgs("sql-injection", [0]);
  } else if (ctx.facts?.ormlite && ORMLITE_TAILS_CS.has(tail) && /^(?:db|_db|dbConn|conn|connection)$/i.test(owner) && args[0] && args[0].type !== "lambda_expression") {
    fireArgs("sql-injection", [0]);
  } else if (tail === "AddMarkupContent" && args[1]) {
    // Blazor RenderTreeBuilder.AddMarkupContent(sequence, markup): raw HTML
    fireArgs("xss", [1]);
  } else if (tail === "Create" && (owner === "MvcHtmlString" || owner === "HtmlString")) {
    fireArgs("xss", [0]);
  } else if ((tail === "InvokeVoidAsync" || tail === "InvokeAsync") && args[0]) {
    // Blazor JS interop: a tainted function name runs any JS; eval / Function / setTimeout run their text argument
    const fnName = csStringValue(args[0]);
    if (fnName === null) fireArgs("eval-exec", [0]);
    else if (/^(?:window\.)?(?:eval|Function|setTimeout|setInterval)$/.test(fnName)) fireArgs("eval-exec", [1]);
  } else if (tail === "RenderStringAsync" && args[0]) {
    // OrchardCore ILiquidTemplateManager.RenderStringAsync(template, ...)
    fireArgs("ssti", [0]);
  } else if ((tail === "DeserializeObject" || tail === "Deserialize") && receiver?.type === "identifier" && /SimpleTypeResolver/.test(lastAssignmentCS(receiver.text, node)?.text ?? "")) {
    // JavaScriptSerializer with a SimpleTypeResolver instantiates the type named in the payload
    fireArgs("insecure-deserialization", [0]);
  } else if ((tail === "ExecuteReader" || tail === "ExecuteNonQuery" || tail === "ExecuteScalar" || tail === "ExecuteReaderAsync"
              || tail === "ExecuteNonQueryAsync" || tail === "ExecuteScalarAsync" || tail === "Fill")
             && CS_SQL_COMMAND_TYPES.has(ctx.varTypes.get(rootVar) ?? "")) {
    fire("sql-injection", env.get(rootVar) ?? 0, rootVar);
    // the command was created with constant text: the regex layer's "input near a query" heuristic is wrong here
    const created = lastAssignmentCS(rootVar, node);
    const commandText = created?.type === "object_creation_expression" ? argListOfCSharp(created)[0] : undefined;
    if (commandText && !(env.get(rootVar) ?? 0) && provenConstantCS(commandText, node)) ctx.suppressed?.push({ id: "sql-injection", line: lineOf(node) });
  } else if (CS_DAPPER_TAILS.has(tail) && owner && /conn|db|sql|database/i.test(owner) && args[0]
             && dapperReceiverPlausibleCS(owner, ctx)) {
    fire("sql-injection", argMasks[0] ?? 0, args[0].text);
  } else if (tail === "Start" && owner === "Process") {
    checkProcessArgsCS(args, argMasks, (id, idx) => fireArgs(id, [idx]));
  } else if (tail === "Raw" && owner === "Html") {
    fire("xss");
  } else if ((tail === "Write" || tail === "WriteAsync") && (owner === "Response" || owner === "Body" || !!ctx.responseNames?.has(owner))) {
    fire("xss");
  } else if ((tail === "AddHeader" || tail === "AppendHeader") && (owner === "Response" || !!ctx.responseNames?.has(owner))) {
    // System.Web HttpResponse.AddHeader(name, value): a CR/LF in either splits the response
    fireArgs("header-injection", [0, 1]);
  } else if (tail === "CompileAssemblyFromSource" || tail === "CompileAssemblyFromDom") {
    // CodeDomProvider.CompileAssemblyFromSource(parameters, source...): the source is compiled and run
    fireArgs("eval-exec", args.map((_, i) => i).slice(1));
  } else if ((tail === "Content" || (owner === "Results" && tail === "Text")) && (() => { const ct = args[1] ? csStringValue(args[1]) : null; return ct === null || /html|xml|svg/i.test(ct); })()) {
    // ControllerBase.Content(html, contentType) -- ASP.NET Core's
    // return-raw-HTML helper. Bare call (no rootVar prefix beyond
    // "Content" itself); the common real shape is a concatenated HTML
    // string, already resolved by taintMask's recursive binary_expression walk.
    fire("xss", argMasks[0] ?? 0, args[0]?.text ?? sourceExpr);
  } else if (sinkModel) {
    // HttpClient/WebClient requests, WebClient.OpenRead, WebRequest.Create (models/sinks.ts)
    fireArgs(sinkModel.model.rule as AstTaintCSharpId, sinkModel.positions);
  } else if (tail === "Combine" && owner === "Path") {
    // `var p = Path.GetFullPath(Path.Combine(dir, name))`: building a path reads nothing -- p is judged (with any
    // StartsWith check on it) at the file call that uses it, which then also answers for the regex layer here
    const bound = boundVariableOfCS(node);
    if (!bound) fire("path-traversal");
    else if (boundPathReachesFsSinkCS(bound, node)) ctx.suppressed?.push({ id: "path-traversal", line: lineOf(node) });
  } else if (CS_FS_CLASSES.has(owner) && CS_FS_TAILS.has(tail)) {
    fireArgs("path-traversal", tail === "Copy" || tail === "Move" ? [0, 1] : [0]);
  } else if (tail === "PhysicalFile") {
    // ControllerBase.PhysicalFile(path, contentType) -- ASP.NET Core's
    // file-serving helper, a distinct sink shape from the System.IO.File/
    // Path static-class checks above (an instance-method call with no
    // meaningful rootVar of its own).
    fireArgs("path-traversal", [0]);
  } else if (tail === "Deserialize" && !/^(?:System\.Text\.Json\.)?JsonSerializer$/.test(owner) && !typedSerializerCS(receiver, node)) {
    // (System.Text.Json's static JsonSerializer binds to the declared type only -- no type names in the payload)
    fireArgs("insecure-deserialization", [0]);
  } else if ((tail === "DeserializeObject" || tail === "PopulateObject") && args.some(a => /TypeNameHandling\s*\.\s*(?:All|Auto|Objects|Arrays)/.test(a.text))) {
    fire("insecure-deserialization", argMasks[0] ?? 0, args[0]?.text ?? sourceExpr);
  } else if (tail === "Redirect" || tail === "RedirectPermanent" || tail === "AsRedirect" || tail === "NavigateTo") {
    fireArgs("open-redirect", [0]);
  } else if ((tail === "Compile" && owner === "XPathExpression") || tail === "SelectNodes" || tail === "SelectSingleNode"
             || tail === "XPathSelectElements" || tail === "XPathSelectElement" || tail === "XPathEvaluate") {
    // (xpath[, namespaceManager | resolver]): the expression only.
    fireArgs("xpath-injection", [0]);
  } else if (/ldap/i.test(rootVar) && /^(?:Search|FindOne|FindAll)$/i.test(tail)) {
    // Call-shaped LDAP sink -- a custom helper (LdapHelper.Search(filter),
    // Ldap.FindOne(...)), distinct from the DirectorySearcher.Filter
    // property-assignment shape handled structurally in
    // walkForDeclarationsAndSinks below. Real System.DirectoryServices
    // code has no fixed "Search" method name to allowlist exactly, so
    // this is a rootVar-name heuristic (same reasoning as the BOLA
    // lookup-name broadening below) rather than a class allowlist.
    fire("ldap-injection");
  } else if (owner === "Headers" && (tail === "Add" || tail === "Append" || tail === "TryAdd" || tail === "Set")) {
    fire("header-injection");
  } else if (CS_LOG_TAILS.has(tail) && CS_LOGGER_OWNER_RE.test(owner)) {
    // _logger.LogWarning("... " + input) / IO.Logger.Log(level, e, msg): a CR/LF in it forges a separate log entry.
    // An anonymous object (`new { user }`) is structured context, serialized with its strings quoted.
    fireArgs("log-injection", args.map((_, i) => i).filter(i => args[i].type !== "anonymous_object_creation_expression"));
  } else if (CS_EVAL_OWNERS.has(owner) && CS_EVAL_TAILS.has(tail) && args[0]) {
    // Activator.CreateInstance(assemblyName, typeName): either names what gets instantiated
    if (tail === "CreateInstance" || tail === "CreateInstanceFrom") fireArgs("eval-exec", args.map((_, i) => i).slice(0, 2));
    else fire("eval-exec", argMasks[0] ?? 0, args[0].text);
  } else if (tail === "Invoke" && reflective) {
    fire("eval-exec", taintMask(receiver!, env), reflectionLookupSourceCS(lookedUp!, node) ?? receiver!.text);
  } else if (tail === "SetValue" && reflective) {
    fire("mass-assignment", taintMask(receiver!, env), reflectionLookupSourceCS(lookedUp!, node) ?? receiver!.text);
  } else if (owner === "Regex" && CS_REGEX_STATIC_TAILS.has(tail) && args[1] && !/Regex\s*\.\s*Escape\s*\(/.test(args[1].text)) {
    fire("redos", argMasks[1] ?? 0, args[1].text);
  } else if (CS_TEMPLATE_ROOT_RE.test(owner) && CS_SSTI_TAILS.has(tail) && args[0]) {
    fire("ssti", argMasks[0] ?? 0, args[0].text);
  } else if (CS_NOSQL_TAILS.has(tail) && receiver && /coll|mongo/i.test(receiver.text)) {
    fire("nosql-injection", argMasks[0] ?? 0, args[0]?.text ?? sourceExpr);
  } else if (tail === "Parse" && owner === "BsonDocument") {
    fire("nosql-injection", argMasks[0] ?? 0, args[0]?.text ?? sourceExpr);
  } else if ((tail === "ReadJwtToken" || tail === "ReadToken") && !/ValidateToken|TokenValidationParameters/.test(enclosingMethodCS(node)?.text ?? "")) {
    // (validation counts only in the method that reads the token: a ValidateToken elsewhere in the file validates a different token)
    fire("jwt-none-alg", argMasks[0] ?? 0, args[0]?.text ?? sourceExpr);
  }
}

const SHELL_PROGRAMS_CS = /^(?:.*[\\/])?(?:cmd|cmd\.exe|powershell|powershell\.exe|pwsh|pwsh\.exe|sh|bash|zsh)$/i;

/**
 * Process.Start(fileName[, arguments]) / new ProcessStartInfo(fileName[, arguments]). With the .NET Core default
 * (UseShellExecute = false) no shell runs: `arguments` is split into argv for the program, so a tainted
 * arguments string is ARGUMENT injection -- unless the program is itself a shell, whose arguments are a
 * command. A tainted file name (or a whole ProcessStartInfo) is command injection.
 */
function checkProcessArgsCS(
  args: SyntaxNode[], argMasks: number[], fire: (id: AstTaintCSharpId, idx: number) => void,
) {
  if (!args[0]) return;
  if (argMasks[0] & ALL) { fire("command-injection", 0); return; }
  if (!args[1] || !(argMasks[1] & ALL)) {
    if (argMasks[0] || argMasks[1]) fire("command-injection", argMasks[0] ? 0 : 1);   // cleared taint -> suppression
    return;
  }
  const program = /^@?"(.*)"$/.exec(args[0].text)?.[1];
  fire(program !== undefined && SHELL_PROGRAMS_CS.test(program) ? "command-injection" : "argument-injection", 1);
}

/** `new ClassName(taintedArg)` -- the constructor-call-itself-is-the-sink
 * shape, mirroring astTaintGo.ts's checkNewExpressionSink. */
const isSizeTaint = (m: number) => (m & SinkClass.CONTROL) !== 0 && (m & INJECTION) === 0;
/** What a request-chosen size does when it reaches an allocator. */
function sizeDetailCS(src: string, sink: string): string {
  return `Attacker-controlled size '${src.slice(0, 60)}' is handed to ${sink} with no upper bound checked first — one request can exhaust memory (or overflow to a negative size); cap it (if (n > Max) ...) or use Math.Min`;
}

function checkNewExpressionSink(node: SyntaxNode, env: Env, ctx: EngineCtx, taintMask: TaintMaskFnCS) {
  const typeNode = node.childForFieldName("type");
  const className = typeNode ? stripGenerics(typeNode.text).split(".").pop() ?? null : null;
  if (!className) return;
  const args = argListOfCSharp(node);
  const argMasks = args.map(a => taintMask(a, env));
  // new List<T>(n) / new StringBuilder(n) / new MemoryStream(n) / new string('x', n): the request picks the allocation size
  const sizeIdxNew = /^(?:List|Dictionary|HashSet|Queue|Stack|StringBuilder|MemoryStream|ArrayList|SortedSet|BitArray)$/.test(className) ? 0 : className === "string" || className === "String" ? 1 : -1;
  if (sizeIdxNew >= 0 && args[sizeIdxNew] && isSizeTaint(argMasks[sizeIdxNew])) {
    emit(ctx, "integer-overflow", node, args[sizeIdxNew].text, `new ${className}`, undefined, sizeDetailCS(args[sizeIdxNew].text, `new ${className}(...)`));
  }
  // command text built only from constants: the regex layer's "input near a query" heuristic is wrong here
  if (CS_SQL_COMMAND_TYPES.has(className) && args[0] && provenConstantCS(args[0], node)) ctx.suppressed?.push({ id: "sql-injection", line: lineOf(node) });
  if (ctx.proof && CS_SQL_COMMAND_TYPES.has(className) && args[0] && !(argMasks[0] & ALL)) recordProofCS(ctx, "sql-injection", node, [args[0]]);
  // Any bit (taint OR shadow) counts so a tainted-then-sanitized value
  // still reaches the suppression record below.
  const firstIdx = argMasks.findIndex(m => m !== 0);
  if (firstIdx < 0) return;
  const sinkModel = sinkModelFor("cs", `new ${className}`);
  const fire = (id: AstTaintCSharpId, idx: number = firstIdx) => {
    const m = argMasks[idx] ?? 0;
    const cls = classOf(id);
    if (m & cls) emit(ctx, id, node, args[idx].text, `new ${className}`);
    else if (wasCleared(m, cls)) ctx.suppressed?.push({ id, line: lineOf(node) });
  };
  if (className === "ProcessStartInfo") checkProcessArgsCS(args, argMasks, (id, idx) => fire(id, idx));
  // `new SqlCommand(q, conn).ExecuteScalar()` -- built inline; a declared command is reported at its Execute* call instead.
  else if (CS_SQL_COMMAND_TYPES.has(className) && node.parent?.type !== "equals_value_clause" && node.parent?.type !== "assignment_expression") fire("sql-injection", 0);
  // new HttpRequestMessage(method, url) (models/sinks.ts)
  else if (sinkModel && sinkModel.positions.every(p => p < args.length)) { for (const p of sinkModel.positions) fire(sinkModel.model.rule as AstTaintCSharpId, p); }
  else if (className === "RedirectResult") fire("open-redirect", 0);
  else if (className === "HtmlString" || className === "MarkupString") fire("xss", 0);
  else if (className === "RestClient" || className === "FlurlClient") fire("ssrf", 0);
  else if (className === "StringContent" && args.slice(1).some(a => /html/i.test(a.text))) fire("xss", 0);
  else if (className === "Regex") fire("redos", 0);
  else if (className === "DirectorySearcher" || className === "SearchRequest") fire("ldap-injection", 0);
  // new HttpCookie(name, value): both go into a Set-Cookie header -- a CR/LF splits the response
  else if (className === "HttpCookie") { if (argMasks[0] & classOf("header-injection")) fire("header-injection", 0); else if (args[1]) fire("header-injection", 1); }
  else if ((className === "FileStream" || className === "StreamReader" || className === "StreamWriter" || className === "FileInfo" || className === "DirectoryInfo")
           && args[0] && !/(?:^|\.)Request\.Body$|Stream\b/.test(args[0].text)) fire("path-traversal", 0);
}

// ── Narrow validation guards ────────────────────────────────────────────────
// Same policy as every other engine: only unambiguous proofs that a bare
// identifier is safe -- literal equality, membership in a literal collection,
// strict numeric parses (`int.TryParse`), strict numeric type tests (`x is
// int`), literal patterns (`x is "a" or "b"`). NOT recognized: regex matches,
// prefix checks, custom validators.

const STRICT_PARSE_TYPES_CS = new Set([
  "int", "long", "short", "byte", "sbyte", "uint", "ulong", "ushort", "double", "float", "decimal", "bool",
  "Int16", "Int32", "Int64", "UInt16", "UInt32", "UInt64", "Double", "Single", "Decimal", "Boolean", "Byte", "SByte", "Guid",
]);

function isLiteralCS(n: SyntaxNode): boolean {
  if (n.type === "parenthesized_expression") return !!n.namedChildren[0] && isLiteralCS(n.namedChildren[0]);
  return [
    "string_literal", "verbatim_string_literal", "raw_string_literal", "integer_literal", "real_literal",
    "character_literal", "boolean_literal",
  ].includes(n.type);
}

/** An initializer_expression whose every element is a literal. */
function isLiteralInitializerCS(n: SyntaxNode | null | undefined): boolean {
  if (!n || n.type !== "initializer_expression") return false;
  const els = n.namedChildren.filter((c): c is SyntaxNode => !!c);
  return els.length > 0 && els.every(isLiteralCS);
}

/** `new[] {"a","b"}`, `new string[] {...}`, `new List<string> {...}`, `new HashSet<string>(new[]{...})`,
 * `{ "a", "b" }` (field initializer), C# 12 `["a","b"]`, or an identifier EVERY binding of which,
 * file-wide, is such a literal (a name that is ever rebound to something else is not trusted). */
function isLiteralCollectionCS(n: SyntaxNode, root: SyntaxNode | undefined, depth = 0): boolean {
  switch (n.type) {
    case "initializer_expression":
      return isLiteralInitializerCS(n);
    case "collection_expression": {
      const els = n.namedChildren.filter((c): c is SyntaxNode => !!c);
      return els.length > 0 && els.every(isLiteralCS);
    }
    case "implicit_array_creation_expression":
    case "array_creation_expression":
      return isLiteralInitializerCS(n.namedChildren.find(c => c?.type === "initializer_expression"));
    case "object_creation_expression": {
      const init = n.namedChildren.find(c => c?.type === "initializer_expression");
      if (init) return isLiteralInitializerCS(init);
      const args = argListOfCSharp(n);
      return args.length === 1 && isLiteralCollectionCS(args[0], root, depth + 1);
    }
    case "identifier": {
      if (!root || depth > 0) return false;
      const bindings: SyntaxNode[] = [];
      let opaque = false;
      const visit = (x: SyntaxNode) => {
        if (x.type === "variable_declarator") {
          const name = x.namedChildren.find(c => c?.type === "identifier");
          if (name?.text === n.text) {
            const init = x.namedChildren.find(c => c?.type === "equals_value_clause")?.namedChildren[0];
            if (init) bindings.push(init); else opaque = true;
          }
        } else if (x.type === "assignment_expression") {
          const left = x.childForFieldName("left");
          if (left?.type === "identifier" && left.text === n.text) opaque = true; // rebound after declaration
        }
        for (const c of x.namedChildren) if (c) visit(c);
      };
      visit(root);
      return !opaque && bindings.length > 0 && bindings.every(b => isLiteralCollectionCS(b, root, depth + 1));
    }
    default:
      return false;
  }
}

/** `"a"`, `"a" or "b"`, `("a" or "b")` -- a pattern made only of literal constants. */
function isLiteralPatternCS(p: SyntaxNode): boolean {
  if (p.type === "constant_pattern") return !!p.namedChildren[0] && isLiteralCS(p.namedChildren[0]);
  if (p.type === "or_pattern") {
    const parts = p.namedChildren.filter((c): c is SyntaxNode => !!c);
    return parts.length > 0 && parts.every(isLiteralPatternCS);
  }
  if (p.type === "parenthesized_pattern") return !!p.namedChildren[0] && isLiteralPatternCS(p.namedChildren[0]);
  return false;
}

function invertCS(g: Guard): Guard {
  return { ...g, holds: g.holds === "true" ? "false" : "true" };
}

/** Case/whitespace normalizers a check may wrap its variable in. */
const CS_NORMALIZERS_RE = /^(?:ToLower|ToUpper|ToLowerInvariant|ToUpperInvariant|Trim|TrimStart|TrimEnd)$/;

/** The variable a check is about: `x`, `x?.ToLower()`, `x.Trim()`, `x ?? ""`. */
function guardedIdentifierCS(n: SyntaxNode | null | undefined): string | null {
  let cur = n ?? null;
  for (let i = 0; cur && i < 4; i++) {
    if (cur.type === "identifier") return cur.text;
    if (cur.type === "parenthesized_expression") { cur = cur.namedChildren[0] ?? null; continue; }
    if (cur.type === "binary_expression" && cur.childForFieldName("operator")?.type === "??") { cur = cur.childForFieldName("left"); continue; }
    const bindingName = (b: SyntaxNode | null | undefined) => (b?.type === "member_binding_expression" ? b.namedChildren[b.namedChildren.length - 1]?.text ?? null : null);
    // x.ToLower() / x?.ToLower() (an invocation whose function is the conditional access)
    if (cur.type === "invocation_expression") {
      const fn = cur.childForFieldName("function");
      let name: string | null = null, next: SyntaxNode | null = null;
      if (fn?.type === "member_access_expression") { name = fn.childForFieldName("name")?.text ?? null; next = fn.childForFieldName("expression"); }
      else if (fn?.type === "conditional_access_expression") { name = bindingName(fn.namedChildren[fn.namedChildren.length - 1]); next = fn.childForFieldName("condition") ?? fn.namedChildren[0] ?? null; }
      if (!name || !CS_NORMALIZERS_RE.test(name)) return null;
      cur = next;
      continue;
    }
    return null;
  }
  return null;
}

/** The value `name` was last bound to before `at` in its method (`var x = v` / `x = v`), or null. */
function lastAssignmentCS(name: string, at: SyntaxNode): SyntaxNode | null {
  let scope: SyntaxNode | null = at.parent;
  while (scope && !/^(?:method_declaration|constructor_declaration|local_function_statement|lambda_expression|accessor_declaration)$/.test(scope.type)) scope = scope.parent;
  if (!scope) return null;
  let best: SyntaxNode | null = null;
  const visit = (n: SyntaxNode) => {
    if (n.startIndex >= at.startIndex) return;
    if (n.type === "variable_declarator" && n.namedChildren.find(c => c?.type === "identifier")?.text === name) {
      best = n.namedChildren.find(c => c?.type === "equals_value_clause")?.namedChildren[0] ?? null;
    } else if (n.type === "assignment_expression" && n.childForFieldName("left")?.text === name) {
      best = n.childForFieldName("right");
    }
    for (const c of n.namedChildren) if (c) visit(c);
  };
  visit(scope);
  return best;
}

/** A value built only from constants: literals, `const` locals, `+` of those, locals bound only to those. */
// ── Constant folding: a condition / switch subject that is a compile-time constant of its method ──
const CS_SCOPE_RE = /^(?:method_declaration|constructor_declaration|local_function_statement|lambda_expression|accessor_declaration)$/;
const CS_CONST_DECL_RE = /(?<=^|[;{}(])\s*(?:const\s+)?(?:int|long|short|byte|char|string|String|bool|double|float|decimal|var)\s+([A-Za-z_]\w*)\s*=\s*([^;]+);/g;
const csWriteRe = (name: string) => new RegExp(`(?<![\\w.])${name}\\s*(?:[-+*/%]?=(?!=)|\\+\\+|--)|(?:\\+\\+|--)\\s*${name}\\b`, "g");
const CS_IDENT_RE = /[A-Za-z_]\w*/g;
const CS_ASSIGN_RE = /(?<![\w.])([A-Za-z_]\w*)\s*=(?!=)/g;

function constValueCS(node: SyntaxNode | null | undefined, ctx: EngineCtx): ConstVal | undefined {
  if (!node) return undefined;
  let scope: SyntaxNode | null = node.parent;
  while (scope && !CS_SCOPE_RE.test(scope.type)) scope = scope.parent;
  const key = scope ? scope.startIndex : -1;
  ctx.constLocals ??= new Map();
  let locals = ctx.constLocals.get(key);
  if (!locals) ctx.constLocals.set(key, locals = scope ? constLocalsFromText(scope.text, CS_CONST_DECL_RE, csWriteRe) : new Map());
  return evalConstExpr(node.text, n => locals!.get(n));
}

const CS_CONSTANT_PRESERVING_METHODS = new Set(["Split", "Trim", "TrimStart", "TrimEnd", "ToLower", "ToUpper", "ToLowerInvariant", "ToUpperInvariant", "Substring", "Replace", "ToString"]);

function provenConstantCS(n: SyntaxNode | null, at: SyntaxNode, depth = 0): boolean {
  if (!n || depth > 6) return false;
  // a null adds no text (Juliet's dead `data = null;` arm)
  if (isLiteralCS(n) || n.type === "null_literal") return true;
  if (n.type === "parenthesized_expression") return provenConstantCS(n.namedChildren[0] ?? null, at, depth + 1);
  if (n.type === "binary_expression" && n.childForFieldName("operator")?.type === "+") {
    return provenConstantCS(n.childForFieldName("left"), at, depth + 1) && provenConstantCS(n.childForFieldName("right"), at, depth + 1);
  }
  // names[i] where names is a constant array: every element is a constant
  if (n.type === "element_access_expression") return provenConstantCS(n.childForFieldName("expression") ?? n.namedChildren[0] ?? null, at, depth + 1);
  // data.Split('-') / s.Trim() / s.Replace("a", "b") on a constant, with constant arguments
  if (n.type === "invocation_expression") {
    const fn = n.childForFieldName("function");
    const method = fn?.type === "member_access_expression" ? fn.childForFieldName("name")?.text : undefined;
    if (!fn || !method || !CS_CONSTANT_PRESERVING_METHODS.has(method)) return false;
    const recv = fn.childForFieldName("expression") ?? fn.namedChildren[0] ?? null;
    return provenConstantCS(recv, at, depth + 1) && argListOfCSharp(n).every(a => isLiteralCS(a));
  }
  if (n.type === "identifier") {
    // every assignment to it in the method is itself a constant
    let scope: SyntaxNode | null = at.parent;
    while (scope && !/^(?:method_declaration|constructor_declaration|local_function_statement|lambda_expression)$/.test(scope.type)) scope = scope.parent;
    if (!scope) return false;
    const rhs: SyntaxNode[] = [];
    let opaque = false;
    const visit = (x: SyntaxNode) => {
      if (x.type === "variable_declarator" && x.namedChildren.find(c => c?.type === "identifier")?.text === n.text) {
        // `string data;` (no initializer) gives it no value: only its later assignments count
        const v = x.namedChildren.find(c => c?.type === "equals_value_clause")?.namedChildren[0];
        if (v) rhs.push(v);
      } else if ((x.type === "assignment_expression" && x.childForFieldName("left")?.text === n.text) ||
                 (x.type === "parameter" && x.childForFieldName("name")?.text === n.text)) {
        if (x.type === "parameter") opaque = true;
        else if ((x.childForFieldName("operator") ?? x.namedChildren.find(c => c?.type === "assignment_operator"))?.text === "=") rhs.push(x.childForFieldName("right")!);
        else opaque = true;
      }
      for (const c of x.namedChildren) if (c) visit(c);
    };
    visit(scope);
    return !opaque && rhs.length > 0 && rhs.every(v => provenConstantCS(v, at, depth + 1));
  }
  return false;
}

/**
 * Does the prefix of a StartsWith containment check end at a directory boundary? `"/srv/app/"` and
 * `base + Path.DirectorySeparatorChar` do; `"/srv/app"` also admits the sibling `/srv/app-evil`, and a prefix this
 * analysis cannot read is not assumed to.
 */
function prefixEndsAtDirCS(n: SyntaxNode, at: SyntaxNode, depth = 0): boolean {
  if (depth > 3) return false;
  const lit = csStringValue(n);
  if (lit !== null) return /[\\/]$/.test(lit);
  if (n.type === "parenthesized_expression" && n.namedChildren[0]) return prefixEndsAtDirCS(n.namedChildren[0], at, depth + 1);
  if (n.type === "binary_expression") {
    const right = n.childForFieldName("right");
    if (right && /DirectorySeparatorChar(?:\.ToString\(\))?$/.test(right.text)) return true;
    return !!right && prefixEndsAtDirCS(right, at, depth + 1);
  }
  if (n.type === "interpolated_string_expression") return /[\\/]"\s*$/.test(n.text);
  if (n.type === "identifier") {
    const def = lastAssignmentCS(n.text, at);
    return !!def && def !== n && prefixEndsAtDirCS(def, at, depth + 1);
  }
  return false;
}

function guardsOfConditionCS(cond: SyntaxNode, root: SyntaxNode | undefined): Guard[] {
  switch (cond.type) {
    case "parenthesized_expression": {
      const inner = cond.namedChildren[0];
      return inner ? guardsOfConditionCS(inner, root) : [];
    }
    case "prefix_unary_expression": {
      if (cond.child(0)?.type !== "!") return [];
      const inner = cond.namedChildren[0];
      return inner ? guardsOfConditionCS(inner, root).map(invertCS) : [];
    }
    case "binary_expression": {
      const op = cond.childForFieldName("operator")?.type;
      const l = cond.childForFieldName("left");
      const r = cond.childForFieldName("right");
      if (!l || !r) return [];
      if (op === "&&") return [...guardsOfConditionCS(l, root), ...guardsOfConditionCS(r, root)].filter(g => g.holds === "true");
      if (op === "||") return [...guardsOfConditionCS(l, root), ...guardsOfConditionCS(r, root)].filter(g => g.holds === "false");
      // n < 4096 / n <= MAX / 4096 > n: an upper bound -- no longer an arbitrary request-chosen size
      if (op === "<" || op === "<=" || op === ">" || op === ">=") {
        const isCap = (b: SyntaxNode) => b.type === "integer_literal" || /^[A-Z][A-Z0-9_]{2,}$/.test(b.text) || /\.(?:Count|Length)$/.test(b.text);
        const ln = guardedIdentifierCS(l), rn = guardedIdentifierCS(r);
        if (ln && isCap(r)) return [{ name: ln, holds: op === "<" || op === "<=" ? "true" : "false", clears: SinkClass.CONTROL }];
        if (rn && isCap(l)) return [{ name: rn, holds: op === ">" || op === ">=" ? "true" : "false", clears: SinkClass.CONTROL }];
        return [];
      }
      if (op === "==" || op === "!=") {
        const holdsWhenEqual: "true" | "false" = op === "==" ? "true" : "false";
        // `parsed != null` after `parsed = int.Parse(data)` (in a try whose catch leaves it null): data is a number
        const nullSide = r.type === "null_literal" ? l : l.type === "null_literal" ? r : null;
        if (nullSide?.type === "identifier") {
          const def = lastAssignmentCS(nullSide.text, cond);
          const f = def?.type === "invocation_expression" ? def.childForFieldName("function") : null;
          const parsed = f?.type === "member_access_expression" && f.childForFieldName("name")?.text === "Parse"
            && STRICT_PARSE_TYPES_CS.has(f.childForFieldName("expression")?.text ?? "") ? argListOfCSharp(def!)[0] : undefined;
          const src = parsed ? guardedIdentifierCS(parsed) : null;
          if (src) return [{ name: src, holds: holdsWhenEqual === "true" ? "false" : "true" }];
        }
        const ln = guardedIdentifierCS(l), rn = guardedIdentifierCS(r);
        if (ln && isLiteralCS(r)) return [{ name: ln, holds: holdsWhenEqual }];
        if (rn && isLiteralCS(l)) return [{ name: rn, holds: holdsWhenEqual }];
      }
      return [];
    }
    case "is_expression": {
      // `x is int` -- strict type test
      const l = cond.childForFieldName("left") ?? cond.namedChildren[0];
      const r = cond.childForFieldName("right") ?? cond.namedChildren[1];
      if (l?.type === "identifier" && r && CSHARP_NUMERIC_CAST_TYPES.has(r.text)) return [{ name: l.text, holds: "true" }];
      return [];
    }
    case "is_pattern_expression": {
      const l = cond.childForFieldName("expression") ?? cond.namedChildren[0];
      const p = cond.childForFieldName("pattern") ?? cond.namedChildren[1];
      if (l?.type !== "identifier" || !p) return [];
      if (p.type === "declaration_pattern") {
        const t = p.childForFieldName("type") ?? p.namedChildren[0];
        if (t && CSHARP_NUMERIC_CAST_TYPES.has(t.text)) return [{ name: l.text, holds: "true" }];
      }
      if (isLiteralPatternCS(p)) return [{ name: l.text, holds: "true" }];
      return [];
    }
    case "invocation_expression": {
      const fn = cond.childForFieldName("function");
      if (fn?.type !== "member_access_expression") return [];
      const recv = fn.childForFieldName("expression");
      const name = fn.childForFieldName("name")?.text;
      const args = argListOfCSharp(cond);
      if (!recv || !name) return [];
      // int.TryParse(x, out ...) -- x parses as a number
      if (name === "TryParse" && STRICT_PARSE_TYPES_CS.has(recv.text) && args[0]?.type === "identifier") {
        return [{ name: args[0].text, holds: "true" }];
      }
      // ALLOWED.Contains(x) / new[] {"a"}.Contains(x) / allowed.Contains(x?.ToLower())
      const a0 = guardedIdentifierCS(args[0]);
      if (name === "Contains" && args.length === 1 && a0 && isLiteralCollectionCS(recv, root)) {
        return [{ name: a0, holds: "true" }];
      }
      // Url.IsLocalUrl(x): a path on this site, not an absolute or protocol-relative URL
      if (name === "IsLocalUrl" && args[0]?.type === "identifier") return [{ name: args[0].text, holds: "true", clears: SinkClass.REDIRECT }];
      // Regex.IsMatch(x, @"^[a-z0-9]+$") / re.IsMatch(x) with re = new Regex(@"...")
      if (name === "IsMatch" && args.length >= 1) {
        const subject = args[0];
        let pattern: string | null = null;
        if (recv.text === "Regex" || recv.text.endsWith(".Regex")) pattern = args[1] ? csStringValue(args[1]) : null;
        else if (recv.type === "identifier") {
          const def = lastAssignmentCS(recv.text, cond);
          const p0 = def?.type === "object_creation_expression" ? argListOfCSharp(def)[0] : undefined;
          pattern = p0 ? csStringValue(p0) : null;
        }
        const n = guardedIdentifierCS(subject);
        const clears = pattern !== null ? anchoredPatternClears(pattern) : null;
        if (n && clears) return [{ name: n, holds: "true", clears }];
      }
      // full.StartsWith(base) after full = Path.GetFullPath(...): the resolved path stays under base
      if (name === "StartsWith" && recv.type === "identifier") {
        const def = lastAssignmentCS(recv.text, cond);
        if (def && /\bPath\.GetFullPath\s*\(|\bnew\s+(?:FileInfo|DirectoryInfo)\s*\([^)]*\)\.FullName|\.FullName$/.test(def.text)
            && args[0] && prefixEndsAtDirCS(args[0], cond)) {
          return [{ name: recv.text, holds: "true", clears: SinkClass.PATH }];
        }
      }
      if (name === "Equals") {
        // x.Equals("lit") / "lit".Equals(x) / string.Equals(x, "lit")
        if (args.length === 1) {
          if (recv.type === "identifier" && isLiteralCS(args[0])) return [{ name: recv.text, holds: "true" }];
          if (isLiteralCS(recv) && args[0].type === "identifier") return [{ name: args[0].text, holds: "true" }];
        }
        if (args.length === 2 && (recv.text === "string" || recv.text === "String")) {
          if (args[0].type === "identifier" && isLiteralCS(args[1])) return [{ name: args[0].text, holds: "true" }];
          if (isLiteralCS(args[0]) && args[1].type === "identifier") return [{ name: args[1].text, holds: "true" }];
        }
      }
      return [];
    }
    default:
      return [];
  }
}

// ── Path-sensitive statement walk ───────────────────────────────────────────
// One walker serves the interprocedural summary builder (no nested functions,
// collects return masks) and the main scan (sink checks, lambdas/local
// functions walked on a cloned env). Branches walk each arm on a CLONE of the
// env and join with may-taint OR (shared combinators in taint/taintCore.ts);
// an arm ending in return/throw is dropped from the join, and code after a
// terminating statement is dead and not walked.

interface WalkOptsCS {
  /** Walk lambda / local-function / anonymous-method bodies (main scan) or ignore them (summaries). */
  descendFunctions: boolean;
  /** Called for each `return expr`, with the env on that path. */
  onReturn?: (expr: SyntaxNode, env: Env, taintMask: TaintMaskFnCS) => void;
}

function statementTerminatesCS(n: SyntaxNode | null | undefined): boolean {
  if (!n) return false;
  if (n.type === "return_statement" || n.type === "throw_statement") return true;
  if (n.type === "block") return n.namedChildren.some(c => statementTerminatesCS(c));
  if (n.type === "if_statement") {
    const alt = n.childForFieldName("alternative");
    return !!alt && statementTerminatesCS(n.childForFieldName("consequence")) && statementTerminatesCS(alt);
  }
  return false;
}

/** Parameter names a lambda / local function / anonymous method introduces. */
const MINIMAL_API_MAP_RE = /^Map(?:Get|Post|Put|Delete|Patch|Methods)$/;
const BOUND_SCALAR_TYPE_RE = /^(?:string|int|long|short|byte|uint|ulong|decimal|double|float|bool|char|Guid|DateTime|DateTimeOffset|DateOnly|TimeOnly)\??(?:\[\])?$/;

/**
 * ASP.NET Core minimal API: `app.MapGet("/x", (string q, AppDb db) => ...)`. The handler lambda's parameters
 * bound from the request -- route/query values (scalars, strings, arrays of them) and anything with an
 * explicit [From*] attribute -- are request input. Other parameters are dependency-injected services
 * (AppDb, ILogger, ...) and are left alone.
 */
function minimalApiBoundParamsCS(fn: SyntaxNode): string[] {
  if (fn.type !== "lambda_expression") return [];
  const arg = fn.parent;
  const call = arg?.type === "argument" ? arg.parent?.parent : null;
  if (!call || call.type !== "invocation_expression") return [];
  const callee = call.childForFieldName("function");
  const name = callee?.type === "member_access_expression" ? callee.childForFieldName("name")?.text : callee?.text;
  if (!name || !MINIMAL_API_MAP_RE.test(name)) return [];
  const params = fn.childForFieldName("parameters");
  const out: string[] = [];
  for (const p of params?.namedChildren ?? []) {
    if (!p || p.type !== "parameter") continue;
    const pName = p.childForFieldName("name")?.text;
    const pType = p.childForFieldName("type")?.text.replace(/\s+/g, "") ?? "";
    const attrs = p.namedChildren.filter(c => c?.type === "attribute_list").map(c => c!.text).join(" ");
    if (pName && (BOUND_SCALAR_TYPE_RE.test(pType) || /\[\s*From(?:Route|Query|Body|Header|Form)\b/.test(attrs))) out.push(pName);
  }
  return out;
}

/** Nancy: `Get("/a/{id}", p => ...)` / `Get["/a/{id}"] = p => ...` -- the lambda's parameter is the dynamic route values. */
function nancyRouteParamsCS(fn: SyntaxNode): string[] {
  if (!csFile.nancy || fn.type !== "lambda_expression") return [];
  const parent = fn.parent;
  let verb: string | undefined;
  if (parent?.type === "argument") {
    const call = parent.parent?.parent;
    const callee = call?.type === "invocation_expression" ? call.childForFieldName("function") : null;
    verb = callee?.type === "member_access_expression" ? callee.childForFieldName("name")?.text : callee?.text;
  } else if (parent?.type === "assignment_expression") {
    const left = parent.childForFieldName("left");
    if (left?.type === "element_access_expression") verb = (left.childForFieldName("expression") ?? left.namedChildren[0])?.text.split(".").pop();
  }
  return verb && /^(?:Get|Post|Put|Delete|Patch|Head|Options)$/.test(verb) ? paramNamesOfCS(fn) : [];
}

function paramNamesOfCS(fn: SyntaxNode): string[] {
  const names: string[] = [];
  const body = fn.childForFieldName("body");
  const fromList = (list: SyntaxNode) => {
    for (const p of list.namedChildren) {
      if (!p) continue;
      if (p.type === "identifier") names.push(p.text);
      else if (p.type === "parameter") { const nm = p.childForFieldName("name"); if (nm) names.push(nm.text); }
    }
  };
  const params = fn.childForFieldName("parameters");
  if (params) fromList(params);
  for (const c of fn.namedChildren) {
    if (!c || c.id === body?.id || c.id === params?.id) continue;
    if (c.type === "identifier") names.push(c.text);          // x => ...
    else if (c.type === "parameter_list") fromList(c);
    else if (c.type === "parameter") { const nm = c.childForFieldName("name"); if (nm) names.push(nm.text); }
  }
  return names;
}

const FUNCTION_NODES_CS = new Set(["lambda_expression", "anonymous_method_expression", "local_function_statement"]);
const SEQUENCE_STATEMENTS_CS = new Set(["using_statement", "lock_statement", "fixed_statement", "checked_statement", "unsafe_statement"]);
const SWITCH_LABELS_CS = new Set(["case_switch_label", "default_switch_label", "case_pattern_switch_label"]);

function createWalkerCS(ctx: EngineCtx, opts: WalkOptsCS) {
  const taintMask = makeTaintMaskCSharp(ctx);
  const root = ctx.root;

  const walkStmts = (nodes: readonly (SyntaxNode | null)[], env: Env): boolean => {
    for (const c of nodes) if (c && walk(c, env)) return true; // dead code after a terminator is not walked
    return false;
  };

  const walkFunction = (fn: SyntaxNode, env: Env) => {
    const body = fn.childForFieldName("body");
    if (!body) return;
    // A nested function sees captured outer variables (cloned env); its own
    // parameters shadow same-named outer ones and start untainted.
    const fenv = cloneEnv(env);
    for (const p of paramNamesOfCS(fn)) fenv.set(p, 0);
    for (const p of minimalApiBoundParamsCS(fn)) fenv.set(p, ALL);
    for (const p of nancyRouteParamsCS(fn)) fenv.set(p, ALL);
    walk(body, fenv);
  };

  const walk = (node: SyntaxNode, env: Env): boolean => {
    switch (node.type) {
      case "lambda_expression":
      case "anonymous_method_expression":
      case "local_function_statement":
        if (opts.descendFunctions) walkFunction(node, env);
        return false;

      case "block":
        return walkStmts(node.namedChildren, env);

      case "if_statement": {
        // `if ((7 * 42) - num > 200)` with `int num = 86`: only the arm that runs
        const c0 = constValueCS(node.childForFieldName("condition"), ctx);
        if (typeof c0 === "boolean") {
          const cond0 = node.childForFieldName("condition");
          if (cond0) walk(cond0, env);
          const taken = node.childForFieldName(c0 ? "consequence" : "alternative");
          const dead = node.childForFieldName(c0 ? "alternative" : "consequence");
          const term = taken ? walk(taken, env) : false;
          if (dead) recordPrunedArm(env, dead.text, CS_IDENT_RE, CS_ASSIGN_RE);
          return term;
        }
        const branches: Branch[] = [];
        let cur: SyntaxNode | null = node;
        while (cur && cur.type === "if_statement") {
          const cond = cur.childForFieldName("condition");
          const cons = cur.childForFieldName("consequence");
          branches.push({
            visitCond: (e) => { if (cond) walk(cond, e); },
            guards: () => (cond ? guardsOfConditionCS(cond, root) : []),
            body: (e) => (cons ? walk(cons, e) : false),
          });
          const alt: SyntaxNode | null = cur.childForFieldName("alternative");
          if (alt && alt.type !== "if_statement") {
            branches.push({ body: (e) => walk(alt, e) });
            cur = null;
          } else {
            cur = alt;
          }
        }
        return walkIfChain(env, branches);
      }

      case "conditional_expression": {
        // `c ? a : b` -- arms are walked on cloned envs with the condition's guards
        const cond = node.childForFieldName("condition");
        const cons = node.childForFieldName("consequence");
        const alt = node.childForFieldName("alternative");
        const c = constValueCS(cond, ctx);
        if (typeof c === "boolean") {
          if (cond) walk(cond, env);
          const taken = c ? cons : alt;
          if (taken) walk(taken, env);
          return false;
        }
        walkIfChain(env, [
          {
            visitCond: (e) => { if (cond) walk(cond, e); },
            guards: () => (cond ? guardsOfConditionCS(cond, root) : []),
            body: (e) => { if (cons) walk(cons, e); return false; },
          },
          { body: (e) => { if (alt) walk(alt, e); return false; } },
        ]);
        return false;
      }

      case "for_statement": {
        for (const i of node.childrenForFieldName("initializer")) if (i) walk(i, env);
        const cond = node.childForFieldName("condition");
        if (cond) walk(cond, env);
        const body = node.childForFieldName("body");
        const updates = node.childrenForFieldName("update");
        return walkLoop(env, (e) => {
          const t = body ? walk(body, e) : false;
          if (!t) for (const u of updates) if (u) walk(u, e);
          return t;
        });
      }

      case "for_each_statement": {
        const right = node.childForFieldName("right");
        if (right) walk(right, env);
        const rmask = right ? taintMask(right, env) : 0;
        const left = node.childForFieldName("left");
        const names = left ? (left.type === "identifier" ? [left] : findAllNodes(left, "identifier")) : [];
        for (const n of names) env.set(n.text, rmask);
        const body = node.childForFieldName("body");
        if ((rmask & ALL) && body) {
          for (const asg of findAllNodes(body, "assignment_expression")) {
            const l = asg.childForFieldName("left");
            const r = asg.childForFieldName("right");
            if (l?.type !== "element_access_expression" || !r) continue;
            if (names.some(n => l.text.includes(n.text + ".Key") && r.text.includes(n.text + ".Value"))) {
              emit(ctx, "mass-assignment", asg, right?.text ?? "", "dictionary merge", undefined,
                "Every entry of the request-supplied map is copied into another object/dictionary — an attacker can set fields (role, isAdmin, ...) the API never meant to expose");
            }
          }
        }
        return walkLoop(env, (e) => (body ? walk(body, e) : false));
      }

      case "while_statement": {
        const named = node.namedChildren.filter((c): c is SyntaxNode => !!c);
        const cond = node.childForFieldName("condition") ?? named[0] ?? null;
        const body = node.childForFieldName("body") ?? named[named.length - 1] ?? null;
        if (cond && cond.id !== body?.id) walk(cond, env);
        return walkLoop(env, (e) => (body ? walk(body, e) : false));
      }

      case "do_statement": {
        const named = node.namedChildren.filter((c): c is SyntaxNode => !!c);
        const body = node.childForFieldName("body") ?? named[0] ?? null;
        const cond = node.childForFieldName("condition") ?? named[named.length - 1] ?? null;
        const term = walkLoop(env, (e) => (body ? walk(body, e) : false));
        if (cond && cond.id !== body?.id) walk(cond, env);
        return term;
      }

      case "try_statement": {
        const body = node.childForFieldName("body");
        const finallyC = node.namedChildren.find(c => c?.type === "finally_clause");
        const catches = node.namedChildren
          .filter(c => c?.type === "catch_clause")
          .map(c => {
            const decl = c!.namedChildren.find(x => x?.type === "catch_declaration");
            const nm = decl?.childForFieldName("name");
            const cbody = c!.childForFieldName("body");
            return { bind: nm ? [nm.text] : [], body: (e: Env) => (cbody ? walk(cbody, e) : false) };
          });
        return walkTry(
          env,
          (e) => (body ? walk(body, e) : false),
          catches,
          finallyC ? (e) => { const fb = finallyC.namedChildren.find(x => x?.type === "block"); return fb ? walk(fb, e) : false; } : undefined,
        );
      }

      case "switch_statement": {
        const value = node.childForFieldName("value");
        if (value) walk(value, env);
        const subject = value?.type === "identifier" ? value.text : null;
        const sections = (node.childForFieldName("body") ?? node).namedChildren.filter(c => c?.type === "switch_section");
        // switch on a constant: only the matching section (C# sections don't fall through), when every label is a constant
        const sv = constValueCS(value, ctx);
        if (sv !== undefined) {
          const labelsOf = (sec: SyntaxNode) => sec.namedChildren.filter((c): c is SyntaxNode => !!c && SWITCH_LABELS_CS.has(c.type));
          const vals = sections.map(sec => labelsOf(sec!).map(l => l.type === "default_switch_label" ? "default" : constValueCS(l.namedChildren[0], ctx)));
          if (vals.every(vs => vs.every(v => v !== undefined))) {
            let idx = vals.findIndex(vs => vs.includes(sv));
            if (idx < 0) idx = vals.findIndex(vs => vs.includes("default"));
            const stmtsOf = (sec: SyntaxNode) => sec.namedChildren.filter(c => !!c && !SWITCH_LABELS_CS.has(c.type)) as SyntaxNode[];
            const term = idx >= 0 ? walkStmts(stmtsOf(sections[idx]!), env) : false;
            // after the taken section, so its own assignments can't overwrite what the dead ones prove
            sections.forEach((sec, k) => { if (k !== idx) recordPrunedArm(env, stmtsOf(sec!).map(s => s.text).join("\n"), CS_IDENT_RE, CS_ASSIGN_RE); });
            return term;
          }
        }
        return walkSwitch(env, sections.map(sec => {
          const labels = sec!.namedChildren.filter((c): c is SyntaxNode => !!c && SWITCH_LABELS_CS.has(c.type));
          const stmts = sec!.namedChildren.filter(c => !!c && !SWITCH_LABELS_CS.has(c.type));
          return {
            isDefault: labels.some(l => l.type === "default_switch_label"),
            // `case "a": case "b":` -- inside, the subject IS one of the literals.
            pre: (e: Env) => {
              if (subject && labels.length > 0 && labels.every(l => l.type === "case_switch_label" && !!l.namedChildren[0] && isLiteralCS(l.namedChildren[0]))) {
                applyGuards(e, [subject]);
              }
            },
            body: (e: Env) => walkStmts(stmts, e),
          };
        }));
      }

      case "arrow_expression_clause": {
        // expression-bodied method: static string Id(string v) => v;
        const v = node.namedChildren[0];
        if (v) { walk(v, env); opts.onReturn?.(v, env, taintMask); }
        return true;
      }

      case "return_statement": {
        for (const c of node.namedChildren) if (c) walk(c, env);
        const v = node.namedChildren[0];
        if (v) opts.onReturn?.(v, env, taintMask);
        return true;
      }

      case "throw_statement":
        for (const c of node.namedChildren) if (c) walk(c, env);
        return true;

      default:
        break;
    }

    // using / lock / ...: a sequence of a header and a body -- terminates when its body does
    if (SEQUENCE_STATEMENTS_CS.has(node.type)) return walkStmts(node.namedChildren, env);

    if (node.type === "variable_declaration") {
      const varDecl: SyntaxNode = node;
      const typeNode = varDecl.childForFieldName("type");
      const declaredTypeSimpleName = typeNode && typeNode.type === "identifier" ? typeNode.text : undefined;
      for (const declarator of varDecl.namedChildren.filter(c => c && c.type === "variable_declarator")) {
        if (!declarator) continue;
        const nameTok = declarator.namedChildren.find(c => c && c.type === "identifier");
        if (!nameTok) continue;
        const equalsClause = declarator.namedChildren.find(c => c && c.type === "equals_value_clause");
        const initExpr = equalsClause?.namedChildren[0];
        env.set(nameTok.text, initExpr ? taintMask(initExpr, env) : 0);
        // `var cmd = new SqlCommand(sql);` -- declaredTypeSimpleName is
        // undefined for `var` (implicit_type), so the receiver-typed sink
        // check (SqlCommand.ExecuteReader) needs the type inferred from the
        // initializer's own constructor instead, when there is one.
        // `new System.Diagnostics.Process()`: typed checks compare simple names
        const createdType = initExpr?.type === "object_creation_expression" ? initExpr.childForFieldName("type")?.text : undefined;
        const inferredTypeName = declaredTypeSimpleName ?? (createdType ? stripGenerics(createdType).split(".").pop() : undefined);
        if (inferredTypeName) ctx.varTypes.set(nameTok.text, inferredTypeName);
      }
    }

    // Assignment: `x = expr;`, `x += expr;`, `x ??= expr;`, `obj.Field = expr;`.
    // A compound operator keeps whatever taint the target already had (OR).
    if (node.type === "assignment_expression") {
      const opNode = node.namedChildren.find(c => c && c.type === "assignment_operator");
      const compound = !!opNode && opNode.text !== "=";
      const left = node.childForFieldName("left");
      const right = node.childForFieldName("right");
      const rhs = right ? taintMask(right, env) : 0;
      const put = (key: string): number => {
        const mask = compound ? rhs | (env.get(key) ?? 0) : rhs;
        env.set(key, mask);
        return mask;
      };
      const inInitializer = node.parent?.type === "initializer_expression";
      if (left?.type === "identifier" && !inInitializer) {
        recordFieldStickyCS(left.text, put(left.text), ctx, left);
      } else if (left?.type === "element_access_expression" && !inInitializer) {
        // d[k] = v / Saved[user] = s / Response.Headers["X"] = v
        const baseExpr = left.childForFieldName("expression") ?? left.namedChildren[0];
        const baseText = baseExpr ? calleeTextCSharp(baseExpr) : null;
        if (baseText && /(?:^|\.)Response\.Headers$/.test(baseText)) {
          const cls = classOf("header-injection");
          if (rhs & cls) emit(ctx, "header-injection", node, right?.text ?? "", baseText + "[...]");
          else if (wasCleared(rhs, cls)) ctx.suppressed?.push({ id: "header-injection", line: lineOf(node) });
        } else {
          const rootId = rootIdentCS(left);
          if (rootId) {
            env.set(rootId.text, taintMask(rootId, env) | rhs);
            recordFieldStickyCS(rootId.text, rhs, ctx, rootId);
          }
        }
      } else if (left?.type === "member_access_expression" && !inInitializer) {
        const key = calleeTextCSharp(left);
        if (key) {
          const mask = put(key);
          const rootId = rootIdentCS(left);
          if (rootId) recordFieldStickyCS(rootId.text, mask, ctx, rootId);
          // cmd.CommandText = tainted, psi.FileName / psi.Arguments = tainted: property-setter sinks
          const setterRoot = rootId?.text ?? "";
          const setterSink = key.endsWith(".CommandText") ? "sql-injection" as const
            : key.endsWith(".BaseAddress") ? "ssrf" as const
            // resp.StatusDescription = "..." + input: rendered on the error page as HTML
            : key.endsWith(".StatusDescription") && (setterRoot === "Response" || !!ctx.responseNames?.has(setterRoot)) ? "xss" as const
            : ((key.endsWith(".FileName") || key.endsWith(".Arguments")) && rootId &&
                (ctx.varTypes.get(rootId.text) === "ProcessStartInfo" ||
                 (ctx.varTypes.get(rootId.text) === "Process" && /\.StartInfo\.(?:FileName|Arguments)$/.test(key)))) ? "command-injection" as const
            : null;
          if (setterSink) {
            const cls = classOf(setterSink);
            if (mask & cls) emit(ctx, setterSink, node, right!.text, key);
            else if (wasCleared(mask, cls) || (setterSink === "sql-injection" && provenConstantCS(right, node))) {
              ctx.suppressed?.push({ id: setterSink, line: lineOf(node) });
            }
            if (ctx.proof && !(mask & ALL) && right) recordProofCS(ctx, setterSink, node, [right]);
          }
          // Structural sink: `xxx.Filter = tainted` (System.DirectoryServices
          // DirectorySearcher.Filter) -- an assignment-target-IS-the-sink
          // shape, since the vulnerable API here is a property setter, not
          // a method call.
          if (key.endsWith(".Filter")) {
            const cls = classOf("ldap-injection");
            if (mask & cls) emit(ctx, "ldap-injection", node, right!.text, key);
            else if (wasCleared(mask, cls)) ctx.suppressed?.push({ id: "ldap-injection", line: lineOf(node) });
          }
        }
      }
    }

    if (node.type === "invocation_expression") {
      const fn = node.childForFieldName("function");
      const args = argListOfCSharp(node);
      if (fn) {
        checkCallSink(fn, args, node, env, ctx, taintMask);
        const callees = resolveCalleesCS(fn, args, ctx);
        const localName = callees.length > 0;
        if (localName) seedLocalMethodParams(callees, args, env, ctx);
        // `Request.Headers.TryGetValue("X", out var v)`: the out variable holds what the (tainted) collection held
        if (!localName && fn.type === "member_access_expression" && fn.childForFieldName("name")?.text === "TryGetValue") {
          const recvMask = taintMask(fn.childForFieldName("expression")!, env);
          if (recvMask & ALL) {
            for (const a of args) {
              const isOut = a.type === "declaration_expression" || /^out\s/.test(a.parent?.text ?? "");
              const id = a.type === "declaration_expression" ? a.namedChildren[a.namedChildren.length - 1] : a;
              if (isOut && id?.type === "identifier") env.set(id.text, recvMask);
            }
          }
        }
        // proof pass: `memStream.Write(tainted, ...)` -- what a local object is given, it may hand back later
        if (ctx.proof && !localName && fn.type === "member_access_expression") {
          const recvId = fn.childForFieldName("expression");
          const am = args.reduce((acc, a) => acc | taintMask(a, env), 0);
          if (am && recvId?.type === "identifier" && isLocalNameCS(recvId)) env.set(recvId.text, (env.get(recvId.text) ?? 0) | am);
        }
        // sb.Append(x) / list.Add(x) / Comments.Add(c): the container now holds x
        if (fn.type === "member_access_expression" && !localName) {
          const name = stripGenerics(fn.childForFieldName("name")?.text ?? "");
          const recv = fn.childForFieldName("expression");
          const rootId = rootIdentCS(recv);
          if (CS_MUTATORS.has(name) && rootId && rootId.text !== "Response" && rootId.text !== "HttpContext"
              && !/(?:^|\.)Parameters$/.test(recv?.text ?? "") && !CS_SQL_COMMAND_TYPES.has(ctx.varTypes.get(rootId.text) ?? "")) {
            const added = args.reduce((m, a) => m | taintMask(a, env), 0);
            if (added & ALL) {
              env.set(rootId.text, taintMask(rootId, env) | added);
              recordFieldStickyCS(rootId.text, added, ctx, rootId);
            }
          }
        }
        // string.Format("SELECT ... '{0}'", x)
        const callee = calleeTextCSharp(fn);
        if ((callee === "string.Format" || callee === "String.Format") && args.length >= 2) {
          const tmpl = csStringValue(args[0]);
          if (tmpl !== null) {
            const parts: Array<{ lit?: string; expr?: SyntaxNode }> = [];
            let last = 0;
            for (const m of tmpl.matchAll(/\{(\d+)[^}]*\}/g)) {
              parts.push({ lit: tmpl.slice(last, m.index) });
              const a = args[1 + Number(m[1])];
              if (a) parts.push({ expr: a });
              last = (m.index ?? 0) + m[0].length;
            }
            parts.push({ lit: tmpl.slice(last) });
            checkShapesCS(node, parts, env, ctx, taintMask);
          }
        }
      }
    }
    if (node.type === "interpolated_string_expression" && !isEfParameterizedInterpolationCS(node)) {
      checkShapesCS(node, interpolatedPartsCS(node), env, ctx, taintMask);
    }
    if (node.type === "binary_expression") {
      const op = node.childForFieldName("operator")?.type;
      const parentOp = node.parent?.type === "binary_expression" ? node.parent.childForFieldName("operator")?.type : undefined;
      if (op === "+" && parentOp !== "+") {
        const operands = csConcatOperands(node);
        if (operands) {
          checkShapesCS(node, operands.map(o => { const lit = csStringValue(o); return lit !== null ? { lit } : { expr: o }; }), env, ctx, taintMask);
        }
      }
      if (op === "==" || op === "!=") {
        // token == AppSecret -- variable-time comparison of an untrusted value against a stored secret
        const l = node.childForFieldName("left");
        const r = node.childForFieldName("right");
        const nameOf = (n: SyntaxNode | null) => (n?.type === "identifier" ? n.text : n?.type === "member_access_expression" ? n.childForFieldName("name")?.text : undefined);
        for (const [secret, other] of [[l, r], [r, l]] as const) {
          const nm = nameOf(secret);
          if (secret && other && nm && CS_SECRET_NAME_RE.test(nm) && !isLiteralCS(other) && (taintMask(other, env) & ALL) && !(taintMask(secret, env) & ALL)) {
            emit(ctx, "timing-attack", node, other.text, nm, undefined,
              "An untrusted value is compared to a stored secret with ==, which returns at the first differing byte — use CryptographicOperations.FixedTimeEquals");
            break;
          }
        }
      }
    }
    if (node.type === "object_creation_expression") {
      checkNewExpressionSink(node, env, ctx, taintMask);
    }
    // new byte[n] / new int[n, m]: the rank specifier is the size
    if (node.type === "array_creation_expression") {
      for (const rank of node.descendantsOfType("array_rank_specifier")) {
        const dim = rank?.namedChildren.find(c => c && isSizeTaint(taintMask(c, env)));
        if (dim) { emit(ctx, "integer-overflow", node, dim.text, "new array", undefined, sizeDetailCS(dim.text, "an array allocation")); break; }
      }
    }

    for (const child of node.namedChildren) if (child) walk(child, env);
    return false;
  };

  return { walk, taintMask };
}

/** Main-scan entry: walks one method body (or seeded re-walk) with sink checks and call-site seeding. */
function walkForDeclarationsAndSinks(node: SyntaxNode, env: Env, ctx: EngineCtx) {
  createWalkerCS(ctx, { descendFunctions: true }).walk(node, env);
}

// ── BOLA: sink shapes, ownership-comparison detection, per-method emission ──

const BOLA_LOOKUP_METHODS = new Set(["Find", "FirstOrDefault", "SingleOrDefault", "First", "Single", "QueryFirstOrDefault", "QuerySingleOrDefault",
  "FindAsync", "FirstOrDefaultAsync", "SingleOrDefaultAsync", "QueryFirstOrDefaultAsync", "QuerySingleOrDefaultAsync"]);
const BOLA_WRITE_METHODS = new Set(["Remove", "Delete", "Update"]);
// Real-world repo/service classes (Database.GetUserById, UserRepo.FindById,
// ...) vary far more than EF/Dapper's fixed vocabulary above -- same
// reasoning already used for PHP's BOLA detector (name-convention
// heuristic, since a fixed allowlist can't cover every custom data-access
// class). Kept SEPARATE from the exact sets above (not merged in) so the
// exact-match sets stay the higher-precision, always-checked-first path.
const BOLA_LOOKUP_NAME_RE = /^Get\w*By(?:Id|Guid)?$/i;
const BOLA_WRITE_NAME_RE = /^(?:Delete|Remove|Update)\w*$/i;
const PRINCIPAL_NAME_RE = /^(?:User|HttpContext\.User)(?:\.|$)/;

interface BolaSinkCandidate { node: SyntaxNode; sourceExpr: string; sinkExpr: string; idNames: Set<string> }

function isPrincipalShaped(text: string): boolean {
  return PRINCIPAL_NAME_RE.test(text);
}

function checkBolaSinkCandidate(
  fn: SyntaxNode, args: SyntaxNode[], node: SyntaxNode, resourceIdParamNames: Set<string>, candidates: BolaSinkCandidate[],
) {
  const text = calleeTextCSharp(fn);
  if (!text || args.length === 0) return;
  const tail = text.split(".").pop() ?? text;
  const isKnownLookup = BOLA_LOOKUP_METHODS.has(tail) || BOLA_WRITE_METHODS.has(tail);
  const isNamedLookup = BOLA_LOOKUP_NAME_RE.test(tail) || BOLA_WRITE_NAME_RE.test(tail);
  if (!isKnownLookup && !isNamedLookup) return;
  const arg0 = args[0];
  const idNames = new Set(findAllNodes(arg0, "identifier").map(n => n.text).filter(id => resourceIdParamNames.has(id)));
  // an id read inline from the request rather than bound to a parameter: `Find(Request.RouteValues["id"])`
  for (const read of inlineRequestIdReads(arg0)) idNames.add(read);
  if (idNames.size > 0) candidates.push({ node, sourceExpr: arg0.text, sinkExpr: text, idNames });
}

/** `Request.RouteValues["id"]` / `Request.Query["orderId"]` (also via HttpContext) inside `n`: the request picks
 * the record by a resource-id-named key. */
function inlineRequestIdReads(n: SyntaxNode): string[] {
  return findAllNodes(n, "element_access_expression").filter(e => {
    const recv = e.childForFieldName("expression") ?? e.namedChildren[0];
    const key = /^\[\s*"(\w+)"\s*\]$/.exec(e.childForFieldName("subscript")?.text ?? e.text.slice(recv?.text.length ?? 0).trim());
    return !!recv && /^(?:HttpContext\.)?Request\.(?:RouteValues|Query)$/.test(recv.text) && !!key && RESOURCE_ID_NAME_RE.test(key[1]);
  }).map(e => e.text);
}

/** `new ClassName(id)` -- reuses argReferencesResourceId-equivalent logic
 * directly inline (single-hop, arg is a bare resource-id identifier). */
function checkBolaConstructorSinkCandidate(node: SyntaxNode, resourceIdParamNames: Set<string>, candidates: BolaSinkCandidate[]) {
  const typeNode = node.childForFieldName("type");
  const className = typeNode?.type === "identifier" ? typeNode.text : null;
  if (!className) return;
  const args = argListOfCSharp(node);
  if (args.length === 0) return;
  const idNames = new Set(findAllNodes(args[0], "identifier").map(n => n.text).filter(id => resourceIdParamNames.has(id)));
  if (idNames.size > 0) candidates.push({ node, sourceExpr: args[0].text, sinkExpr: `new ${className}`, idNames });
}

function comparisonSuppresses(leftNode: SyntaxNode, rightNode: SyntaxNode, resourceIdParamNames: Set<string>): boolean {
  const lIds = new Set(findAllNodes(leftNode, "identifier").map(n => n.text));
  const rIds = new Set(findAllNodes(rightNode, "identifier").map(n => n.text));
  const lIsRes = [...lIds].some(id => resourceIdParamNames.has(id));
  const rIsRes = [...rIds].some(id => resourceIdParamNames.has(id));
  const lIsPrin = isPrincipalShaped(leftNode.text);
  const rIsPrin = isPrincipalShaped(rightNode.text);
  return (lIsRes && rIsPrin) || (lIsPrin && rIsRes);
}

interface SideCS { holds: "true" | "false"; kind: AuthzKind }

/** A guard call in the condition, judged by name (classifyGuardName) -- ownership-level when it's handed
 * the resource id itself, role-level otherwise (`if (!accessControl.CanAccess(id, User)) ...` vs
 * `if (!User.IsInRole("Admin"))`). */
function guardCallSideCS(cond: SyntaxNode, ids: Set<string>): SideCS | null {
  if (cond.type !== "invocation_expression") return null;
  const fn = cond.childForFieldName("function");
  const name = fn?.type === "member_access_expression" ? fn.childForFieldName("name")?.text : fn?.type === "identifier" ? fn.text : null;
  const kind = name ? classifyGuardName(name) : null;
  if (!kind) return null;
  const args = argListOfCSharp(cond);
  const mentionsId = args.some(a => findAllNodes(a, "identifier").some(n => ids.has(n.text)));
  return { holds: "true", kind: kind === "role" && mentionsId ? "ownership" : kind };
}

/** Which side(s) of `cond` establish OWNERSHIP OR ROLE evidence for a resource id in `ids` -- `==`/`.Equals`
 * hold on the true side, `!=` on the false side; `!`/`&&`/`||` compose like validation guards do. An
 * identifier condition (`isOwner`) resolves ONE hop to its last preceding declaration or assignment. A
 * bare guard-call condition (not itself a comparison) carries whatever classifyGuardName says it does. */
function ownershipSidesCS(cond: SyntaxNode, ids: Set<string>, body: SyntaxNode, resolve = true): SideCS[] {
  const flip = (s: SideCS): SideCS => ({ holds: s.holds === "true" ? "false" : "true", kind: s.kind });
  switch (cond.type) {
    case "parenthesized_expression": {
      const inner = cond.namedChildren[0];
      return inner ? ownershipSidesCS(inner, ids, body, resolve) : [];
    }
    case "prefix_unary_expression": {
      if (cond.child(0)?.type !== "!") return [];
      const inner = cond.namedChildren[0];
      return inner ? ownershipSidesCS(inner, ids, body, resolve).map(flip) : [];
    }
    case "binary_expression": {
      const op = cond.childForFieldName("operator")?.type;
      const l = cond.childForFieldName("left");
      const r = cond.childForFieldName("right");
      if (!l || !r) return [];
      if (op === "==" || op === "!=") return comparisonSuppresses(l, r, ids) ? [{ holds: op === "==" ? "true" : "false", kind: "ownership" }] : [];
      if (op === "&&") return [...ownershipSidesCS(l, ids, body, resolve), ...ownershipSidesCS(r, ids, body, resolve)].filter(s => s.holds === "true");
      if (op === "||") return [...ownershipSidesCS(l, ids, body, resolve), ...ownershipSidesCS(r, ids, body, resolve)].filter(s => s.holds === "false");
      return [];
    }
    case "invocation_expression": {
      const fn = cond.childForFieldName("function");
      const args = argListOfCSharp(cond);
      if (fn?.type === "member_access_expression" && fn.childForFieldName("name")?.text === "Equals") {
        const receiver = fn.childForFieldName("expression");
        if (args.length === 1 && receiver && comparisonSuppresses(receiver, args[0], ids)) return [{ holds: "true", kind: "ownership" }];
        // string.Equals(a, b) / object.Equals(a, b)
        if (args.length === 2 && comparisonSuppresses(args[0], args[1], ids)) return [{ holds: "true", kind: "ownership" }];
      }
      const guard = guardCallSideCS(cond, ids);
      return guard ? [guard] : [];
    }
    case "identifier": {
      if (!resolve) return [];
      let best: { end: number; expr: SyntaxNode } | null = null;
      const consider = (end: number, expr: SyntaxNode | null | undefined) => {
        if (expr && end <= cond.startIndex && (!best || end > best.end)) best = { end, expr };
      };
      const visit = (n: SyntaxNode) => {
        if (n.type === "variable_declarator") {
          const name = n.namedChildren.find(c => c?.type === "identifier");
          if (name?.text === cond.text) consider(n.endIndex, n.namedChildren.find(c => c?.type === "equals_value_clause")?.namedChildren[0]);
        } else if (n.type === "assignment_expression") {
          const left = n.childForFieldName("left");
          if (left?.type === "identifier" && left.text === cond.text) consider(n.endIndex, n.childForFieldName("right"));
        }
        for (const c of n.namedChildren) if (c) visit(c);
      };
      visit(body);
      const found = best as { end: number; expr: SyntaxNode } | null;
      return found ? ownershipSidesCS(found.expr, ids, body, false) : [];
    }
    default:
      return [];
  }
}

/**
 * Does an ownership OR role comparison DOMINATE `sink`? It must (a) sit in an if condition (or a ternary
 * condition) that precedes the sink in source order and (b) put the sink on the continuing path: the sink
 * is in the arm where the comparison establishes the evidence, or the arm where it does not always
 * terminates (return/throw) and the sink comes after the whole if. A comparison that is unused, follows
 * the lookup, or guards a different branch no longer suppresses. Returns the KIND of evidence that
 * dominated (a role check downgrades rather than fully suppresses), or null if nothing does.
 */
function ownershipDominatesCS(sink: SyntaxNode, ids: Set<string>, body: SyntaxNode): AuthzKind | null {
  const contains = (outer: SyntaxNode | null, inner: SyntaxNode) =>
    !!outer && outer.startIndex <= inner.startIndex && inner.endIndex <= outer.endIndex;
  const kindOf = (sides: SideCS[], holds: "true" | "false"): AuthzKind => {
    const matching = sides.filter(s => s.holds === holds);
    return matching.some(s => s.kind === "ownership") ? "ownership" : "role";
  };
  // A role-only match does not stop the search: a LATER guard clause might still establish real
  // ownership, which must win over an earlier role-only match, not be shadowed by it.
  let found: AuthzKind | null = null;
  const record = (kind: AuthzKind) => { if (kind === "ownership" || !found) found = kind; };
  const visit = (n: SyntaxNode) => {
    if (found === "ownership") return;
    if (n.type === "if_statement" || n.type === "conditional_expression") {
      const cond = n.childForFieldName("condition");
      const cons = n.childForFieldName("consequence");
      const alt = n.childForFieldName("alternative");
      if (cond && cond.endIndex <= sink.startIndex) {
        const sides = ownershipSidesCS(cond, ids, body);
        const afterIf = n.type === "if_statement" && sink.startIndex >= n.endIndex && contains(n.parent, sink);
        if (sides.some(s => s.holds === "true") && (contains(cons, sink) || (afterIf && statementTerminatesCS(alt)))) record(kindOf(sides, "true"));
        if (sides.some(s => s.holds === "false") && (contains(alt, sink) || (afterIf && statementTerminatesCS(cons)))) record(kindOf(sides, "false"));
      }
    }
    if ((found as AuthzKind | null) !== "ownership") for (const c of n.namedChildren) if (c) visit(c);
  };
  visit(body);
  return found;
}

/**
 * Per-method post-check, not per-call-site -- mirrors astTaintJava.ts's
 * collectBolaFindings: candidate sinks are collected during the body walk and
 * each is emitted unless an ownership comparison for ITS resource id
 * dominates it (see ownershipDominatesCS) -- not merely "a comparison exists
 * somewhere in the method". Purely structural (no env/taint).
 */
const OWNER_MEMBER_RE = /^(?:owner|owner_?id|user_?id|account_?id|customer_?id|tenant_?id|created_?by|author(?:_?id)?|member_?id|org(?:anization)?_?id)$/i;

/** The local a lookup's result is stored in: `var o = _db.Orders.Find(id)` / `o = ...` -> "o". */
function lookupResultVarCS(call: SyntaxNode): string | null {
  for (let p: SyntaxNode | null = call.parent; p; p = p.parent) {
    if (p.type === "variable_declarator") return p.namedChildren.find(c => c?.type === "identifier")?.text ?? null;
    if (p.type === "assignment_expression") { const l = p.childForFieldName("left"); return l?.type === "identifier" ? l.text : null; }
    if (/^(?:expression_statement|return_statement|block|method_declaration)$/.test(p.type)) return null;
  }
  return null;
}

/**
 * Resource ownership checked AFTER the lookup, on the very object it returned: `var o = Find(id); if (o.OwnerId != User...)
 * return Forbid();`. It protects only when (1) the compared member is an owner / tenant field of THAT result, (2) the
 * other side is the authenticated principal, (3) the failing branch leaves the method, and (4) the result is not used
 * before the check -- a role test, or a comparison on some other member or object, is not ownership.
 */
function ownerCheckAfterLookupCS(candidate: BolaSinkCandidate, body: SyntaxNode): boolean {
  const result = lookupResultVarCS(candidate.node);
  if (!result) return false;
  const uses = (from: number, to: number) => findAllNodes(body, "identifier").some(i => i.text === result && i.startIndex >= from && i.endIndex <= to);
  const sides = (cond: SyntaxNode): Array<{ op: string; left: SyntaxNode; right: SyntaxNode }> => {
    const out: Array<{ op: string; left: SyntaxNode; right: SyntaxNode }> = [];
    const visit = (n: SyntaxNode) => {
      if (n.type === "binary_expression") {
        const op = n.childForFieldName("operator")?.text ?? "";
        const l = n.childForFieldName("left"), r = n.childForFieldName("right");
        if ((op === "==" || op === "!=") && l && r) out.push({ op, left: l, right: r });
        if (op === "||" || op === "&&") { if (l) visit(l); if (r) visit(r); }
      }
      if (n.type === "parenthesized_expression" || n.type === "prefix_unary_expression") for (const c of n.namedChildren) if (c) visit(c);
    };
    visit(cond);
    return out;
  };
  for (const st of findAllNodes(body, "if_statement")) {
    const cond = st.childForFieldName("condition");
    if (!cond || cond.startIndex < candidate.node.endIndex) continue;
    for (const { op, left, right } of sides(cond)) {
      const member = [left, right].find(x => x.type === "member_access_expression" && x.childForFieldName("expression")?.text === result);
      const other = member === left ? right : left;
      if (!member || !OWNER_MEMBER_RE.test(member.childForFieldName("name")?.text ?? "") || !isPrincipalShaped(other.text)) continue;
      // the branch where ownership does NOT hold must leave the method
      const cons = st.childForFieldName("consequence"), alt = st.childForFieldName("alternative");
      const failing = op === "!=" ? cons : alt;
      if (!statementTerminatesCS(failing)) continue;
      if (uses(candidate.node.endIndex, st.startIndex)) continue;       // the result was already used before it was checked
      return true;
    }
  }
  return false;
}

function collectBolaFindings(method: LocalMethod, ctx: EngineCtx) {
  if (!method.body) return;
  if (!method.authMeta.isEndpoint) return;
  if (method.resourceIdParamNames.size === 0 && inlineRequestIdReads(method.body).length === 0) return;

  const candidates: BolaSinkCandidate[] = [];
  for (const inv of findAllNodes(method.body, "invocation_expression")) {
    const fn = inv.childForFieldName("function");
    if (!fn) continue;
    checkBolaSinkCandidate(fn, argListOfCSharp(inv), inv, method.resourceIdParamNames, candidates);
  }
  for (const oc of findAllNodes(method.body, "object_creation_expression")) {
    checkBolaConstructorSinkCandidate(oc, method.resourceIdParamNames, candidates);
  }

  const baseSeverity: "medium" | "high" = method.authMeta.verbTier === "read" ? "medium" : "high";
  for (const c of candidates) {
    const evidence = new Set<AuthzKind>(method.authMeta.annotationEvidence);
    const dominating = ownershipDominatesCS(c.node, c.idNames, method.body);
    if (dominating) evidence.add(dominating);
    if (ownerCheckAfterLookupCS(c, method.body)) evidence.add("ownership");
    const verdict = authzVerdict(evidence);
    if (verdict === "proven") continue;
    const roleOnly = verdict === "role-only";
    emit(ctx, "bola-missing-ownership-check", c.node, c.sourceExpr, c.sinkExpr, roleOnly ? "medium" : baseSeverity,
      roleOnly
        ? `Resource identifier '${c.sourceExpr}' reaches ${c.sinkExpr}(...) behind a role/permission check, but nothing establishes that the caller owns THIS object — a role limits who can reach the endpoint, not which objects they may read or change`
        : undefined);
  }
}

// ── Structural per-method checks ────────────────────────────────────────────

/** Names of types declared in this file that carry a privilege-shaped property (Role, IsAdmin, ...). */
function collectSensitiveTypesCS(root: SyntaxNode): Set<string> {
  const out = new Set<string>();
  for (const cls of [...findAllNodes(root, "class_declaration"), ...findAllNodes(root, "record_declaration"), ...findAllNodes(root, "struct_declaration")]) {
    const name = cls.childForFieldName("name")?.text;
    if (!name) continue;
    for (const prop of findAllNodes(cls, "property_declaration")) {
      const pn = prop.childForFieldName("name")?.text;
      // (writable: a get-only property cannot be bound)
      const writable = /\b(?:set|init)\s*[;{]/.test(prop.text) || /=>/.test(prop.text) === false && !/\{\s*get\s*;\s*\}/.test(prop.text);
      if (pn && CS_SENSITIVE_PROP_RE.test(pn) && writable && !attributeNamesOf(prop).some(a => /^(?:BindNever|JsonIgnore|ReadOnly)$/.test(a))) out.add(name);
    }
  }
  return out;
}

/** An endpoint that binds a whole request model carrying privileged properties, with no [Bind] allowlist. */
function checkMassAssignmentBinding(methodDecl: SyntaxNode, method: LocalMethod, sensitiveTypes: Set<string>, ctx: EngineCtx) {
  if (!method.authMeta.isEndpoint || method.authMeta.verbTier === "read" || sensitiveTypes.size === 0) return;
  const attrText = methodDecl.namedChildren.filter(c => c?.type === "attribute_list").map(c => c!.text).join(" ");
  const roleRestricted = /Authorize\s*\([^)]*(?:Roles|Policy)/.test(attrText);   // (limits who may call it, not what the model can overwrite)
  const params = methodDecl.childForFieldName("parameters");
  for (const p of params?.namedChildren ?? []) {
    if (!p || p.type !== "parameter") continue;
    const attrs = attributeNamesOf(p);
    if (!attrs.some(a => a === "FromBody" || a === "FromForm") || attrs.includes("Bind")) continue;
    const typeName = stripGenerics(p.childForFieldName("type")?.text ?? "").replace(/[?\[\]]/g, "");
    if (!sensitiveTypes.has(typeName)) continue;
    emit(ctx, "mass-assignment", p, typeName, "model binding", undefined,
      "The request body is bound straight onto '" + typeName + "', which has privileged properties (role / isAdmin / ...) — bind a dedicated DTO or use [Bind]"
      + (roleRestricted ? " (the [Authorize] role limits who may call this action, not which properties the body can overwrite)" : ""));
  }
}

/** Hand-rolled JWT parsing: split on '.', base64-decode the payload, trust the claims -- with no signature validation in sight. */
function checkHandRolledJwt(method: LocalMethod, ctx: EngineCtx) {
  const body = method.body;
  if (!body) return;
  const text = body.text;
  if (!/\.Split\(\s*(?:'\.'|"\.")\s*\)/.test(text) || !CS_JWT_DECODE_RE.test(text) || CS_JWT_VERIFY_RE.test(text)) return;
  if (method.sourceParamNames.size === 0 && !/Request\./.test(text)) return;
  const decode = findAllNodes(body, "invocation_expression").find(n => CS_JWT_DECODE_RE.test(n.childForFieldName("function")?.text ?? ""));
  if (!decode) return;
  emit(ctx, "jwt-none-alg", decode, "bearer token", "manual JWT decode", undefined,
    "The token payload is base64-decoded and its claims trusted without verifying the signature — use JwtSecurityTokenHandler.ValidateToken");
}

// ── Entry point ──────────────────────────────────────────────────────────

/** Simple type name of a type node (`IUserService`, `List<X>` -> List, `Ns.Svc` -> Svc). */
function simpleTypeNameCS(t: SyntaxNode | null | undefined): string | undefined {
  if (!t) return undefined;
  if (t.type === "identifier") return t.text;
  if (t.type === "generic_name") return t.namedChildren.find(c => c?.type === "identifier")?.text;
  if (t.type === "qualified_name") return simpleTypeNameCS(t.namedChildren[t.namedChildren.length - 1]);
  if (t.type === "nullable_type") return simpleTypeNameCS(t.namedChildren[0]);
  return undefined;
}

/** Declared types of fields, properties, method/constructor parameters and C# 12 primary-constructor
 * parameters -- where an injected service is held (`private readonly IUserService _svc;`,
 * `public class C(IUserService svc)`). File-wide and flat, like varTypes itself. */
function collectMemberTypesCS(root: SyntaxNode): Map<string, string> {
  const types = new Map<string, string>();
  const put = (name: string | undefined, t: string | undefined) => { if (name && t && !types.has(name)) types.set(name, t); };
  for (const fd of findAllNodes(root, "field_declaration")) {
    const vd = fd.namedChildren.find(c => c?.type === "variable_declaration");
    const t = simpleTypeNameCS(vd?.childForFieldName("type"));
    for (const d of vd?.namedChildren ?? []) {
      if (d?.type === "variable_declarator") put(d.namedChildren.find(c => c?.type === "identifier")?.text, t);
    }
  }
  for (const pd of findAllNodes(root, "property_declaration")) put(pd.childForFieldName("name")?.text, simpleTypeNameCS(pd.childForFieldName("type")));
  for (const p of findAllNodes(root, "parameter")) put(p.childForFieldName("name")?.text, simpleTypeNameCS(p.childForFieldName("type")));
  // C# 12 primary constructors (`class UserController(IUserService svc) : ControllerBase`): the bundled grammar
  // predates them and leaves the parameter list as an ERROR node, but its text is still `(Type name, ...)`.
  for (const cls of findAllNodes(root, "class_declaration")) {
    const err = cls.namedChildren.find(c => c?.type === "ERROR");
    const m = err ? /^\(([^()]*)\)$/.exec(err.text.trim()) : null;
    for (const part of m ? m[1].split(",") : []) {
      const pm = /^([A-Za-z_][\w.]*)(?:<[^>]*>)?\??\s+([A-Za-z_]\w*)\s*(?:=.*)?$/.exec(part.replace(/\[[^\]]*\]/g, "").trim());
      if (pm) put(pm[2], pm[1].split(".").pop());
    }
  }
  return types;
}

/** The per-file engine context both the main scan and the cross-file summary pass walk with. */
/**
 * A sink proven safe in the proof pass: its own line, and the line that builds each local feeding it (assigned
 * exactly once in its method, so the vetoed line holds the very value proven clean); up to three hops.
 */
function recordProofCS(ctx: EngineCtx, id: string, node: SyntaxNode, exprs: SyntaxNode[]): void {
  if (!ctx.proof || !CS_PROOF_IDS.has(id)) return;
  const proven = ctx.proof.proven;
  proven.push({ id, line: lineOf(node) });
  const method = enclosingMethodCS(node);
  if (!method) return;
  const assigns = assignmentsInCS(method);
  const seen = new Set<string>();
  let frontier = [...new Set(exprs.flatMap(e => findAllNodes(e, "identifier").map(i => i.text)))];
  for (let hop = 0; hop < 3 && frontier.length; hop++) {
    const next: string[] = [];
    for (const name of frontier) {
      if (seen.has(name)) continue;
      seen.add(name);
      const defs = assigns.filter(a => a.name === name);
      if (defs.length !== 1) continue;
      proven.push({ id, line: defs[0].line });
      next.push(...(defs[0].rhsText.match(/[A-Za-z_]\w*/g) ?? []));
    }
    frontier = next;
  }
}
/** The class declaring `decl`, and the types in its base list (calls through an interface / base class name those). */
function ownerTypesCS(decl: SyntaxNode): string[] {
  let cls: SyntaxNode | null = decl.parent;
  while (cls && !/^(?:class_declaration|struct_declaration|record_declaration)$/.test(cls.type)) cls = cls.parent;
  const name = cls?.childForFieldName("name")?.text;
  if (!cls || !name) return [];
  const bases = cls.namedChildren.find(c => c?.type === "base_list");
  return [name, ...(bases?.namedChildren ?? []).map(b => simpleTypeNameCS(b)).filter((n): n is string => !!n)];
}

const CS_ENTRY_CLASS_RE = /(?:Controller|Hub|PageModel|Page|Function|Functions|Endpoint|Endpoints|Handler|Middleware)$/;
const CS_ENTRY_BASE_RE = /^(?:Controller|ControllerBase|ApiController|Hub|PageModel|Page|ComponentBase|BackgroundService|IHostedService|IMiddleware|IHttpHandler|IRequestHandler)$/;
/** A method something outside the batch can call with anything: attributed (routes, triggers, tests), on a
 * controller / hub / page / function / handler class, an event handler, or Main. */
function isEntryPointCS(decl: SyntaxNode): boolean {
  if (decl.namedChildren.some(c => c?.type === "attribute_list")) return true;
  const name = decl.childForFieldName("name")?.text ?? "";
  if (name === "Main" || /\bEventArgs\b/.test(decl.childForFieldName("parameters")?.text ?? "")) return true;
  const [cls, ...bases] = ownerTypesCS(decl);
  return !cls || CS_ENTRY_CLASS_RE.test(cls) || bases.some(b => CS_ENTRY_BASE_RE.test(b));
}

/**
 * The proof pass (see astTaintJava.ts's twin): every method walked once with ALL its parameters tainted, fields and
 * unmodelled input tainted, unmodelled calls carrying their arguments and summaries recomputed the same way. An
 * injection sink whose argument is still clean cannot depend on any input, so the regex layer's line match there is
 * vetoed. Nothing found here is reported.
 */
function proveSinksSafeCS(
  ctx: EngineCtx, localMethods: Map<string, LocalMethod>, root: SyntaxNode, suppressedOut: SuppressedSink[],
  callArgsOut?: Map<string, Map<number, number>>,
): void {
  const proof = { proven: [] as SuppressedSink[] };
  const pctx: EngineCtx = {
    ...ctx, findings: [], seen: new Set(), suppressed: undefined, seededParams: new Map(), recordSticky: false, sticky: new Map(),
    stickyDirty: false, propagatingParams: new Map(), proof,
  };
  for (const [name, idx] of buildPropagatingMapCSharp(localMethods, pctx)) pctx.propagatingParams.set(name, idx);
  // only the proof walks below record call sites (the propagation pre-pass seeds every parameter on purpose)
  pctx.callArgsOut = callArgsOut;

  // A private method that is only ever CALLED (never passed as a delegate, no overload) has no caller outside this
  // file: its parameters hold what the calls here pass (Juliet's GoodG2BSink(data) called with "foo"). Every other
  // method may be called from anywhere, so all its parameters are input.
  const declsOf = (m: LocalMethod): SyntaxNode[] => (ctx.methodsByName.get(m.name) ?? []).map(x => x.decl);
  const contextual = new Set<string>();
  for (const [key, method] of localMethods) {
    const decls = declsOf(method);
    const name = method.name;
    if (!method.body || decls.length !== 1 || modifiersOf(decls[0]).some(m => /^(?:public|internal|protected)$/.test(m))) continue;
    const esc = name.replace(/[$]/g, "\\$&");
    const all = ctx.content.match(new RegExp(`\\b${esc}\\b`, "g"))?.length ?? 0;
    const called = ctx.content.match(new RegExp(`\\b${esc}\\s*\\(`, "g"))?.length ?? 0;
    // ...and called at least once here (the declaration is one match): a private method nothing here calls may still
    // be wired by reflection or a framework (WebForms `OnClick="Handler"`), so its parameters stay input
    if (all === called && called >= 2) contextual.add(key);
  }
  // A public method other files of the batch call (Juliet's `Helper_51b.GoodG2BSink(data)`, a repository a service
  // calls) receives what those calls pass -- unless it is an entry point a framework or outside caller can reach.
  const fromCallers = new Map<string, ReadonlyMap<number, number>>();
  for (const [key, lm] of localMethods) {
    const decls = declsOf(lm);
    if (!ctx.callerArgMasks?.size || contextual.has(key) || decls.length !== 1 || isEntryPointCS(decls[0])) continue;
    const owners = ownerTypesCS(decls[0]);
    const merged = new Map<number, number>();
    let found = false;
    for (const o of owners) {
      const s = ctx.callerArgMasks.get(`${o}.${lm.name}`);
      if (!s) continue;
      found = true;
      for (const [i, m] of s) merged.set(i, (merged.get(i) ?? 0) | m);
    }
    if (found) fromCallers.set(key, merged);
  }

  // Fixed point over the call-site seeds; only the final (stable) round's proofs count.
  let seeds = new Map<string, Map<number, number>>();
  for (let round = 0; round < FIXED_POINT_CAP; round++) {
    proof.proven = [];
    pctx.seededParams = new Map();
    for (const [name, method] of localMethods) {
      if (!method.body) continue;
      const env: Env = new Map();
      const seeded = seeds.get(name);
      const callers = fromCallers.get(name);
      enterMethodCS(pctx, method);
      for (const p of method.paramShapes) {
        // an argument some call site leaves out (a defaulted parameter) or binds by name: assume anything
        const fromBatch = callers && (callers.has(-1) || !callers.has(p.index) ? ALL : callers.get(p.index)!);
        env.set(p.name, contextual.has(name) ? (seeded?.get(p.index) ?? 0) : callers ? fromBatch! | (seeded?.get(p.index) ?? 0) : ALL);
      }
      walkForDeclarationsAndSinks(method.body, env, pctx);
    }
    for (const st of root.namedChildren) if (st?.type === "global_statement") walkForDeclarationsAndSinks(st, new Map(), pctx);
    const sig = (m: Map<string, Map<number, number>>) => JSON.stringify([...m].map(([k, v]) => [k, [...v].sort()]).sort());
    const next = pctx.seededParams;
    if (sig(next) === sig(seeds)) break;
    seeds = next;
  }
  suppressedOut.push(...proof.proven);
}

function makeCSharpCtx(
  content: string, filePath: string, root: SyntaxNode, suppressedOut: SuppressedSink[] | undefined,
  crossFileFacts: ReadonlyMap<string, readonly ParamSinkFact[]> | undefined,
): { ctx: EngineCtx; localMethods: Map<string, LocalMethod> } {
  const lines = content.split("\n");
  const localMethods = collectLocalMethods(root);
  const ctx: EngineCtx = {
    filePath, content, lines, localMethods, methodsByName: methodsByNameOf(localMethods), propagatingParams: new Map(), seededParams: new Map(),
    varTypes: collectMemberTypesCS(root), root, findings: [], seen: new Set(), suppressed: suppressedOut,
    sticky: new Map(), stickyDirty: false, recordSticky: false, classFieldNames: collectClassFieldNamesCS(root),
    crossFileFacts,
    requestNames: new Set([...content.matchAll(REQUEST_DECL_RE)].map(m => m[1])),
    sourceMembers: collectSourceMembersCS(root),
    facts: {
      flurl: /\bFlurl\b/.test(content), ormlite: /\bOrmLite\b/.test(content),      dynLinq: /System\.Linq\.Dynamic/.test(content), nhibernate: /\bNHibernate\b/.test(content),
    },
    responseNames: new Set([...content.matchAll(RESPONSE_DECL_RE)].map(m => m[1])),
  };
  return { ctx, localMethods };
}

function drainSeededParamsCS(ctx: EngineCtx, localMethods: Map<string, LocalMethod>): void {
  const walked = new Set<string>();
  for (let round = 0; round < MAX_PROPAGATION_ROUNDS; round++) {
    let changed = false;
    for (const [methodName, idxSet] of Array.from(ctx.seededParams.entries())) {
      const method = localMethods.get(methodName);
      if (!method?.body) continue;
      const signature = `${methodName}:${[...idxSet].sort((a, b) => a[0] - b[0]).map(([i, m]) => `${i}=${m}`).join(",")}`;
      if (walked.has(signature)) continue;
      walked.add(signature);
      changed = true;
      const env: Env = new Map();
      for (const [idx, m] of idxSet) {
        const shape = method.paramShapes[idx];
        if (shape) env.set(shape.name, m);
      }
      enterMethodCS(ctx, method);
      walkForDeclarationsAndSinks(method.body, env, ctx);
    }
    if (!changed) break;
  }
}

/**
 * Cross-file CALLERS (C#): what this file's call sites pass to other classes' methods, keyed `Type.Method` -> param
 * index -> mask, computed in the proof pass's terms (parameters of entry points tainted). `incoming` is the batch's
 * previous round, so a helper that only ever receives constants passes constants on to its own callees.
 */
export function computeCSharpCallSiteArgs(
  content: string, filePath: string, root: SyntaxNode, incoming: ReadonlyMap<string, ReadonlyMap<number, number>>,
): Map<string, Map<number, number>> {
  const out = new Map<string, Map<number, number>>();
  try {
    const { ctx, localMethods } = makeCSharpCtx(content, filePath, root, undefined, undefined);
    ctx.callerArgMasks = incoming;
    proveSinksSafeCS(ctx, localMethods, root, [], out);
  } catch (err) {
    console.error(`[astTaintCSharp] threw computing call-site arguments for ${filePath}:`, err);
    recordEngineFailure(filePath, "analysis-failed");
  }
  return out;
}

const CS_CALLABLE_MODIFIERS = new Set(["public", "internal", "protected"]);

/**
 * Cross-file SUMMARY (C#): for each public/internal/protected method of each class in this file, which
 * parameters reach which sinks -- keyed `Class.Method`, and also `IInterface.Method` / `Base.Method` for every
 * type in the class's base list (controllers inject `IUserService`; the SQL lives in `UserService`). Walks
 * each method with ONE parameter seeded at a time, through the same context and sink logic as the main scan.
 * `incoming` makes it multi-hop (controller -> service -> repository).
 */
export function computeCSharpMethodSinkFacts(
  content: string, filePath: string, root: SyntaxNode, incoming: ReadonlyMap<string, readonly ParamSinkFact[]>,
): Map<string, ParamSinkFact[]> {
  const out = new Map<string, ParamSinkFact[]>();
  try {
    const { ctx, localMethods } = makeCSharpCtx(content, filePath, root, undefined, incoming);
    const propagating = buildPropagatingMapCSharp(localMethods, ctx);
    for (const [name, idx] of propagating) ctx.propagatingParams.set(name, idx);
    const localFunctionRanges = findAllNodes(root, "method_declaration")
      .map(m => ({ name: m.childForFieldName("name")?.text ?? "", start: m.startPosition.row + 1, end: m.endPosition.row + 1 }))
      .filter(f => f.name);
    for (const cls of findAllNodes(root, "class_declaration")) {
      const clsName = cls.childForFieldName("name")?.text;
      if (!clsName) continue;
      const supers: string[] = [];
      const bases = cls.namedChildren.find(c => c?.type === "base_list");
      for (const b of bases?.namedChildren ?? []) { const n = simpleTypeNameCS(b); if (n) supers.push(n); }
      const body = cls.childForFieldName("body");
      for (const decl of body?.namedChildren ?? []) {
        if (decl?.type !== "method_declaration") continue;
        const mods = decl.namedChildren.filter(c => c?.type === "modifier").map(c => c!.text);
        if (!mods.some(m => CS_CALLABLE_MODIFIERS.has(m))) continue;
        const info = extractMethodInfo(decl);
        // What the method returns: index -1 whatever it is passed (it reads the request itself), index i the classes of
        // argument i that survive to the return. Published under `src:<Type.Method>` so a caller in another file can use it.
        const summaryKey = info ? [...localMethods.values()].find(m => m.decl.startIndex === decl.startIndex)?.key : undefined;
        const returns = summaryKey ? ctx.propagatingParams.get(summaryKey) : undefined;
        if (info && returns && returns.size) {
          const nsOf = namespaceOfCS(root, decl);
          const srcFacts: ParamSinkFact[] = [...returns].map(([index, surviving]) => ({
            index, isRest: false, id: "source", sinkClass: surviving, sinkExpr: `src:${index}:${surviving}`,
            file: filePath, line: lineOf(decl), via: [`${clsName}.${info.name}`],
            param: { arity: info.paramShapes.length, varargs: info.paramShapes.some(x => x.isParams) },
          }));
          for (const k of [...[clsName, ...supers].map(o => `${o}.${info.name}`), ...(nsOf ? [`${nsOf}.${clsName}.${info.name}`] : [])]) out.set(`src:${k}`, srcFacts);
        }
        if (!info?.body || info.paramShapes.length === 0) continue;
        const facts: ParamSinkFact[] = [];
        const lm = [...localMethods.values()].find(m => m.decl === decl) ?? info;
        info.paramShapes.forEach((shape, i) => {
          ctx.findings = [];
          ctx.seen = new Set();
          ctx.seededParams = new Map();
          enterMethodCS(ctx, lm);
          walkForDeclarationsAndSinks(info.body!, new Map([[shape.name, ALL]]), ctx);
          drainSeededParamsCS(ctx, localMethods);
          // One fact per real sink, with the path inside this method (see astTaintJava.ts's twin).
          for (const f of dropOnPathDuplicates(ctx.findings)) {
            if (f.id === "bola-missing-ownership-check") continue;
            const where = f.calleeSink;
            mergeSinkFacts(facts, [{
              index: i, isRest: false, param: { name: shape.name, arity: info.paramShapes.length, varargs: info.paramShapes.some(x => x.isParams) },
              id: f.id, sinkClass: classOf(f.id),
              sinkExpr: where?.sinkExpr ?? f.sinkExpr, file: where?.file ?? filePath, line: where?.line ?? f.line,
              via: [`${clsName}.${info.name}`, ...(where?.via ?? [])],
              steps: f.trace?.length ? factStepsFromTrace(f.trace, `${clsName}.${info.name}`, filePath, lineOf(decl), shape.name,
                { fnEnd: decl.endPosition.row + 1, functions: localFunctionRanges, lines: ctx.lines }) : undefined,
            }]);
          }
        });
        const ns = namespaceOfCS(root, decl);
        if (facts.length === 0) {
          // no sink to report, but the class EXISTS: an empty namespace-qualified entry lets a call site see that the
          // simple name is declared in more than one namespace (and so must be resolved by using / namespace, not guessed)
          if (ns && !out.has(`${ns}.${clsName}.${info.name}`)) out.set(`${ns}.${clsName}.${info.name}`, []);
          continue;
        }
        for (const key of [...[clsName, ...supers].map(o => `${o}.${info.name}`), ...(ns ? [`${ns}.${clsName}.${info.name}`] : [])]) {
          const list = out.get(key) ?? [];
          mergeSinkFacts(list, facts);
          out.set(key, list);
        }
      }
    }
  } catch (err) {
    console.error(`[astTaintCSharp] threw computing method sink facts for ${filePath}:`, err);
    recordEngineFailure(filePath, "analysis-failed");
  }
  return out;
}

export function scanAstTaintCSharp(
  content: string, filePath: string, root: SyntaxNode,
  // Sinks whose argument was tainted for the sink's class but positively
  // cleared by a sanitizer -- see EngineCtx.suppressed.
  suppressedOut?: SuppressedSink[],
  // Parameter -> sink facts for other classes' methods in the batch (see computeCSharpMethodSinkFacts).
  crossFileFacts?: ReadonlyMap<string, readonly ParamSinkFact[]>,
  // What the batch's own call sites pass to this file's public methods (see computeCSharpCallSiteArgs); proof pass only.
  callerArgMasks?: ReadonlyMap<string, ReadonlyMap<number, number>>,
): AstTaintCSharpFinding[] {
  try {
    const { ctx, localMethods } = makeCSharpCtx(content, filePath, root, suppressedOut, crossFileFacts);
    ctx.callerArgMasks = callerArgMasks;
    const sensitiveTypes = collectSensitiveTypesCS(root);

    const propagating = buildPropagatingMapCSharp(localMethods, ctx);
    for (const [name, idx] of propagating) ctx.propagatingParams.set(name, idx);

    ctx.recordSticky = true;
    const scanMethods = (structural: boolean) => {
      for (const method of localMethods.values()) {
        if (!method.body) continue;
        const env: Env = new Map();
        method.sourceParamNames.forEach(p => env.set(p, ALL));
        method.numericParamNames.forEach(p => { if (!env.has(p)) env.set(p, SinkClass.CONTROL); });
        ctx.sourceMembers?.forEach(p => { if (!env.has(p)) env.set(p, ALL); });
        enterMethodCS(ctx, method);
        walkForDeclarationsAndSinks(method.body, env, ctx);
        if (structural) {
          collectBolaFindings(method, ctx);
          checkHandRolledJwt(method, ctx);
          checkMassAssignmentBinding(method.decl, method, sensitiveTypes, ctx);
        }
      }
    };
    scanMethods(true);
    // Nancy declares its routes in the module's constructor: `Get("/a/{id}", p => ...)`
    if (csFile.nancy) {
      for (const ctor of findAllNodes(root, "constructor_declaration")) {
        const body = ctor.childForFieldName("body");
        if (body) walkForDeclarationsAndSinks(body, new Map(), ctx);
      }
    }
    // Top-level statements (Program.cs) are one implicit Main: walk them in order. This is where minimal-API
    // endpoints are declared, so their handler lambdas are only reached from here.
    const topLevel = root.namedChildren.filter((c): c is SyntaxNode => c?.type === "global_statement");
    if (topLevel.length > 0) {
      const env: Env = new Map();
      for (const st of topLevel) walkForDeclarationsAndSinks(st, env, ctx);
    }
    // Taint written into class fields / static containers by one method is visible to every method:
    // re-walk until that memory stops growing (bounded).
    for (let round = 0; round < FIXED_POINT_CAP && ctx.stickyDirty; round++) {
      ctx.stickyDirty = false;
      scanMethods(false);
    }

    // Second pass, bounded worklist -- see astTaintJava.ts's/astTaint.ts's
    // own identical worklist for the full reasoning (multi-hop convergence,
    // explicitly capped, not an accidental side effect of Map iteration).
    const walkedSignatures = new Set<string>();
    for (let round = 0; round < MAX_PROPAGATION_ROUNDS; round++) {
      const toWalk = Array.from(ctx.seededParams.entries());
      let changed = false;
      for (const [methodName, idxSet] of toWalk) {
        const method = localMethods.get(methodName);
        if (!method?.body) continue;
        const signature = `${methodName}:${[...idxSet].sort((a, b) => a[0] - b[0]).map(([i, m]) => `${i}=${m}`).join(",")}`;
        if (walkedSignatures.has(signature)) continue;
        walkedSignatures.add(signature);
        changed = true;
        const env: Env = new Map();
        for (const [idx, m] of idxSet) {
          const shape = method.paramShapes[idx];
          if (shape) env.set(shape.name, m);
        }
        enterMethodCS(ctx, method);
        walkForDeclarationsAndSinks(method.body, env, ctx);
      }
      if (!changed) break;
    }

    // Sinks proven independent of every input veto the regex layer's duplicates.
    if (suppressedOut) proveSinksSafeCS(ctx, localMethods, root, suppressedOut);

    void filePath;
    return ctx.findings;
  } catch (err) {
    console.error(`[astTaintCSharp] threw scanning ${filePath}:`, err);
    recordEngineFailure(filePath, "analysis-failed");
    return [];
  }
}

export function astTaintCSharpSeverity(id: AstTaintCSharpId): "critical" | "high" | "medium" {
  return SEVERITY[id];
}
export function astTaintCSharpLabel(id: AstTaintCSharpId): string {
  return LABEL[id];
}
