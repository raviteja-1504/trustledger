/**
 * Real AST-based taint engine for Python — Phase 2 of the multi-language
 * OWASP Top 10 hardening effort (see astTaint.ts for Phase 1 / JS-TS, whose
 * five-stage architecture -- sources, propagation, interprocedural,
 * sinks, findings -- this file mirrors using web-tree-sitter instead of the
 * TypeScript compiler).
 *
 * Uses web-tree-sitter (WASM bindings, no native compile step -- safe for
 * Vercel's serverless build) + tree-sitter-wasms' prebuilt
 * tree-sitter-python.wasm. Pinned to web-tree-sitter@0.25.10 specifically:
 * tree-sitter-wasms@0.1.13's grammar was built with tree-sitter-cli@0.20.8,
 * and web-tree-sitter@0.26+ has a confirmed ABI break loading WASM grammars
 * built by tree-sitter-cli 0.20.x (tree-sitter/tree-sitter#5171). These two
 * package versions must move together, not independently.
 *
 * WASM instantiation (Parser.init/Language.load) is genuinely async, but
 * analyzeFile()/runScan() in scanner.ts are used synchronously from ~90
 * call sites (API routes + tests) -- converting that whole chain to async
 * is out of scope for this phase. Instead this module fires WASM init the
 * moment it's imported and exposes a synchronous parse function that
 * returns null until the parser is warm (mirroring the existing "fall back
 * silently to regex-only" contract Phase 1 established for the
 * AST_TAINT_LINE_CAP / minified-file gates in scanner.ts). Callers that CAN
 * await should call warmPythonTaintEngine() -- see src/instrumentation.ts
 * (production) and this file's own test suite (Jest, which doesn't run
 * instrumentation.ts). On a cold serverless instance that misses the warm-up
 * window, a Python file scanned in that gap simply gets regex-only results
 * for that one request -- not a crash, not a wrong answer.
 *
 * Runs ADDITIVELY alongside every existing Python regex/named-taint
 * detector in scanner.ts, not as a replacement. Reuses existing finding ids
 * (sql-injection, command-injection, ssrf, path-traversal, open-redirect,
 * ssti) -- confirmed all already wired through cweMap.ts/SIGNAL_META/
 * githubComment.ts/violations page/sarif.ts, so no new UI wiring is needed.
 * Also covers (added with the Python recall phase): XSS (Response/make_response
 * and a request handler's returned string), header injection, NoSQL, LDAP,
 * XPath, ReDoS, eval/dynamic import, pickle/yaml deserialization (taint-
 * conditioned, so it does not duplicate the regex layer's untainted matches),
 * setattr/dict-merge mass assignment, timing-unsafe secret comparison and
 * hand-rolled JWT decoding. Request objects are recognised by name shape
 * (request, req, request_obj, ...), not only the Flask global.
 * Deliberately excludes BOLA (.filter_by-style authorization-absence bugs are a
 * business-logic judgment, not a data-flow-reachability fact -- the
 * existing regex+proximity approach is structurally the right tool there).
 */

// eslint-disable-next-line @typescript-eslint/no-var-requires
const { Parser, Language } = require("web-tree-sitter") as typeof import("web-tree-sitter");
import { recordEngineFailure } from "./taint/engineFailures";
import type { Node as SyntaxNode, Language as LanguageT, Parser as ParserT } from "web-tree-sitter";
import { ensureTreeSitterInit, rootIfShallowEnough } from "./treeSitterRuntime";
import {
  ALL, FIXED_POINT_CAP, SHADOW, applyGuards, applySanitizer, buildBackwardTraceGeneric, classOf, combineUrlFacets, urlPrefixFacets, cloneEnv, walkIfChain, walkLoop, walkSwitch, walkTry, wasCleared, mergeSinkFacts,
  crossFileTrace, displayFnName, factStepsFromTrace, forwardedFactSteps,
  type Branch, type Guard, type ParamSinkFact, type StoredProvenanceIO, type SuppressedSink, type TaintEnv, type TraceResolver, type TraceStep,
} from "./taint/taintCore";
import { NodeCache } from "./taint/nodeCache";
import { sanitizerClears } from "./taint/sanitizers";
import { propagatorNames } from "./taint/models/propagators";
import { sinkModelFor } from "./taint/models/sinks";
import { authzVerdict, classifyGuardName, isAuthenticationGuardName, isMutatingLookup, isOwnerField, isPrincipalParamName, mentionsRoleFeature, type AuthzKind } from "./taint/principal";
import { assessArgumentInjection, assessSqlInjection, assessSsrfUrl, type UrlPart } from "./taint/sinkShape";

// webpack provides this global on Node.js targets specifically to escape its
// own require() interception. Needed here because require.resolve(...) from
// INSIDE webpack-bundled code doesn't do real filesystem resolution at all --
// even for an externalized package -- it returns webpack's internal numeric
// module id instead of a real path (confirmed directly against a real
// production failure: "path.dirname received type number (90625)"). The
// real Node require's .resolve() is needed here specifically because we want
// an actual on-disk path to read raw .wasm bytes from, not a module to
// require() through webpack's own resolution.
declare const __non_webpack_require__: NodeJS.Require | undefined;
function nodeRequire(): NodeJS.Require {
  // eslint-disable-next-line no-undef
  return typeof __non_webpack_require__ !== "undefined" ? __non_webpack_require__ : require;
}

export type AstTaintPyId =
  | "sql-injection" | "command-injection" | "ssrf" | "path-traversal" | "open-redirect" | "ssti"
  | "xss" | "header-injection" | "nosql-injection" | "ldap-injection" | "xpath-injection" | "redos" | "eval-exec"
  | "insecure-deserialization" | "mass-assignment" | "timing-attack" | "jwt-none-alg" | "bola-missing-ownership-check"
  | "argument-injection" | "xxe" | "trust-boundary" | "log-injection";

export interface AstTaintPyFinding {
  id:         AstTaintPyId;
  line:       number;
  detail:     string;
  sourceExpr: string;
  sinkExpr:   string;
  // Source -> sink trace (best-effort, same-file only -- see taintCore.ts's TraceStep/
  // buildBackwardTraceGeneric docblocks; a cross-file hop, unlike astTaint.ts's JS/TS
  // implementation, is a documented gap here rather than built out, to keep this port scoped).
  trace?: TraceStep[];
  // Only set for bola-missing-ownership-check (read vs write endpoint severity) -- every other id
  // keeps using the constant SEVERITY table, same convention as every other engine's BOLA detector.
  severityOverride?: "critical" | "high" | "medium";
}

// ── Parser lifecycle (warm-cache pattern -- see docblock above) ─────────────

let langPromise: Promise<LanguageT> | null = null;
let parserPool: ParserT | null = null;

function initPythonParser(): Promise<LanguageT> {
  if (!langPromise) {
    langPromise = (async () => {
      // Never call Parser.init() directly here -- see treeSitterRuntime.ts's
      // docblock for the concurrent-init race this sidesteps (this file
      // used to call Parser.init() itself; that was safe only as long as it
      // was the sole tree-sitter-based engine in the codebase -- adding
      // astTaintGo.ts's own independent Parser.init() call made the two
      // race, confirmed directly).
      await ensureTreeSitterInit();
      // eslint-disable-next-line @typescript-eslint/no-var-requires
      const fs = require("fs") as typeof import("fs");
      // eslint-disable-next-line @typescript-eslint/no-var-requires
      const path = require("path") as typeof import("path");
      // Deliberately NOT require.resolve("tree-sitter-wasms/...") at all --
      // even via nodeRequire(), that would need tree-sitter-wasms itself to
      // be resolvable at runtime, which it isn't: it's never require()'d in
      // a webpack-visible way anywhere (only read as raw bytes), so
      // @vercel/nft's build tracer has no signal it's used and won't include
      // even its package.json (confirmed directly against a real production
      // MODULE_NOT_FOUND failure). Instead, anchor on web-tree-sitter's own
      // main entry point (".", the only guaranteed-resolvable subpath its
      // package.json "exports" map allows -- "./package.json" is NOT in that
      // map and throws MODULE_NOT_FOUND under both Node's real exports
      // enforcement and Jest's resolver, confirmed directly) and reach the
      // sibling tree-sitter-wasms package with plain path joins. The actual
      // .wasm binary still needs its own outputFileTracingIncludes entry in
      // next.config.mjs (next to web-tree-sitter's own tree-sitter.wasm)
      // since neither is ever really require()'d.
      const webTreeSitterEntry = nodeRequire().resolve("web-tree-sitter");
      const nodeModulesDir = path.dirname(path.dirname(webTreeSitterEntry));
      const wasmPath = path.join(nodeModulesDir, "tree-sitter-wasms", "out", "tree-sitter-python.wasm");
      // Read the bytes ourselves and pass a Uint8Array rather than a path
      // string: Language.load(path) internally does `await import("fs/promises")`
      // in Node, a dynamic ESM import that Jest's CJS VM can't execute without
      // --experimental-vm-modules (confirmed directly against tree-sitter.cjs's
      // source). Passing bytes takes the Uint8Array branch instead, which has
      // no such dependency -- more robust in the Vercel bundle too, not just
      // a test-environment workaround.
      const lang = await Language.load(new Uint8Array(fs.readFileSync(wasmPath)));
      const p = new Parser();
      p.setLanguage(lang);
      parserPool = p;
      console.log("[astTaintPython] Python AST taint engine ready");
      return lang;
    })().catch(err => {
      console.error("[astTaintPython] WASM init failed -- Python AST taint scanning disabled, regex detectors unaffected:", err);
      throw err;
    });
  }
  return langPromise;
}
// Fire at module import time -- don't wait for the first scan to start the
// clock. Skipped under Jest: this module is imported transitively (via
// scanner.ts) by dozens of unrelated test files, none of which await this
// promise -- it would dangle past each file's own teardown, causing
// "require after environment torn down" noise across the whole suite. Tests
// that actually need the parser warm (astTaintPython.test.ts) call
// warmPythonTaintEngine() explicitly in beforeAll instead. Production is
// unaffected -- instrumentation.ts calls warmPythonTaintEngine() itself.
if (!process.env.JEST_WORKER_ID) {
  void initPythonParser().catch(() => { /* already logged above */ });
}

export function isPythonParserReady(): boolean {
  return parserPool !== null;
}

/** Awaits WASM readiness. Call from instrumentation.ts (prod) or a test beforeAll. */
export async function warmPythonTaintEngine(): Promise<void> {
  await initPythonParser().catch(() => { /* already logged; callers just proceed regex-only */ });
}

export function parsePythonSourceSync(content: string, filePath: string): SyntaxNode | null {
  if (!parserPool) return null;
  try {
    return rootIfShallowEnough(parserPool.parse(content)?.rootNode, "astTaintPython", filePath);
  } catch (err) {
    console.error(`[astTaintPython] parse threw for ${filePath}:`, err);
    recordEngineFailure(filePath, "parse-failed");
    return null;
  }
}

// ── Enclosing-function lookup (shared with reachability.ts's resolver) ──────

/** Deepest tree-sitter node whose source range spans 0-based row `row`. */
export function findNodeAtRowPy(root: SyntaxNode, row: number): SyntaxNode {
  let node = root;
  for (;;) {
    const child = node.namedChildren.find(c => c && row >= c.startPosition.row && row <= c.endPosition.row);
    if (!child) return node;
    node = child;
  }
}

/**
 * Walks up to the nearest enclosing `function_definition`. Restricted to the
 * SAME naming convention as callGraph.ts's regex-based tryMatchFunc()
 * (`^(async\s+)?def\s+(\w+)\s*\(`, anchored at column 0 -- i.e. module-level
 * defs only, never a class method) -- reachability.ts's resolver looks names
 * up against a CallGraphResult built by that extractor, so returning a class
 * method's name here would look up a name the call graph never had a chance
 * to be right or wrong about, silently reintroducing the "always unreachable"
 * bug class in a different shape. This means Django/Flask class-based-view
 * handlers get conservative ("unknown" -> unreachable-biased) exploitability
 * scoring -- a pre-existing callGraph.ts limitation (it never indexes class
 * methods at all), not something this phase introduces or fixes.
 */
export function findEnclosingFunctionNamePy(node: SyntaxNode): string {
  let cur: SyntaxNode | null = node;
  while (cur) {
    if (cur.type === "function_definition" && cur.startPosition.column === 0) {
      const nameNode = cur.childForFieldName("name");
      if (nameNode) return nameNode.text;
    }
    cur = cur.parent;
  }
  return "unknown";
}

// ── Taint sources ─────────────────────────────────────────────────────────

// ... plus the raw request line: query_string (bytes of everything after "?"), full_path, url
// aiohttp: request.query / match_info (path segments) / rel_url
// Pyramid: request.params / matchdict / json_body; Bottle: request.forms; Falcon: req.params / req.media; Tornado: self.request.arguments
const FLASK_ATTR_SOURCES = new Set(["args", "form", "json", "data", "values", "cookies", "headers", "view_args", "files", "query_params", "path_params", "body", "query_string", "full_path", "url", "query", "match_info", "rel_url",
  "params", "matchdict", "json_body", "forms", "media", "arguments"]);
// Tornado RequestHandler readers: self.get_argument('x'), self.get_query_argument, self.get_body_argument, self.get_cookie ...
const TORNADO_SELF_SOURCES = new Set(["get_argument", "get_arguments", "get_query_argument", "get_query_arguments", "get_body_argument", "get_body_arguments", "get_cookie", "get_secure_cookie"]);
/** `request`, `req`, `request_obj`, `http_request`, ... -- a request object passed as a parameter is as attacker-controlled as the Flask global. */
const REQUEST_NAME_RE = /^(?:\w+_)?(?:request|req)(?:_\w+)?$/i;
const HTML_RETURN_FRAMEWORK_RE = /^\s*(?:from|import)\s+(?:flask|django|bottle|cherrypy|quart|werkzeug|web2py|pyramid|tornado|aiohttp)\b/m;
const isRequestName = (name: string): boolean => REQUEST_NAME_RE.test(name);
/** What a framework request object holds input in (Flask, Django, FastAPI/Starlette, Bottle): seeded on a helper's parameter to see what it reads. */
const REQUEST_PARAM_ATTRS = ["args", "form", "values", "json", "data", "cookies", "headers", "files", "GET", "POST", "COOKIES", "META", "query_params", "path_params", "body", "query"] as const;
// aiohttp: `await request.post()` (form), `.json()`, `.text()`, `.read()` (raw body)
// Starlette/FastAPI Request readers: `await request.body()` / `.form()` / `.stream()` (json() was already here)
// (Falcon: req.get_param('x'), req.get_media(), req.get_header('x'))
const FLASK_CALL_SOURCES = new Set(["get_json", "get_data", "post", "json", "text", "read", "body", "form", "stream", "get_param", "get_param_as_list", "get_param_as_json", "get_media", "get_header"]);
// Django's request dictionaries: query, form, cookies, uploaded files, and META (which carries every header).
const DJANGO_DICT_SOURCES = new Set(["GET", "POST", "COOKIES", "FILES", "META", "REQUEST"]);
const FASTAPI_DECORATOR_RE = /^@(?:\w+\.)?(?:router|app)\.(?:get|post|put|delete|patch|options|head)\s*\(/;

function attributeParts(node: SyntaxNode): { object: SyntaxNode | null; attribute: string | null } {
  return { object: node.childForFieldName("object"), attribute: node.childForFieldName("attribute")?.text ?? null };
}

/**
 * Extracts a parameter node's bound name across every shape the grammar
 * produces: a bare `identifier`; `default_parameter`/`typed_default_parameter`
 * (which DO expose a `name` field); and `typed_parameter`/`list_splat_pattern`
 * (*args)/`dictionary_splat_pattern` (**kwargs), which do NOT expose a `name`
 * field at all -- confirmed directly against the pinned tree-sitter-python
 * grammar, not assumed -- so those fall back to their first named child.
 */
function paramNameOf(p: SyntaxNode): string | null {
  if (p.type === "identifier") return p.text;
  const nameField = p.childForFieldName("name");
  if (nameField?.type === "identifier") return nameField.text;
  const first = p.namedChildren[0];
  return first?.type === "identifier" ? first.text : null;
}

/** How a parameter receives its argument: by position only, by position or name, by name only, or as the rest of either. */
export type ParamKind = "posonly" | "pos" | "kwonly" | "varpos" | "varkw";

export interface ParamShape {
  name: string; index: number; isRest: boolean; mask?: number;
  /** Absent on summaries cached before argument binding existed: those bind positionally, as they always did. */
  kind?: ParamKind;
  /** Every named parameter of the function -- what a `**kwargs` parameter does NOT collect. */
  names?: string[];
  /** Classes of request input the function RETURNS after reading it off this parameter (`def pick(r): return r.args.get("cmd")`):
   *  what a caller gets by passing the request object whole. Only a bare request-named argument triggers it. */
  requestMask?: number;
  /** Set on the shapes an exported CLASS carries (under the class's name): the instance method they describe. Index counts `self`. */
  method?: string;
}

/** What the argument binder needs to know about a parameter (a ParamShape, or the same facts carried by a sink fact). */
export interface BindShape { name?: string; index: number; isRest: boolean; kind?: ParamKind; names?: string[] }

/**
 * The call-site expressions bound to one parameter, following Python's own rules: positional arguments by order,
 * keyword arguments by name (in any order), `*xs` / `**kw` at the call as possibly supplying anything not given
 * explicitly, positional-only parameters never by name, keyword-only parameters never by position, `*args` the
 * positional surplus, `**kwargs` the keywords no named parameter takes. A parameter the call does not supply binds
 * nothing: its default is the callee's own constant, not caller-controlled. \`shift\` skips the implicit self / cls.
 */
function boundArgsPy(args: readonly SyntaxNode[], shape: BindShape, shift = 0): SyntaxNode[] {
  const kind: ParamKind = shape.kind ?? (shape.isRest ? "varpos" : "pos");
  const plain: SyntaxNode[] = [];
  const keywords = new Map<string, SyntaxNode>();
  const stars: SyntaxNode[] = [];
  const doubleStars: SyntaxNode[] = [];
  for (const a of args) {
    if (a.type === "keyword_argument") {
      const name = a.childForFieldName("name")?.text, value = a.childForFieldName("value");
      if (name && value) keywords.set(name, value);
    } else if (a.type === "list_splat") { const v = a.namedChildren[0]; if (v) stars.push(v); }
    else if (a.type === "dictionary_splat") { const v = a.namedChildren[0]; if (v) doubleStars.push(v); }
    else if (a.type !== "comment") plain.push(a);
  }
  const pos = shape.index - shift;
  // legacy summaries (no kind) keep the old positional-only meaning
  if (shape.kind === undefined) return kind === "varpos" ? [...plain.slice(Math.max(pos, 0)), ...stars] : plain[pos] !== undefined ? [plain[pos]] : [];
  switch (kind) {
    case "varpos": return [...plain.slice(Math.max(pos, 0)), ...stars];
    case "varkw": {
      const named = new Set(shape.names ?? []);
      return [...[...keywords].filter(([k]) => !named.has(k)).map(([, v]) => v), ...doubleStars];
    }
    case "kwonly": { const v = shape.name ? keywords.get(shape.name) : undefined; return v ? [v] : doubleStars; }
    case "posonly": return pos < 0 ? [] : plain[pos] !== undefined ? [plain[pos]] : pos >= plain.length ? stars : [];
    default: {
      if (pos < 0) return [];                       // the implicit self / cls
      if (plain[pos] !== undefined) return [plain[pos]];
      const v = shape.name ? keywords.get(shape.name) : undefined;
      if (v) return [v];
      return [...(pos >= plain.length ? stars : []), ...doubleStars];
    }
  }
}

/** Which of \`args\` correspond to \`shape\` (see boundArgsPy). */
function argsForShape(args: readonly SyntaxNode[], shape: ParamShape, shift = 0): SyntaxNode[] {
  return boundArgsPy(args, shape, shift);
}

function paramShapesOfPy(fn: SyntaxNode): ParamShape[] {
  const params = fn.childForFieldName("parameters");
  if (!params) return [];
  const shapes: ParamShape[] = [];
  let index = 0;
  let afterStar = false;
  for (const p of params.namedChildren) {
    if (!p) continue;
    if (p.type === "positional_separator") { for (const s of shapes) s.kind = "posonly"; continue; }
    if (p.type === "keyword_separator") { afterStar = true; continue; }
    const name = paramNameOf(p);
    if (!name) continue;
    const isRest = p.type === "list_splat_pattern" || p.type === "dictionary_splat_pattern";
    const kind: ParamKind = p.type === "list_splat_pattern" ? "varpos" : p.type === "dictionary_splat_pattern" ? "varkw" : afterStar ? "kwonly" : "pos";
    if (p.type === "list_splat_pattern") afterStar = true;
    shapes.push({ name, index, isRest, kind });
    index++;
  }
  const names = shapes.map(s => s.name);
  for (const s of shapes) s.names = names;
  return shapes;
}

function paramNamesOf(fn: SyntaxNode): string[] {
  return paramShapesOfPy(fn).map(s => s.name);
}

/** Is this function_definition's own parameter list carrying a param literally named `request`? (Django view-function convention -- scopes the request.GET/.POST source so an unrelated local/import named `request` never false-positives.) */
function hasRequestParam(fn: SyntaxNode): boolean {
  return paramNamesOf(fn).some(isRequestName);
}

// Request containers whose VALUES are always strings (form/query/cookie/header fields, the raw request line):
// one value read out of them -- `.get(...)`, `.getlist(...)`, `[...]` -- can't carry a query-operator object, so it
// isn't NoSQL-capable. The container itself still is (`db.find(request.args.to_dict())` lets the attacker pick
// `$where`), and JSON bodies (json / get_json / data) carry objects.
const STRING_VALUED_SOURCES_PY = new Set(["args", "form", "values", "cookies", "headers", "query_string", "full_path", "url", "query", "match_info"]);
// A cookie or header value already passed HTTP header parsing: it holds no CR/LF, so it can't split a header it is
// copied into. (A query/form value can: %0d%0a decodes to a line break.)
const HEADER_SAFE_SOURCES_PY = new Set(["cookies", "headers"]);

/** The classes a single value read from a request container (see isStringRequestValuePy) can still exploit. */
function stringRequestValueMaskPy(node: SyntaxNode): number {
  const container = node.type === "call" ? attributeParts(node.childForFieldName("function")!).object : node.childForFieldName("value");
  const attribute = container?.type === "attribute" ? attributeParts(container).attribute : null;
  return ALL & ~classOf("nosql-injection") & (attribute && HEADER_SAFE_SOURCES_PY.has(attribute) ? ~classOf("header-injection") : ALL);
}

/** A single value read from a string-valued request container: `request.cookies.get(k)` / `request.args["k"]`. */
function isStringRequestValuePy(node: SyntaxNode): boolean {
  let container: SyntaxNode | null = null;
  if (node.type === "call") {
    const fn = node.childForFieldName("function");
    if (fn?.type !== "attribute") return false;
    const { object, attribute } = attributeParts(fn);
    if (!["get", "getlist", "decode"].includes(attribute ?? "")) return false;
    container = object;
  } else if (node.type === "subscript") {
    container = node.childForFieldName("value");
  }
  if (container?.type !== "attribute") return false;
  const { object, attribute } = attributeParts(container);
  return isRequestObjectPy(object) && !!attribute && STRING_VALUED_SOURCES_PY.has(attribute);
}

/** `request` / `req`, or a request held on the instance: `self.request` (a wrapper that stored the request). */
function isRequestObjectPy(o: SyntaxNode | null): boolean {
  if (!o) return false;
  if (o.type === "identifier") return isRequestName(o.text);
  if (o.type !== "attribute") return false;
  const { object, attribute } = attributeParts(o);
  return object?.type === "identifier" && object.text === "self" && !!attribute && isRequestName(attribute);
}

// stdlib http.server: inside a (Base|Simple|CGI)HTTPRequestHandler subclass `self.path` (the request line's target, query string
// included), `self.headers` and `self.rfile` (the body) are the request. Matched only there: `self.path` on any other class is
// just a field. (`self.headers.get(..)` / `self.rfile.read(..)` are reads on a source, so they carry its taint without a rule.)
const HTTP_SERVER_SELF_ATTRS = new Set(["path", "headers", "rfile", "requestline", "raw_requestline"]);
const HTTP_SERVER_BASE_RE = /\b(?:Base|Simple|CGI)HTTPRequestHandler\b/;
function inHttpServerHandlerPy(node: SyntaxNode): boolean {
  for (let n: SyntaxNode | null = node.parent; n; n = n.parent) {
    if (n.type === "class_definition") {
      const bases = n.childForFieldName("superclasses");
      if (bases && HTTP_SERVER_BASE_RE.test(bases.text)) return true;
    }
  }
  return false;
}
const isHttpServerSelfAttrPy = (n: SyntaxNode | null): boolean => {
  if (!n || n.type !== "attribute") return false;
  const { object, attribute } = attributeParts(n);
  return object?.type === "identifier" && object.text === "self" && !!attribute && HTTP_SERVER_SELF_ATTRS.has(attribute) && inHttpServerHandlerPy(n);
};

function isTaintSourceExprPy(node: SyntaxNode, inDjangoRequestFn: boolean): boolean {
  if (node.type === "attribute") {
    if (isHttpServerSelfAttrPy(node)) return true;
    const { object, attribute } = attributeParts(node);
    if (isRequestObjectPy(object) && attribute && FLASK_ATTR_SOURCES.has(attribute)) {
      return true;
    }
    return object ? isTaintSourceExprPy(object, inDjangoRequestFn) : false;
  }
  if (node.type === "call") {
    const fn = node.childForFieldName("function");
    if (fn?.type === "attribute") {
      const { object, attribute } = attributeParts(fn);
      if (isRequestObjectPy(object) && attribute && FLASK_CALL_SOURCES.has(attribute)) {
        return true;
      }
      if (object?.type === "identifier" && object.text === "self" && attribute && TORNADO_SELF_SOURCES.has(attribute)) return true;
      // Django's dict-.get() convenience form: request.GET.get("x") /
      // request.POST.get("x") -- same scoping as the subscript form below.
      if (inDjangoRequestFn && attribute === "get" && object?.type === "attribute") {
        const inner = attributeParts(object);
        if (inner.object?.type === "identifier" && isRequestName(inner.object.text) &&
            inner.attribute && DJANGO_DICT_SOURCES.has(inner.attribute)) {
          return true;
        }
      }
    }
    return false;
  }
  if (node.type === "subscript") {
    const value = node.childForFieldName("value");
    if (inDjangoRequestFn && value?.type === "attribute") {
      const { object, attribute } = attributeParts(value);
      if (object?.type === "identifier" && isRequestName(object.text) && attribute && DJANGO_DICT_SOURCES.has(attribute)) {
        return true;
      }
    }
    return value ? isTaintSourceExprPy(value, inDjangoRequestFn) : false;
  }
  return false;
}

// ── Sink dispatch table ──────────────────────────────────────────────────

interface SinkMatch { id: AstTaintPyId; sinkExpr: string; args: SyntaxNode[] }

function calleeTextPy(node: SyntaxNode): string | null {
  if (node.type === "identifier") return node.text;
  if (node.type === "attribute") {
    const { object, attribute } = attributeParts(node);
    if (!object || !attribute) return null;
    const base = calleeTextPy(object);
    return base ? `${base}.${attribute}` : null;
  }
  return null;
}

export interface ImportEdgePy {
  /** The name call sites in the importing file use. */
  localName: string;
  /** The name as exported by the source module ("*" when `namespace` is true -- see below). */
  importedName: string;
  /** Number of leading dots (0 = absolute import). */
  dots: number;
  /** The module path with the dots already stripped (e.g. "helpers", "pkg.mod"). */
  dotted: string;
  /** `import pkg.mod as m` / `from . import helpers` -- localName is bound to the WHOLE module
   * (a submodule import, not one specific name inside it); see astTaint.ts's identical namespace
   * field for why call-site resolution needs no extra handling for this. */
  namespace?: boolean;
}

/**
 * Cross-file import edges for RESOLUTION (which file + which name), as opposed to buildImportMapPy
 * above (SINK-module recognition only, module name as a bare string, no path resolution). Covers
 * `from .mod import x [as y]`, `from ..pkg.mod import x`, `from pkg.mod import x` (absolute),
 * `from . import mod [as m]` (submodule, namespace-like), and `import pkg.mod as m` (namespace).
 * Deliberately NOT modeled, same "false negative, not a false positive" posture as astTaint.ts's own
 * documented gaps: `from x import *` (no stable local name to bind shapes to) and a bare
 * `import pkg.mod` with no alias (real Python binds the top-level name "pkg", requiring call sites to
 * write the full "pkg.mod.foo()" chain -- a 3+-level dotted chain this file's existing
 * calleeTextPy-based resolution doesn't reliably walk for cross-file purposes either).
 */
/**
 * Local names that may be a MODULE whose functions are called as `name.fn(...)`: the explicit namespace imports, plus a
 * lowercase name imported with `from pkg import name` (`from pygmy.utilities import export` -- a submodule when
 * pkg/export.py exists; the scanner's import graph makes that call, this side only has the names). A capitalised name is
 * a class and keeps going through the qualified `Class.method` resolution.
 */
function namespaceLocalsPy(root: SyntaxNode): string[] {
  return collectImportEdgesPy(root)
    .filter(e => e.namespace || (e.importedName !== "*" && /^[a-z_][a-z0-9_]*$/.test(e.importedName) && e.localName === e.importedName))
    .map(e => e.localName);
}

export function collectImportEdgesPy(root: SyntaxNode): ImportEdgePy[] {
  const out: ImportEdgePy[] = [];
  const visit = (node: SyntaxNode) => {
    if (node.type === "import_from_statement") {
      const moduleNode = node.childForFieldName("module_name");
      if (moduleNode) {
        if (moduleNode.type === "relative_import") {
          const dots = (moduleNode.childForFieldName("import_prefix")?.text ?? moduleNode.namedChildren.find(c => c?.type === "import_prefix")?.text ?? ".").length;
          const dottedNode = moduleNode.namedChildren.find(c => c?.type === "dotted_name");
          if (dottedNode) {
            // `from .helpers import build_query` / `from ..pkg.mod import x` -- module_name already
            // names the specific submodule; every sibling is a NAME inside it.
            for (const child of node.namedChildren) {
              if (!child || child === moduleNode) continue;
              if (child.type === "dotted_name" || child.type === "identifier") {
                out.push({ localName: child.text, importedName: child.text, dots, dotted: dottedNode.text });
              } else if (child.type === "aliased_import") {
                const orig = child.childForFieldName("name")?.text;
                const alias = child.childForFieldName("alias")?.text;
                if (orig && alias) out.push({ localName: alias, importedName: orig, dots, dotted: dottedNode.text });
              }
            }
          } else {
            // `from . import helpers [as h]` -- each imported name is itself a SUBMODULE of the
            // current package, not an attribute inside one.
            for (const child of node.namedChildren) {
              if (!child || child === moduleNode) continue;
              if (child.type === "dotted_name" || child.type === "identifier") {
                out.push({ localName: child.text, importedName: "*", dots, dotted: child.text, namespace: true });
              } else if (child.type === "aliased_import") {
                const orig = child.childForFieldName("name")?.text;
                const alias = child.childForFieldName("alias")?.text;
                if (orig && alias) out.push({ localName: alias, importedName: "*", dots, dotted: orig, namespace: true });
              }
            }
          }
        } else {
          // Absolute: `from pkg.mod import x [as y]`.
          const dotted = moduleNode.text;
          for (const child of node.namedChildren) {
            if (!child || child === moduleNode) continue;
            if (child.type === "dotted_name" || child.type === "identifier") {
              out.push({ localName: child.text, importedName: child.text, dots: 0, dotted });
            } else if (child.type === "aliased_import") {
              const orig = child.childForFieldName("name")?.text;
              const alias = child.childForFieldName("alias")?.text;
              if (orig && alias) out.push({ localName: alias, importedName: orig, dots: 0, dotted });
            }
          }
        }
      }
    }
    if (node.type === "import_statement") {
      for (const child of node.namedChildren) {
        if (child?.type === "aliased_import") {
          const orig = child.childForFieldName("name")?.text; // "pkg.mod"
          const alias = child.childForFieldName("alias")?.text;
          if (orig && alias) out.push({ localName: alias, importedName: "*", dots: 0, dotted: orig, namespace: true });
        }
      }
    }
    for (const c of node.namedChildren) if (c) visit(c);
  };
  visit(root);
  return out;
}

/** Every function_definition whose PARENT is the module root directly (decorators aside) -- the only
 * names a real `from this_module import x` could ever bind to; a class method has no such stable
 * import path (class-method cross-file summaries are out of scope, same as astTaint.ts's). */
function moduleLevelFunctionNamesPy(root: SyntaxNode): Set<string> {
  const names = new Set<string>();
  for (const child of root.namedChildren) {
    const node = child?.type === "decorated_definition" ? child.namedChildren.find(c => c?.type === "function_definition") : child;
    if (node?.type === "function_definition") {
      const name = node.childForFieldName("name")?.text;
      if (name) names.add(name);
    }
  }
  return names;
}

/**
 * Cross-file taint analysis, Pass 1: a cheap sibling of scanAstTaintPython's full walk, computed once
 * per file in the batch before any file's real scan runs -- mirrors astTaint.ts's own
 * computeExportTaintSummary exactly (see its docblock for the full rationale, incl. the `incoming`
 * multi-hop parameter). Every MODULE-LEVEL function is implicitly "exported" (Python has no export
 * keyword); the summary is keyed by that function's own name.
 */
export function computeExportTaintSummaryPy(
  content: string, filePath: string, presparsed?: SyntaxNode | null, incoming?: Map<string, ParamShape[]>,
): Map<string, ParamShape[]> {
  const summary = new Map<string, ParamShape[]>();
  try {
    const root = presparsed ?? parsePythonSourceSync(content, filePath);
    if (!root) return summary;
    const localFns = collectLocalFunctionsPy(root);
    const exportable = moduleLevelFunctionNamesPy(root);
    const propagating = buildPropagatingMapPy(localFns, root, incoming);
    for (const name of exportable) {
      const idx = propagating.get(name);
      const fn = localFns.get(name);
      if (!idx || idx.size === 0 || !fn) continue;
      const shapes: ParamShape[] = [];
      for (const shape of fn.paramShapes) {
        const mask = idx.get(shape.index);
        const requestMask = idx.get(-(shape.index + 2));
        if (mask || requestMask) shapes.push({ ...shape, mask: mask ?? 0, ...(requestMask ? { requestMask } : {}) });
      }
      if (shapes.length > 0) summary.set(name, shapes);
    }
    // instance methods of module-level classes, under the class's name: `from lib import R` then `R().read(x)` / `r = R(); r.read(x)`
    const byClass = new Map<string, ParamShape[]>();
    for (const [key, fn] of localFns) {
      if (fn.kind !== "method" || !fn.cls || fn.deco || summary.has(fn.cls)) continue;
      const idx = propagating.get(key);
      if (!idx || idx.size === 0) continue;
      const methodName = key.slice(key.lastIndexOf(".") + 1);
      for (const shape of fn.paramShapes) {
        const mask = idx.get(shape.index);
        if (mask) (byClass.get(fn.cls) ?? byClass.set(fn.cls, []).get(fn.cls)!).push({ ...shape, mask, method: methodName });
      }
    }
    for (const [cls, shapes] of byClass) if (!summary.has(cls)) summary.set(cls, shapes);
  } catch (err) {
    console.error(`[astTaintPython] threw computing export summary for ${filePath}:`, err);
    recordEngineFailure(filePath, "analysis-failed");
  }
  return summary;
}

/**
 * The sink-fact counterpart of computeExportTaintSummaryPy: for each module-level function (Python's implicit
 * "exports"), which of its parameters reach a sink inside its body or, transitively, inside anything it calls
 * (same file, or another file via `incomingSinks`). `incomingShapes` is the return-propagation info for imported
 * names, so a wrapper that pipes an imported helper's RETURN value into a sink is seen too.
 */
export function computeExportSinkSummaryPy(
  content: string, filePath: string, presparsed?: SyntaxNode | null,
  incomingShapes?: Map<string, ParamShape[]>, incomingSinks?: Map<string, ParamSinkFact[]>,
): Map<string, ParamSinkFact[]> {
  const summary = new Map<string, ParamSinkFact[]>();
  try {
    const root = presparsed ?? parsePythonSourceSync(content, filePath);
    if (!root) return summary;
    const localFns = collectLocalFunctionsPy(root);
    const propagating = buildPropagatingMapPy(localFns, root, incomingShapes);
    const namespaceLocals = new Set(namespaceLocalsPy(root));
    // Class methods get their own entries (localFns keeps one entry per bare name, file-wide) so each class's
    // methods are summarised on their own; see qualifiedCallKeysPy for the call-site half.
    const methods = classMethodsPy(root);
    const withMethods = new Map(localFns);
    for (const m of methods) withMethods.set(` q:${m.cls}.${m.name}`, m.fn);
    const facts = buildSinkFactsMapPy(
      withMethods, propagating, root, incomingShapes, buildImportMapPy(root), filePath,
      incomingSinks ?? new Map(), makeSinkCalleeResolverPy(namespaceLocals),
    );
    for (const name of moduleLevelFunctionNamesPy(root)) {
      const f = facts.get(name);
      if (f && f.length > 0) summary.set(name, f);
    }
    // `svc.find(x)` binds x to `find`'s SECOND parameter (after self/cls): shift instance/class-method facts
    // so they line up with call-site arguments; a @staticmethod keeps its indices.
    const instancesOf = moduleLevelInstancesPy(root);
    for (const m of methods) {
      const f = facts.get(` q:${m.cls}.${m.name}`);
      if (!f || f.length === 0) continue;
      const shifted = m.bound ? f.filter(x => x.index > 0).map(x => ({ ...x, index: x.index - 1 })) : f;
      if (shifted.length === 0) continue;
      summary.set(`${m.cls}.${m.name}`, shifted);
      for (const inst of instancesOf.get(m.cls) ?? []) summary.set(`${inst}.${m.name}`, shifted);
    }
  } catch (err) {
    console.error(`[astTaintPython] threw computing export sink summary for ${filePath}:`, err);
    recordEngineFailure(filePath, "analysis-failed");
  }
  return summary;
}

/** Resolves bare names imported via `from subprocess import run` / `import subprocess as sp` etc. */
function buildImportMapPy(root: SyntaxNode): Map<string, string> {
  const map = new Map<string, string>();
  const visit = (node: SyntaxNode) => {
    if (node.type === "import_from_statement") {
      const moduleName = node.childForFieldName("module_name")?.text ?? null;
      if (moduleName) {
        for (const child of node.namedChildren) {
          if (child && (child.type === "dotted_name" || child.type === "identifier") && child !== node.childForFieldName("module_name")) {
            map.set(child.text, moduleName);
          }
          if (child?.type === "aliased_import") {
            const alias = child.childForFieldName("alias")?.text;
            const orig = child.childForFieldName("name")?.text;
            if (alias && orig) map.set(alias, moduleName);
          }
        }
      }
    }
    if (node.type === "import_statement") {
      for (const child of node.namedChildren) {
        if (child?.type === "aliased_import") {
          const alias = child.childForFieldName("alias")?.text;
          const orig = child.childForFieldName("name")?.text;
          if (alias && orig) map.set(alias, orig);
        }
      }
    }
    for (const child of node.namedChildren) if (child) visit(child);
  };
  visit(root);
  return map;
}

// One import map per parsed tree: walkers are created per function and per parameter while summaries are built, and each
// would otherwise walk the whole tree again for the same answer.
const importMapByRoot = new WeakMap<object, Map<string, string>>();
function importMapOfRootPy(root: SyntaxNode): Map<string, string> {
  let m = importMapByRoot.get(root);
  if (!m) { m = buildImportMapPy(root); importMapByRoot.set(root, m); }
  return m;
}

function argListOf(call: SyntaxNode): SyntaxNode[] {
  const args = call.childForFieldName("arguments");
  if (!args) return [];
  if (args.type === "generator_expression") return [args]; // a call like sep-join over a generator expression
  return args.namedChildren.filter((n): n is SyntaxNode => !!n && n.type !== "comment");
}

function hasShellTrue(args: SyntaxNode[]): boolean {
  return args.some(a => a.type === "keyword_argument" &&
    a.childForFieldName("name")?.text === "shell" &&
    a.childForFieldName("value")?.text === "True");
}

// Sanitizers live in taint/sanitizers.ts, keyed by the sink classes each one
// actually neutralizes -- see astTaint.ts for the shared design/limitations
// (handles the common `clean = sanitize(x)` assignment pattern, doesn't
// retroactively clean through a sticky in-place mutation site -- documented,
// accepted gap).

function keywordArg(args: SyntaxNode[], name: string): SyntaxNode | null {
  for (const a of args) {
    if (a.type === "keyword_argument" && a.childForFieldName("name")?.text === name) return a.childForFieldName("value");
  }
  return null;
}

const NOSQL_TAILS_PY = new Set([
  "find", "find_one", "find_one_and_update", "find_one_and_delete", "find_one_and_replace", "update_one", "update_many",
  "delete_one", "delete_many", "replace_one", "aggregate", "count_documents",
]);
const NOSQL_RECEIVER_RE_PY = /mongo|collection|coll\b|nosql|couch|dynamo|cosmos|\bdb\b|model|users?\b|orders?\b|accounts?\b/i;
const LDAP_TAILS_PY = new Set(["search_s", "search_st", "search_ext_s", "search_ext"]);
const REGEX_TAILS_PY = new Set(["search", "match", "fullmatch", "findall", "finditer", "sub", "subn", "split", "compile"]);
const DESERIALIZERS_PY = new Set([
  "pickle.loads", "pickle.load", "cPickle.loads", "cPickle.load", "dill.loads", "dill.load", "marshal.loads", "marshal.load",
  "jsonpickle.decode", "shelve.open", "yaml.unsafe_load", "yaml.full_load", "yaml.load_all",
]);
const PY_LOG_METHODS = new Set(["debug", "info", "warning", "warn", "error", "critical", "exception", "fatal", "log"]);
const PY_LOGGER_RECEIVER_RE = /^(?:logging|(?:self\.|app\.|current_app\.)?_?(?:\w*_)?(?:logger|log|LOGGER|LOG))$/;
/** Response constructors whose body is not HTML (JSON, a redirect, a file, plain text): a variable holding one is not a string body. */
const NON_HTML_RESPONSE_CTORS_PY = new Set(["JsonResponse", "django.http.JsonResponse", "jsonify", "flask.jsonify", "JSONResponse", "ORJSONResponse", "UJSONResponse", "PlainTextResponse", "json_response", "web.json_response", "redirect", "flask.redirect", "HttpResponseRedirect", "HttpResponsePermanentRedirect", "RedirectResponse", "send_file", "FileResponse", "StreamingHttpResponse"]);
const XSS_RESPONSES_PY = new Set(["Response", "flask.Response", "make_response", "flask.make_response", "HttpResponse", "HTMLResponse", "Markup", "markupsafe.Markup", "mark_safe"]);
const PATH_FUNCS_PY = new Set([
  "send_file", "FileResponse", "os.remove", "os.unlink", "os.rename", "os.listdir", "os.rmdir", "os.makedirs", "os.mkdir", "os.chmod",
  "shutil.copy", "shutil.copyfile", "shutil.copy2", "shutil.move", "shutil.rmtree", "shutil.copytree",
  // open() under another name: codecs.open / io.open / the low-level os.open
  "codecs.open", "io.open", "os.open",
  // directory walks and the rest of the os file API
  "os.scandir", "os.walk", "os.replace", "os.removedirs", "os.lstat", "os.readlink", "os.truncate", "os.symlink", "os.link",
  "shutil.make_archive", "shutil.unpack_archive", "shutil.chown", "shutil.disk_usage",
  // file-existence / metadata probes: an attacker-chosen path tells them what exists outside the intended directory
  "os.path.exists", "os.path.isfile", "os.path.isdir", "os.path.islink", "os.path.getsize", "os.path.getmtime", "os.stat",
]);
// pathlib.Path methods that touch the file system (the receiver is the path)
const PATH_OBJECT_METHODS_PY = new Set([
  "open", "read_text", "read_bytes", "write_text", "write_bytes", "unlink", "rmdir", "mkdir", "touch", "exists",
  "is_file", "is_dir", "iterdir", "stat", "rename", "replace", "glob", "rglob", "readlink", "chmod",
]);

/** Is `n` (an identifier) bound, in its function, to a pathlib path: `Path(...)`, `base / x`, `.joinpath(...)`? */
function isPathObjectPy(n: SyntaxNode | null, depth = 0): boolean {
  if (!n || depth > 3) return false;
  if (n.type === "parenthesized_expression") return isPathObjectPy(n.namedChildren[0] ?? null, depth + 1);
  if (n.type === "call") {
    const fn = n.childForFieldName("function");
    const text = fn ? calleeTextPy(fn) : null;
    return !!text && (/(?:^|\.)(?:Pure)?(?:Posix|Windows)?Path$/.test(text) || /\.(?:joinpath|with_name|with_suffix|resolve|absolute)$/.test(text));
  }
  if (n.type === "binary_operator") return n.childForFieldName("operator")?.text === "/" && isPathObjectPy(n.childForFieldName("left"), depth + 1);
  if (n.type !== "identifier") return false;
  let scope: SyntaxNode | null = n.parent;
  while (scope && scope.type !== "function_definition" && scope.type !== "module") scope = scope.parent;
  let found = false;
  const visit = (c: SyntaxNode) => {
    if (found || (c !== scope && c.type === "function_definition")) return;
    if (c.type === "assignment" && c.childForFieldName("left")?.text === n.text && c.startIndex < n.startIndex) {
      if (isPathObjectPy(c.childForFieldName("right"), depth + 1)) found = true;
    }
    for (const x of c.namedChildren) if (x) visit(x);
  };
  if (scope) visit(scope);
  return found;
}

const TWO_PATH_FUNCS_PY = new Set(["rename", "copy", "copyfile", "copy2", "move", "copytree"]);

/** xml.sax / xml.dom.pulldom / xml.dom.minidom / lxml.etree entry points that parse a document with a parser. */
const XML_PARSE_TAILS_PY = new Set(["parseString", "parse", "fromstring", "XML", "iterparse"]);
// The feature constant bare (`from xml.sax.handler import feature_external_ges`) or qualified
// (`xml.sax.handler.feature_external_ges`, `handler.feature_external_ges`).
const SAX_EXTERNAL_ENTITIES_RE = /(?:(?:[\w.]+\.)?feature_external_ges|(?:[\w.]+\.)?feature_external_pes|["']http:\/\/xml\.org\/sax\/features\/external-(?:general|parameter)-entities["'])\s*,\s*True/;

/**
 * Does `parserName`, in the function (or module) enclosing `call`, have external entity resolution turned on?
 * `parser.setFeature(feature_external_ges, True)` (SAX/pulldom), or an lxml `XMLParser(resolve_entities=True |
 * no_network=False | load_dtd=True)` assigned to it.
 */
function xxeEnabledParserPy(call: SyntaxNode, parserName: string): boolean {
  let scope: SyntaxNode | null = call.parent;
  while (scope && scope.type !== "function_definition" && scope.parent) scope = scope.parent;
  const text = scope?.text ?? "";
  const name = parserName.replace(/[.*+?^${}()|[\]\\]/g, "\\$&");
  if (new RegExp(`\\b${name}\\.setFeature\\(\\s*${SAX_EXTERNAL_ENTITIES_RE.source}`).test(text)) return true;
  const ctor = new RegExp(`\\b${name}\\s*=\\s*(?:[\\w.]+\\.)?XMLParser\\(([^)]*)\\)`).exec(text);
  return !!ctor && /\b(?:resolve_entities\s*=\s*True|no_network\s*=\s*False|load_dtd\s*=\s*True)\b/.test(ctor[1]);
}

const HTTP_VERBS_PY = new Set(["get", "post", "put", "patch", "delete", "head", "options", "request", "ws_connect", "stream"]);
interface FileFactsPy { tornado: boolean; httpLib: boolean; httpClients: Set<string> }
const fileFactsCache = new NodeCache<FileFactsPy>();
/** Facts read once per file: whether it uses Tornado / an HTTP client library, and the names it binds to an HTTP client session
 * (`s = requests.Session()`, `self.client = httpx.AsyncClient()`, `async with aiohttp.ClientSession() as s`). */
function fileFactsPy(at: SyntaxNode): FileFactsPy {
  let root = at;
  while (root.parent) root = root.parent;
  const hit = fileFactsCache.get(root);
  if (hit) return hit;
  const text = root.text;
  const httpClients = new Set<string>();
  const ctor = String.raw`(?:[\w.]+\.)?(?:Session|ClientSession|AsyncClient|Client|AsyncSession)\s*\(`;
  for (const m of text.matchAll(new RegExp(String.raw`\b(?:self\.)?(\w+)\s*=\s*${ctor}`, "g"))) httpClients.add(m[1]);
  for (const m of text.matchAll(new RegExp(String.raw`${ctor}[^)]*\)\s+as\s+(\w+)`, "g"))) httpClients.add(m[1]);
  const facts = { tornado: /\btornado\b/.test(text), httpLib: /\b(?:import|from)\s+(?:aiohttp|httpx|requests)\b/.test(text), httpClients };
  fileFactsCache.set(root, facts);
  return facts;
}

/** Flask / Bottle route path parameters that carry request text: `@app.route('/f/<name>')`, `<path:p>`, `<name:path>`. A converter that
 * validates (`int`, `float`, `uuid`) leaves a value that cannot hold a payload. */
function routePathParams(fn: SyntaxNode): Set<string> {
  const out = new Set<string>();
  if (fn.parent?.type !== "decorated_definition") return out;
  for (const d of fn.parent.namedChildren) {
    if (d?.type !== "decorator") continue;
    const route = /^@\s*[\w.]+\.(?:route|get|post|put|delete|patch)\s*\(\s*(?:rule\s*=\s*)?["']([^"']*)["']/.exec(d.text);
    if (!route) continue;
    for (const m of route[1].matchAll(/<([^<>]+)>/g)) {
      const spec = m[1];
      const [a, b] = spec.includes(":") ? spec.split(":") : [spec, ""];
      // Flask: <converter:name>; Bottle: <name:converter>. A bare <name> is a string.
      const flaskStyle = /^(?:string|path|any|int|float|uuid)$/.test(a) && b;
      const name = flaskStyle ? b : a;
      const conv = flaskStyle ? a : b;
      if (/^(?:int|float|uuid)$/.test(conv.replace(/\(.*$/, ""))) continue;
      if (/^\w+$/.test(name)) out.add(name);
    }
  }
  return out;
}

function matchSinkPy(call: SyntaxNode, importMap: Map<string, string>, evalAliases?: ReadonlySet<string>): SinkMatch | null {
  const fnNode = call.childForFieldName("function");
  if (!fnNode) return null;
  const args = argListOf(call);
  // a call that runs a function it is handed, with the rest of its arguments -- `asyncio.to_thread(requests.get,
  // target)`, `loop.run_in_executor(None, requests.get, target)`: judged as that function's own call
  const text = calleeTextPy(fnNode);
  if (text) {
    const parts = text.split(".");
    const resolvedModule = importMap.get(parts[0]) ?? parts[0];
    const tail = parts[parts.length - 1];
    const fnAt = text === "asyncio.to_thread" || (resolvedModule === "asyncio" && tail === "to_thread") ? 0 : tail === "run_in_executor" ? 1 : -1;
    const positional = args.filter(a => a.type !== "keyword_argument");
    const f = fnAt >= 0 ? positional[fnAt] : undefined;
    if (f && (f.type === "identifier" || f.type === "attribute")) {
      return matchCalleePy(call, f, args.filter(a => !positional.slice(0, fnAt + 1).includes(a)), importMap, evalAliases);
    }
  }
  return matchCalleePy(call, fnNode, args, importMap, evalAliases);
}

/** The sink a call to `fnNode` with `args` is (see matchSinkPy). */
function matchCalleePy(call: SyntaxNode, fnNode: SyntaxNode, args: SyntaxNode[], importMap: Map<string, string>, evalAliases?: ReadonlySet<string>): SinkMatch | null {
  // p.read_text() / p.exists() / ... on a pathlib path: the path is the receiver, which may be an expression
  // (`(Path(base) / name).read_text()`) with no dotted callee text at all
  if (fnNode.type === "attribute" && PATH_OBJECT_METHODS_PY.has(attributeParts(fnNode).attribute ?? "")) {
    const recv = attributeParts(fnNode).object;
    if (recv && isPathObjectPy(recv)) return { id: "path-traversal", sinkExpr: calleeTextPy(fnNode) ?? `Path.${attributeParts(fnNode).attribute}`, args: [recv] };
  }
  // Archive extraction writes members under a destination chosen by the caller (and member names chosen by the archive)
  if (fnNode.type === "attribute") {
    const m = attributeParts(fnNode).attribute;
    const recvText = attributeParts(fnNode).object?.text ?? "";
    if ((m === "extractall" || m === "extract") && /zip|tar|archive|bundle/i.test(recvText)) {
      const pos = args.filter(a => a.type !== "keyword_argument");
      const dest = m === "extractall" ? (pos[0] ?? keywordArgPy(args, ["path"])) : (pos[1] ?? keywordArgPy(args, ["path"]));
      const member = m === "extract" ? (pos[0] ?? keywordArgPy(args, ["member"])) : undefined;
      const targets = [dest, member].filter((n): n is SyntaxNode => !!n);
      if (targets.length) return { id: "path-traversal", sinkExpr: `${recvText.slice(0, 30)}.${m}`, args: targets };
    }
  }
  const text = calleeTextPy(fnNode);
  if (!text) return null;
  const parts = text.split(".");
  const head = parts[0];
  const tail = parts[parts.length - 1];
  const resolvedModule = importMap.get(head) ?? head;
  const positional = args.filter(a => a.type !== "keyword_argument");
  const first = positional[0];

  // eval / exec (and aliases of them), __import__ / importlib.import_module: attacker-chosen code or module
  if (text === "eval" || text === "exec" || evalAliases?.has(text)) return first ? { id: "eval-exec", sinkExpr: text, args: [first] } : null;
  // PIL's ImageMath.eval / unsafe_eval evaluate their first argument as a Python expression (CVE-2022-22817).
  if ((tail === "eval" || tail === "unsafe_eval") && parts.length >= 2 && parts[parts.length - 2] === "ImageMath") {
    return first ? { id: "eval-exec", sinkExpr: text, args: [first] } : null;
  }
  if (text === "__import__" || text === "importlib.import_module" || (resolvedModule === "importlib" && tail === "import_module")) {
    return first ? { id: "eval-exec", sinkExpr: text, args: [first] } : null;
  }

  if (text === "os.system" || text === "os.popen" ||
      (resolvedModule === "os" && (tail === "system" || tail === "popen"))) {
    // The command string only -- popen's mode/buffering arguments pick nothing that runs.
    const cmd = first ?? keywordArgPy(args, ["command", "cmd"]);
    return cmd ? { id: "command-injection", sinkExpr: text, args: [cmd] } : null;
  }
  if ((parts[0] === "os" || resolvedModule === "os") && /^(?:exec[lv]p?e?|spawn[lv]p?e?)$/.test(tail)) {
    // No shell runs: what matters is the PROGRAM -- exec*(path, ...) takes it first, spawn*(mode, path, ...)
    // second. The remaining arguments are its argv, passed verbatim.
    const program = positional[tail.startsWith("spawn") ? 1 : 0];
    return program ? { id: "command-injection", sinkExpr: text, args: [program] } : null;
  }
  if ((parts[0] === "subprocess" || resolvedModule === "subprocess") &&
      ["call", "run", "Popen", "check_output", "check_call"].includes(tail)) {
    // A list/tuple argv (shell=False) is the safe idiom for the ARGUMENTS, but an attacker-chosen
    // EXECUTABLE (first element) is still command execution. shell=True or a plain string flags the whole
    // command -- only the command itself, though: cwd/env/input/stdin choose nothing that runs.
    const cmd = first ?? keywordArgPy(args, ["args"]);
    if (!cmd) return null;
    const cmdIsList = cmd.type === "list" || cmd.type === "tuple";
    if (hasShellTrue(args) || !cmdIsList) {
      return { id: "command-injection", sinkExpr: text, args: [cmd] };
    }
    const exe = cmd.namedChildren.find(c => !!c) ?? null;
    return exe ? { id: "command-injection", sinkExpr: text, args: [exe] } : null;
  }
  // HTTP clients (taint/models/sinks.ts): where the request goes -- the URL (by keyword, else position), and `proxies`
  // (the request is routed through that host) -- not the params/data/json/headers/cookies sent there
  const modelled = sinkModelFor("py", text, resolvedModule);
  if (modelled) {
    const { model, positions } = modelled;
    const byKeyword = model.args.keywords ? keywordArgPy(args, model.args.keywords) ?? null : null;
    // keyword first (requests.get(url=...)), or the position first (urlopen(url) before urlopen(url=...))
    const url = model.args.keywordFallback ? positional[positions[0]] ?? byKeyword : byKeyword ?? positional[positions[0]];
    const target = [url, model.args.extraKeywords ? keywordArgPy(args, model.args.extraKeywords) : null].filter((n): n is SyntaxNode => !!n);
    return target.length ? { id: model.rule as AstTaintPyId, sinkExpr: text, args: target } : null;
  }
  // os.path.join / os.path.normpath / pathlib.Path(x) / base / x only BUILD a path: they are transformations (taint
  // passes through them, see PY_PASSTHROUGH) and the filesystem operation that finally uses the result is the sink.
  // Archive extraction writes members under a destination chosen by the caller (and member names chosen by the archive)
  if (text === "open" || PATH_FUNCS_PY.has(text) || (PATH_FUNCS_PY.has(tail) && (resolvedModule === "os" || resolvedModule === "shutil" || tail === "send_file" || tail === "FileResponse"))) {
    // The path(s) only -- not the mode, permissions, mimetype or flags. rename/copy/move take two paths.
    const paths = TWO_PATH_FUNCS_PY.has(tail) ? positional.slice(0, 2) : positional.slice(0, 1);
    const kw = keywordArgPy(args, ["file", "path", "src", "dst", "filename_or_fp", "path_or_file"]);
    const checked = paths.length ? paths : kw ? [kw] : [];
    return checked.length ? { id: "path-traversal", sinkExpr: text, args: checked } : null;
  }
  // Tornado: self.redirect(url); self.write(html) / self.finish(html) in a file that imports tornado
  if (text === "self.redirect") {
    const loc = first ?? keywordArgPy(args, ["url"]);
    return loc ? { id: "open-redirect", sinkExpr: text, args: [loc] } : null;
  }
  if ((text === "self.write" || text === "self.finish") && fileFactsPy(call).tornado) {
    return first ? { id: "xss", sinkExpr: text, args: [first] } : null;
  }
  // aiohttp / Pyramid / Falcon: the redirect is an exception or response class carrying the location
  if (/(?:^|\.)HTTP(?:Found|SeeOther|MovedPermanently|TemporaryRedirect|PermanentRedirect|MultipleChoices)$/.test(text)) {
    const loc = first ?? keywordArgPy(args, ["location"]);
    return loc ? { id: "open-redirect", sinkExpr: text, args: [loc] } : null;
  }
  // HTTP client SESSIONS: `session = aiohttp.ClientSession()` / `async with ClientSession() as s` / `client = httpx.AsyncClient()`, then `s.get(url)`
  if (parts.length >= 2 && HTTP_VERBS_PY.has(tail) && fileFactsPy(call).httpLib) {
    const holder = parts.slice(0, -1).join(".").replace(/^self\./, "");
    if (fileFactsPy(call).httpClients.has(holder)) {
      const url = tail === "request" ? positional[1] : first;
      const target = url ?? keywordArgPy(args, ["url"]);
      return target ? { id: "ssrf", sinkExpr: text, args: [target] } : null;
    }
  }
  if (text === "redirect" || text === "flask.redirect" || text === "HttpResponseRedirect" ||
      text.endsWith(".HttpResponseRedirect") || /(?:^|\.)(?:RedirectResponse|HttpResponsePermanentRedirect)$/.test(text)) {
    // The location only -- a status code picks no destination.
    const loc = first ?? keywordArgPy(args, ["location", "redirect_to", "to"]);
    return loc ? { id: "open-redirect", sinkExpr: text, args: [loc] } : null;
  }
  if (tail === "execute" || tail === "executemany" || (parts.length > 1 && tail === "raw")) {
    // Only the SQL TEXT is injectable: `execute(sql, (x,))` / `raw(sql, [x])` send the second argument as bound
    // parameters, never as SQL.
    let sql = positional[0] ?? keywordArgPy(args, ["sql", "query", "operation", "raw_query"]);
    // `session.execute(text(f"..."))`: SQLAlchemy's text() / literal_column() and Django's RawSQL() only wrap the SQL
    // string -- the string is what is injectable (their bind parameters are separate, later arguments)
    if (sql?.type === "call") {
      const wrapper = sql.childForFieldName("function");
      const wrapped = /^(?:(?:\w+\.)*(?:text|literal_column)|(?:\w+\.)*RawSQL)$/.test(wrapper?.text ?? "") ? argListOf(sql).find(a => a.type !== "keyword_argument") : undefined;
      if (wrapped) sql = wrapped;
    }
    return sql ? { id: "sql-injection", sinkExpr: text, args: [sql] } : null;
  }
  if (parts.length > 1 && tail === "extra") {
    // Django QuerySet.extra(): where/select/tables/order_by are raw SQL fragments; params/select_params are bound.
    const fragments = ["where", "select", "tables", "order_by"].map(k => keywordArgPy(args, [k])).filter((n): n is SyntaxNode => !!n);
    return fragments.length ? { id: "sql-injection", sinkExpr: text, args: fragments } : null;
  }
  // jinja2.Template(source) / Mako Template(text=...) / django.template.Template(source) / tornado.template.Template(source): the argument is
  // compiled as a template, so request input in it is server-side template injection (and code execution). Resolved by the module the name was
  // imported from, so string.Template (plain substitution, not injectable) is not matched.
  if (tail === "Template") {
    const mod = parts.length === 1 ? resolvedModule : [resolvedModule, ...parts.slice(1, -1)].join(".");
    if (/^(?:jinja2(?:\.\w+)*|mako(?:\.template)?|django\.template(?:\.\w+)*|tornado\.template)$/.test(mod)) {
      const source = first ?? keywordArgPy(args, ["source", "text", "template_string"]);
      return source ? { id: "ssti", sinkExpr: text, args: [source] } : null;
    }
  }
  if (text === "render_template_string" || tail === "from_string") {
    // The template SOURCE only: context values are rendered as data (autoescaped), never compiled.
    const source = first ?? keywordArgPy(args, ["source"]);
    return source ? { id: "ssti", sinkExpr: text, args: [source] } : null;
  }
  // deserialization: pickle & friends always; yaml.load unless a Safe loader is named
  if (DESERIALIZERS_PY.has(text)) return first ? { id: "insecure-deserialization", sinkExpr: text, args: [first] } : null;
  // XML parsed with a parser that was explicitly told to resolve external entities (XXE). Only the explicit
  // opt-in counts: the defaults of the stdlib parsers and of modern lxml don't fetch external entities.
  if (XML_PARSE_TAILS_PY.has(tail) && first) {
    const parser = keywordArgPy(args, ["parser"]) ?? positional[1];
    if (parser?.type === "identifier" && xxeEnabledParserPy(call, parser.text)) return { id: "xxe", sinkExpr: text, args: [first] };
  }
  if (text === "yaml.load" || (resolvedModule === "yaml" && tail === "load")) {
    // `yaml = YAML()` / `ruamel.yaml.YAML(typ="safe")` / `yaml = make_loader(...)`: here `yaml` is a VARIABLE holding a parser object (ruamel's
    // default and "safe" modes build plain data), not PyYAML's module whose bare load() was unsafe. Only `typ="unsafe"` keeps it a sink.
    if (text === "yaml.load" && !importMap.has("yaml")) {
      const bound = parserObjectBoundToNamePy(call, "yaml");
      if (bound && !/typ\s*=\s*["']unsafe["']/.test(bound.text)) return null;
    }
    const loader = keywordArg(args, "Loader") ?? positional[1] ?? null;
    if (loader && /Safe/.test(loader.text)) return null;
    return first ? { id: "insecure-deserialization", sinkExpr: text, args: [first] } : null;
  }
  // aiohttp: web.Response(text=..., content_type="text/html") -- text= is text/plain unless the type says HTML
  if (text === "web.Response" || text === "aiohttp.web.Response" || (text === "Response" && resolvedModule.startsWith("aiohttp"))) {
    const mime = keywordArg(args, "content_type");
    if (!mime || !isLiteralPy(mime) || !/html/i.test(mime.text)) return null;
    const body = keywordArg(args, "text") ?? keywordArg(args, "body") ?? first;
    return body ? { id: "xss", sinkExpr: text, args: [body] } : null;
  }
  // HTML responses: Flask's Response/make_response default to text/html. Django REST Framework's Response (imported
  // from rest_framework) serializes its data to JSON -- not HTML, so not XSS (it was every crAPI workshop view).
  if (XSS_RESPONSES_PY.has(text) && !resolvedModule.startsWith("rest_framework")) {
    const mime = keywordArg(args, "mimetype") ?? keywordArg(args, "content_type");
    if (mime && isLiteralPy(mime) && !/html/i.test(mime.text)) return null;
    // make_response((body, headers)) / make_response((body, status, headers)): only the body is HTML
    const body = first?.type === "tuple" ? first.namedChildren[0] ?? null : first;
    return body ? { id: "xss", sinkExpr: text, args: [body] } : null;
  }
  // stdlib http.server: the handler writes the response body itself. JSON bodies are not HTML.
  if (text === "self.wfile.write" && first && inHttpServerHandlerPy(call) && !/\bjson\.dumps\b/.test(first.text)) {
    return { id: "xss", sinkExpr: text, args: [first] };
  }
  // logging.info / logger.warning / app.logger.error: a CR/LF in a logged string forges a separate log entry
  // (a dict argument is structured context, rendered with its strings quoted)
  if (parts.length >= 2 && PY_LOG_METHODS.has(tail) && PY_LOGGER_RECEIVER_RE.test(parts.slice(0, -1).join("."))) {
    const msgs = positional.filter(a => a.type !== "dictionary");
    return msgs.length ? { id: "log-injection", sinkExpr: text, args: msgs } : null;
  }
  // response.headers.add/set(name, value)
  if (/\.headers\.(?:add|set|extend|update|setdefault)$/.test(text)) {
    return { id: "header-injection", sinkExpr: text, args: positional };
  }
  // setattr(obj, attacker_chosen_name, value) / obj.__dict__.update(attacker_dict)
  if (text === "setattr" && positional[1]) return { id: "mass-assignment", sinkExpr: text, args: [positional[1]] };
  if (text.endsWith(".__dict__.update") && first) return { id: "mass-assignment", sinkExpr: text, args: [first] };
  // NoSQL (pymongo-style) with an operator-capable filter document
  if (parts.length > 1 && NOSQL_TAILS_PY.has(tail) && first && NOSQL_RECEIVER_RE_PY.test(parts.slice(0, -1).join("."))) {
    return { id: "nosql-injection", sinkExpr: text, args: [first] };
  }
  if (parts.length === 1 && /^(?:\w*mongo\w*)$/i.test(tail) && /(?:find|query|update|delete|aggregate)/i.test(tail) && first) {
    return { id: "nosql-injection", sinkExpr: text, args: [first] };
  }
  // LDAP
  if (parts.length > 1 && (LDAP_TAILS_PY.has(tail) || (tail === "search" && /ldap|conn/i.test(parts.slice(0, -1).join("."))))) {
    // The filter only (not the base DN, scope or attribute list): ldap3 search(base, filter, ...);
    // python-ldap search*(base, scope, filterstr, ...) -- told apart by the scope constant.
    const kw = keywordArgPy(args, ["search_filter", "filterstr"]);
    const scopeSecond = tail !== "search" || /SCOPE_|SUBTREE|LEVEL|BASE|^\d+$/.test(positional[1]?.text ?? "");
    const filterAt = scopeSecond ? 2 : 1;
    const filter = kw ?? positional[filterAt] ?? positional[0];
    return filter ? { id: "ldap-injection", sinkExpr: text, args: [filter] } : null;
  }
  if (parts.length === 1 && /^ldap_(?:search|query|find|filter\w*)$/i.test(tail) && first) {
    return { id: "ldap-injection", sinkExpr: text, args: [first] };
  }
  // XPath
  if (parts.length > 1 && tail === "xpath" && first) return { id: "xpath-injection", sinkExpr: text, args: [first] };
  if ((tail === "XPath" || tail === "XPathEvaluator") && first) return { id: "xpath-injection", sinkExpr: text, args: [first] };
  // elementpath.select(root, path) / iter_select / Selector(path): the path expression
  if ((parts[0] === "elementpath" || resolvedModule === "elementpath") && ["select", "iter_select"].includes(tail)) {
    const path = positional[1] ?? keywordArgPy(args, ["path"]);
    return path ? { id: "xpath-injection", sinkExpr: text, args: [path] } : null;
  }
  if ((parts[0] === "elementpath" || resolvedModule === "elementpath") && tail === "Selector" && first) {
    return { id: "xpath-injection", sinkExpr: text, args: [first] };
  }
  if (parts.length === 1 && /^(?:select_xpath|xpath_query|evaluate_xpath|run_xpath|xpath_search)$/i.test(tail) && first) {
    return { id: "xpath-injection", sinkExpr: text, args: [first] };
  }
  // user-controlled regular expression
  if ((parts[0] === "re" || parts[0] === "regex" || resolvedModule === "re" || resolvedModule === "regex") &&
      parts.length === 2 && REGEX_TAILS_PY.has(tail) && first) {
    return { id: "redos", sinkExpr: text, args: [first] };
  }
  return null;
}

// ── Taint environment / propagation ─────────────────────────────────────────

type Env = TaintEnv;
/**
 * One function definition and the SYMBOL it is. A module-level function is keyed by its name, a method by
 * `Class.method` (always), a nested function by its name only while that name is unambiguous. A method also
 * gets a bare-name alias, but only when no other function in the file has that name, so `obj.run()` can never
 * resolve to a module function `run` or to another class's `run`.
 */
interface LocalFn {
  paramShapes: ParamShape[]; body: SyntaxNode;
  kind?: "function" | "method" | "nested";
  cls?: string;
  /** `@staticmethod` / `@classmethod`: no instance is bound / the class is. */
  deco?: "static" | "class";
}

/**
 * Out-parameter effects of a function: `def fill(d, v): d["cmd"] = v` / `def add(a, v): a.append(v)` leave the caller's first argument
 * holding the second. Each effect says "the argument bound to `target` now also holds what the one bound to `source` holds". Found by reading the
 * body for a write into a parameter whose value mentions another parameter. Keyed by the LocalFn (one per function per scan).
 */
interface OutParamEffectPy { target: ParamShape; source: ParamShape }
const OUT_PARAM_EFFECTS_PY = new WeakMap<LocalFn, OutParamEffectPy[]>();
function outParamEffectsPy(fn: LocalFn): OutParamEffectPy[] {
  const cached = OUT_PARAM_EFFECTS_PY.get(fn);
  if (cached) return cached;
  const effects: OutParamEffectPy[] = [];
  const byName = new Map(fn.paramShapes.filter(p => !p.isRest).map(p => [p.name, p]));
  const mentions = (n: SyntaxNode, out: Set<string>) => {
    if (n.type === "identifier" && byName.has(n.text)) out.add(n.text);
    for (const c of n.namedChildren) if (c) mentions(c, out);
  };
  const record = (targetExpr: SyntaxNode | null, value: SyntaxNode | null) => {
    const root = targetExpr ? rootIdentifierPy(targetExpr) : null;
    const target = root ? byName.get(root.text) : undefined;
    if (!target || !value) return;
    const names = new Set<string>();
    mentions(value, names);
    for (const n of names) {
      const source = byName.get(n)!;
      if (source.name !== target.name && !effects.some(e => e.target.name === target.name && e.source.name === source.name)) effects.push({ target, source });
    }
  };
  const visit = (n: SyntaxNode) => {
    if (n.type === "assignment") {
      const left = n.childForFieldName("left");
      if (left && (left.type === "subscript" || left.type === "attribute")) record(left, n.childForFieldName("right"));
    } else if (n.type === "call") {
      const f = n.childForFieldName("function");
      if (f?.type === "attribute" && PY_MUTATING_METHODS.has(attributeParts(f).attribute ?? "")) {
        for (const a of argListOf(n)) if (a.type !== "lambda") record(attributeParts(f).object, a);
      }
    }
    for (const c of n.namedChildren) if (c) visit(c);
  };
  visit(fn.body);
  OUT_PARAM_EFFECTS_PY.set(fn, effects);
  return effects;
}

/**
 * Callback parameters a function calls: `def with_value(v, cb): cb(v)` hands `v` to the lambda passed as `cb`. For each parameter the body
 * calls, the other parameters its arguments mention (the ones whose taint reaches the lambda's own parameters).
 */
interface CallbackInvocationPy { callbackParam: ParamShape; feeds: ParamShape[] }
const CALLBACK_INVOCATIONS_PY = new WeakMap<LocalFn, CallbackInvocationPy[]>();
function callbackInvocationsPy(fn: LocalFn): CallbackInvocationPy[] {
  const cached = CALLBACK_INVOCATIONS_PY.get(fn);
  if (cached) return cached;
  const out: CallbackInvocationPy[] = [];
  const params = fn.paramShapes.filter(p => !p.isRest);
  const visit = (n: SyntaxNode) => {
    if (n.type === "call") {
      const f = n.childForFieldName("function");
      const cb = f?.type === "identifier" ? params.find(p => p.name === f.text) : undefined;
      if (cb) {
        const feeds = new Set<ParamShape>();
        const mention = (x: SyntaxNode) => {
          if (x.type === "identifier") { const p = params.find(q => q.name === x.text); if (p && p !== cb) feeds.add(p); }
          for (const c of x.namedChildren) if (c) mention(c);
        };
        for (const a of argListOf(n)) mention(a);
        if (feeds.size) {
          const prev = out.find(o => o.callbackParam === cb);
          if (prev) for (const p of feeds) { if (!prev.feeds.includes(p)) prev.feeds.push(p); } else out.push({ callbackParam: cb, feeds: [...feeds] });
        }
      }
    }
    for (const c of n.namedChildren) if (c) visit(c);
  };
  visit(fn.body);
  CALLBACK_INVOCATIONS_PY.set(fn, out);
  return out;
}

/** The lambda a local name is bound to in the function (or module) that holds `from`: `f = lambda v: ...`. */
function lambdaBoundTo(from: SyntaxNode, name: string): SyntaxNode | null {
  for (let scope: SyntaxNode | null = from.parent; scope; scope = scope.parent) {
    if (scope.type !== "function_definition" && scope.type !== "module") continue;
    let found: SyntaxNode | null = null;
    const visit = (n: SyntaxNode) => {
      if (found) return;
      if (n.type === "assignment" && n.childForFieldName("left")?.type === "identifier" && n.childForFieldName("left")!.text === name && n.childForFieldName("right")?.type === "lambda") {
        found = n.childForFieldName("right");
        return;
      }
      if (n.type === "function_definition" && n !== scope) return;
      for (const c of n.namedChildren) if (c) visit(c);
    };
    visit(scope);
    if (found) return found;
  }
  return null;
}

// Keyed by the parse TREE, not by a node: web-tree-sitter hands out a NEW JS object each time a node is reached (`.parent`, `.namedChildren`), so
// a WeakMap keyed by a node never hit, and this walked the whole file again for every call: a 765-line file took 220 s.
const namespaceLocalsCache = new WeakMap<SyntaxNode["tree"], Set<string>>();
/** Local names bound to a whole imported module (`import pkg.mod as m`, `from pkg import mod`). */
function namespaceLocalsOfPy(root: SyntaxNode): Set<string> {
  let s = namespaceLocalsCache.get(root.tree);
  if (!s) { s = new Set(namespaceLocalsPy(root)); namespaceLocalsCache.set(root.tree, s); }
  return s;
}

/**
 * The `localFns` key a call resolves to, or null when the callee is not unambiguously a function of this file.
 * A bare `f(x)` is a module-level (or unambiguous nested) function, never a method; `self.m(x)` and
 * `Class(...).m(x)` are methods of that class; `var.m(x)` uses the variable's known class; `Class.m(x)` names the
 * class directly; any other `obj.m(x)` resolves only if `m` is a method name used by exactly one definition.
 */
function resolveLocalCalleePy(fn: SyntaxNode | null, localFns: ReadonlyMap<string, LocalFn>): string | null {
  if (!fn) return null;
  if (fn.type === "identifier") {
    const e = localFns.get(fn.text);
    return e && e.kind !== "method" ? fn.text : null;
  }
  if (fn.type !== "attribute") return null;
  const mk = methodKeyPy(fn, localFns);
  if (mk) return mk;
  for (const k of qualifiedCallKeysPy(fn)) if (localFns.has(k)) return k;
  const attribute = attributeParts(fn).attribute;
  if (!attribute || PY_BUILTIN_METHOD_NAMES.has(attribute)) return null;
  const e = localFns.get(attribute);
  return e && e.kind === "method" ? attribute : null;
}
// fn name -> (param index -> sink classes that survive to its return value)
type PropagatingPy = Map<string, Map<number, number>>;

// Builtins/stdlib whose RESULT carries the taint of their arguments (string, path, URL, JSON and
// container plumbing that neither validates nor neutralizes anything). Opaque calls stay untainted --
// these are curated exceptions, not a default flip. Decoders also RESTORE classes an encoder cleared.
// ── Stored/second-order provenance (Django ORM) -- see taintCore.ts's own docblock ─────────────────

/** `class X(models.Model):` / `class X(Model):` ANYWHERE in the file -- gates write/read recognition so
 * an arbitrary class sharing a method name (create/save/filter/get) never qualifies just by name. */
export function isModelFilePy(root: SyntaxNode): boolean {
  let found = false;
  const visit = (n: SyntaxNode) => {
    if (found) return;
    if (n.type === "class_definition") {
      const bases = n.childForFieldName("superclasses");
      if (bases) for (const b of bases.namedChildren) {
        if (!b) continue;
        const name = b.type === "identifier" ? b.text : b.type === "attribute" ? attributeParts(b).attribute : null;
        if (name === "Model") { found = true; return; }
      }
    }
    for (const c of n.namedChildren) if (c) visit(c);
  };
  visit(root);
  return found;
}

/** Every locally-declared model class's own bound name -- lets a caller (scanner.ts) wire up
 * `StoredProvenanceIO.modelReceivers` for a file that declares AND uses its own model, not just one
 * that imports another module's. */
export function modelLocalNamesInFilePy(root: SyntaxNode): string[] {
  const names = new Set<string>();
  const visit = (n: SyntaxNode) => {
    if (n.type === "class_definition") {
      const bases = n.childForFieldName("superclasses");
      let isModel = false;
      if (bases) for (const b of bases.namedChildren) {
        if (!b) continue;
        const name = b.type === "identifier" ? b.text : b.type === "attribute" ? attributeParts(b).attribute : null;
        if (name === "Model") isModel = true;
      }
      if (isModel) {
        const nameNode = n.childForFieldName("name");
        if (nameNode) names.add(nameNode.text);
      }
    }
    for (const c of n.namedChildren) if (c) visit(c);
  };
  visit(root);
  return [...names];
}

/** Persists (Django's manager verbs -- `objects.create`/`objects.bulk_create`/`objects.update_or_create`). */
const MODEL_WRITE_METHODS_PY = new Set(["create", "bulk_create", "update_or_create", "get_or_create"]);
/** Returns stored record(s) -- the read side of stored provenance (also Django manager verbs). */
const MODEL_READ_METHODS_PY = new Set(["get", "filter", "all", "first", "last", "get_or_create", "earliest", "latest"]);
/** Persists whatever has been staged on the instance since it was constructed/loaded -- reuses
 * taintMask's existing field-sensitive `recv.field` tracking via a plain identifier read of the receiver. */
const MODEL_SAVE_METHODS_PY = new Set(["save"]);

const PY_PASSTHROUGH = propagatorNames("py", "call-args");
const PY_DECODERS = propagatorNames("py", "decoder");
// Methods whose result also includes their ARGUMENTS (joined items, replacement text, defaults).
const PY_ARG_CARRYING_METHODS = propagatorNames("py", "method-args");
// d.get(key, default) / d.pop(key, default): only the DEFAULT can be the result besides the receiver's own contents
const PY_DEFAULT_CARRYING_METHODS = new Set(["get", "pop", "setdefault"]);
// A local class method sharing one of these names is indistinguishable from the builtin -- not resolved by name.
const PY_BUILTIN_METHOD_NAMES = new Set([
  "get", "set", "add", "append", "extend", "update", "pop", "items", "keys", "values", "join", "split", "strip", "format",
  "replace", "read", "write", "run", "execute", "find", "search", "match", "encode", "decode", "lower", "upper",
  "startswith", "endswith", "copy", "clear", "insert", "remove", "sort", "index", "count", "close", "open",
]);
/** Parameter positions to skip when a method is called through an instance (`obj.m(x)` -> x binds after `self`/`cls`). */
function selfShift(callee: LocalFn | undefined, viaAttribute: boolean, receiver?: SyntaxNode | null): number {
  const first = callee?.paramShapes[0]?.name;
  if (!viaAttribute || callee?.deco === "static") return 0;
  if (first === "cls") return 1;
  if (first !== "self") return 0;
  // `Class.method(obj, x)`: called through the class itself, so self is passed explicitly
  if (receiver?.type === "identifier" && PY_CLASS_NAME_RE.test(receiver.text) && callee?.kind === "method") return 0;
  return 1;
}
// ... and stores that hand the value back later: ConfigParser.set(section, key, v) -> .get(), StringIO/BytesIO
// .write(v) -> .getvalue()/.read(), a cache's .set(k, v) -> .get(k).
const PY_MUTATING_METHODS = new Set(["append", "extend", "insert", "add", "update", "setdefault", "appendleft", "extendleft", "put", "set", "write", "writelines"]);
const PY_GLOBAL_LOOKUPS = new Set(["globals", "locals", "vars"]);

/** Every identifier bound inside an assignment target / loop target pattern. */
function bindingIdentifiersPy(n: SyntaxNode | null): string[] {
  if (!n) return [];
  if (n.type === "identifier") return [n.text];
  if (n.type === "attribute" || n.type === "subscript") return [];
  return n.namedChildren.flatMap(c => bindingIdentifiersPy(c));
}

const localNamesCachePy = new NodeCache<Set<string>>();
/** Names local to a function (parameters and anything assigned in it), minus `global` declarations. */
function localNamesOfPy(fn: SyntaxNode): Set<string> {
  const cached = localNamesCachePy.get(fn);
  if (cached) return cached;
  const names = new Set<string>();
  const globals = new Set<string>();
  for (const p of paramNamesOf(fn)) names.add(p);
  const visit = (n: SyntaxNode) => {
    if (n.type === "function_definition" || n.type === "class_definition") {
      const nm = n.childForFieldName("name")?.text;
      if (nm) names.add(nm);
      if (n !== fn) return; // nested scope: its own locals are not ours
    }
    if (n.type === "lambda") return;
    if (n.type === "assignment" || n.type === "augmented_assignment") for (const id of bindingIdentifiersPy(n.childForFieldName("left"))) names.add(id);
    else if (n.type === "for_statement" || n.type === "for_in_clause") for (const id of bindingIdentifiersPy(n.childForFieldName("left"))) names.add(id);
    else if (n.type === "named_expression") { const nm = n.childForFieldName("name")?.text; if (nm) names.add(nm); }
    else if (n.type === "as_pattern") { const al = n.childForFieldName("alias") ?? n.namedChildren[n.namedChildren.length - 1]; for (const id of bindingIdentifiersPy(al ?? null)) names.add(id); }
    else if (n.type === "global_statement" || n.type === "nonlocal_statement") for (const c of n.namedChildren) if (c?.type === "identifier") globals.add(c.text);
    for (const c of n.namedChildren) if (c) visit(c);
  };
  visit(fn);
  for (const g of globals) names.delete(g);
  localNamesCachePy.set(fn, names);
  return names;
}

function enclosingFunctionPy(node: SyntaxNode): SyntaxNode | null {
  for (let cur: SyntaxNode | null = node.parent; cur; cur = cur.parent) if (cur.type === "function_definition") return cur;
  return null;
}

// Source -> sink trace resolver (see taintCore.ts's buildBackwardTraceGeneric docblock). Same-file
// only -- see AstTaintPyFinding.trace's own docblock for why the cross-file hop this file's OWN
// propagation already supports isn't wired into the trace display too, in this pass.
function assignmentsInPy(scope: SyntaxNode): Array<{ name: string; position: number; rhsText: string; line: number }> {
  const out: Array<{ name: string; position: number; rhsText: string; line: number }> = [];
  const visit = (n: SyntaxNode) => {
    if (n !== scope && (n.type === "function_definition" || n.type === "lambda")) return; // a nested closure's own assignments aren't this scope's
    if (n.type === "assignment") {
      const left = n.childForFieldName("left");
      const right = n.childForFieldName("right");
      if (left?.type === "identifier" && right) out.push({ name: left.text, position: n.startIndex, rhsText: right.text, line: right.startPosition.row + 1 });
    }
    // `for item in values:` -- each item is one of the iterable's values
    if (n.type === "for_statement") {
      const left = n.childForFieldName("left");
      const right = n.childForFieldName("right");
      if (left?.type === "identifier" && right) out.push({ name: left.text, position: n.startIndex, rhsText: right.text, line: n.startPosition.row + 1 });
    }
    for (const c of n.namedChildren) if (c) visit(c);
  };
  visit(scope);
  return out;
}
const pyTraceResolverCache = new NodeCache<TraceResolver<SyntaxNode>>();
/** The trace resolver for one file, with the interprocedural hooks (callers, callees' returns) over its functions. */
function pyTraceResolverFor(root: SyntaxNode): TraceResolver<SyntaxNode> {
  const cached = pyTraceResolverCache.get(root);
  if (cached) return cached;
  const lineOf = (n: SyntaxNode) => n.startPosition.row + 1;
  let callSitesByName: Map<string, Array<{ scope: SyntaxNode | null; position: number; line: number; text: string }>> | null = null;
  const functionInfoMemo = new Map<string, ReturnType<NonNullable<TraceResolver<SyntaxNode>["functionInfo"]>>>();
  let defsMemo: SyntaxNode[] | null = null;   // walked once per file: every call into functionInfo walked the whole tree again
  const defs = (): SyntaxNode[] => {
    if (defsMemo) return defsMemo;
    const out: SyntaxNode[] = []; const v = (n: SyntaxNode) => { if (n.type === "function_definition") out.push(n); for (const c of n.namedChildren) if (c) v(c); }; v(root);
    return (defsMemo = out);
  };
  // positional parameters a call binds: `self` / `cls` of a method is the receiver, not an argument
  const params = (fn: SyntaxNode) => { const ps = paramNamesOf(fn); return ps[0] === "self" || ps[0] === "cls" ? ps.slice(1) : ps; };
  const resolver: TraceResolver<SyntaxNode> = {
    enclosingScope: enclosingFunctionPy, assignmentsIn: assignmentsInPy,
    fileScope: n => { let c = n; while (c.parent) c = c.parent; return c; },
    position: n => n.startIndex, line: lineOf, text: n => n.text,
    scopeInfo: scope => {
      const name = scope.type === "function_definition" ? scope.childForFieldName("name")?.text : undefined;
      return name ? { name, params: params(scope), line: lineOf(scope) } : null;
    },
    paramLine: (scope, name) => {
      const p = (scope.childForFieldName("parameters")?.namedChildren ?? []).find(c => !!c &&
        (c.type === "identifier" ? c.text : (c.childForFieldName("name") ?? c.namedChildren.find(k => k?.type === "identifier"))?.text) === name);
      return p ? lineOf(p) : null;
    },
    functionInfo: name => {
      if (functionInfoMemo.has(name)) return functionInfoMemo.get(name)!;
      const answer = (() => {
      // a class of this file: constructing it "returns" what its __init__ keeps in fields (`self.metadata = {...}`)
      const init = defs().find(d => d.childForFieldName("name")?.text === "__init__" && enclosingClassNamePy(d) === name);
      const initBody = init?.childForFieldName("body");
      if (init && initBody) {
        const writes = selfFieldWritesPy({ paramShapes: paramShapesOfPy(init), body: initBody }).map(w => w.childForFieldName("right")!);
        if (writes.length) return { scope: init, params: params(init), line: lineOf(init), returns: writes.map(e => ({ text: e.text, position: e.startIndex, line: lineOf(e) })) };
      }
      const fn = defs().find(d => d.childForFieldName("name")?.text === name);
      const body = fn?.childForFieldName("body");
      if (!fn || !body) return null;
      const returns: Array<{ text: string; position: number; line: number }> = [];
      const v = (n: SyntaxNode) => {
        if (n.type === "function_definition" || n.type === "lambda") return; // a nested function's returns are its own
        // a generator's yielded values are what calling it produces
        if ((n.type === "return_statement" || n.type === "yield") && n.namedChildren[0]) { const e = n.namedChildren[0]; returns.push({ text: e.text, position: e.startIndex, line: lineOf(e) }); }
        for (const c of n.namedChildren) if (c) v(c);
      };
      v(body);
      return { scope: fn, params: params(fn), line: lineOf(fn), returns };
      })();
      functionInfoMemo.set(name, answer);
      return answer;
    },
    callSitesOf: name => {
      // every call site of the file, grouped by the name called, from ONE walk (it used to walk the whole tree for each name asked)
      if (!callSitesByName) {
        const bySite = new Map<string, Array<{ scope: SyntaxNode | null; position: number; line: number; text: string }>>();
        const v = (n: SyntaxNode) => {
          if (n.type === "call") {
            const f = n.childForFieldName("function");
            const called = f?.type === "identifier" ? f.text : f?.type === "attribute" ? f.childForFieldName("attribute")?.text : null;
            if (called) {
              // a module-level call's scope is the module; on a receiver that is itself a call (`Fetcher().fetch(target)`),
              // the text is the method call alone -- the trace reads the arguments of the text's first call
              const receiverCalls = f?.type === "attribute" && f.childForFieldName("object")?.type === "call";
              const text = receiverCalls ? `${called}${n.childForFieldName("arguments")?.text ?? "()"}` : n.text;
              const list = bySite.get(called) ?? [];
              list.push({ scope: enclosingFunctionPy(n) ?? root, position: n.startIndex, line: lineOf(n), text });
              bySite.set(called, list);
            }
          }
          for (const c of n.namedChildren) if (c) v(c);
        };
        v(root);
        callSitesByName = bySite;
      }
      return (callSitesByName.get(name) ?? []).map(x => ({ ...x }));
    },
    // a read of a module-level container (`STATE.get(key)`, `STATE[key]`): the writes into it made inside functions
    // (`STATE[key] = value`, `STATE.setdefault(k, v)`, `STATE.append(v)`), whose value it hands back
    storeWrites: text => {
      // `self.x` set by a decorator's wrapper before it runs the method (`self.expression = request.args.get(...)`
      // then `return func(self, ...)`)
      const field = /^self\.([A-Za-z_]\w*)$/.exec(text.trim())?.[1];
      if (field) {
        const out: Array<{ scope: SyntaxNode | null; position: number; line: number; rhsText: string; label: string; via?: { line: number; label: string } }> = [];
        for (const deco of root.namedChildren) {
          if (deco?.type !== "function_definition") continue;
          const visit = (n: SyntaxNode, self: string | null, wrapper: SyntaxNode | null) => {
            if (n.type === "function_definition" && n !== deco) { self = paramNamesOf(n)[0] ?? null; wrapper = n; }
            if (self && wrapper && n.type === "assignment") {
              const left = n.childForFieldName("left"), right = n.childForFieldName("right");
              if (left?.type === "attribute" && left.childForFieldName("object")?.text === self && left.childForFieldName("attribute")?.text === field && right) {
                const callsFunc = (x: SyntaxNode): SyntaxNode | null => {
                  if (x.type === "return_statement" && /^return\s+\w+\(\s*\w+/.test(x.text)) return x;
                  for (const c of x.namedChildren) { const r = c ? callsFunc(c) : null; if (r) return r; }
                  return null;
                };
                const ret = callsFunc(wrapper);
                out.push({ scope: wrapper, position: right.startIndex, line: lineOf(n), rhsText: right.text, label: `${n.text.replace(/\s+/g, " ")} — set by decorator ${deco.childForFieldName("name")?.text}`,
                  ...(ret ? { via: { line: lineOf(ret), label: `${ret.text.replace(/\s+/g, " ")} — the decorator runs the method` } } : {}) });
              }
            }
            for (const c of n.namedChildren) if (c) visit(c, self, wrapper);
          };
          visit(deco, null, null);
        }
        return out;
      }
      const name = /^([A-Za-z_]\w*)\s*(?:\.\s*(?:get|pop|setdefault)\s*\(|\[)/.exec(text)?.[1];
      const moduleLevel = name && root.namedChildren.some(st => st?.type === "expression_statement" && st.namedChildren[0]?.type === "assignment"
        && st.namedChildren[0].childForFieldName("left")?.text === name);
      if (!moduleLevel) return [];
      const out: Array<{ scope: SyntaxNode | null; position: number; line: number; rhsText: string; label: string }> = [];
      const v = (n: SyntaxNode) => {
        const fn = enclosingFunctionPy(n);
        if (fn && n.type === "assignment" && n.childForFieldName("left")?.type === "subscript"
            && n.childForFieldName("left")!.childForFieldName("value")?.text === name && n.childForFieldName("right")) {
          const right = n.childForFieldName("right")!;
          out.push({ scope: fn, position: right.startIndex, line: lineOf(n), rhsText: right.text, label: `${n.text.replace(/\s+/g, " ")} — stored in ${name}` });
        } else if (fn && n.type === "call" && n.childForFieldName("function")?.type === "attribute"
            && n.childForFieldName("function")!.childForFieldName("object")?.text === name
            && PY_MUTATING_METHODS.has(n.childForFieldName("function")!.childForFieldName("attribute")?.text ?? "")) {
          const last = argListOf(n).at(-1);
          if (last) out.push({ scope: fn, position: last.startIndex, line: lineOf(n), rhsText: last.text, label: `${n.text.replace(/\s+/g, " ")} — stored in ${name}` });
        }
        for (const c of n.namedChildren) if (c) v(c);
      };
      v(root);
      return out;
    },
  };
  pyTraceResolverCache.set(root, resolver);
  return resolver;
}
const pyRootOf = (n: SyntaxNode): SyntaxNode => { let c = n; while (c.parent) c = c.parent; return c; };

// See astTaint.ts's identical JS/TS check's own docblock for the full reasoning: HTML-escaping
// doesn't add the quotes an unquoted attribute value needs.
const UNQUOTED_ATTR_CONTEXT_RE_PY = /<[a-zA-Z][-\w]*(?:\s+[-\w]+(?:=(?:"[^"]*"|'[^']*'|[^\s>]*))?)*\s+[-\w]+=\s*$/;

/** Is identifier `node` bound in an enclosing function scope (a parameter or local) rather than at module scope? */
function isLocalNamePy(node: SyntaxNode): boolean {
  for (let cur: SyntaxNode | null = node.parent; cur; cur = cur.parent) {
    if (cur.type === "function_definition" && localNamesOfPy(cur).has(node.text)) return true;
    if (cur.type === "lambda" && paramNamesOfLambda(cur).includes(node.text)) return true;
  }
  return false;
}

function paramNamesOfLambda(fn: SyntaxNode): string[] {
  const params = fn.childForFieldName("parameters");
  if (!params) return [];
  return params.namedChildren.map(p => (p ? paramNameOf(p) : null)).filter((n): n is string => !!n);
}

/** Is `id` a PARAMETER of an enclosing function (a callback the caller supplied)? */
function isParamOfEnclosingFnPy(id: SyntaxNode): boolean {
  for (let cur: SyntaxNode | null = id.parent; cur; cur = cur.parent) {
    if (cur.type === "function_definition" && paramNamesOf(cur).includes(id.text)) return true;
  }
  return false;
}

function rootIdentifierPy(n: SyntaxNode | null): SyntaxNode | null {
  let cur = n;
  while (cur && (cur.type === "attribute" || cur.type === "subscript" || cur.type === "parenthesized_expression" || cur.type === "call")) {
    cur = cur.type === "attribute" ? cur.childForFieldName("object")
      : cur.type === "subscript" ? cur.childForFieldName("value")
      : cur.type === "call" ? cur.childForFieldName("function")
      : cur.namedChildren[0] ?? null;
  }
  return cur?.type === "identifier" ? cur : null;
}

/** `globals()` / `locals()` / `vars()` -- a dynamic-name lookup table. */
function isGlobalsLookupPy(n: SyntaxNode | null): boolean {
  if (n?.type !== "call") return false;
  const fn = n.childForFieldName("function");
  return fn?.type === "identifier" && PY_GLOBAL_LOOKUPS.has(fn.text);
}

// ── Constant folding (branch pruning) ───────────────────────────────────────
// `num = 106; bar = "safe" if 7 * 18 + num > 200 else param` always takes the first arm: a branch whose condition
// is a compile-time constant is walked alone (or not at all). Literals, arithmetic, comparisons, string indexing,
// and names assigned exactly once -- from a constant -- in the same function. Anything else is "unknown" and both
// arms are walked as before.

const NOT_CONST: unique symbol = Symbol("not-const");
type ConstPy = number | string | boolean | null;
type ConstResult = ConstPy | typeof NOT_CONST;

// function (or module) node id -> name -> its assignments' right-hand sides (null: rebound some other way), kept per parse tree: an evaluator is
// built afresh at some call sites, and each used to walk the whole scope again for every name it looked up.
const constBindingsByTree = new WeakMap<SyntaxNode["tree"], Map<number, Map<string, Array<SyntaxNode | null>>>>();

function makeConstEvalPy() {
  const bindingsOf = (scope: SyntaxNode) => {
    let bindings = constBindingsByTree.get(scope.tree);
    if (!bindings) { bindings = new Map(); constBindingsByTree.set(scope.tree, bindings); }
    let m = bindings.get(scope.id);
    if (m) return m;
    m = new Map();
    const add = (name: string, rhs: SyntaxNode | null) => { const l = m!.get(name) ?? []; l.push(rhs); m!.set(name, l); };
    const visit = (n: SyntaxNode) => {
      if (n !== scope && (n.type === "function_definition" || n.type === "class_definition" || n.type === "lambda")) return;
      if (n.type === "assignment") {
        const l = n.childForFieldName("left");
        if (l?.type === "identifier") add(l.text, n.childForFieldName("right"));
        else for (const id of bindingIdentifiersPy(l)) add(id, null);
      } else if (n.type === "augmented_assignment" || n.type === "for_statement" || n.type === "named_expression" ||
                 n.type === "with_item" || n.type === "global_statement" || n.type === "nonlocal_statement") {
        const target = n.childForFieldName("left") ?? n.childForFieldName("name") ?? n;
        for (const id of bindingIdentifiersPy(target)) add(id, null);
        if (n.type !== "for_statement") for (const c of n.namedChildren) if (c?.type === "identifier") add(c.text, null);
      }
      for (const c of n.namedChildren) if (c) visit(c);
    };
    visit(scope);
    if (scope.type === "function_definition") for (const p of paramNamesOf(scope)) add(p, null);
    bindings.set(scope.id, m);
    return m;
  };
  const scopeOf = (n: SyntaxNode): SyntaxNode | null => {
    let cur: SyntaxNode | null = n.parent;
    while (cur && cur.type !== "function_definition" && cur.type !== "module") cur = cur.parent;
    return cur;
  };

  const evalNode = (n: SyntaxNode | null, depth: number): ConstResult => {
    if (!n || depth > 8) return NOT_CONST;
    switch (n.type) {
      case "integer": { const v = Number(n.text.replace(/_/g, "")); return Number.isFinite(v) ? v : NOT_CONST; }
      case "float": { const v = Number(n.text.replace(/_/g, "")); return Number.isFinite(v) ? v : NOT_CONST; }
      case "true": return true;
      case "false": return false;
      case "none": return null;
      case "string": return isLiteralPy(n) ? stringLiteralContentPy(n) : NOT_CONST;
      case "parenthesized_expression": return evalNode(n.namedChildren[0] ?? null, depth + 1);
      case "not_operator": { const v = evalNode(n.childForFieldName("argument"), depth + 1); return v === NOT_CONST ? v : !v; }
      case "unary_operator": {
        const v = evalNode(n.childForFieldName("argument"), depth + 1);
        const op = n.childForFieldName("operator")?.text;
        return typeof v === "number" ? (op === "-" ? -v : op === "+" ? v : NOT_CONST) : NOT_CONST;
      }
      case "binary_operator": {
        const a = evalNode(n.childForFieldName("left"), depth + 1);
        const b = evalNode(n.childForFieldName("right"), depth + 1);
        const op = n.childForFieldName("operator")?.text;
        if (typeof a === "number" && typeof b === "number") {
          switch (op) {
            case "+": return a + b; case "-": return a - b; case "*": return a * b;
            case "//": return b === 0 ? NOT_CONST : Math.floor(a / b);
            case "%": return b === 0 ? NOT_CONST : ((a % b) + b) % b;
            case "/": return b === 0 ? NOT_CONST : a / b;
          }
        }
        if (typeof a === "string" && typeof b === "string" && op === "+") return a + b;
        return NOT_CONST;
      }
      case "boolean_operator": {
        const a = evalNode(n.childForFieldName("left"), depth + 1);
        if (a === NOT_CONST) return a;
        const op = n.childForFieldName("operator")?.text;
        if (op === "and") return a ? evalNode(n.childForFieldName("right"), depth + 1) : a;
        if (op === "or") return a ? a : evalNode(n.childForFieldName("right"), depth + 1);
        return NOT_CONST;
      }
      case "comparison_operator": {
        const [l, r] = n.namedChildren;
        if (n.namedChildren.length !== 2 || !l || !r) return NOT_CONST;
        const a = evalNode(l, depth + 1), b = evalNode(r, depth + 1);
        if (a === NOT_CONST || b === NOT_CONST) return NOT_CONST;
        const op = n.text.slice(l.endIndex - n.startIndex, r.startIndex - n.startIndex).trim();
        if (op === "==") return a === b;
        if (op === "!=") return a !== b;
        if ((op === "in" || op === "not in") && typeof a === "string" && typeof b === "string") return b.includes(a) === (op === "in");
        if (typeof a === "number" && typeof b === "number" || typeof a === "string" && typeof b === "string") {
          if (op === "<") return a < b; if (op === ">") return a > b; if (op === "<=") return a <= b; if (op === ">=") return a >= b;
        }
        return NOT_CONST;
      }
      case "subscript": {
        // "ABC"[1]
        const v = evalNode(n.childForFieldName("value"), depth + 1);
        const i = evalNode(n.childForFieldName("subscript"), depth + 1);
        if (typeof v === "string" && typeof i === "number" && Number.isInteger(i)) {
          const k = i < 0 ? v.length + i : i;
          return k >= 0 && k < v.length ? v[k] : NOT_CONST;
        }
        return NOT_CONST;
      }
      case "identifier": {
        const scope = scopeOf(n);
        if (!scope) return NOT_CONST;
        const rhs = bindingsOf(scope).get(n.text);
        if (!rhs || rhs.length !== 1 || !rhs[0]) return NOT_CONST;   // unbound here, rebound, or bound by something else
        return evalNode(rhs[0], depth + 1);
      }
      default:
        return NOT_CONST;
    }
  };
  return (n: SyntaxNode | null): ConstResult => evalNode(n, 0);
}

/** Does a `case` pattern (`'A'`, `'C' | 'D'`, `5`, `_`) match the constant `v`? null when the pattern isn't literal. */
function casePatternMatchesPy(patText: string, v: ConstPy): boolean | null {
  if (patText === "_") return true;
  const alts = patText.split("|").map(s => s.trim());
  let any = false;
  for (const a of alts) {
    if (/^(['"]).*\1$/.test(a)) { if (typeof v === "string" && a.slice(1, -1).replace(/\\(.)/g, "$1") === v) any = true; }
    else if (/^-?\d+$/.test(a)) { if (v === Number(a)) any = true; }
    else if (a === "True" || a === "False" || a === "None") { if (v === (a === "True" ? true : a === "False" ? false : null)) any = true; }
    else return null;
  }
  return any;
}

/** The key of `d["k"]` / `d[3]` when it is a plain literal (its source text), else null. */
function literalKeyPy(sub: SyntaxNode): string | null {
  const index = sub.childForFieldName("subscript");
  return index && (index.type === "string" || index.type === "integer") && isLiteralPy(index) ? index.text : null;
}

/**
 * `d["k"]` for a dict that has had values stored under literal keys: what was stored under "k", plus whatever d
 * itself carries (a tainted dict, writes under computed keys) -- not the values stored under its OTHER literal
 * keys. Benchmark-style `m["keyB"] = param; bar = m["keyA"]` reads a constant. Null when d has no literal-key
 * writes in scope (the plain container rule applies).
 */
function keyedReadPy(sub: SyntaxNode, env: Env, sticky?: Map<string, number>): number | null {
  const value = sub.childForFieldName("value");
  const key = literalKeyPy(sub);
  if (value?.type !== "identifier" || key === null) return null;
  const keyPrefix = `${value.text}[`;
  let hasKeyed = false;
  for (const k of env.keys()) if (k.startsWith(keyPrefix)) { hasKeyed = true; break; }
  if (!hasKeyed) return null;
  const own = (env.get(value.text) ?? 0) | (sticky && !isLocalNamePy(value) ? (sticky.get(value.text) ?? 0) : 0);
  return (env.get(`${value.text}[${key}]`) ?? 0) | own;
}

// ── Proven constants (pattern-layer veto) ───────────────────────────────────
// A variable is a PROVEN constant at a point when it was assigned a literal on some path reaching it and nothing
// else on any path: two env markers, each joined by union like every other key ("literal on some path", "non-
// literal on some path"). Parameters and anything never assigned carry neither, so they are never "proven". The
// regex layer's `eval(`/`pickle.loads(` rules fire on any argument; when the engine proves the argument is a
// constant it vetoes that line (suppressedOut), the same way a sanitizer does.
const LIT_MARK = (name: string) => `\u0000lit:${name}`;
const NONLIT_MARK = (name: string) => `\u0000nonlit:${name}`;

function markAssignedPy(env: Env, slot: string, literal: boolean): void {
  if (literal) { env.set(LIT_MARK(slot), 0); env.delete(NONLIT_MARK(slot)); }
  else { env.set(NONLIT_MARK(slot), 0); env.delete(LIT_MARK(slot)); }
}

function provenLiteralPy(n: SyntaxNode | null, env: Env, depth = 0): boolean {
  if (!n || depth > 6) return false;
  const slotProven = (slot: string) => env.has(LIT_MARK(slot)) && !env.has(NONLIT_MARK(slot));
  switch (n.type) {
    case "integer": case "float": case "true": case "false": case "none": return true;
    case "string":
      return n.namedChildren.every(c => c?.type !== "interpolation" || c.namedChildren.every(x => provenLiteralPy(x, env, depth + 1)));
    case "concatenated_string": case "parenthesized_expression":
      return n.namedChildren.every(c => provenLiteralPy(c, env, depth + 1));
    case "identifier": return slotProven(n.text);
    // `h.v` where `h = Holder("ls")` and Holder keeps its argument in `v` (see the assignment handling: the instance is marked)
    case "attribute": {
      const o = n.childForFieldName("object");
      return o?.type === "identifier" && slotProven(`inst:${o.text}`);
    }
    case "binary_operator":
      return provenLiteralPy(n.childForFieldName("left"), env, depth + 1) && provenLiteralPy(n.childForFieldName("right"), env, depth + 1);
    case "subscript": {
      const v = n.childForFieldName("value");
      const key = literalKeyPy(n);
      if (v?.type === "identifier" && key !== null && env.has(LIT_MARK(`${v.text}[${key}]`))) return slotProven(`${v.text}[${key}]`);
      const element = listElementAtPy(n);
      if (element !== undefined) return element === null || provenLiteralPy(element, env, depth + 1);
      return provenLiteralPy(v, env, depth + 1) && provenLiteralPy(n.childForFieldName("subscript"), env, depth + 1);
    }
    case "conditional_expression": {
      // `a if c else b`: the arm a constant condition picks, else both arms
      const [a, c, b] = n.namedChildren;
      const cv = makeConstEvalPy()(c ?? null);
      if (cv !== NOT_CONST) return provenLiteralPy(cv ? a ?? null : b ?? null, env, depth + 1);
      return provenLiteralPy(a ?? null, env, depth + 1) && provenLiteralPy(b ?? null, env, depth + 1);
    }
    case "call": {
      // a pure transform of constants: str(...), base64.b64decode(...), "x".encode(), ...
      const fn = n.childForFieldName("function");
      const text = fn ? calleeTextPy(fn) : null;
      const args = argListOf(n);
      if (text && PY_PASSTHROUGH.has(text)) return args.every(a => provenLiteralPy(a, env, depth + 1));
      if (fn?.type === "attribute") {
        const { object, attribute } = attributeParts(fn);
        return !!attribute && ["encode", "decode", "lower", "upper", "strip", "lstrip", "rstrip", "format", "replace"].includes(attribute) &&
          provenLiteralPy(object, env, depth + 1) && args.every(a => provenLiteralPy(a, env, depth + 1));
      }
      return false;
    }
    default:
      return false;
  }
}

/**
 * `lst[k]` (literal k) for a list built in straight-line code in the same block: `lst = [...]`, then only
 * `lst.append(x)` / `lst.insert(i, x)` / `lst.pop([i])` statements before the read. The element expression at k,
 * null when k is out of range (no value), undefined when the list's contents can't be followed this way.
 */
function listElementAtPy(sub: SyntaxNode): SyntaxNode | null | undefined {
  const value = sub.childForFieldName("value");
  const idx = sub.childForFieldName("subscript");
  if (value?.type !== "identifier" || idx?.type !== "integer" && !(idx?.type === "unary_operator" && idx.namedChildren[0]?.type === "integer")) return undefined;
  const k = Number(idx.text);
  if (!Number.isInteger(k)) return undefined;
  // the statement holding the read, and its block
  let stmt: SyntaxNode | null = sub;
  while (stmt && stmt.parent && stmt.parent.type !== "block" && stmt.parent.type !== "module") stmt = stmt.parent;
  const block = stmt?.parent;
  if (!stmt || !block) return undefined;
  const name = value.text;
  const mentions = new RegExp(`\\b${name}\\b`);
  let seq: SyntaxNode[] | null = null;
  for (const st of block.namedChildren) {
    // (tree-sitter hands out a fresh wrapper per access: compare ids, not objects)
    if (!st || st.id === stmt.id) break;
    if (!mentions.test(st.text)) continue;
    const e = st.type === "expression_statement" ? st.namedChildren[0] : null;
    if (e?.type === "assignment" && e.childForFieldName("left")?.text === name) {
      const r = e.childForFieldName("right");
      if (r?.type !== "list") return undefined;
      seq = r.namedChildren.filter((c): c is SyntaxNode => !!c);
      if (seq.some(c => c.type === "list_splat")) return undefined;
      continue;
    }
    if (!seq || e?.type !== "call") return undefined;
    const fn = e.childForFieldName("function");
    if (fn?.type !== "attribute" || attributeParts(fn).object?.text !== name) return undefined;
    const method = attributeParts(fn).attribute;
    const args = argListOf(e);
    const intArg = (n: SyntaxNode | undefined) => (n && /^-?\d+$/.test(n.text) ? Number(n.text) : null);
    if (method === "append" && args.length === 1) seq.push(args[0]);
    else if (method === "insert" && args.length === 2 && intArg(args[0]) !== null) seq.splice(intArg(args[0])!, 0, args[1]);
    else if (method === "pop" && args.length === 0) seq.pop();
    else if (method === "pop" && args.length === 1 && intArg(args[0]) !== null) {
      const i = intArg(args[0])!;
      seq.splice(i < 0 ? seq.length + i : i, 1);
    } else return undefined;
  }
  if (!seq) return undefined;
  const at = k < 0 ? seq.length + k : k;
  return at >= 0 && at < seq.length ? seq[at] : null;
}

/** `obj.set("section", "key", value)` (ConfigParser) with literal section and key: the slot it writes. */
function keyedSetCallPy(call: SyntaxNode): { slot: string; value: SyntaxNode | null } | null {
  const fn = call.childForFieldName("function");
  if (fn?.type !== "attribute") return null;
  const { object, attribute } = attributeParts(fn);
  if (attribute !== "set" || object?.type !== "identifier") return null;
  const args = argListOf(call).filter(a => a.type !== "keyword_argument");
  if (args.length !== 3 || !isLiteralPy(args[0]) || !isLiteralPy(args[1]) || args[0].type !== "string") return null;
  return { slot: `${object.text}[${args[0].text}|${args[1].text}]`, value: args[2] };
}

/**
 * The value read back from a keyed slot: ConfigParser `conf.get("section", "key")` after keyed sets, or a dict's
 * `d.get("k"[, default])` after literal-key writes -- what was stored there (plus the default, plus whatever the
 * object itself carries), not its other slots. Null when the object has no keyed slots (normal method rule).
 */
function keyedGetCallPy(call: SyntaxNode, env: Env, sticky?: Map<string, number>): { mask: number; fallback: SyntaxNode | null } | null {
  const fn = call.childForFieldName("function");
  if (fn?.type !== "attribute") return null;
  const { object, attribute } = attributeParts(fn);
  if (object?.type !== "identifier" || (attribute !== "get" && attribute !== "pop")) return null;
  const all = argListOf(call);
  const args = all.filter(a => a.type !== "keyword_argument");
  const prefix = `${object.text}[`;
  let hasKeyed = false;
  for (const k of env.keys()) if (k.startsWith(prefix)) { hasKeyed = true; break; }
  if (!hasKeyed) return null;
  let slot: string | null = null;
  let fallback: SyntaxNode | null = null;
  if (args.length >= 2 && args[0].type === "string" && isLiteralPy(args[0]) && isLiteralPy(args[1]) && env.has(`${prefix}${args[0].text}|${args[1].text}]`)) {
    slot = `${prefix}${args[0].text}|${args[1].text}]`;   // ConfigParser get(section, option[, fallback=])
    fallback = all.find(a => a.type === "keyword_argument" && a.childForFieldName("name")?.text === "fallback")?.childForFieldName("value") ?? null;
  } else if (args.length >= 1 && isLiteralPy(args[0]) && (args[0].type === "string" || args[0].type === "integer")) {
    slot = `${prefix}${args[0].text}]`;   // dict get(key[, default])
    fallback = args[1] ?? null;
  }
  if (slot === null) return null;
  const own = (env.get(object.text) ?? 0) | (sticky && !isLocalNamePy(object) ? (sticky.get(object.text) ?? 0) : 0);
  return { mask: (env.get(slot) ?? 0) | own, fallback };
}

function makeTaintMaskPy(
  localFns: Map<string, LocalFn>, propagating: PropagatingPy, inDjangoRequestFn: boolean,
  sticky?: Map<string, number>, crossFileShapes?: Map<string, ParamShape[]>, storedProvenance?: StoredProvenanceIO,
  sourceCall?: (call: SyntaxNode) => number,
  passMethods?: PassMethodsPy,
  importAliases?: Map<string, string>,
) {
  let fnValueDepth = 0;
  const constEval = makeConstEvalPy();
  const taintMask = (node: SyntaxNode, env: Env): number => {
    const orAll = (nodes: (SyntaxNode | null | undefined)[]) =>
      nodes.reduce((m: number, c) => (c ? m | taintMask(c, env) : m), 0);
    if (isStringRequestValuePy(node)) return stringRequestValueMaskPy(node);
    if (isTaintSourceExprPy(node, inDjangoRequestFn)) return ALL;
    if (node.type === "identifier") {
      let m = env.get(node.text) ?? 0;
      const st = sticky?.get(node.text);
      if (st && !isLocalNamePy(node)) m |= st;
      // a bare object also carries the fields written onto it (`u.host = h; u`) and the values stored under
      // literal keys (`d["k"] = v; d`)
      const prefix = node.text + ".";
      const keyPrefix = node.text + "[";
      for (const [k, v] of env) if (v && (k.startsWith(prefix) || k.startsWith(keyPrefix))) m |= v;
      return m;
    }
    if (node.type === "attribute") {
      // Field-sensitive read: OR the composite "root.field" key with the root-object mask; the ROOT
      // identifier contributes only its own mask (not its other fields), keeping field sensitivity.
      const path = calleeTextPy(node);
      const object = attributeParts(node).object;
      const objMask = object?.type === "identifier"
        ? (env.get(object.text) ?? 0) | (sticky && !isLocalNamePy(object) ? (sticky.get(object.text) ?? 0) : 0)
        : object ? taintMask(object, env) : 0;
      return (path ? (env.get(path) ?? 0) : 0) | objMask;
    }
    if (node.type === "subscript") {
      // obj["k"] / arr[i]: an element of a tainted container is tainted; a lookup in globals() with an
      // attacker-chosen key selects an attacker-chosen member.
      const value = node.childForFieldName("value");
      const index = node.childForFieldName("subscript");
      const keyed = keyedReadPy(node, env, sticky);
      if (keyed !== null) return keyed;
      // lst = []; lst.append(a); lst.append(b); lst.pop(0); lst[1] -- the element actually at that index
      const element = listElementAtPy(node);
      if (element !== undefined) return element ? taintMask(element, env) : 0;
      return (value ? taintMask(value, env) : 0) | (isGlobalsLookupPy(value) && index ? taintMask(index, env) : 0);
    }
    if (node.type === "await") return node.namedChildren[0] ? taintMask(node.namedChildren[0], env) : 0;
    if (node.type === "list_splat" || node.type === "dictionary_splat" || node.type === "named_expression" ||
        node.type === "keyword_argument" || node.type === "concatenated_string") {
      return node.type === "named_expression" ? orAll([node.childForFieldName("value")])
        : node.type === "keyword_argument" ? orAll([node.childForFieldName("value")])
        : orAll(node.namedChildren);
    }
    if (node.type === "pair") return orAll([node.childForFieldName("key"), node.childForFieldName("value")]);
    if (node.type === "binary_operator") {
      const op = node.childForFieldName("operator")?.text;
      const left = node.childForFieldName("left");
      const right = node.childForFieldName("right");
      // + / % build strings; `/` joins pathlib paths (`base / name`)
      if ((op === "+" || op === "%" || op === "/") && left && right) return taintMask(left, env) | taintMask(right, env);
      return 0;
    }
    if (node.type === "string") {
      // f-string interpolations -- direct analogue of Phase 1's template literal handling.
      return node.namedChildren.reduce((m: number, c) =>
        (c?.type === "interpolation" && c.childForFieldName("expression")
          ? m | taintMask(c.childForFieldName("expression")!, env) : m), 0);
    }
    // comprehensions / generator expressions: the element expression with each loop variable bound to its iterable
    if (node.type === "list_comprehension" || node.type === "set_comprehension" || node.type === "generator_expression" ||
        node.type === "dictionary_comprehension") {
      const cenv = cloneEnv(env);
      for (const c of node.namedChildren) {
        if (c?.type !== "for_in_clause") continue;
        const right = c.childForFieldName("right");
        const rm = right ? taintMask(right, cenv) : 0;
        for (const id of bindingIdentifiersPy(c.childForFieldName("left"))) cenv.set(id, rm);
      }
      const body = node.childForFieldName("body");
      return body ? taintMask(body, cenv) : 0;
    }
    // A function VALUE carries whatever it captured: `lambda: v` returns v when called, so
    // `delayed(x)()` and `make_renderer(v)()` resolve. Bounded so nested lambdas stay cheap.
    if (node.type === "lambda") {
      if (fnValueDepth >= 2) return 0;
      const body = node.childForFieldName("body");
      if (!body) return 0;
      const lenv = cloneEnv(env);
      for (const p of paramNamesOfLambda(node)) lenv.set(p, 0);
      fnValueDepth++;
      try { return taintMask(body, lenv); } finally { fnValueDepth--; }
    }
    if (node.type === "call") return callMask(node, env);
    // `expression_list` is an unparenthesised tuple: the right side of `a, b = x, y`
    if (node.type === "list" || node.type === "tuple" || node.type === "set" || node.type === "expression_list") {
      return orAll(node.namedChildren);
    }
    if (node.type === "dictionary") {
      return node.namedChildren.reduce((m: number, c) =>
        (c?.type === "pair" ? m | taintMask(c.childForFieldName("key")!, env) | taintMask(c.childForFieldName("value")!, env)
          : c?.type === "dictionary_splat" ? m | taintMask(c, env) : m), 0);
    }
    if (node.type === "parenthesized_expression") {
      const inner = node.namedChildren[0];
      return inner ? taintMask(inner, env) : 0;
    }
    // `a if c else b` -- children are positional [a, c, b]; the value is one
    // of the two arms, the CONDITION is deliberately excluded.
    if (node.type === "conditional_expression") {
      const parts = node.namedChildren;
      // a constant condition picks one arm
      const c = constEval(parts[1] ?? null);
      if (c !== NOT_CONST) return c ? (parts[0] ? taintMask(parts[0], env) : 0) : (parts[2] ? taintMask(parts[2], env) : 0);
      // an arm that is a variable the condition validates (a same-site path check) loses the classes the check clears
      const gs = parts[1] ? guardsOfConditionPy(parts[1], rootOfPy(node)) : [];
      const arm = (a: SyntaxNode | null | undefined, side: "true" | "false"): number => {
        if (!a) return 0;
        let m = taintMask(a, env);
        if (m && a.type === "identifier") for (const g of gs) if (g.name === a.text && g.holds === side && g.clears && !g.facet) m = (m & ~g.clears) | ((m & g.clears & ALL) << SHADOW);
        return m;
      };
      return arm(parts[0], "true") | arm(parts[2], "false");
    }
    // `a or b` / `a and b` evaluate to one of their operands.
    if (node.type === "boolean_operator") {
      return orAll([node.childForFieldName("left"), node.childForFieldName("right")]);
    }
    return 0;
  };

  const argsMask = (args: SyntaxNode[], env: Env): number =>
    args.reduce((m, a) => (a.type === "lambda" ? m : m | taintMask(a, env)), 0);

  const callMask = (node: SyntaxNode, env: Env): number => {
    // a helper in another file that returns request data (computeSourceFunctionsPy)
    const helperMask = sourceCall?.(node) ?? 0;
    if (helperMask) return helperMask;
    const fn = node.childForFieldName("function");
    const args = argListOf(node);
    // Stored provenance read: `UserModel.objects.filter(...)` etc -- the result is as tainted as anything
    // this batch ever wrote to that model (see taintCore.ts's StoredProvenanceIO docblock).
    if (storedProvenance && fn?.type === "attribute") {
      const { object: managerExpr, attribute: method } = attributeParts(fn);
      if (method && MODEL_READ_METHODS_PY.has(method) && managerExpr?.type === "attribute") {
        const { object: recv, attribute: manager } = attributeParts(managerExpr);
        if (manager === "objects" && recv?.type === "identifier") {
          const modelKey = storedProvenance.modelReceivers.get(recv.text);
          if (modelKey !== undefined) return storedProvenance.incoming.get(modelKey) ?? 0;
        }
      }
    }
    // `ModelName(field=value, ...)`: Django constructs an unsaved instance directly by calling the model --
    // as tainted as its own keyword arguments, both so a later `.save()` picks it up via the ordinary env
    // lookup below, and so using the instance before saving it is not silently untainted either.
    if (storedProvenance && fn?.type === "identifier" && storedProvenance.modelReceivers.has(fn.text)) {
      return args.reduce((m, a) => m | taintMask(a, env), 0);
    }
    const calleeName = fn ? calleeTextPy(fn) : null;
    if (calleeName) {
      // `import urllib.parse as urlparse` -> `urlparse.urlparse(x)` is `urllib.parse.urlparse`: the models are keyed by the full name
      const dot = calleeName.indexOf(".");
      const aliased = dot > 0 ? importAliases?.get(calleeName.slice(0, dot)) : undefined;
      if (aliased && PY_PASSTHROUGH.has(`${aliased}${calleeName.slice(dot)}`)) return argsMask(args, env);
      // Known sanitizer: the argument's taint passes THROUGH minus only
      // the classes it actually neutralizes; opaque calls stay untainted.
      const clears = sanitizerClears("py", calleeName);
      if (clears !== null) return args[0] ? applySanitizer(taintMask(args[0], env), clears) : 0;
      // Curated passthrough builtins; a decoder re-taints what an earlier encoder cleared.
      if (PY_PASSTHROUGH.has(calleeName)) {
        const m = argsMask(args, env);
        return PY_DECODERS.has(calleeName) ? (m & ALL) | ((m >>> SHADOW) & ALL) : m;
      }
    }
    // globals().get(key) / globals()[key]: an attacker-chosen member is selected
    if (fn?.type === "attribute" && isGlobalsLookupPy(attributeParts(fn).object) && attributeParts(fn).attribute === "get" && args[0]) {
      return taintMask(args[0], env);
    }
    const attr = fn?.type === "attribute" ? attributeParts(fn) : null;
    // A call to a local function known to propagate taint from SPECIFIC
    // params to return value (see computeReturnTaintPropagatingPy below).
    // Only the arguments at the propagating indices are checked, and only
    // the classes that survive the callee's own body count. Also resolves
    // `obj.method(x)` / `self.method(x)` to a local class method by name.
    // The callee is a SYMBOL, not a name: a module function, a method of a particular class, or an imported name.
    const localKey = resolveLocalCalleePy(fn, localFns);
    const callee = localKey ? localFns.get(localKey) : undefined;
    if (localKey && callee) {
      const propIdx = propagating.get(localKey);
      if (propIdx) {
        const shapes = callee.paramShapes;
        const shift = selfShift(callee, fn?.type === "attribute", attr?.object);
        let m = 0;
        for (const [i, surviving] of propIdx) {
          // index -1: what the helper returns whatever it is passed (it reads the request itself)
          if (i === -1) { m |= surviving; continue; }
          // the request passed whole to the parameter at (-i - 2): only a bare request-named argument counts
          if (i <= -2) {
            const rs = shapes[-i - 2];
            if (rs && rs.index >= shift) for (const a of argsForShape(args, rs, shift)) if (a.type === "identifier" && isRequestName(a.text)) m |= surviving;
            continue;
          }
          const shape = shapes[i];
          if (!shape || shape.index < shift) continue;
          for (const a of argsForShape(args, shape, shift)) m |= taintMask(a, env) & surviving;
        }
        if (m) return m;
      }
    } else {
      // A cross-file import has no LocalFn entry (there is no same-file body `localFns` could have
      // indexed), so its shapes -- each already carrying its own surviving mask -- live in
      // crossFileShapes instead of propagating/localFns. Only a bare imported name, or a member of an
      // imported module, can be one: `obj.run(x)` on some other object is not the import's `run`.
      const importedName = fn?.type === "identifier" ? fn.text
        : attr?.object?.type === "identifier" && attr.attribute && namespaceLocalsOfPy(pyRootOf(fn!)).has(attr.object.text) ? attr.attribute : null;
      const cfShapes = importedName && !localFns.has(importedName) ? crossFileShapes?.get(importedName) : undefined;
      // `R().read(x)` / `r = R(); r.read(x)` where R is a class imported from another file: that class's method shapes
      if (fn?.type === "attribute" && attr?.attribute) {
        let m = 0;
        for (const key of qualifiedCallKeysPy(fn)) {
          const cls = key.slice(0, key.lastIndexOf("."));
          const clsShapes = cls && !localFns.has(cls) ? crossFileShapes?.get(cls) : undefined;
          if (!clsShapes) continue;
          for (const shape of clsShapes) {
            if (shape.method !== attr.attribute || shape.index < 1) continue;
            for (const a of argsForShape(args, shape, 1)) m |= taintMask(a, env) & (shape.mask ?? ALL);
          }
        }
        if (m) return m;
      }
      if (cfShapes) {
        let m = 0;
        for (const shape of cfShapes) if (!shape.method) for (const a of argsForShape(args, shape)) {
          m |= taintMask(a, env) & (shape.mask ?? ALL);
          if (shape.requestMask && a.type === "identifier" && isRequestName(a.text)) m |= shape.requestMask;
        }
        if (m) return m;
      }
    }
    // Calling a value: an IIFE / `f()()` / a closure held in a variable returns what it captured;
    // calling a callback PARAMETER is (recall-biased) as tainted as what it is called with.
    if (fn && (fn.type === "call" || fn.type === "lambda" || fn.type === "parenthesized_expression")) {
      const inner = fn.type === "parenthesized_expression" ? fn.namedChildren[0] : fn;
      if (inner) return taintMask(inner, env);
    }
    // `RequestModel(request.args.get("path"))`: an instance of a class of this file holds what its __init__ keeps
    const ctor = fn?.type === "identifier" ? localFns.get(`${fn.text}.__init__`) : undefined;
    if (ctor) {
      const kept = constructorKeptArgsPy(ctor);
      if (kept.length) return kept.reduce((m, i) => m | (args[i] && args[i].type !== "keyword_argument" ? taintMask(args[i], env) : 0), 0);
    }
    if (fn?.type === "identifier" && !propagating.has(fn.text)) {
      if (isParamOfEnclosingFnPy(fn)) return argsMask(args, env);
      const held = env.get(fn.text) ?? 0;
      if (held) return held;
    }
    if (attr) {
      const keyed = keyedGetCallPy(node, env, sticky);
      if (keyed !== null) return keyed.mask | (keyed.fallback ? taintMask(keyed.fallback, env) : 0);
      const recv = attr.object ? taintMask(attr.object, env) : 0;
      // x.replace("'", "&apos;") / x.replace("'", "''"): the quote can no longer close a quoted SQL/XPath literal
      if (attr.attribute === "replace" && args.length >= 2 && args[0].type === "string" && args[1].type === "string" &&
          isLiteralPy(args[0]) && isLiteralPy(args[1])) {
        const from = stringLiteralContentPy(args[0]), to = stringLiteralContentPy(args[1]);
        if ((from === "'" || from === '"') && (!to.includes(from) || to === from + from)) {
          return applySanitizer(recv, classOf("sql-injection") | classOf("xpath-injection"));
        }
      }
      // "...{}...".format(x) / sep.join(items) / d.get(k, default): the result also includes the arguments
      const withArgs = attr.attribute && PY_ARG_CARRYING_METHODS.has(attr.attribute) ? argsMask(args, env)
        : attr.attribute && PY_DEFAULT_CARRYING_METHODS.has(attr.attribute) && args[1] ? taintMask(args[1], env) : 0;
      // `thing.doSomething(x)` on an object of some batch class: every batch method of that name returns argument i
      // (builtin method names never get here: computePassMethodsPy leaves them out)
      const pass = attr.attribute ? passMethods?.get(attr.attribute) : undefined;
      let passed = 0;
      if (pass) for (const [i, surviving] of pass) if (args[i]) passed |= taintMask(args[i], env) & surviving;
      // Passthrough method call on an already-tainted receiver (.strip()/.lower()/etc).
      return recv | withArgs | passed;
    }
    return 0;
  };
  return taintMask;
}

type TaintMaskFnPy = ReturnType<typeof makeTaintMaskPy>;

// ── Validation guards (narrow, unambiguous only) ────────────────────────────

function isLiteralPy(n: SyntaxNode): boolean {
  if (n.type === "string") return !n.namedChildren.some(c => c?.type === "interpolation");
  return n.type === "integer" || n.type === "float" || n.type === "true" || n.type === "false" || n.type === "none";
}

/** A tuple/list/set made ONLY of literals, or a module-level name bound to one. */
function isLiteralCollectionPy(n: SyntaxNode, root: SyntaxNode, depth = 0): boolean {
  if (depth > 3) return false;
  if (n.type === "tuple" || n.type === "list" || n.type === "set") {
    return n.namedChildren.length > 0 && n.namedChildren.every(c => !!c && isLiteralPy(c));
  }
  if (n.type === "identifier") {
    for (const st of root.namedChildren) {
      const asg = st?.type === "expression_statement" ? st.namedChildren[0] : null;
      if (asg?.type !== "assignment") continue;
      const l = asg.childForFieldName("left");
      const r = asg.childForFieldName("right");
      if (l?.type === "identifier" && l.text === n.text && r) return isLiteralCollectionPy(r, root, depth + 1);
    }
  }
  return false;
}

const rootOfPy = (n: SyntaxNode): SyntaxNode => { let r = n; while (r.parent) r = r.parent; return r; };
const invertPy = (g: Guard): Guard => ({ ...g, holds: g.holds === "true" ? "false" : "true" });

/** `x` when `name = urlparse(x)` / `urlsplit(x)` (any module prefix) is assigned in the function enclosing `from`. */
function urlParsedFromPy(from: SyntaxNode, name: string): string | null {
  let scope: SyntaxNode | null = from.parent;
  while (scope && scope.type !== "function_definition" && scope.type !== "module") scope = scope.parent;
  let found: string | null = null;
  const visit = (n: SyntaxNode) => {
    if (found || (n !== scope && n.type === "function_definition")) return;
    if (n.type === "assignment" && n.childForFieldName("left")?.text === name) {
      const r = n.childForFieldName("right");
      const fnText = r?.type === "call" ? calleeTextPy(r.childForFieldName("function")!) : null;
      const arg = r?.type === "call" ? argListOf(r)[0] : null;
      if (fnText && /(?:^|\.)url(?:parse|split)$/.test(fnText) && arg?.type === "identifier") found = arg.text;
    }
    for (const c of n.namedChildren) if (c) visit(c);
  };
  if (scope) visit(scope);
  return found;
}

/** The text of a plain string literal (prefix, quotes and backslash escapes removed). */
function stringLiteralContentPy(s: SyntaxNode): string {
  return s.text.replace(/^[a-zA-Z]*/, "").replace(/^('''|"""|'|")([\s\S]*)\1$/, "$2").replace(/\\(.)/g, "$1");
}

/**
 * What a "this sequence is not in the value" check proves. Nothing, on its own: the absence of `..` leaves absolute
 * paths (`/etc/passwd`, `C:\x`) open; the absence of a quote leaves numeric and identifier positions in SQL/XPath
 * open; the absence of `<` leaves attribute, script, style and URL contexts open. Each of those proofs holds in ONE
 * context, and a guard does not know which context the value will land in, so the taint is kept and the sink decides.
 */
function substringGuardClearsPy(_sub: string): number | null {
  return null;
}

/**
 * `not x.startswith(q) or not x.endswith(q) or q in x[1:-1]` (q a quote): when that is false, x is one plain quoted
 * string literal -- eval()/exec() of it yields a string, never code.
 */
function quotedLiteralGuardPy(cond: SyntaxNode): Guard | null {
  const parts: SyntaxNode[] = [];
  const flatten = (n: SyntaxNode) => {
    if (n.type === "boolean_operator" && n.childForFieldName("operator")?.text === "or") {
      for (const side of [n.childForFieldName("left"), n.childForFieldName("right")]) if (side) flatten(side);
    } else parts.push(n.type === "parenthesized_expression" && n.namedChildren[0] ? n.namedChildren[0] : n);
  };
  flatten(cond);
  const seen = new Map<string, Set<string>>();   // variable -> which of the three checks it has
  for (const p of parts) {
    if (p.type === "not_operator") {
      const call = p.childForFieldName("argument");
      const fn = call?.type === "call" ? call.childForFieldName("function") : null;
      const arg = call?.type === "call" ? argListOf(call)[0] : null;
      if (fn?.type !== "attribute" || !arg || arg.type !== "string" || !/^['"]$/.test(stringLiteralContentPy(arg))) continue;
      const { object, attribute } = attributeParts(fn);
      if (object?.type !== "identifier" || (attribute !== "startswith" && attribute !== "endswith")) continue;
      (seen.get(object.text) ?? seen.set(object.text, new Set()).get(object.text)!).add(attribute);
    } else if (p.type === "comparison_operator" && p.namedChildren.length === 2) {
      const [l, r] = p.namedChildren;
      const op = l && r ? p.text.slice(l.endIndex - p.startIndex, r.startIndex - p.startIndex).trim() : "";
      if (op !== "in" || l?.type !== "string" || !/^['"]$/.test(stringLiteralContentPy(l)) || r?.type !== "subscript") continue;
      const v = r.childForFieldName("value");
      if (v?.type === "identifier" && /^\[\s*1\s*:\s*-\s*1\s*\]$/.test(r.text.slice(v.endIndex - r.startIndex))) {
        (seen.get(v.text) ?? seen.set(v.text, new Set()).get(v.text)!).add("inner");
      }
    }
  }
  for (const [name, checks] of seen) {
    if (checks.has("startswith") && checks.has("endswith") && checks.has("inner")) return { name, holds: "false", clears: classOf("eval-exec") };
  }
  return null;
}

/**
 * The variables a condition PROVES safe, and on which side -- a closed set:
 * literal-collection membership, equality with a literal, isinstance(x, int/
 * float/bool), and x.isdigit()/isnumeric()/isdecimal(). Regex matches,
 * startswith and custom validator calls are deliberately NOT recognized.
 */
const CANONICAL_PATH_CALLS_PY = /^(?:(?:os\.)?path\.(?:realpath|abspath|normpath)|realpath|abspath|normpath)$/;

/** Is `id` a local assigned (before `at`) from a canonicalising call -- `os.path.realpath(...)`, `abspath`, `normpath`, `Path(...).resolve()`? */
function isCanonicalPathVarPy(id: SyntaxNode | null, at: SyntaxNode): boolean {
  if (!id || id.type !== "identifier") return false;
  let scope: SyntaxNode | null = at.parent;
  while (scope && scope.type !== "function_definition" && scope.type !== "module") scope = scope.parent;
  const rhs = scope ? resolveRecentAssignmentPy(scope, id.text, at) : null;
  if (!rhs) return false;
  const call = rhs.type === "await" ? rhs.namedChildren[0] : rhs;
  if (call?.type !== "call") return false;
  const fn = call.childForFieldName("function");
  const text = fn ? calleeTextPy(fn) : null;
  if (text && CANONICAL_PATH_CALLS_PY.test(text)) return true;
  return fn?.type === "attribute" && attributeParts(fn).attribute === "resolve";
}

/** Containment of a CANONICAL path under a base: `full.startswith(base)`, `full.is_relative_to(base)`, `os.path.commonpath([base, full]) == base`. */
function pathContainmentGuardPy(cond: SyntaxNode, root: SyntaxNode): Guard[] {
  const clears = classOf("path-traversal");
  const mentionsRequest = (n: SyntaxNode): boolean => isTaintSourceExprPy(n, true) || n.namedChildren.some(c => !!c && mentionsRequest(c));
  if (cond.type === "call") {
    const fn = cond.childForFieldName("function");
    const arg = argListOf(cond)[0];
    if (fn?.type === "attribute" && arg && !mentionsRequest(arg)) {
      const { object, attribute } = attributeParts(fn);
      if ((attribute === "startswith" || attribute === "is_relative_to") && isCanonicalPathVarPy(object, cond)) {
        return [{ name: object!.text, holds: "true", clears }];
      }
    }
  }
  if (cond.type === "comparison_operator" && cond.namedChildren.length === 2) {
    const [l, r] = cond.namedChildren;
    const op = l && r ? cond.text.slice(l.endIndex - cond.startIndex, r.startIndex - cond.startIndex).trim() : "";
    if (l?.type === "call" && r && (op === "==" || op === "!=")) {
      const fn = l.childForFieldName("function");
      const list = argListOf(l)[0];
      if (fn && /(?:^|\.)commonpath$/.test(calleeTextPy(fn) ?? "") && list && (list.type === "list" || list.type === "tuple")) {
        const items = list.namedChildren.filter((c): c is SyntaxNode => !!c);
        const base = items.find(i => i.text === r.text);
        const subject = items.find(i => i !== base);
        if (base && subject && items.length === 2 && !mentionsRequest(base) && isCanonicalPathVarPy(subject, cond)) {
          return [{ name: subject.text, holds: op === "==" ? "true" : "false", clears }];
        }
      }
    }
  }
  void root;
  return [];
}

function guardsOfConditionPy(cond: SyntaxNode, root: SyntaxNode): Guard[] {
  const containment = pathContainmentGuardPy(cond, root);
  if (containment.length) return containment;
  switch (cond.type) {
    case "parenthesized_expression": {
      const inner = cond.namedChildren[0];
      return inner ? guardsOfConditionPy(inner, root) : [];
    }
    case "not_operator": {
      const inner = cond.childForFieldName("argument");
      return inner ? guardsOfConditionPy(inner, root).map(invertPy) : [];
    }
    case "boolean_operator": {
      const op = cond.childForFieldName("operator")?.text;
      const l = cond.childForFieldName("left");
      const r = cond.childForFieldName("right");
      if (!l || !r) return [];
      const all = [...guardsOfConditionPy(l, root), ...guardsOfConditionPy(r, root)];
      const quoted = op === "or" ? quotedLiteralGuardPy(cond) : null;
      if (quoted) all.push(quoted);
      // `next.startswith("/") and not next.startswith("//")`: the prefix facets combine into "a path on this site"
      if (op === "and") return [...all.filter(g => g.holds === "true" && !g.facet), ...combineUrlFacets(all, "true")];
      if (op === "or") return [...all.filter(g => g.holds === "false" && !g.facet), ...combineUrlFacets(all, "false")];
      return [];
    }
    case "comparison_operator": {
      const [l, r] = cond.namedChildren;
      if (cond.namedChildren.length !== 2 || !l || !r) return [];
      const op = cond.text.slice(l.endIndex - cond.startIndex, r.startIndex - cond.startIndex).trim();
      // `u = urlparse(x); if u.netloc not in ["a.com"]: ...` -- a host allowlist on the parsed URL: x (and u) can only
      // send the user / the request to an allowed host
      if (l.type === "attribute") {
        const { object, attribute } = attributeParts(l);
        const hostCheck = (op === "in" || op === "not in") && isLiteralCollectionPy(r, root) ? (op === "in" ? "true" : "false")
          : (op === "==" || op === "!=") && isLiteralPy(r) ? (op === "==" ? "true" : "false") : null;
        if (object?.type === "identifier" && (attribute === "netloc" || attribute === "hostname") && hostCheck) {
          const parsed = urlParsedFromPy(cond, object.text);
          const clears = classOf("open-redirect") | classOf("ssrf");
          return [object.text, ...(parsed ? [parsed] : [])].map(name => ({ name, holds: hostCheck, clears }));
        }
      }
      // `'../' in x` / `"'" not in x`: the dangerous sequence is absent -- safe for the injection that needs it only
      if (l.type === "string" && isLiteralPy(l) && r.type === "identifier" && (op === "in" || op === "not in")) {
        const clears = substringGuardClearsPy(stringLiteralContentPy(l));
        if (clears) return [{ name: r.text, holds: op === "in" ? "false" : "true", clears }];
      }
      if (l.type === "identifier") {
        if (op === "in" && isLiteralCollectionPy(r, root)) return [{ name: l.text, holds: "true" }];
        if (op === "not in" && isLiteralCollectionPy(r, root)) return [{ name: l.text, holds: "false" }];
        if (op === "==" && isLiteralPy(r)) return [{ name: l.text, holds: "true" }];
        if (op === "!=" && isLiteralPy(r)) return [{ name: l.text, holds: "false" }];
      }
      if (r.type === "identifier" && isLiteralPy(l)) {
        if (op === "==") return [{ name: r.text, holds: "true" }];
        if (op === "!=") return [{ name: r.text, holds: "false" }];
      }
      return [];
    }
    case "call": {
      const fn = cond.childForFieldName("function");
      const args = argListOf(cond);
      if (fn?.type === "identifier" && fn.text === "isinstance" && args.length === 2 && args[0].type === "identifier") {
        const t = args[1];
        const okType = (n: SyntaxNode) => n.type === "identifier" && ["int", "float", "bool"].includes(n.text);
        if (okType(t) || (t.type === "tuple" && t.namedChildren.length > 0 && t.namedChildren.every(c => !!c && okType(c)))) {
          return [{ name: args[0].text, holds: "true" }];
        }
      }
      // next.startswith("/") / ("//"): URL facets (see combineUrlFacets): together they prove a same-site path
      if (fn?.type === "attribute" && args.length === 1 && args[0].type === "string" && isLiteralPy(args[0])) {
        const { object, attribute } = attributeParts(fn);
        if (object?.type === "identifier" && attribute === "startswith") return urlPrefixFacets(object.text, stringLiteralContentPy(args[0]), "starts");
      }
      if (fn?.type === "attribute" && args.length === 0) {
        const { object, attribute } = attributeParts(fn);
        if (object?.type === "identifier" && ["isdigit", "isnumeric", "isdecimal"].includes(attribute ?? "")) {
          return [{ name: object.text, holds: "true" }];
        }
      }
      return [];
    }
    default:
      return [];
  }
}

// ── Path-sensitive statement walk ───────────────────────────────────────────
// One walker serves the interprocedural summary builder (no sink checks, no
// nested functions, collects return masks) and the main scan (sink checks,
// nested functions walked on a cloned env). Branches walk each arm on a CLONE
// of the env and join with may-taint OR (shared combinators in
// taint/taintCore.ts); an arm ending in return/raise is dropped from the
// join, and code after a terminating statement is dead and not walked.

interface WalkHooksPy {
  localFns: Map<string, LocalFn>;
  propagating: PropagatingPy;
  root: SyntaxNode;
  /** Sink checks / call-site seeding for one `call` node, with the env at that point. */
  onCall?: (node: SyntaxNode, env: Env, taintMask: TaintMaskFnPy) => void;
  /** Called for each `return expr`, with the env on that path. */
  onReturn?: (expr: SyntaxNode, env: Env, taintMask: TaintMaskFnPy) => void;
  /** Walk nested function bodies (main scan) or ignore them (summaries). */
  descendFunctions: boolean;
  /** Module-scope container memory shared across functions (main scan only). */
  sticky?: Map<string, number>;
  /** Called for every visited node with the env at that point (assignment / comparison / mutation checks). */
  onNode?: (node: SyntaxNode, env: Env, taintMask: TaintMaskFnPy) => void;
  // Cross-file taint analysis (Pass 2): for each of THIS file's own imported names that resolve to
  // an exported function elsewhere in the batch with known-propagating params, its shapes -- each
  // one already carries its own surviving mask directly (unlike a same-file LocalFn, which is looked
  // up by name in \`localFns\` separately from \`propagating\`'s index->mask map; a cross-file name has
  // no LocalFn entry at all, so it needs the self-contained shape instead). See
  // computeExportTaintSummaryPy's docblock for how scanner.ts builds this.
  crossFileShapes?: Map<string, ParamShape[]>;
  /** Stored/second-order provenance (Django ORM), main scan only -- see taintCore.ts's own docblock. */
  storedProvenance?: StoredProvenanceIO;
  /** Cross-file request-source helpers (main scan only; see makeSourceCallResolverPy). */
  sourceCall?: (call: SyntaxNode) => number;
  /** Batch methods that return what they are given, by name (main scan only; see computePassMethodsPy). */
  passMethods?: PassMethodsPy;
}

function createWalkerPy(h: WalkHooksPy) {
  const constEval = makeConstEvalPy();
  const masks = new Map<boolean, TaintMaskFnPy>();
  const importAliases = () => importMapOfRootPy(h.root);
  const maskFor = (django: boolean): TaintMaskFnPy => {
    let m = masks.get(django);
    if (!m) { m = makeTaintMaskPy(h.localFns, h.propagating, django, h.sticky, h.crossFileShapes, h.storedProvenance, h.sourceCall, h.passMethods, importAliases()); masks.set(django, m); }
    return m;
  };

  const identifiersIn = (n: SyntaxNode | null): string[] => {
    if (!n) return [];
    if (n.type === "identifier") return [n.text];
    return n.namedChildren.flatMap(c => (c ? identifiersIn(c) : []));
  };

  const walkStmts = (nodes: readonly (SyntaxNode | null)[], env: Env, django: boolean): boolean => {
    for (const c of nodes) if (c && walk(c, env, django)) return true; // dead code after a terminator is not walked
    return false;
  };

  // Per-scope alias tracking for dict/object aliases: `b = a` → aliases maps "b" → "a"
  const OBJECT_ALIASES_PY = new WeakMap<Env, Map<string, string>>();

  const walkFunction = (fn: SyntaxNode, env: Env) => {
    const body = fn.childForFieldName("body");
    if (!body) return;
    // A nested function sees captured outer variables (cloned env); its own
    // parameters shadow same-named outer ones and start untainted -- except a
    // FastAPI route handler, whose parameters ARE the request input.
    const django = hasRequestParam(fn);
    const fenv = cloneEnv(env);
    if (h.descendFunctions) OBJECT_ALIASES_PY.set(fenv, new Map());
    const seeded = isFastApiHandler(fn);
    const webargs = new Set(webargsParams(fn));
    const fastapi = seeded ? fastApiTaintedParams(fn) : null;
    const celery = celeryTaskParams(fn);
    const routeParams = routePathParams(fn);
    for (const prm of paramNamesOf(fn)) fenv.set(prm, (fastapi ? fastapi.has(prm) : false) || webargs.has(prm) || celery.has(prm) || routeParams.has(prm) ? ALL : 0);
    for (const [field, mask] of decoratorSelfFields(fn, maskFor(django))) fenv.set(`self.${field}`, mask);
    walk(body, fenv, django);
  };
  // `@capture` on a method, where capture's wrapper does `self.expression = request.args.get(...)` before calling it:
  // inside the method, self.expression is that request input
  const decoratorSelfFields = (fn: SyntaxNode, tm: TaintMaskFnPy): Array<[string, number]> => {
    if (fn.parent?.type !== "decorated_definition") return [];
    const out: Array<[string, number]> = [];
    for (const d of fn.parent.namedChildren) {
      if (d?.type !== "decorator") continue;
      const name = /^@\s*([A-Za-z_]\w*)/.exec(d.text)?.[1];
      const deco = name ? h.root.namedChildren.find(s => s?.type === "function_definition" && s.childForFieldName("name")?.text === name) : undefined;
      const visit = (n: SyntaxNode, inWrapper: string | null) => {
        if (n.type === "function_definition" && n !== deco) inWrapper = paramNamesOf(n)[0] ?? null;
        if (inWrapper && n.type === "assignment") {
          const left = n.childForFieldName("left"), right = n.childForFieldName("right");
          if (left?.type === "attribute" && left.childForFieldName("object")?.text === inWrapper && right) {
            const m = tm(right, new Map()) & ALL;
            const field = left.childForFieldName("attribute")?.text;
            if (m && field) out.push([field, m]);
          }
        }
        for (const c of n.namedChildren) if (c) visit(c, inWrapper);
      };
      if (deco) visit(deco, null);
    }
    return out;
  };

  const walk = (node: SyntaxNode, env: Env, django: boolean): boolean => {
    const taintMask = maskFor(django);
    switch (node.type) {
      case "function_definition":
        if (h.descendFunctions) walkFunction(node, env);
        return false;

      case "lambda": {
        // a lambda sees captured variables; its own parameters shadow outer ones and start untainted
        if (h.descendFunctions) {
          const body = node.childForFieldName("body");
          if (body) {
            const lenv = cloneEnv(env);
            for (const p of paramNamesOfLambda(node)) lenv.set(p, 0);
            walk(body, lenv, django);
          }
        }
        return false;
      }

      case "block":
      case "module":
        return walkStmts(node.namedChildren, env, django);

      case "if_statement": {
        const branches: Branch[] = [];
        // A constant condition: false drops its arm; true makes it the arm every remaining path takes.
        let decided = false;
        const addCond = (condNode: SyntaxNode | null, bodyNode: SyntaxNode | null) => {
          if (decided) return;
          const c = constEval(condNode);
          if (c !== NOT_CONST && !c) return;
          if (c !== NOT_CONST) {
            decided = true;
            branches.push({ body: (e) => (bodyNode ? walk(bodyNode, e, django) : false) });
            return;
          }
          branches.push({
            visitCond: (e) => { if (condNode) walk(condNode, e, django); },
            guards: () => (condNode ? guardsOfConditionPy(condNode, h.root) : []),
            body: (e) => (bodyNode ? walk(bodyNode, e, django) : false),
          });
        };
        addCond(node.childForFieldName("condition"), node.childForFieldName("consequence"));
        for (const alt of node.childrenForFieldName("alternative")) {
          if (!alt || decided) continue;
          if (alt.type === "elif_clause") {
            addCond(alt.childForFieldName("condition"), alt.childForFieldName("consequence"));
          } else if (alt.type === "else_clause") {
            const body = alt.childForFieldName("body");
            branches.push({ body: (e) => (body ? walk(body, e, django) : false) });
          }
        }
        // every arm was constant-false and there is no else: nothing runs
        if (branches.length === 0) return false;
        // only one arm can run: it is plain straight-line code
        if (branches.length === 1 && !branches[0].visitCond) return branches[0].body(env);
        return walkIfChain(env, branches);
      }

      case "for_statement": {
        const right = node.childForFieldName("right");
        if (right) walk(right, env, django);
        const rmask = right ? taintMask(right, env) : 0;
        for (const name of identifiersIn(node.childForFieldName("left"))) { markAssignedPy(env, name, false); env.set(name, rmask); }
        const body = node.childForFieldName("body");
        return walkLoop(env, (e) => (body ? walk(body, e, django) : false));
      }

      case "while_statement": {
        const cond = node.childForFieldName("condition");
        if (cond) walk(cond, env, django);
        const body = node.childForFieldName("body");
        return walkLoop(env, (e) => (body ? walk(body, e, django) : false));
      }

      case "try_statement": {
        const body = node.childForFieldName("body");
        const elseB = node.namedChildren.find(c => c?.type === "else_clause");
        const finallyC = node.namedChildren.find(c => c?.type === "finally_clause");
        const lastBlock = (c: SyntaxNode) => [...c.namedChildren].reverse().find(x => x?.type === "block") ?? null;
        const catches = node.namedChildren
          .filter(c => c?.type === "except_clause" || c?.type === "except_group_clause")
          .map(c => ({
            // `except E as e:` -- the handler binds `e`, shadowing any outer `e`
            bind: [c!.text.match(/^\s*except\*?[^:\n]*?\bas\s+(\w+)/)?.[1]].filter((n): n is string => !!n),
            body: (e: Env) => { const b = lastBlock(c!); return b ? walk(b, e, django) : false; },
          }));
        return walkTry(
          env,
          (e) => {
            let t = body ? walk(body, e, django) : false;
            if (!t && elseB) { const eb = elseB.childForFieldName("body") ?? lastBlock(elseB); if (eb) t = walk(eb, e, django); }
            return t;
          },
          catches,
          finallyC ? (e) => { const fb = lastBlock(finallyC); return fb ? walk(fb, e, django) : false; } : undefined,
        );
      }

      case "match_statement": {
        const subject = node.childForFieldName("subject");
        if (subject) walk(subject, env, django);
        const subjectName = subject?.type === "identifier" ? subject.text : null;
        const cases = (node.childForFieldName("body")?.namedChildren ?? []).filter(c => c?.type === "case_clause");
        // `guess = "ABC"[1]; match guess:` -- a constant subject runs the first case that matches it, alone
        const sv = constEval(subject ?? null);
        if (sv !== NOT_CONST) {
          let chosen: SyntaxNode | null | undefined;
          let decidable = true;
          for (const cl of cases) {
            const pattern = cl!.namedChildren.find(x => x?.type === "case_pattern");
            const hasGuard = cl!.namedChildren.some(x => x?.type === "if_clause");
            const m = hasGuard ? null : casePatternMatchesPy(pattern?.text.trim() ?? "", sv);
            if (m === null) { decidable = false; break; }
            if (m) { chosen = cl; break; }
          }
          if (decidable) {
            const body = chosen?.childForFieldName("consequence");
            return body ? walk(body, env, django) : false;
          }
        }
        return walkSwitch(env, cases.map(cl => {
          const pattern = cl!.namedChildren.find(x => x?.type === "case_pattern");
          const patText = pattern?.text.trim() ?? "";
          const body = cl!.childForFieldName("consequence");
          return {
            isDefault: patText === "_",
            // inside `case "a":` / `case 5:` the subject IS that literal
            pre: (e: Env) => { if (subjectName && /^(?:["'0-9-]|True$|False$|None$)/.test(patText)) applyGuards(e, [subjectName]); },
            body: (e: Env) => (body ? walk(body, e, django) : false),
          };
        }));
      }

      case "return_statement": {
        const v = node.namedChildren[0];
        if (v) { walk(v, env, django); h.onReturn?.(v, env, taintMask); }
        return true;
      }

      case "raise_statement":
        for (const c of node.namedChildren) if (c) walk(c, env, django);
        return true;

      // `abort(403)` / `sys.exit(1)` never return: a validation branch that ends in one leaves only the validated path
      case "expression_statement": {
        const call = node.namedChildren[0];
        const callee = call?.type === "call" ? call.childForFieldName("function") : null;
        const text = callee ? calleeTextPy(callee) : null;
        if (call && text && /^(?:abort|flask\.abort|werkzeug\.exceptions\.abort|sys\.exit|exit|quit|os\._exit)$/.test(text)) {
          walk(call, env, django);
          return true;
        }
        break;
      }

      // a generator's `yield v` is what calling it produces (`for item in arguments()` iterates the yielded values)
      case "yield": {
        const v = node.namedChildren[0];
        if (v) { walk(v, env, django); h.onReturn?.(v, env, taintMask); }
        return false;
      }

      default:
        break;
    }

    if (node.type === "assignment") {
      const left = node.childForFieldName("left");
      const right = node.childForFieldName("right");
      if (left && right) {
        const mask = taintMask(right, env);
        if (left.type === "identifier") {
          markAssignedPy(env, left.text, provenLiteralPy(right, env));
          markAssignedPy(env, `inst:${left.text}`, constantInstancePy(left, right, env, h.localFns, provenLiteralPy));
          env.set(left.text, mask);
          // Record object alias: `b = a` (identifier = identifier, untainted)
          const aliases = OBJECT_ALIASES_PY.get(env);
          if (aliases && mask === 0 && right.type === "identifier" && right.text !== left.text) {
            aliases.set(left.text, right.text);
          }
        } else if (left.type === "pattern_list" || left.type === "tuple_pattern") {
          for (const id of bindingIdentifiersPy(left)) markAssignedPy(env, id, false);
          if (mask & ALL) for (const el of left.namedChildren) if (el?.type === "identifier") env.set(el.text, mask);
        } else if (left.type === "subscript") {
          // `d[k] = v` -- the container now holds the value (additive: a write never de-taints).
          // `obj.field[k] = v` taints the FIELD (`obj.field`), not the whole object.
          const target = left.childForFieldName("value");
          const key = literalKeyPy(left);
          if (target?.type === "attribute") {
            const path = calleeTextPy(target);
            if (path) env.set(path, (env.get(path) ?? 0) | mask);
          } else if (target?.type === "identifier" && key !== null) {
            // `d["k"] = v` with a literal key: remembered per key, so d["other"] is not v (see keyedReadPy)
            markAssignedPy(env, `${target.text}[${key}]`, provenLiteralPy(right, env));
            env.set(`${target.text}[${key}]`, mask);
            // Mirror to alias root: if b is an alias of a, also write a[k]
            if (mask) {
              const aliases = OBJECT_ALIASES_PY.get(env);
              const aliasRoot = aliases?.get(target.text);
              if (aliasRoot) {
                markAssignedPy(env, `${aliasRoot}[${key}]`, provenLiteralPy(right, env));
                env.set(`${aliasRoot}[${key}]`, (env.get(`${aliasRoot}[${key}]`) ?? 0) | mask);
              }
            }
          } else {
            const root = rootIdentifierPy(left);
            if (root) env.set(root.text, (env.get(root.text) ?? 0) | mask);
          }
        } else if (left.type === "attribute") {
          // Field-sensitive write: `obj.field = expr` -- stores under the same
          // composite "root.field" key the read side (makeTaintMaskPy) checks.
          // Additive only: obj's own bare-identifier env entry is untouched.
          const path = calleeTextPy(left);
          if (path) env.set(path, mask);
        }
      }
    }
    // `x += y` keeps whatever taint x already had (OR), unlike plain `=`.
    if (node.type === "augmented_assignment") {
      const left = node.childForFieldName("left");
      const right = node.childForFieldName("right");
      if (left && right) {
        const mask = taintMask(right, env);
        if (left.type === "identifier" && !provenLiteralPy(right, env)) markAssignedPy(env, left.text, false);
        if (left.type === "identifier") env.set(left.text, mask | (env.get(left.text) ?? 0));
        else if (left.type === "subscript") {
          const root = rootIdentifierPy(left);
          if (root) env.set(root.text, (env.get(root.text) ?? 0) | mask);
        } else if (left.type === "attribute") {
          const path = calleeTextPy(left);
          if (path) env.set(path, mask | (env.get(path) ?? 0));
        }
      }
    }

    if (node.type === "call") {
      h.onCall?.(node, env, taintMask);
      // `items.append(x)` / `d.update(y)`: the receiver container now holds the arguments
      const fnNode = node.childForFieldName("function");
      const keyedWrite = keyedSetCallPy(node);
      if (keyedWrite) {
        // conf.set("section", "key", v): remembered under that section/key (see keyedGetCallPy)
        env.set(keyedWrite.slot, keyedWrite.value ? taintMask(keyedWrite.value, env) : 0);
      } else if (fnNode?.type === "attribute" && PY_MUTATING_METHODS.has(attributeParts(fnNode).attribute ?? "")) {
        const root = rootIdentifierPy(attributeParts(fnNode).object);
        if (root) {
          const m = argListOf(node).reduce((acc, a) => (a.type === "lambda" ? acc : acc | taintMask(a, env)), 0);
          env.set(root.text, (env.get(root.text) ?? 0) | m);
        }
      } else if (fnNode?.type === "identifier" && h.localFns.has(fnNode.text)) {
        // `fill(d, request.args.get("cmd"))` where fill writes its second parameter into its first: the caller's `d` now holds it
        const callee = h.localFns.get(fnNode.text)!;
        const args = argListOf(node);
        for (const fx of outParamEffectsPy(callee)) {
          const target = argsForShape(args, fx.target)[0];
          const value = argsForShape(args, fx.source)[0];
          const root = target ? rootIdentifierPy(target) : null;
          if (root && value && value.type !== "lambda") env.set(root.text, (env.get(root.text) ?? 0) | taintMask(value, env));
        }
        // `with_value(request.args.get("c"), lambda v: os.system(v))`: a lambda handed to a function that calls it with its other parameters
        const callArgs = argListOf(node);
        for (const inv of callbackInvocationsPy(callee)) {
          const lam = argsForShape(callArgs, inv.callbackParam)[0];
          if (lam?.type !== "lambda") continue;
          const fed = inv.feeds.reduce((acc, p) => acc | (argsForShape(callArgs, p)[0] ? taintMask(argsForShape(callArgs, p)[0], env) & ALL : 0), 0);
          const body = lam.childForFieldName("body");
          if (fed && body) { const lenv = cloneEnv(env); for (const p of paramNamesOfLambda(lam)) lenv.set(p, fed); walk(body, lenv, django); }
        }
      }
      // `f = lambda v: os.system(v)` then `f(request.args.get("c"))`: the lambda body runs with its parameters holding the arguments
      if (fnNode?.type === "identifier" && !h.localFns.has(fnNode.text)) {
        const lam = lambdaBoundTo(node, fnNode.text);
        const body = lam?.childForFieldName("body");
        if (lam && body) {
          const lenv = cloneEnv(env);
          const params = paramNamesOfLambda(lam);
          argListOf(node).forEach((a, i) => { if (params[i] && a.type !== "keyword_argument") lenv.set(params[i], taintMask(a, env)); });
          if ([...params].some(p => (lenv.get(p) ?? 0) & ALL)) walk(body, lenv, django);
        }
      }
    }
    h.onNode?.(node, env, taintMask);

    for (const child of node.namedChildren) if (child) walk(child, env, django);
    return false;
  };

  return { walk };
}

/**
 * For each of `fn`'s parameters INDEPENDENTLY (seed only that one param
 * tainted, all others left untainted), does `fn`'s return value become
 * tainted? Returns the parameter INDICES whose taint actually reaches a
 * return, with the sink classes that survive. Path-sensitive: the mask is
 * taken at EACH return with the env on that path (so a value coerced on one
 * branch and raw on another propagates only what survives), assignments
 * before the return are applied (`q = "SELECT " + x; return q` propagates --
 * the old flat version seeded only the parameter, so it never did), and a
 * return inside a nested function is not this function's return. Sound
 * because every combinator is a bitwise OR and a sanitizer clears a FIXED
 * set of classes, so seeding a superset of params can only taint a superset.
 */
function computeReturnTaintPropagatingPy(
  fn: LocalFn, localFns: Map<string, LocalFn>, propagating: PropagatingPy, root: SyntaxNode,
  crossFileShapes?: Map<string, ParamShape[]>,
): Map<number, number> {
  // param index -> sink classes that still survive to the return value
  const propagatingIdx = new Map<number, number>();
  // a helper that takes the framework request object (`def _get(request): return request.GET.get("q")`) reads it as
  // input, exactly as a view does: the intrinsic walk below (nothing seeded) must treat `request.*` as a source too
  const takesRequest = fn.paramShapes.some(p => isRequestName(p.name));
  for (const shape of fn.paramShapes) {
    let surviving = 0;
    const walker = createWalkerPy({
      localFns, propagating, root, descendFunctions: false, crossFileShapes,
      onReturn: (expr, env, mask) => { surviving |= mask(expr, env); },
    });
    const env: Env = new Map();
    env.set(shape.name, ALL);
    walker.walk(fn.body, env, false);
    // Low bits only: the shadow half is per-scan bookkeeping, not a summary.
    surviving &= ALL;
    if (surviving) propagatingIdx.set(shape.index, surviving);
  }
  // the request passed WHOLE to a parameter of any name: seed the parameter's request attributes as input. Recorded under
  // index -(param index + 2) so it can never collide with a real parameter index or the -1 "reads the request itself" entry.
  for (const shape of fn.paramShapes) {
    if (isRequestName(shape.name) || shape.isRest) continue;
    let surviving = 0;
    const walker = createWalkerPy({
      localFns, propagating, root, descendFunctions: false, crossFileShapes,
      onReturn: (expr, env, mask) => { surviving |= mask(expr, env); },
    });
    const env: Env = new Map();
    for (const attr of REQUEST_PARAM_ATTRS) env.set(`${shape.name}.${attr}`, ALL);
    walker.walk(fn.body, env, false);
    surviving &= ALL;
    if (surviving) propagatingIdx.set(-(shape.index + 2), surviving);
  }
  // nothing seeded: a helper that reads the request itself (`def get_username(): return request.args.get("u")`)
  // returns input whatever it is passed -- recorded under index -1
  let intrinsic = 0;
  createWalkerPy({ localFns, propagating, root, descendFunctions: false, crossFileShapes, onReturn: (expr, env, mask) => { intrinsic |= mask(expr, env); } })
    .walk(fn.body, new Map(), takesRequest);
  if (intrinsic & ALL) propagatingIdx.set(-1, intrinsic & ALL);
  return propagatingIdx;
}

// See astTaint.ts's identical constant/function for the full rationale --
// mirrored here rather than shared, matching this codebase's existing
// per-engine-file convention (no shared taint-engine base module).
const MAX_PROPAGATION_ROUNDS_PY = FIXED_POINT_CAP;

function buildPropagatingMapPy(localFns: Map<string, LocalFn>, root: SyntaxNode, crossFileShapes?: Map<string, ParamShape[]>): PropagatingPy {
  const propagating: PropagatingPy = new Map();
  for (let round = 0; round < MAX_PROPAGATION_ROUNDS_PY; round++) {
    let changed = false;
    for (const [name, fn] of localFns) {
      const found = computeReturnTaintPropagatingPy(fn, localFns, propagating, root, crossFileShapes);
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

// ── Parameter -> sink summaries (mirror of astTaint.ts's; see ParamSinkFact in taint/taintCore.ts) ───────
//
// Same design as the JS/TS engine: for each parameter INDEPENDENTLY, which sinks does a walk of the body reach
// -- directly, or by forwarding the parameter to another function whose facts are already known (this file's
// other functions from an earlier round, plus every imported name). Bottom-up, so facts compose across calls
// and files, and the finding lands at the CALL SITE in the file under review.

/** Which of `args` a sink fact's parameter binds: one arg for a fixed param, every arg from the index for a rest param. */
function argsForFactPy(args: readonly SyntaxNode[], f: Pick<ParamSinkFact, "index" | "isRest" | "param">, shift = 0): SyntaxNode[] {
  return boundArgsPy(args, { index: f.index, isRest: f.isRest, name: f.param?.name, kind: f.param?.kind as ParamKind | undefined, names: f.param?.names }, shift);
}

/**
 * Which function a call targets, for looking up SINK facts. Stricter than the return-propagation lookup
 * (which matches any non-builtin attribute name): a wrong match there only taints a value, but here it would
 * become a false-positive FINDING. A call resolves only when the target is unambiguous:
 *   - a bare identifier `f(x)`;
 *   - `ns.f(x)` where `ns` is a namespace import (`import pkg.mod as ns` / `from pkg import mod`).
 * `self.f(x)` / `obj.f(x)` deliberately do not resolve: only MODULE-LEVEL functions are exported (class-method
 * summaries are out of scope, see moduleLevelFunctionNamesPy), and a module-level function has no `self`, so
 * such a call can never be one that a cross-file summary is about.
 */
/** The value of the first `name=value` keyword argument whose name is in `names`. */
function keywordArgPy(args: readonly SyntaxNode[], names: readonly string[]): SyntaxNode | undefined {
  for (const a of args) {
    if (a.type === "keyword_argument" && names.includes(a.childForFieldName("name")?.text ?? "")) {
      return a.childForFieldName("value") ?? undefined;
    }
  }
  return undefined;
}

const PY_CLASS_NAME_RE = /^[A-Z]\w*$/;
/** `C` when `n` is `C(...)` with a class-shaped name. */
function constructedClassPy(n: SyntaxNode | null | undefined): string | null {
  if (!n || n.type !== "call") return null;
  const f = n.childForFieldName("function");
  return f?.type === "identifier" && PY_CLASS_NAME_RE.test(f.text) ? f.text : null;
}
/**
 * What a variable called `name` is assigned from, when that is a CALL (`yaml = YAML()`), looking outward from `at` through the enclosing
 * functions to the module. null when it is never assigned a call there, so an imported module of that name is still treated as the module.
 */
function parserObjectBoundToNamePy(at: SyntaxNode, name: string): SyntaxNode | null {
  for (let scope: SyntaxNode | null = at.parent; scope; scope = scope.parent) {
    if (scope.type !== "function_definition" && scope.type !== "module") continue;
    let found: SyntaxNode | null = null;
    const visit = (n: SyntaxNode) => {
      if (found) return;
      if (n.id !== scope!.id && (n.type === "function_definition" || n.type === "class_definition")) return;
      if (n.type === "assignment" && n.childForFieldName("left")?.text === name) {
        const right = n.childForFieldName("right");
        if (right?.type === "call") { found = right; return; }
      }
      for (const c of n.namedChildren) if (c) visit(c);
    };
    visit(scope);
    if (found) return found;
  }
  return null;
}
/** `C` from a parameter annotation `x: C`. */
function annotatedClassPy(param: SyntaxNode): string | null {
  const t = param.childForFieldName("type");
  return t && PY_CLASS_NAME_RE.test(t.text) ? t.text : null;
}
/** `name = C(...)` assignments found in a scope, remembered per (tree, scope, name): a call site used to re-walk its whole enclosing function. */
const classInScopeCache = new WeakMap<SyntaxNode["tree"], Map<string, string | null>>();

/** The class a local name holds in `scope`: an annotated parameter, or an assignment `name = C(...)`. */
function classOfNamePy(name: string, from: SyntaxNode): string | null {
  for (let cur: SyntaxNode | null = from.parent; cur; cur = cur.parent) {
    if (cur.type === "function_definition") {
      for (const p of cur.childForFieldName("parameters")?.namedChildren ?? []) {
        if (p && (p.type === "typed_parameter" || p.type === "typed_default_parameter") &&
            (p.childForFieldName("name")?.text ?? p.namedChildren.find(c => c?.type === "identifier")?.text) === name) return annotatedClassPy(p);
      }
    }
    if (cur.type === "function_definition" || cur.type === "module") {
      let perTree = classInScopeCache.get(cur.tree);
      if (!perTree) { perTree = new Map(); classInScopeCache.set(cur.tree, perTree); }
      const key = `${cur.id}|${name}`;
      let found: string | null | undefined = perTree.get(key);
      if (found === undefined) {
        found = null;
        const scope = cur;
        const visit = (n: SyntaxNode) => {
          if (found || (n.id !== scope.id && (n.type === "function_definition" || n.type === "class_definition"))) return;
          if (n.type === "assignment" && n.childForFieldName("left")?.text === name) found = constructedClassPy(n.childForFieldName("right"));
          for (const c of n.namedChildren) if (c) visit(c);
        };
        visit(scope);
        perTree.set(key, found);
      }
      if (found) return found;
    }
  }
  return null;
}
/** The class `self.<field>` holds: `self.field = C(...)`, or `self.field = param` for an annotated `__init__`
 * parameter (constructor injection). */
function classOfSelfFieldPy(field: string, from: SyntaxNode): string | null {
  let cls: SyntaxNode | null = from.parent;
  while (cls && cls.type !== "class_definition") cls = cls.parent;
  if (!cls) return null;
  // one walk of the class per field, not one per call site (see classInScopeCache)
  let perTree = classInScopeCache.get(cls.tree);
  if (!perTree) { perTree = new Map(); classInScopeCache.set(cls.tree, perTree); }
  const cacheKey = `self|${cls.id}|${field}`;
  const cached = perTree.get(cacheKey);
  if (cached !== undefined) return cached;
  const classNode = cls;
  let found: string | null = null;
  const visit = (n: SyntaxNode) => {
    if (found || n.type === "class_definition" && n.id !== classNode.id) return;
    if (n.type === "assignment" && n.childForFieldName("left")?.text === `self.${field}`) {
      const right = n.childForFieldName("right");
      found = constructedClassPy(right);
      if (!found && right?.type === "identifier") {
        let fn: SyntaxNode | null = n.parent;
        while (fn && fn.type !== "function_definition") fn = fn.parent;
        for (const p of fn?.childForFieldName("parameters")?.namedChildren ?? []) {
          if (p && (p.type === "typed_parameter" || p.type === "typed_default_parameter") && p.namedChildren.find(c => c?.type === "identifier")?.text === right.text) found = annotatedClassPy(p);
        }
      }
    }
    for (const c of n.namedChildren) if (c) visit(c);
  };
  visit(cls);
  perTree.set(cacheKey, found);
  return found;
}

/** Qualified summary keys a method call can target (`svc.find` -> `svc.find`, `UserService.find`), most specific
 * first. Matched only against summaries of methods of classes/instances another module actually exports. */
function qualifiedCallKeysPy(fn: SyntaxNode | null): string[] {
  if (!fn || fn.type !== "attribute") return [];
  const { object, attribute } = attributeParts(fn);
  if (!object || !attribute) return [];
  const keys: string[] = [];
  if (object.type === "identifier") {
    keys.push(`${object.text}.${attribute}`);
    const c = classOfNamePy(object.text, fn);
    if (c) keys.push(`${c}.${attribute}`);
  } else if (object.type === "attribute") {
    const inner = attributeParts(object);
    if (inner.object?.type === "identifier" && inner.object.text === "self" && inner.attribute) {
      const c = classOfSelfFieldPy(inner.attribute, fn);
      if (c) keys.push(`${c}.${attribute}`);
    }
  } else {
    const c = constructedClassPy(object);
    if (c) keys.push(`${c}.${attribute}`);
  }
  return keys;
}

function resolveKnownCalleePy(
  fn: SyntaxNode | null, known: { has(k: string): boolean }, byName: (f: SyntaxNode | null) => string | null,
): string | null {
  const n = byName(fn);
  if (n && known.has(n)) return n;
  for (const k of qualifiedCallKeysPy(fn)) if (known.has(k)) return k;
  return null;
}

function makeSinkCalleeResolverPy(namespaceLocals: ReadonlySet<string>) {
  return (fn: SyntaxNode | null): string | null => {
    if (!fn) return null;
    if (fn.type === "identifier") return fn.text;
    if (fn.type !== "attribute") return null;
    const { object, attribute } = attributeParts(fn);
    return object?.type === "identifier" && attribute && namespaceLocals.has(object.text) ? attribute : null;
  };
}

/**
 * Does `node`, under `env`, hand a value still dangerous for the sink's class to a sink? The summary walk's
 * counterpart of scanAstTaintPython's onCall sink check and its `response.headers[...] = x` onNode check:
 * the same matchSinkPy table and per-class mask test, minus the HTML-context special cases and the emit/
 * suppress bookkeeping a summary has no use for. One small seam, so crossFileSinkSummaryPy.test.ts can check
 * it against the main scan shape by shape.
 */
function directSinkHitPy(
  node: SyntaxNode, env: Env, taintMask: TaintMaskFnPy, importMap: Map<string, string>,
): { id: AstTaintPyId; sinkExpr: string; arg?: SyntaxNode } | null {
  if (node.type === "call") {
    const match = matchSinkPy(node, importMap);
    if (!match) return null;
    const cls = classOf(match.id);
    let positionCleared: SyntaxNode | undefined;
    if (match.id === "ssrf" && match.args[0]) {
      const url = assessSsrfUrl(decomposeConcatExprPy(match.args[0]), x => taintMask(x, env));
      if (url.verdict === "vulnerable") return { id: match.id, sinkExpr: match.sinkExpr, arg: match.args[0] };
      if (url.verdict === "safe") positionCleared = match.args[0];
    }
    if (match.id === "sql-injection" && match.args[0]) {
      const sql = assessSqlInjection(decomposeConcatExprPy(match.args[0]), x => taintMask(x, env));
      if (sql.verdict === "vulnerable") return { id: match.id, sinkExpr: match.sinkExpr, arg: match.args[0] };
      if (sql.verdict === "safe") positionCleared = match.args[0];
    }
    if (match.id === "command-injection") {
      const argInj = findArgumentInjectionCulpritPy(node, importMap, x => taintMask(x, env));
      if (argInj) return { id: "argument-injection", sinkExpr: argInj.calleeName };
    }
    for (const a of match.args) {
      if (a === positionCleared) continue;   // host pinned by a literal, or the SQL query text already proved safe (mirrors onCall)
      if (taintMask(a, env) & cls) return { id: match.id, sinkExpr: match.sinkExpr, arg: a };
    }
    return null;
  }
  if (node.type === "assignment") {
    const left = node.childForFieldName("left");
    const right = node.childForFieldName("right");
    if (left?.type === "subscript" && right) {
      const target = left.childForFieldName("value");
      const targetText = target ? calleeTextPy(target) : null;
      if (targetText && (targetText === "headers" || targetText.endsWith(".headers")) && (taintMask(right, env) & classOf("header-injection"))) {
        return { id: "header-injection", sinkExpr: "response.headers[...]", arg: right };
      }
    }
  }
  return null;
}

function computeFnSinkFactsPy(
  name: string, fn: LocalFn, localFns: Map<string, LocalFn>, propagating: PropagatingPy, root: SyntaxNode,
  crossFileShapes: Map<string, ParamShape[]> | undefined, importMap: Map<string, string>, filePath: string,
  knownFacts: ReadonlyMap<string, readonly ParamSinkFact[]>, resolveCallee: (fn: SyntaxNode | null) => string | null,
): ParamSinkFact[] {
  const out: ParamSinkFact[] = [];
  const defLine = (fn.body.parent ?? fn.body).startPosition.row + 1;
  for (const shape of fn.paramShapes) {
    const base = { index: shape.index, isRest: shape.isRest, param: { name: shape.name, kind: shape.kind, names: shape.names } };
    const record = (id: string, sinkExpr: string, file: string, line: number, via: string[], steps?: TraceStep[]) => {
      mergeSinkFacts(out, [{ ...base, id, sinkClass: classOf(id), sinkExpr, file, line, via, steps }]);
    };
    // The path inside this function from the parameter to `node` (the sink, or a call forwarding it on).
    const pathTo = (node: SyntaxNode, arg: SyntaxNode | undefined, label: string) =>
      buildBackwardTraceGeneric(filePath, node, arg ? arg.text : shape.name, label, pyTraceResolverFor(pyRootOf(node)));
    const onCall = (node: SyntaxNode, env: Env, mask: TaintMaskFnPy) => {
      const direct = directSinkHitPy(node, env, mask, importMap);
      if (direct) {
        record(direct.id, direct.sinkExpr, filePath, node.startPosition.row + 1, [name],
          factStepsFromTrace(pathTo(node, direct.arg, direct.sinkExpr), name, filePath, defLine, shape.name));
      }
      const fnNode = node.childForFieldName("function");
      // A same-file callee is resolved as a SYMBOL (module function / method of a class); only a name that is not a
      // function of this file can be an import.
      const localKey = resolveLocalCalleePy(fnNode, localFns);
      const viaImport = resolveCallee(fnNode);
      const calleeName = localKey && knownFacts.has(localKey) ? localKey
        : !localKey && viaImport && !localFns.has(viaImport) && knownFacts.has(viaImport) ? viaImport
        : !localKey ? resolveKnownCalleePy(fnNode, { has: k => !localFns.has(k) && knownFacts.has(k) }, () => null) : null;
      const facts = calleeName ? knownFacts.get(calleeName) : undefined;
      if (!calleeName || !facts) return;
      const args = argListOf(node);
      const calleeFn = localKey ? localFns.get(localKey) : undefined;
      const calleeShift = selfShift(calleeFn, fnNode?.type === "attribute", fnNode?.type === "attribute" ? attributeParts(fnNode).object : null);
      for (const f of facts) {
        for (const a of argsForFactPy(args, f, calleeShift)) {
          if (mask(a, env) & f.sinkClass) {
            // Forwarding: this parameter reaches the SAME original sink (file/line/expr unchanged) one call further out.
            const own = factStepsFromTrace(pathTo(node, a, calleeName), name, filePath, defLine, shape.name);
            record(f.id, f.sinkExpr, f.file, f.line, [name, ...f.via], forwardedFactSteps(own, calleeName, f));
          }
        }
      }
    };
    const onNode = (node: SyntaxNode, env: Env, mask: TaintMaskFnPy) => {
      if (node.type !== "assignment") return;
      const direct = directSinkHitPy(node, env, mask, importMap);
      if (direct) {
        record(direct.id, direct.sinkExpr, filePath, node.startPosition.row + 1, [name],
          factStepsFromTrace(pathTo(node, direct.arg, direct.sinkExpr), name, filePath, defLine, shape.name));
      }
    };
    const walker = createWalkerPy({ localFns, propagating, root, descendFunctions: false, crossFileShapes, onCall, onNode });
    const env: Env = new Map([[shape.name, ALL]]);
    walker.walk(fn.body, env, false);
  }
  return out;
}

/** Bounded, monotonic fixed point over a file's functions (see astTaint.ts's buildSinkFactsMap for the argument). */
function buildSinkFactsMapPy(
  localFns: Map<string, LocalFn>, propagating: PropagatingPy, root: SyntaxNode,
  crossFileShapes: Map<string, ParamShape[]> | undefined, importMap: Map<string, string>, filePath: string,
  incomingSinks: ReadonlyMap<string, readonly ParamSinkFact[]>, resolveCallee: (fn: SyntaxNode | null) => string | null,
): Map<string, ParamSinkFact[]> {
  const facts = new Map<string, ParamSinkFact[]>();
  const known = new Map<string, readonly ParamSinkFact[]>(incomingSinks);
  for (let round = 0; round < MAX_PROPAGATION_ROUNDS_PY; round++) {
    let changed = false;
    for (const [name, fn] of localFns) {
      const found = computeFnSinkFactsPy(name, fn, localFns, propagating, root, crossFileShapes, importMap, filePath, known, resolveCallee);
      if (found.length === 0) continue;
      const list = facts.get(name) ?? [];
      if (mergeSinkFacts(list, found)) { facts.set(name, list); known.set(name, list); changed = true; }
    }
    if (!changed) break;
  }
  return facts;
}

// ── BOLA: missing ownership check (structural, not a taint flow) ───────────────
//
// Mirrors astTaintPHP.ts's own collectBolaFindings almost exactly (same algorithm and the same
// "no isEndpoint gate -- Python has no annotation system as rigid as Spring/ASP.NET to gate on
// either" reasoning PHP's own docblock already gives): candidates are collected per function, then
// each is emitted unless a real ownership comparison for ITS resource id DOMINATES it, not merely
// "a comparison exists somewhere in the function". A resource id here is a function PARAMETER whose
// name matches the convention (Flask URL converters and Django path-kwarg views both bind the URL
// segment straight to a parameter, e.g. `def order_detail(request, pk):`) -- not a
// request.args.get()-style read, which Java/C#/PHP's own equivalent doesn't use as a source for
// this check either.

const BOLA_RESOURCE_ID_RE_PY = /^(?:id|ID|pk|.*_id|.*Id)$/;
// Django's request.user (the standard auth middleware); Flask-Login's current_user; Flask's g.user
// convention. Not exhaustive -- same "narrow, high-precision only" policy as every other engine's
// own principal-shape regex.
const BOLA_PRINCIPAL_RE_PY = /^(?:self\.)?request\.user\b|^current_user\b|^g\.user\b/;
const BOLA_LOOKUP_METHOD_TAILS_PY = new Set([
  "get", "filter", "filter_by", "first", "get_or_404", "exclude",
  // pymongo/motor-style NoSQL lookups.
  "find", "find_one", "find_one_and_update", "find_one_and_delete", "delete_one", "update_one",
]);
// A bare (non-attribute) call -- Django's get_object_or_404(Model, id=x)/get_list_or_404(...).
const BOLA_LOOKUP_FUNCS_PY = new Set(["get_object_or_404", "get_list_or_404"]);
// Same name-convention severity tiering as astTaintPHP.ts's own READ_NAME_RE (Python has no
// HTTP-verb decorator/annotation to read the way Java's @GetMapping/C#'s [HttpGet] do).
const BOLA_READ_NAME_RE_PY = /^(?:get|show|index|view|find|list|search)/i;

interface BolaCandidatePy { node: SyntaxNode; sourceExpr: string; sinkExpr: string }

/** Is `node` a resource-id-shaped expression: a bare identifier bound in `idNames`? (Unlike
 * astTaint.ts's JS/TS version, there's no separate "inline request read" shape here -- the
 * resource id IS the parameter itself, per this module's own docblock above.) */
function isBolaResourceIdExprPy(node: SyntaxNode, idNames: Set<string>): boolean {
  return node.type === "identifier" && idNames.has(node.text);
}

/** A dict literal argument shaped like an ORM filter (`{"id": x}`) referencing a resource id in
 * one of its (one level deep) key/value pairs. */
function dictReferencesResourceIdPy(dict: SyntaxNode, idNames: Set<string>): SyntaxNode | null {
  for (const pair of dict.namedChildren) {
    if (pair?.type !== "pair") continue;
    const value = pair.childForFieldName("value");
    if (value && isBolaResourceIdExprPy(value, idNames)) return value;
  }
  return null;
}

function collectBolaCandidatesPy(fnBody: SyntaxNode, idNames: Set<string>): BolaCandidatePy[] {
  const candidates: BolaCandidatePy[] = [];
  const visit = (n: SyntaxNode) => {
    if (n.type === "call") {
      const fn = n.childForFieldName("function");
      const args = argListOf(n);
      const isAttrLookup = fn?.type === "attribute" && BOLA_LOOKUP_METHOD_TAILS_PY.has(attributeParts(fn).attribute ?? "");
      const isBareLookup = fn?.type === "identifier" && BOLA_LOOKUP_FUNCS_PY.has(fn.text);
      if (isAttrLookup || isBareLookup) {
        const sinkExpr = fn ? (calleeTextPy(fn) ?? fn.text) : "?";
        let hit: SyntaxNode | null = null;
        for (const a of args) {
          if (a.type === "keyword_argument") {
            const val = a.childForFieldName("value");
            if (val && isBolaResourceIdExprPy(val, idNames)) { hit = val; break; }
          } else if (isBolaResourceIdExprPy(a, idNames)) { hit = a; break; }
          else if (a.type === "dictionary") { const d = dictReferencesResourceIdPy(a, idNames); if (d) { hit = d; break; } }
        }
        if (hit) candidates.push({ node: n, sourceExpr: hit.text, sinkExpr });
      }
    }
    for (const c of n.namedChildren) if (c) visit(c);
  };
  visit(fnBody);
  return candidates;
}

/** What a view's own body says about the principal and the objects it loads. */
interface BolaCtxPy {
  idNames: Set<string>;         // parameters holding a resource id (`pk`, `order_id`)
  principalNames: Set<string>;  // locals aliasing the authenticated principal (`user = request.user`)
  recordNames: Set<string>;     // locals holding a record LOADED by the lookup under test
  /** Only a comparison on the loaded record's owner counts (a check that runs AFTER the lookup can't be about the request id). */
  recordOnly?: boolean;
}

/** `str(x)` / `int(x)` / parens: wrappers that don't change WHICH value is compared. */
function unwrapBolaCoercionPy(n: SyntaxNode): SyntaxNode {
  for (;;) {
    if (n.type === "parenthesized_expression" && n.namedChildren[0]) { n = n.namedChildren[0]!; continue; }
    if (n.type === "call") {
      const f = n.childForFieldName("function");
      const a = argListOf(n);
      if (f?.type === "identifier" && (f.text === "str" || f.text === "int") && a.length === 1 && a[0].type !== "keyword_argument") { n = a[0]; continue; }
    }
    return n;
  }
}

function isBolaPrincipalExprPy(n: SyntaxNode, ctx: BolaCtxPy): boolean {
  const u = unwrapBolaCoercionPy(n);
  let root: SyntaxNode | null | undefined = u;
  while (root && root.type === "attribute") root = attributeParts(root).object;   // `user.id` is the principal's id
  return (root?.type === "identifier" && ctx.principalNames.has(root.text)) || BOLA_PRINCIPAL_RE_PY.test(u.text);
}

/** `order.user`, `order.owner_id`, `order.user.id`: the owner column of a record the view loaded. */
function isBolaRecordOwnerExprPy(n: SyntaxNode, ctx: BolaCtxPy): boolean {
  const u = unwrapBolaCoercionPy(n);
  if (u.type !== "attribute") return false;
  const { object, attribute } = attributeParts(u);
  if (!object || !attribute) return false;
  if (object.type === "identifier" && ctx.recordNames.has(object.text) && isOwnerField(attribute)) return true;
  if (object.type === "attribute" && (attribute === "id" || attribute === "pk")) {
    const inner = attributeParts(object);
    return inner.object?.type === "identifier" && ctx.recordNames.has(inner.object.text) && !!inner.attribute && isOwnerField(inner.attribute);
  }
  return false;
}

/** An ownership comparison: the principal against EITHER the resource id (`pk == request.user.id`) OR the owner
 * column of the record that id loaded (`order.user != request.user`). */
function isBolaOwnershipComparisonPy(left: SyntaxNode, right: SyntaxNode, ctx: BolaCtxPy): boolean {
  const isRes = (n: SyntaxNode) => (!ctx.recordOnly && isBolaResourceIdExprPy(unwrapBolaCoercionPy(n), ctx.idNames)) || isBolaRecordOwnerExprPy(n, ctx);
  return (isRes(left) && isBolaPrincipalExprPy(right, ctx)) || (isBolaPrincipalExprPy(left, ctx) && isRes(right));
}

/** Locals bound from the authenticated principal: `user = request.user`, `uid = request.user.id`. */
function collectBolaPrincipalNamesPy(fnBody: SyntaxNode): Set<string> {
  const names = new Set<string>();
  const visit = (n: SyntaxNode) => {
    if (n !== fnBody && n.type === "function_definition") return;
    if (n.type === "assignment") {
      const left = n.childForFieldName("left");
      const right = n.childForFieldName("right");
      if (left?.type === "identifier" && right && BOLA_PRINCIPAL_RE_PY.test(unwrapBolaCoercionPy(right).text)) names.add(left.text);
    }
    for (const c of n.namedChildren) if (c) visit(c);
  };
  visit(fnBody);
  return names;
}

/** Django lookups spell relations `user__id=...` / `owner__pk=...`: the field is the part before the first `__`. */
const ownerKeyPy = (key: string): boolean => isOwnerField(key.split("__")[0]);

/**
 * Is the principal part of THIS call's own filter -- `filter(pk=pk, user=request.user)`, `find_one({"_id": pk,
 * "owner": uid})`, `filter(Order.id == pk, Order.user_id == current_user.id)` -- or of any call earlier in the
 * same chain (`Order.objects.filter(user=request.user).get(pk=pk)`), or is the chain rooted at the principal
 * (`request.user.orders.get(pk=pk)`)? Only conjunctive forms count: nothing under an `$or` key.
 */
function pyCallScopedToPrincipal(call: SyntaxNode, ctx: BolaCtxPy): boolean {
  const ownArgsScope = (c: SyntaxNode): boolean => {
    for (const a of argListOf(c)) {
      if (a.type === "keyword_argument") {
        const key = a.childForFieldName("name")?.text;
        const val = a.childForFieldName("value");
        if (key && val && ownerKeyPy(key) && isBolaPrincipalExprPy(val, ctx)) return true;
      } else if (a.type === "dictionary") {
        for (const pair of a.namedChildren) {
          if (pair?.type !== "pair") continue;
          const k = pair.childForFieldName("key")?.namedChildren.find(x => x?.type === "string_content")?.text ?? pair.childForFieldName("key")?.text.replace(/['"]/g, "");
          const v = pair.childForFieldName("value");
          if (k && v && isOwnerField(k) && isBolaPrincipalExprPy(v, ctx)) return true;
        }
      } else if (a.type === "comparison_operator" && a.namedChildren.length === 2) {
        const [l, r] = a.namedChildren;
        const ownerAttr = (n: SyntaxNode | null | undefined) => !!n && n.type === "attribute" && isOwnerField(attributeParts(n).attribute ?? "");
        if (l && r && a.text.includes("==") && ((ownerAttr(l) && isBolaPrincipalExprPy(r, ctx)) || (ownerAttr(r) && isBolaPrincipalExprPy(l, ctx)))) return true;
      }
    }
    return false;
  };
  if (ownArgsScope(call)) return true;
  let recv: SyntaxNode | null | undefined = call.childForFieldName("function");
  while (recv) {
    if (recv.type === "attribute") {
      if (BOLA_PRINCIPAL_RE_PY.test(recv.text) && recv.text !== "") return true;
      recv = attributeParts(recv).object;
    } else if (recv.type === "call") {
      if (ownArgsScope(recv)) return true;
      recv = recv.childForFieldName("function");
    } else if (recv.type === "await") {
      recv = recv.namedChildren[0];
    } else break;
  }
  return false;
}

/** The local a lookup's result is stored in: `order = Order.objects.filter(pk=pk).first()` -> `order`. */
function bolaResultVarOfPy(call: SyntaxNode): string | null {
  let cur: SyntaxNode = call;
  for (;;) {
    const p: SyntaxNode | null = cur.parent;
    if (!p) return null;
    if (p.type === "await" || p.type === "parenthesized_expression") { cur = p; continue; }
    if (p.type === "attribute" && p.childForFieldName("object")?.id === cur.id) { cur = p; continue; }
    if (p.type === "call" && p.childForFieldName("function")?.id === cur.id) { cur = p; continue; }
    if (p.type === "assignment" && p.childForFieldName("right")?.id === cur.id) {
      const left = p.childForFieldName("left");
      return left?.type === "identifier" ? left.text : null;
    }
    return null;
  }
}

/** The statement (child of a block / module) that contains `node`. */
function bolaEnclosingStatementPy(node: SyntaxNode): SyntaxNode {
  let stmt: SyntaxNode = node;
  while (stmt.parent && stmt.parent.type !== "block" && stmt.parent.type !== "module") stmt = stmt.parent;
  return stmt;
}

/** Does every path through this `if` that FAILS the ownership test leave the function? (guard-clause shape) */
function ifLeavesOnFailurePy(n: SyntaxNode, sides: BolaSidePy[]): boolean {
  const alt = n.childrenForFieldName("alternative").filter((c): c is SyntaxNode => !!c);
  const altTerminates = alt.length > 0 && alt.every(a => bolaStatementTerminatesPy(a.type === "else_clause" ? a.childForFieldName("body") : a.childForFieldName("consequence")));
  return (sides.includes("true") && altTerminates) || (sides.includes("false") && bolaStatementTerminatesPy(n.childForFieldName("consequence")));
}

/**
 * A guard clause AFTER the lookup, in the same block, that compares the loaded record's owner to the principal and
 * leaves on the failing side: `order = get_object_or_404(Order, pk=pk); if order.user != request.user: raise PermissionDenied`.
 * Only sound for a lookup that does not mutate as it fetches (the caller checks).
 */
function bolaPostCheckProtectsPy(sink: SyntaxNode, ctx: BolaCtxPy, scope: SyntaxNode): boolean {
  const stmt = bolaEnclosingStatementPy(sink);
  const holder = stmt.parent;
  if (!holder) return false;
  for (const sib of holder.namedChildren) {
    if (!sib || sib.type !== "if_statement" || sib.startIndex < stmt.endIndex) continue;
    const cond = sib.childForFieldName("condition");
    if (cond && ifLeavesOnFailurePy(sib, bolaOwnershipSidesPy(cond, ctx, scope))) return true;
  }
  return false;
}

const BOLA_PRINCIPAL_MENTION_RE_PY = /\brequest\.user\b|\bcurrent_user\b|\bg\.user\b|\bprincipal\b/;

function bolaCalleeNamePy(call: SyntaxNode): string | null {
  const f = call.childForFieldName("function");
  if (f?.type === "identifier") return f.text;
  if (f?.type === "attribute") return attributeParts(f).attribute ?? null;
  return null;
}

/** Does `call` hand the OBJECT being accessed (its id, or the loaded record) to a guard? `can_access(user, order)`. */
function bolaCallMentionsObjectPy(call: SyntaxNode, ctx: BolaCtxPy): boolean {
  return argListOf(call).some(a => {
    const u = unwrapBolaCoercionPy(a.type === "keyword_argument" ? (a.childForFieldName("value") ?? a) : a);
    if (isBolaResourceIdExprPy(u, ctx.idNames)) return true;
    let root: SyntaxNode | null | undefined = u;
    while (root && root.type === "attribute") root = attributeParts(root).object;
    return root?.type === "identifier" && ctx.recordNames.has(root.text);
  });
}

/**
 * A guard clause in the view that tests the principal's ROLE/permission (or calls a recognized guard function),
 * before the lookup -- or after it, for a lookup that doesn't mutate. `can_access(user, order)` / `has_perm(p, order)`
 * are handed the object, so they are ownership-level; `not request.user.is_staff` is role-level.
 */
function bolaGuardClauseKindPy(sink: SyntaxNode, ctx: BolaCtxPy, scope: SyntaxNode, allowAfter: boolean): { kind: AuthzKind; note: string } | null {
  const stmt = bolaEnclosingStatementPy(sink);
  let best: { kind: AuthzKind; note: string } | null = null;
  const consider = (kind: AuthzKind, note: string) => { if (!best || (kind === "ownership" && best.kind !== "ownership")) best = { kind, note }; };
  const visit = (n: SyntaxNode) => {
    if (n !== scope && n.type === "function_definition") return;
    if (n.type === "if_statement") {
      const cond = n.childForFieldName("condition");
      const alt = n.childrenForFieldName("alternative").filter((c): c is SyntaxNode => !!c);
      const leaves = bolaStatementTerminatesPy(n.childForFieldName("consequence")) ||
        (alt.length > 0 && alt.every(a => bolaStatementTerminatesPy(a.type === "else_clause" ? a.childForFieldName("body") : a.childForFieldName("consequence"))));
      const before = n.endIndex <= sink.startIndex && !!n.parent && n.parent.startIndex <= sink.startIndex && sink.endIndex <= n.parent.endIndex;
      const after = allowAfter && n.startIndex >= stmt.endIndex && n.parent?.id === stmt.parent?.id;
      if (cond && leaves && (before || after)) {
        let calls = 0;
        const scan = (c: SyntaxNode) => {
          if (c.type === "call") {
            const name = bolaCalleeNamePy(c);
            const kind = name ? classifyGuardName(name) : null;
            if (kind) { calls++; consider(kind === "role" && bolaCallMentionsObjectPy(c, ctx) ? "ownership" : kind, `${name}(...) guard`); }
          }
          for (const k of c.namedChildren) if (k) scan(k);
        };
        scan(cond);
        if (calls === 0 && BOLA_PRINCIPAL_MENTION_RE_PY.test(cond.text) && mentionsRoleFeature(cond.text)) consider("role", "a role/permission check on the principal");
      }
    }
    for (const c of n.namedChildren) if (c) visit(c);
  };
  visit(scope);
  return best;
}

/** Does the view carry an authentication decorator (`@login_required`, `@jwt_auth_required`)? Those inject the principal. */
function hasAuthenticationDecoratorPy(fnBody: SyntaxNode): boolean {
  const def = fnBody.parent;
  const decorated = def?.parent?.type === "decorated_definition" ? def.parent : null;
  if (!decorated) return false;
  let found = false;
  const scan = (n: SyntaxNode) => {
    if (n.type === "identifier" && isAuthenticationGuardName(n.text)) found = true;
    for (const c of n.namedChildren) if (c) scan(c);
  };
  for (const d of decorated.namedChildren) if (d?.type === "decorator") scan(d);
  return found;
}

/** Decorator-level guards: `@permission_required("x")` (role), `@owner_required` / `@permission_classes([IsOwner])` (ownership). */
function bolaDecoratorGuardKindsPy(fnBody: SyntaxNode): Map<AuthzKind, string> {
  const out = new Map<AuthzKind, string>();
  const def = fnBody.parent;
  const decorated = def?.parent?.type === "decorated_definition" ? def.parent : null;
  if (!decorated) return out;
  for (const d of decorated.namedChildren) {
    if (d?.type !== "decorator") continue;
    const scan = (n: SyntaxNode) => {
      if (n.type === "identifier" && n.text !== "permission_classes") {   // the wrapper says nothing; its ARGUMENTS name the guard
        const kind = classifyGuardName(n.text);
        if (kind && !out.has(kind)) out.set(kind, `decorator '${n.text}'`);
      }
      for (const c of n.namedChildren) if (c) scan(c);
    };
    scan(d);
  }
  return out;
}

type BolaSidePy = "true" | "false";

/** Resolves a bare identifier ONE hop to its most recent preceding assignment (source-order-last
 * among those before `beforeNode`) within `scope` -- same bounded lookback every other engine's
 * own guard/ownership resolution uses. */
function resolveRecentAssignmentPy(scope: SyntaxNode, varName: string, beforeNode: SyntaxNode): SyntaxNode | null {
  let best: { end: number; expr: SyntaxNode } | null = null;
  const visit = (n: SyntaxNode) => {
    if (n.type === "assignment") {
      const left = n.childForFieldName("left");
      const right = n.childForFieldName("right");
      if (left?.type === "identifier" && left.text === varName && right && n.endIndex <= beforeNode.startIndex) {
        if (!best || n.endIndex > best.end) best = { end: n.endIndex, expr: right };
      }
    }
    for (const c of n.namedChildren) if (c) visit(c);
  };
  visit(scope);
  return best ? (best as { end: number; expr: SyntaxNode }).expr : null;
}

/** Which side(s) of `cond` establish ownership -- `==` holds on the true side, `!=` on the false
 * side; `not`/`and`/`or` compose like a validation guard does. */
function bolaOwnershipSidesPy(cond: SyntaxNode, ctx: BolaCtxPy, scope: SyntaxNode, resolve = true): BolaSidePy[] {
  const flip = (s: BolaSidePy): BolaSidePy => (s === "true" ? "false" : "true");
  if (cond.type === "parenthesized_expression") {
    const inner = cond.namedChildren[0];
    return inner ? bolaOwnershipSidesPy(inner, ctx, scope, resolve) : [];
  }
  if (cond.type === "not_operator") {
    const inner = cond.childForFieldName("argument");
    return inner ? bolaOwnershipSidesPy(inner, ctx, scope, resolve).map(flip) : [];
  }
  if (cond.type === "boolean_operator") {
    const op = cond.childForFieldName("operator")?.text;
    const l = cond.childForFieldName("left");
    const r = cond.childForFieldName("right");
    if (!l || !r) return [];
    const all = [...bolaOwnershipSidesPy(l, ctx, scope, resolve), ...bolaOwnershipSidesPy(r, ctx, scope, resolve)];
    return op === "and" ? all.filter(s => s === "true") : op === "or" ? all.filter(s => s === "false") : [];
  }
  if (cond.type === "comparison_operator") {
    const [l, r] = cond.namedChildren;
    if (cond.namedChildren.length !== 2 || !l || !r) return [];
    const op = cond.text.slice(l.endIndex - cond.startIndex, r.startIndex - cond.startIndex).trim();
    if (op === "==" && isBolaOwnershipComparisonPy(l, r, ctx)) return ["true"];
    if (op === "!=" && isBolaOwnershipComparisonPy(l, r, ctx)) return ["false"];
    return [];
  }
  if (cond.type === "call") {
    const fn = cond.childForFieldName("function");
    const args = argListOf(cond);
    if (fn?.type === "attribute" && attributeParts(fn).attribute === "equals" && args.length === 1) {
      const recv = attributeParts(fn).object;
      if (recv && isBolaOwnershipComparisonPy(recv, args[0], ctx)) return ["true"];
    }
  }
  if (cond.type === "identifier" && resolve) {
    const rhs = resolveRecentAssignmentPy(scope, cond.text, cond);
    return rhs ? bolaOwnershipSidesPy(rhs, ctx, scope, false) : [];
  }
  return [];
}

function bolaStatementTerminatesPy(n: SyntaxNode | null | undefined): boolean {
  if (!n) return false;
  if (n.type === "return_statement" || n.type === "raise_statement") return true;
  if (n.type === "expression_statement") {   // Flask/werkzeug `abort(403)` raises
    const c = n.namedChildren[0];
    if (c?.type === "call") {
      const f = c.childForFieldName("function");
      if ((f?.type === "identifier" && f.text === "abort") || (f?.type === "attribute" && attributeParts(f).attribute === "abort")) return true;
    }
  }
  if (n.type === "block") return n.namedChildren.some(bolaStatementTerminatesPy);
  if (n.type === "if_statement") {
    const alt = n.childrenForFieldName("alternative").filter((c): c is SyntaxNode => !!c);
    const hasElse = alt.some(a => a.type === "else_clause");
    return hasElse && bolaStatementTerminatesPy(n.childForFieldName("consequence"))
      && alt.every(a => bolaStatementTerminatesPy(a.type === "else_clause" ? a.childForFieldName("body") : a.childForFieldName("consequence")));
  }
  return false;
}

/**
 * Does an ownership comparison DOMINATE `sink`? Same three conditions as every other engine's own
 * ownershipDominates: (a) an if/elif condition (or ternary condition) precedes the sink in source
 * order, (b) it puts the sink on the continuing path -- the arm where the comparison establishes
 * ownership, or the OTHER arm always terminates (return/raise) and the sink comes after the whole
 * if -- and (c) it's for the SAME resource id the sink's argument uses.
 */
function bolaOwnershipDominatesPy(sink: SyntaxNode, ctx: BolaCtxPy, scope: SyntaxNode): boolean {
  const contains = (outer: SyntaxNode | null | undefined, inner: SyntaxNode) =>
    !!outer && outer.startIndex <= inner.startIndex && inner.endIndex <= outer.endIndex;
  let found = false;
  const visit = (n: SyntaxNode) => {
    if (found) return;
    if (n.type === "if_statement") {
      const cond = n.childForFieldName("condition");
      const cons = n.childForFieldName("consequence");
      const alt = n.childrenForFieldName("alternative").filter((c): c is SyntaxNode => !!c);
      const afterIf = sink.startIndex >= n.endIndex && contains(n.parent, sink);
      const altTerminates = alt.length > 0 && alt.every(a => bolaStatementTerminatesPy(a.type === "else_clause" ? a.childForFieldName("body") : a.childForFieldName("consequence")));
      if (cond && cond.endIndex <= sink.startIndex) {
        const sides = bolaOwnershipSidesPy(cond, ctx, scope);
        if (sides.includes("true") && (contains(cons, sink) || (afterIf && altTerminates))) found = true;
        if (sides.includes("false") && (alt.some(a => contains(a.type === "else_clause" ? a.childForFieldName("body") : a.childForFieldName("consequence"), sink))
          || (afterIf && bolaStatementTerminatesPy(cons)))) found = true;
      }
      for (const a of alt) {
        if (a.type !== "elif_clause") continue;
        const acond = a.childForFieldName("condition");
        const acons = a.childForFieldName("consequence");
        if (acond && acond.endIndex <= sink.startIndex) {
          const asides = bolaOwnershipSidesPy(acond, ctx, scope);
          if (asides.includes("true") && contains(acons, sink)) found = true;
        }
      }
    } else if (n.type === "conditional_expression") {
      const cond = n.childForFieldName("condition");
      if (cond && cond.endIndex <= sink.startIndex) {
        const sides = bolaOwnershipSidesPy(cond, ctx, scope);
        if (sides.includes("true") && contains(n.childForFieldName("consequence"), sink)) found = true;
        if (sides.includes("false") && contains(n.childForFieldName("alternative"), sink)) found = true;
      }
    }
    if (!found) for (const c of n.namedChildren) if (c) visit(c);
  };
  visit(scope);
  return found;
}

/** Every parameter name (module-level function or class method) matching the resource-id
 * convention -- no isEndpoint gate, matching astTaintPHP.ts's own identical reasoning (Python has
 * no annotation system as rigid as Spring/ASP.NET to gate on). */
function collectBolaFindingsPy(localFns: Map<string, LocalFn>, findings: AstTaintPyFinding[], seen: Set<string>, filePath: string): void {
  for (const [name, fn] of localFns) {
    if (!fn.body) continue;
    const idNames = new Set(fn.paramShapes.filter(s => BOLA_RESOURCE_ID_RE_PY.test(s.name)).map(s => s.name));
    if (idNames.size === 0) continue;
    const candidates = collectBolaCandidatesPy(fn.body, idNames);
    if (candidates.length === 0) continue;
    const baseSeverity: "medium" | "high" = BOLA_READ_NAME_RE_PY.test(name) ? "medium" : "high";
    const principalNames = collectBolaPrincipalNamesPy(fn.body);
    // `@jwt_auth_required def put(self, request, order_id, user=None)`: the decorator hands the authenticated user in as `user`
    if (hasAuthenticationDecoratorPy(fn.body)) for (const s of fn.paramShapes) if (isPrincipalParamName(s.name)) principalNames.add(s.name);
    const decoratorGuards = bolaDecoratorGuardKindsPy(fn.body);
    for (const c of candidates) {
      const fnNode = c.node.childForFieldName("function");
      const method = fnNode?.type === "attribute" ? (attributeParts(fnNode).attribute ?? "") : (fnNode?.text ?? "");
      const mutates = isMutatingLookup(method);
      const recordVar = bolaResultVarOfPy(c.node);
      const ctx: BolaCtxPy = { idNames, principalNames, recordNames: new Set(recordVar ? [recordVar] : []) };

      // What, if anything, establishes that THIS principal may touch THIS object?
      const evidence = new Map<AuthzKind, string>();
      const add = (kind: AuthzKind, why: string) => { if (!evidence.has(kind)) evidence.set(kind, why); };
      for (const [kind, why] of decoratorGuards) add(kind, why);
      if (bolaOwnershipDominatesPy(c.node, ctx, fn.body)) add("ownership", "the id is compared to the authenticated principal before the lookup");
      if (pyCallScopedToPrincipal(c.node, ctx)) add("ownership", "the principal is part of the lookup's own filter");
      if (!mutates && recordVar && bolaPostCheckProtectsPy(c.node, { ...ctx, recordOnly: true }, fn.body)) add("ownership", "the loaded record's owner is compared to the principal before it is used");
      const guard = bolaGuardClauseKindPy(c.node, ctx, fn.body, !mutates);
      if (guard) add(guard.kind, guard.note);

      const line = c.node.startPosition.row + 1;
      const verdict = authzVerdict(new Set(evidence.keys()));
      if (verdict === "proven") continue;
      const key = `bola-missing-ownership-check:${line}`;
      if (seen.has(key)) continue;
      seen.add(key);
      const roleOnly = verdict === "role-only";
      // the id parameter -> the lookup it keys -> the first use of the record the lookup returned
      const def = fn.body.parent;
      const paramNode = def?.childForFieldName("parameters")?.namedChildren.find(p => !!p && paramNameOf(p) === c.sourceExpr);
      const trace: TraceStep[] = [];
      if (paramNode) trace.push({ file: filePath, line: paramNode.startPosition.row + 1, kind: "source", label: c.sourceExpr, snippet: c.sourceExpr });
      trace.push({ file: filePath, line, kind: "call", label: `${c.sinkExpr}(…) looks the object up by it`, snippet: c.node.text.replace(/\s+/g, " ").slice(0, 100) });
      let use: SyntaxNode | null = null;
      if (recordVar) {
        const visitUse = (n: SyntaxNode) => {
          if (use) return;
          if (n.type === "call" && n.startPosition.row + 1 > line) {
            const f = n.childForFieldName("function");
            if (f?.type === "attribute" && f.childForFieldName("object")?.text === recordVar) { use = n; return; }
          }
          for (const k of n.namedChildren) if (k) visitUse(k);
        };
        visitUse(fn.body);
      }
      const useNode = use as SyntaxNode | null;
      if (useNode) trace.push({ file: filePath, line: useNode.startPosition.row + 1, kind: "sink", label: `${recordVar}.${useNode.childForFieldName("function")?.childForFieldName("attribute")?.text ?? ""}(…)`, snippet: useNode.text.replace(/\s+/g, " ").slice(0, 100) });
      else trace.push({ file: filePath, line, kind: "sink", label: c.sinkExpr, snippet: c.sinkExpr });
      findings.push({
        id: "bola-missing-ownership-check", line, sourceExpr: c.sourceExpr, sinkExpr: c.sinkExpr, trace,
        severityOverride: roleOnly ? "medium" : baseSeverity,
        detail: roleOnly
          ? `Resource identifier '${c.sourceExpr}' reaches ${c.sinkExpr}(...) behind a role/permission check (${evidence.get("role")}), but nothing establishes that the caller owns THIS object — a role limits who can reach the view, not which objects they may read or change`
          : `Resource identifier '${c.sourceExpr}' reaches ${c.sinkExpr}(...) with no comparison against the authenticated principal (request.user/current_user) anywhere on the path that reaches it — real per-parameter AST evidence, not a keyword-proximity guess`,
      });
    }
  }
}

/** A string-building expression as ordered literal / opaque parts: f-strings, implicit concatenation and `+` chains are split, anything else is one opaque operand. Shared by every sink-shape position model (URL, SQL, ...). */
function decomposeConcatExprPy(node: SyntaxNode): UrlPart<SyntaxNode>[] {
  while (node.type === "parenthesized_expression" && node.namedChildren[0]) node = node.namedChildren[0]!;
  if (node.type === "string") {
    const parts: UrlPart<SyntaxNode>[] = [];
    for (const c of node.namedChildren) {
      if (!c) continue;
      if (c.type === "string_content" || c.type === "escape_sequence") parts.push({ kind: "literal", text: c.text });
      else if (c.type === "interpolation") {
        const e = c.childForFieldName("expression");
        if (e) parts.push(...decomposeConcatExprPy(e));
      }
    }
    return parts;
  }
  if (node.type === "concatenated_string") return node.namedChildren.flatMap(c => (c ? decomposeConcatExprPy(c) : []));
  if (node.type === "binary_operator" && node.childForFieldName("operator")?.text === "+") {
    const l = node.childForFieldName("left"), r = node.childForFieldName("right");
    if (l && r) return [...decomposeConcatExprPy(l), ...decomposeConcatExprPy(r)];
  }
  return [{ kind: "opaque", node }];
}

// subprocess.call/run/Popen/check_output/check_call(argv_list): with shell=False (the safe idiom), each argv
// LIST ELEMENT is its own argument -- no shell in between, so shlex.quote does nothing for it. Only a literal
// '--' element, or a literal prefix within the element itself, rules out the attacker choosing a leading '-'
// that the target program reads as a flag instead of data. See taint/sinkShape.ts.
const ARGV_LIST_SINK_TAILS_PY = new Set(["call", "run", "Popen", "check_output", "check_call"]);

/** The first argv-list element (if any) an attacker could make start with `-`, for a subprocess.*(list) call --
 * shared by the main scan's checkArgumentInjectionPy and the cross-file summary walk's directSinkHitPy. */
function findArgumentInjectionCulpritPy(
  node: SyntaxNode, importMap: Map<string, string>, maskOf: (n: SyntaxNode) => number,
): { culprit: SyntaxNode; calleeName: string } | null {
  const fnNode = node.childForFieldName("function");
  const text = fnNode ? calleeTextPy(fnNode) : null;
  if (!text) return null;
  const parts = text.split(".");
  const resolvedModule = importMap.get(parts[0]) ?? parts[0];
  if (parts[0] !== "subprocess" && resolvedModule !== "subprocess") return null;
  const tail = parts[parts.length - 1];
  if (!ARGV_LIST_SINK_TAILS_PY.has(tail)) return null;
  const args = argListOf(node);
  const first = args.filter(a => a.type !== "keyword_argument")[0];
  if (!first || (first.type !== "list" && first.type !== "tuple") || hasShellTrue(args)) return null;
  const elements = first.namedChildren.filter((c): c is SyntaxNode => !!c);
  let pastDashDash = false;
  for (const el of elements.slice(1)) {   // element 0 is the executable, a different concern
    if (el.type === "string" && el.namedChildren.find(c => c?.type === "string_content")?.text === "--") {
      pastDashDash = true; continue;
    }
    if (pastDashDash) continue;
    const assessment = assessArgumentInjection(decomposeConcatExprPy(el), maskOf);
    if (assessment.verdict === "vulnerable") return { culprit: assessment.culprit!, calleeName: text };
  }
  return null;
}

function sourceLabelPy(node: SyntaxNode): string {
  return node.text.replace(/\s+/g, " ").slice(0, 60);
}

/** Collects every function_definition (module-level and class methods -- more real coverage for the interprocedural/sink engine's own purposes; only findEnclosingFunctionNamePy restricts to module-level for callGraph.ts compatibility). */
/** Methods of top-level classes: `bound` unless @staticmethod (the first parameter is self/cls). */
function classMethodsPy(root: SyntaxNode): Array<{ cls: string; name: string; fn: LocalFn; bound: boolean }> {
  const out: Array<{ cls: string; name: string; fn: LocalFn; bound: boolean }> = [];
  for (const top of root.namedChildren) {
    const cls = top?.type === "decorated_definition" ? top.namedChildren.find(c => c?.type === "class_definition") : top;
    if (cls?.type !== "class_definition") continue;
    const clsName = cls.childForFieldName("name")?.text;
    const body = cls.childForFieldName("body");
    if (!clsName || !body) continue;
    for (const member of body.namedChildren) {
      if (!member) continue;
      const decorators = member.type === "decorated_definition" ? member.namedChildren.filter(c => c?.type === "decorator").map(c => c!.text) : [];
      const def = member.type === "decorated_definition" ? member.namedChildren.find(c => c?.type === "function_definition") : member;
      if (def?.type !== "function_definition") continue;
      const name = def.childForFieldName("name")?.text;
      const fnBody = def.childForFieldName("body");
      if (!name || !fnBody || name.startsWith("__")) continue;
      const shapes = paramShapesOfPy(def);
      // bound = takes the instance/class first. A method with no `self`/`cls` (called on the class, `Frontend.test_connection(url)`)
      // binds its arguments from the first parameter, like a @staticmethod
      const bound = !decorators.some(d => /^@staticmethod\b/.test(d)) && (shapes[0]?.name === "self" || shapes[0]?.name === "cls");
      out.push({ cls: clsName, name, fn: { paramShapes: shapes, body: fnBody }, bound });
    }
  }
  return out;
}

/** Method name -> argument index (after `self`) -> the classes that survive from that argument to the return. */
export type PassMethodsPy = ReadonlyMap<string, ReadonlyMap<number, number>>;

/**
 * Cross-file PASS-THROUGH methods: for every instance method of this file's classes (`Thing1.doSomething(self, x)`),
 * which arguments reach its return value. scanner.ts keeps a name only when every batch definition of it passes the
 * same argument through (a factory-made object may be any of them), so `thing.doSomething(param)` carries `param`.
 * A method passing nothing through is listed too (empty), so it vetoes its name.
 */
export function computePassMethodsPy(content: string, filePath: string, presparsed?: SyntaxNode | null): Array<[string, Array<[number, number]>]> {
  const out: Array<[string, Array<[number, number]>]> = [];
  try {
    const root = presparsed ?? parsePythonSourceSync(content, filePath);
    if (!root) return out;
    const localFns = collectLocalFunctionsPy(root);
    const propagating = buildPropagatingMapPy(localFns, root);
    for (const m of classMethodsPy(root)) {
      if (!m.bound || PY_BUILTIN_METHOD_NAMES.has(m.name)) continue;
      const shift = m.fn.paramShapes[0]?.name === "self" || m.fn.paramShapes[0]?.name === "cls" ? 1 : 0;
      const found = computeReturnTaintPropagatingPy(m.fn, localFns, propagating, root);
      out.push([m.name, [...found].filter(([i]) => i >= shift).map(([i, mask]) => [i - shift, mask] as [number, number])]);
    }
  } catch (err) {
    console.error(`[astTaintPython] threw computing pass-through methods for ${filePath}:`, err);
    recordEngineFailure(filePath, "analysis-failed");
  }
  return out;
}

/**
 * Cross-file request SOURCES: this file's module-level functions and class methods whose return value is request
 * data even when called with nothing tainted -- `def get_param(name): return request.args.get(name)`, or a wrapper
 * class `request_wrapper(request)` whose `get_form_parameter(name)` returns `self.request.form.get(name)`. Names are
 * `func` / `Class.method`; scanner.ts prefixes the module path. A method returning a constant (`get_safe_value`) is
 * not listed, so calls to it stay clean.
 */
export function computeSourceFunctionsPy(content: string, filePath: string, presparsed?: SyntaxNode | null): Array<[string, number]> {
  const out: Array<[string, number]> = [];
  try {
    const root = presparsed ?? parsePythonSourceSync(content, filePath);
    if (!root) return out;
    const localFns = collectLocalFunctionsPy(root);
    const propagating = buildPropagatingMapPy(localFns, root);
    // the classes still dangerous in what the function returns (a cookie value: everything but NoSQL)
    const returnedMask = (fn: LocalFn): number => {
      let mask = 0;
      const walker = createWalkerPy({ localFns, propagating, root, descendFunctions: false, onReturn: (expr, env, tm) => { mask |= tm(expr, env); } });
      walker.walk(fn.body, new Map(), false);
      return mask & ALL;
    };
    for (const name of moduleLevelFunctionNamesPy(root)) {
      const fn = localFns.get(name);
      const m = fn ? returnedMask(fn) : 0;
      if (m) out.push([name, m]);
    }
    for (const m of classMethodsPy(root)) {
      const mask = returnedMask(m.fn);
      if (mask) out.push([`${m.cls}.${m.name}`, mask]);
    }
  } catch (err) {
    console.error(`[astTaintPython] threw computing source functions for ${filePath}:`, err);
    recordEngineFailure(filePath, "analysis-failed");
  }
  return out;
}

/**
 * Resolves a call against the batch's cross-file request sources (computeSourceFunctionsPy, prefixed by module):
 * `pkg.helpers.get_param(...)` / `get_param(...)` (from-imported), or a method on an instance built from an imported
 * class -- `w = helpers.separate_request.request_wrapper(request); w.get_form_parameter("x")`.
 */
function makeSourceCallResolverPy(sourceFns: ReadonlyMap<string, number>, edges: readonly ImportEdgePy[]) {
  // local name -> what it names: `from m import f [as g]` -> m.f, `import a.b as c` -> a.b
  const bound = new Map<string, string>();
  for (const e of edges) {
    const fq = e.namespace ? e.dotted : `${e.dotted}.${e.importedName}`;
    if (fq) bound.set(e.localName, fq);
  }
  const qualify = (text: string): string => {
    const [head, ...rest] = text.split(".");
    const fq = bound.get(head);
    return fq ? [fq, ...rest].join(".") : text;
  };
  // the mask a known helper returns (0: not a known helper)
  const known = (fq: string): number => {
    const direct = sourceFns.get(fq);
    if (direct) return direct;
    for (const [k, m] of sourceFns) if (k.endsWith(`.${fq}`)) return m;
    return 0;
  };
  return (call: SyntaxNode): number => {
    const fn = call.childForFieldName("function");
    if (!fn) return 0;
    const text = calleeTextPy(fn);
    const byName = text && text.includes(".") ? known(qualify(text)) : 0;
    if (byName) return byName;
    if (fn.type === "identifier" && bound.has(fn.text)) { const m = known(qualify(fn.text)); if (m) return m; }
    if (fn.type !== "attribute") return 0;
    const { object, attribute } = attributeParts(fn);
    if (object?.type !== "identifier" || !attribute) return 0;
    // the instance's constructor, in the same function
    let scope: SyntaxNode | null = call.parent;
    while (scope && scope.type !== "function_definition" && scope.type !== "module") scope = scope.parent;
    let ctor: string | null = null;
    const visit = (n: SyntaxNode) => {
      if (ctor || (n !== scope && n.type === "function_definition")) return;
      if (n.type === "assignment" && n.childForFieldName("left")?.text === object.text && n.startIndex < call.startIndex) {
        const r = n.childForFieldName("right");
        const rf = r?.type === "call" ? r.childForFieldName("function") : null;
        ctor = rf ? calleeTextPy(rf) : null;
      }
      for (const c of n.namedChildren) if (c) visit(c);
    };
    if (scope) visit(scope);
    return ctor ? known(`${qualify(ctor)}.${attribute}`) : 0;
  };
}

/** `user_service = UserService()` at module level: class name -> the instance names that expose its methods. */
function moduleLevelInstancesPy(root: SyntaxNode): Map<string, string[]> {
  const out = new Map<string, string[]>();
  for (const st of root.namedChildren) {
    const a = st?.type === "expression_statement" ? st.namedChildren[0] : null;
    if (a?.type !== "assignment") continue;
    const left = a.childForFieldName("left");
    const cls = constructedClassPy(a.childForFieldName("right"));
    if (left?.type === "identifier" && cls) out.set(cls, [...(out.get(cls) ?? []), left.text]);
  }
  return out;
}

/** `self.<field> = <expr>` statements of a constructor body (top level of the body, any nesting of the value). */
function selfFieldWritesPy(init: LocalFn): SyntaxNode[] {
  const out: SyntaxNode[] = [];
  const v = (n: SyntaxNode) => {
    if (n.type === "function_definition" || n.type === "lambda") return;
    if (n.type === "assignment") {
      const left = n.childForFieldName("left");
      if (left?.type === "attribute" && left.childForFieldName("object")?.text === "self" && n.childForFieldName("right")) out.push(n);
    }
    for (const c of n.namedChildren) if (c) v(c);
  };
  v(init.body);
  return out;
}
/** Which constructor arguments (0 = the first after `self`) a class keeps in its fields: `RequestModel(path)` whose
 * `__init__` does `self.metadata = {"files": [path]}` holds `path`. */
/**
 * `h = Holder("ls")`: true when Holder is a class of this file whose fields are written ONLY by its __init__ (from its
 * parameters), every argument it keeps is a proven constant, and `h` is afterwards only ever READ as `h.field` in this
 * function (never called, passed on, assigned into or rebound), so nothing else can put input into it.
 */
function constantInstancePy(
  left: SyntaxNode, right: SyntaxNode, env: Env, localFns: ReadonlyMap<string, LocalFn>,
  proven: (n: SyntaxNode | null, env: Env) => boolean,
): boolean {
  if (right.type !== "call") return false;
  const fn = right.childForFieldName("function");
  const init = fn?.type === "identifier" ? localFns.get(`${fn.text}.__init__`) : undefined;
  if (!init) return false;
  const kept = constructorKeptArgsPy(init);
  if (!kept.length) return false;
  const args = right.childForFieldName("arguments")?.namedChildren.filter((c): c is SyntaxNode => !!c) ?? [];
  if (args.some(a => a.type === "keyword_argument" || a.type === "list_splat" || a.type === "dictionary_splat")) return false;
  if (!kept.every(i => !!args[i] && proven(args[i], env))) return false;
  // no other method of the class writes a field
  let def: SyntaxNode | null = init.body.parent;
  while (def && def.type !== "class_definition") def = def.parent;
  if (!def) return false;
  let rewrites = false;
  const scan = (n: SyntaxNode, inInit: boolean) => {
    if (rewrites) return;
    if (n.type === "function_definition") inInit = n.childForFieldName("name")?.text === "__init__";
    if (!inInit && (n.type === "assignment" || n.type === "augmented_assignment")) {
      const l = n.childForFieldName("left");
      if (l?.type === "attribute" && l.childForFieldName("object")?.text === "self") { rewrites = true; return; }
    }
    for (const c of n.namedChildren) if (c) scan(c, inInit);
  };
  scan(def, false);
  if (rewrites) return false;
  // `h` is only ever read as `h.field` in the enclosing function
  const scope = enclosingFunctionPy(left) ?? left.tree.rootNode;
  let touched = false;
  const uses = (n: SyntaxNode) => {
    if (touched) return;
    if (n.type === "identifier" && n.text === left.text && n.startIndex !== left.startIndex) {
      const p = n.parent;
      const fieldRead = p?.type === "attribute" && p.childForFieldName("object")?.startIndex === n.startIndex
        && p.parent?.type !== "call" && !(p.parent?.type === "assignment" && p.parent.childForFieldName("left")?.startIndex === p.startIndex)
        && p.parent?.type !== "augmented_assignment" && p.parent?.type !== "delete_statement";
      if (!fieldRead) touched = true;
      return;
    }
    for (const c of n.namedChildren) if (c) uses(c);
  };
  uses(scope);
  return !touched;
}

function constructorKeptArgsPy(init: LocalFn): number[] {
  const names = new Set<string>();
  const ids = (n: SyntaxNode) => { if (n.type === "identifier") names.add(n.text); for (const c of n.namedChildren) if (c) ids(c); };
  for (const w of selfFieldWritesPy(init)) ids(w.childForFieldName("right")!);
  const params = init.paramShapes.filter(s => s.name !== "self");
  return params.filter(p => names.has(p.name)).map(p => p.index - (init.paramShapes[0]?.name === "self" ? 1 : 0));
}

/** The class a `def` is a method of, or null. */
function enclosingClassNamePy(def: SyntaxNode): string | null {
  let p = def.parent;
  if (p?.type === "decorated_definition") p = p.parent;
  const cls = p?.type === "block" ? p.parent : null;
  return cls?.type === "class_definition" ? cls.childForFieldName("name")?.text ?? null : null;
}

/** The `Class.method` key a method call resolves to when its receiver says which class it is: `Fetcher().fetch(x)`,
 * or `self.send(x)` inside class Fetcher -- a bare name may belong to another function (a route also called `fetch`). */
function methodKeyPy(fnNode: SyntaxNode | null, localFns: ReadonlyMap<string, LocalFn>): string | null {
  if (fnNode?.type !== "attribute") return null;
  const obj = fnNode.childForFieldName("object"), attr = fnNode.childForFieldName("attribute")?.text;
  if (!obj || !attr) return null;
  let cls: string | null = null;
  if (obj.type === "call" && obj.childForFieldName("function")?.type === "identifier") cls = obj.childForFieldName("function")!.text;
  else if (obj.type === "identifier" && obj.text === "self") {
    for (let p = fnNode.parent; p; p = p.parent) if (p.type === "function_definition") { cls = enclosingClassNamePy(p); break; }
  }
  return cls && localFns.has(`${cls}.${attr}`) ? `${cls}.${attr}` : null;
}

function collectLocalFunctionsPy(root: SyntaxNode): Map<string, LocalFn> {
  const fns = new Map<string, LocalFn>();
  const nested = new Map<string, LocalFn[]>();
  const methods = new Map<string, LocalFn[]>();
  const visit = (node: SyntaxNode, insideFunction: boolean) => {
    let inside = insideFunction;
    if (node.type === "function_definition") {
      const name = node.childForFieldName("name")?.text;
      const body = node.childForFieldName("body");
      if (name && body) {
        const cls = enclosingClassNamePy(node);
        const decorators = node.parent?.type === "decorated_definition" ? node.parent.namedChildren.filter(c => c?.type === "decorator").map(c => c!.text) : [];
        const deco = decorators.some(d => /^@\s*staticmethod\b/.test(d)) ? "static" : decorators.some(d => /^@\s*classmethod\b/.test(d)) ? "class" : undefined;
        const lf: LocalFn = { paramShapes: paramShapesOfPy(node), body, kind: cls ? "method" : insideFunction ? "nested" : "function", cls: cls ?? undefined, deco };
        if (cls) {
          fns.set(`${cls}.${name}`, lf);
          methods.set(name, [...(methods.get(name) ?? []), lf]);
        } else if (insideFunction) nested.set(name, [...(nested.get(name) ?? []), lf]);
        else fns.set(name, lf);                       // a later module-level definition replaces an earlier one, as in Python
      }
      inside = true;
    }
    for (const child of node.namedChildren) if (child) visit(child, inside);
  };
  visit(root, false);
  // a nested function is reachable by its bare name only when that name is unambiguous in the file
  for (const [name, defs] of nested) if (defs.length === 1 && !fns.has(name)) fns.set(name, defs[0]);
  // a method also answers to its bare name when exactly one definition in the file has that name
  for (const [name, defs] of methods) if (defs.length === 1 && !fns.has(name)) fns.set(name, defs[0]);
  return fns;
}

const SEVERITY: Record<AstTaintPyId, "critical" | "high" | "medium"> = {
  "sql-injection": "critical", "command-injection": "critical", "ssrf": "critical",
  "path-traversal": "critical", "ssti": "critical", "open-redirect": "medium",
  "xss": "critical", "header-injection": "high", "nosql-injection": "critical", "ldap-injection": "critical",
  "xpath-injection": "critical", "redos": "high", "eval-exec": "critical", "insecure-deserialization": "critical",
  "mass-assignment": "high", "timing-attack": "medium", "jwt-none-alg": "critical",
  // Fallback only -- collectBolaFindingsPy always passes a severityOverride (medium for a read-shaped
  // function name, high otherwise), same convention as every other engine's BOLA detector.
  "bola-missing-ownership-check": "high", "argument-injection": "high", "xxe": "high", "trust-boundary": "medium", "log-injection": "medium",
};
const LABEL: Record<AstTaintPyId, string> = {
  "sql-injection": "SQL Injection", "command-injection": "Command Injection",
  "ssrf": "Server-Side Request Forgery", "path-traversal": "Path Traversal",
  "ssti": "Server-Side Template Injection", "open-redirect": "Open Redirect",
  "xss": "Reflected XSS", "header-injection": "HTTP Header Injection", "nosql-injection": "NoSQL Injection",
  "ldap-injection": "LDAP Injection", "xpath-injection": "XPath Injection", "redos": "ReDoS — Regex DoS",
  "eval-exec": "Arbitrary Code Execution", "insecure-deserialization": "Insecure Deserialization",
  "mass-assignment": "Mass Assignment", "timing-attack": "Timing Attack", "jwt-none-alg": "JWT Signature Not Verified",
  "bola-missing-ownership-check": "Broken Object Level Authorization (AST-verified)", "argument-injection": "Argument Injection",
  "xxe": "XML External Entity (XXE)", "trust-boundary": "Trust Boundary Violation", "log-injection": "Log Injection",
};

/**
 * webargs (`@use_kwargs({'q': fields.Str()})`, `@use_args(schema)`, `@parser.use_kwargs(...)`) parses the request and
 * passes the values in as the view's keyword arguments. The parameters bound that way: every field named in a dict
 * literal schema, or -- with a schema object whose fields aren't visible here -- every parameter; a `**kwargs`
 * receives them all either way.
 */
function webargsParams(fn: SyntaxNode): string[] {
  const parent = fn.parent;
  if (!parent || parent.type !== "decorated_definition") return [];
  const deco = parent.namedChildren.filter(c => c?.type === "decorator" && /^@\s*(?:\w+\.)*use_(?:kwargs|args)\s*\(/.test(c.text)) as SyntaxNode[];
  if (deco.length === 0) return [];
  const shapes = paramShapesOfPy(fn);
  const bound = new Set<string>();
  for (const d of deco) {
    const arg = d.text.replace(/^@\s*(?:\w+\.)*use_(?:kwargs|args)\s*\(\s*/, "");
    // (a field the schema types as a number / bool / uuid / date cannot carry an injection payload)
    const keys = arg.startsWith("{")
      ? [...arg.matchAll(/['"](\w+)['"]\s*:\s*((?:\w+\.)*\w+)/g)].filter(m => !/(?:^|\.)(?:Int|Integer|Float|Decimal|Number|Bool|Boolean|UUID|Date|DateTime|Time|TimeDelta)$/.test(m[2])).map(m => m[1])
      : [];
    // (no dict-literal schema: a schema object -- every parameter; a dict of only typed fields -- none)
    if (!arg.startsWith("{")) shapes.forEach(s => bound.add(s.name));
    else {
      keys.forEach(k => bound.add(k));
      // a `**kwargs` collects the schema's fields: request text unless every field is typed
      if (keys.length > 0) for (const s of shapes) if (s.isRest) bound.add(s.name);
    }
  }
  return shapes.map(s => s.name).filter(n => bound.has(n));
}

// Annotation types FastAPI validates into a value that cannot carry an injection payload.
const FASTAPI_SAFE_SCALARS = /^(?:int|float|bool|Decimal|UUID|uuid\.UUID|date|time|datetime|timedelta|datetime\.(?:date|time|datetime|timedelta)|PositiveInt|NegativeInt|conint\(.*\))$/;
// Types FastAPI injects itself: they hold no request text, only accessors on it (`request.query_params` stays a source).
const FASTAPI_INJECTED_TYPES = /^(?:Request|WebSocket|Response|HTTPConnection|BackgroundTasks|SecurityScopes|Session|AsyncSession|Connection|Engine|AsyncEngine)$/;

/** The text of an annotation with `Optional[...]`, `X | None` and `Annotated[X, ...]` peeled to the underlying type. */
function peeledAnnotation(t: string): { type: string; metadata: string } {
  let type = t.replace(/\s+/g, "");
  let metadata = "";
  for (let i = 0; i < 4; i++) {
    const ann = /^(?:typing\.)?Annotated\[(.*)\]$/.exec(type);
    if (ann) {
      // split at the first top-level comma
      let depth = 0, cut = -1;
      for (let k = 0; k < ann[1].length; k++) {
        const ch = ann[1][k];
        if (ch === "[" || ch === "(") depth++; else if (ch === "]" || ch === ")") depth--;
        else if (ch === "," && depth === 0) { cut = k; break; }
      }
      type = cut < 0 ? ann[1] : ann[1].slice(0, cut);
      metadata += cut < 0 ? "" : ann[1].slice(cut + 1);
      continue;
    }
    const opt = /^(?:typing\.)?Optional\[(.*)\]$/.exec(type);
    if (opt) { type = opt[1]; continue; }
    if (/\|None$/.test(type)) { type = type.replace(/\|None$/, ""); continue; }
    if (/^None\|/.test(type)) { type = type.replace(/^None\|/, ""); continue; }
    break;
  }
  return { type, metadata };
}

/**
 * Which parameters of a FastAPI route handler carry request input. A `Depends(...)` / `Security(...)` parameter is
 * produced by the application (a database session, the authenticated principal), not by the request; a parameter
 * annotated with a type FastAPI injects itself, or with a scalar it validates (int, UUID, datetime...), cannot carry
 * a payload. Every other parameter -- plain, `Query`, `Path`, `Body`, `Header`, `Cookie`, `Form`, `File`, a
 * request model, or no annotation at all -- stays attacker input.
 */
function fastApiTaintedParams(fn: SyntaxNode): Set<string> {
  const out = new Set<string>();
  const params = fn.childForFieldName("parameters");
  for (const p of params?.namedChildren ?? []) {
    if (!p) continue;
    const name = paramNameOf(p);
    if (!name || name === "self" || name === "cls") continue;
    const annotation = p.childForFieldName("type")?.text ?? "";
    const value = p.childForFieldName("value")?.text ?? "";
    const { type, metadata } = peeledAnnotation(annotation);
    if (/\b(?:Depends|Security)\(/.test(value) || /\b(?:Depends|Security)\(/.test(metadata)) continue;
    if (FASTAPI_INJECTED_TYPES.test(type.replace(/^.*\./, "")) || FASTAPI_SAFE_SCALARS.test(type)) continue;
    out.add(name);
  }
  return out;
}

/**
 * Celery tasks (`@app.task`, `@shared_task`, `@celery.task(bind=True)`): the arguments a task runs with are whatever its producer queued, which is
 * routinely a request's data, so they are untrusted input to the task body. With `bind=True` the first parameter is the task itself.
 */
function celeryTaskParams(fn: SyntaxNode): Set<string> {
  const out = new Set<string>();
  if (fn.parent?.type !== "decorated_definition") return out;
  const deco = fn.parent.namedChildren.find(c => c?.type === "decorator" && /^@\s*(?:[\w.]+\.)?(?:task|shared_task|periodic_task)\b/.test(c.text));
  if (!deco) return out;
  const bound = /\bbind\s*=\s*True\b/.test(deco.text);
  paramNamesOf(fn).forEach((name, i) => { if (name !== "self" && name !== "cls" && !(bound && i === 0)) out.add(name); });
  return out;
}

function isFastApiHandler(fn: SyntaxNode): boolean {
  const parent = fn.parent;
  if (!parent || parent.type !== "decorated_definition") return false;
  return parent.namedChildren.some(c => c?.type === "decorator" && FASTAPI_DECORATOR_RE.test(c.text));
}

/**
 * Walks the whole tree once: tracks taint through `env`, seeds tainted
 * parameters into same-file callees on tainted call sites (one hop, mirrors
 * Phase 1), and matches sink call expressions against a tainted argument.
 */
export function scanAstTaintPython(
  content: string, filePath: string, presparsed?: SyntaxNode | null,
  // Sinks whose argument was tainted for the sink's class but positively
  // cleared by a sanitizer (see astTaint.ts) -- lets scanner.ts drop the
  // regex layer's duplicate for a flow this engine proved safe.
  suppressedOut?: SuppressedSink[],
  // Cross-file taint analysis (Pass 2) -- see WalkHooksPy.crossFileShapes's own docblock and
  // computeExportTaintSummaryPy below for how scanner.ts builds this.
  crossFileShapes?: Map<string, ParamShape[]>,
  // Parameter -> sink facts for imported names (see ParamSinkFact): a call whose tainted argument reaches a
  // sink INSIDE the imported function's body is reported at the call site.
  crossFileSinks?: Map<string, { sinks: ParamSinkFact[]; fromModule: string }>,
  // Stored/second-order provenance (Django ORM) -- see taintCore.ts's own docblock. Optional, same
  // "existing callers unaffected" shape as suppressedOut.
  storedProvenance?: StoredProvenanceIO,
  // Batch-wide helpers that return request data (computeSourceFunctionsPy, module-qualified by scanner.ts).
  sourceFns?: ReadonlyMap<string, number>,
  // Batch-wide pass-through methods (computePassMethodsPy, combined by scanner.ts).
  passMethods?: PassMethodsPy,
): AstTaintPyFinding[] {
  try {
    const root = presparsed ?? parsePythonSourceSync(content, filePath);
    if (!root) return [];

    const importMap = buildImportMapPy(root);
    const sourceCall = sourceFns && sourceFns.size > 0 ? makeSourceCallResolverPy(sourceFns, collectImportEdgesPy(root)) : undefined;
    const localFns = collectLocalFunctionsPy(root);
    const propagating = buildPropagatingMapPy(localFns, root, crossFileShapes);

    // Module-scope container memory: taint appended/stored into a module-level list/dict by one function
    // is visible to every function that reads it back (stored XSS, second-order SQL).
    const sticky = new Map<string, number>();
    let stickyDirty = false;
    const modulePyNames = new Set<string>();
    for (const st of root.namedChildren) {
      if (st?.type !== "expression_statement") continue;
      const a = st.namedChildren[0];
      if (a?.type === "assignment") for (const id of bindingIdentifiersPy(a.childForFieldName("left"))) modulePyNames.add(id);
    }
    // Flask's `g` is per-request state a before_request hook fills and a view reads: shared across the functions of the file like a module global
    const flaskImport = /^\s*from\s+flask\s+import\s+(\([^)]*\)|[^\n]*)/m.exec(root.text);
    if (flaskImport && /\bg\b/.test(flaskImport[1])) modulePyNames.add("g");
    // `run = eval` / `fn = globals().get(name)` -- aliases of dangerous callees
    const evalAliases = new Set<string>();
    const dynDispatch = new Map<string, SyntaxNode>();
    const collectAliases = (n: SyntaxNode) => {
      if (n.type === "assignment") {
        const left = n.childForFieldName("left");
        const right = n.childForFieldName("right");
        if (left?.type === "identifier" && right) {
          if (right.type === "identifier" && (right.text === "eval" || right.text === "exec")) evalAliases.add(left.text);
          else if (right.type === "subscript" && isGlobalsLookupPy(right.childForFieldName("value"))) {
            const idx = right.childForFieldName("subscript");
            if (idx) dynDispatch.set(left.text, idx);
          } else if (right.type === "call") {
            const f = right.childForFieldName("function");
            if (f?.type === "attribute" && isGlobalsLookupPy(attributeParts(f).object) && attributeParts(f).attribute === "get") {
              const a0 = argListOf(right)[0];
              if (a0) dynDispatch.set(left.text, a0);
            }
          }
        }
      }
      for (const c of n.namedChildren) if (c) collectAliases(c);
    };
    collectAliases(root);
    // variables holding a Response object (returning one is not returning attacker HTML as a string)
    const responseObjects = new Set<string>();
    // A response built by a NON-HTML constructor (JsonResponse, jsonify, a redirect, a file) is just as much a response object:
    // `response = JsonResponse({"origin": origin}); response["X"] = origin; return response` returns JSON, not an HTML body.
    const hasResponseCtor = (n: SyntaxNode): boolean => {
      if (n.type === "call") {
        const f = n.childForFieldName("function");
        const name = f ? (calleeTextPy(f) ?? "") : "";
        if (f && (XSS_RESPONSES_PY.has(name) || NON_HTML_RESPONSE_CTORS_PY.has(name))) return true;
      }
      return n.namedChildren.some(c => !!c && hasResponseCtor(c));
    };
    const collectResponseObjects = (n: SyntaxNode) => {
      if (n.type === "assignment") {
        const left = n.childForFieldName("left");
        const right = n.childForFieldName("right");
        if (left?.type === "identifier" && right && hasResponseCtor(right)) responseObjects.add(left.text);
      }
      for (const c of n.namedChildren) if (c) collectResponseObjects(c);
    };
    collectResponseObjects(root);

    const STR_METHODS = new Set(["join", "format", "strip", "lstrip", "rstrip", "lower", "upper", "title", "replace", "capitalize", "decode", "removeprefix", "removesuffix", "center", "ljust", "rjust", "zfill"]);
    /** Could this returned expression be a STRING body (as opposed to a dict/list/object that Flask would serialize)? */
    const isStringyReturn = (e: SyntaxNode, depth = 0): boolean => {
      switch (e.type) {
        case "string": case "concatenated_string": case "binary_operator": return true;
        case "identifier": return depth === 0 && !responseObjects.has(e.text);
        case "attribute": case "subscript": case "await": return depth === 0;
        case "parenthesized_expression": return !!e.namedChildren[0] && isStringyReturn(e.namedChildren[0], depth);
        case "conditional_expression": return [e.namedChildren[0], e.namedChildren[2]].some(a => !!a && isStringyReturn(a, depth));
        case "boolean_operator": return [e.childForFieldName("left"), e.childForFieldName("right")].some(a => !!a && isStringyReturn(a, depth));
        case "call": {
          const f = e.childForFieldName("function");
          if (!f) return false;
          if (f.type === "attribute") return STR_METHODS.has(attributeParts(f).attribute ?? "");
          const name = f.type === "identifier" ? f.text : null;
          if (name === "str" || name === "repr") return true;
          // a local helper whose every return is string-shaped
          const callee = name ? localFns.get(name) : null;
          if (callee && depth < 2) {
            const rets: SyntaxNode[] = [];
            const find = (n: SyntaxNode) => {
              if (n.type === "function_definition" || n.type === "lambda") return;
              if (n.type === "return_statement" && n.namedChildren[0]) rets.push(n.namedChildren[0]);
              for (const c of n.namedChildren) if (c) find(c);
            };
            find(callee.body);
            return rets.length > 0 && rets.every(r => isStringyReturn(r, depth + 1));
          }
          return false;
        }
        default: return false;
      }
    };

    // the initializer an identifier was last assigned from (lets an f-string held in a variable be inspected at the sink)
    const lastAssigned = new Map<string, SyntaxNode>();
    /** An HTML-escaped value interpolated inside a <script> block is still injectable (escaping is context-blind). */
    const escapedInScriptContext = (arg: SyntaxNode, env: Env, mask: TaintMaskFnPy): boolean => {
      let node: SyntaxNode | undefined = arg;
      if (node.type === "identifier") node = lastAssigned.get(node.text);
      if (!node || node.type !== "string") return false;
      let text = "";
      for (const c of node.namedChildren) {
        if (!c) continue;
        if (c.type === "string_content") text += c.text;
        else if (c.type === "interpolation") {
          const e = c.childForFieldName("expression");
          if (e && wasCleared(mask(e, env), classOf("xss")) && /<script\b[^>]*>(?:(?!<\/script>)[\s\S])*$/i.test(text)) return true;
          text += "\u0000";
        }
      }
      return false;
    };

    const findings: AstTaintPyFinding[] = [];
    const seen = new Set<string>();
    const lineOf = (node: SyntaxNode): number => node.startPosition.row + 1;

    const emit = (id: AstTaintPyId, node: SyntaxNode, sourceExpr: string, sinkExpr: string, detailOverride?: string) => {
      const line = lineOf(node);
      const key = `${id}:${line}`;
      if (seen.has(key)) return;
      seen.add(key);
      findings.push({
        id, line, sinkExpr, sourceExpr,
        detail: detailOverride ?? `Tainted expression '${sourceExpr}' flows into ${sinkExpr}(...) — real data-flow match, not a line-pattern guess`,
        trace: buildBackwardTraceGeneric(filePath, node, sourceExpr, sinkExpr, pyTraceResolverFor(pyRootOf(node))),
      });
    };

    /** `f"<div title={escaped}>"` (no surrounding quotes): HTML-escaping alone doesn't add the
     * quotes an unquoted attribute value needs -- see astTaint.ts's identical JS/TS check's own
     * docblock for the full reasoning. */
    const escapedInUnquotedAttrContext = (arg: SyntaxNode, env: Env, mask: TaintMaskFnPy): boolean => {
      let node: SyntaxNode | undefined = arg;
      if (node.type === "identifier") node = lastAssigned.get(node.text);
      if (!node || node.type !== "string") return false;
      let text = "";
      for (const c of node.namedChildren) {
        if (!c) continue;
        if (c.type === "string_content") text += c.text;
        else if (c.type === "interpolation") {
          const e = c.childForFieldName("expression");
          if (e && wasCleared(mask(e, env), classOf("xss")) && UNQUOTED_ATTR_CONTEXT_RE_PY.test(text)) return true;
          text += "\\u0000";
        }
      }
      return false;
    };

    // ── Cross-file parameter -> sink facts (consumer side; see ParamSinkFact in taint/taintCore.ts) ──
    // A call `run_query(x)` to an IMPORTED function whose body -- or, through its own calls, another file's
    // body -- sinks that parameter. Reported at THIS call site (the file under review), with the callee's
    // real sink location in the trace. Strict resolution: a bare identifier or `ns.f()` of a namespace import
    // only, so `client.query(x)` is never mistaken for an imported `query`.
    const sinkNamespaces = new Set(
      crossFileSinks && crossFileSinks.size > 0 ? namespaceLocalsPy(root) : [],
    );
    const resolveSinkCallee = makeSinkCalleeResolverPy(sinkNamespaces);
    const emitCrossFileSink = (node: SyntaxNode, arg: SyntaxNode, name: string, fromModule: string, fact: ParamSinkFact) => {
      const line = lineOf(node);
      const key = `${fact.id}:${line}`;
      if (seen.has(key)) return;
      seen.add(key);
      const sinkLabel = `${name}() -> ${fact.sinkExpr}`;
      const via = fact.via.length > 1 ? ` (${fact.via.map(displayFnName).join(" -> ")})` : "";
      // The caller's path to this call (the generic builder closes on the call itself), then the callee's own.
      const callerTrace = buildBackwardTraceGeneric(filePath, node, sourceLabelPy(arg), sinkLabel, pyTraceResolverFor(pyRootOf(node)));
      callerTrace[callerTrace.length - 1] = { ...callerTrace[callerTrace.length - 1], snippet: node.text.replace(/\s+/g, " ").slice(0, 100) };
      const trace = crossFileTrace(callerTrace, name, fact);
      findings.push({
        id: fact.id as AstTaintPyId, line, sinkExpr: sinkLabel, sourceExpr: sourceLabelPy(arg),
        detail: `Tainted expression '${sourceLabelPy(arg)}' is passed to ${name}(...), which reaches ${fact.sinkExpr}(...) at ${fact.file}:${fact.line} [crosses file boundary via "${name}" imported from ${fromModule}${via}] — real data-flow match across files, not a line-pattern guess`,
        trace,
      });
    };
    const checkCrossFileSinks = (node: SyntaxNode, env: Env, taintMask: TaintMaskFnPy) => {
      if (!crossFileSinks || crossFileSinks.size === 0) return;
      const name = resolveKnownCalleePy(node.childForFieldName("function"), crossFileSinks, resolveSinkCallee);
      const info = name ? crossFileSinks.get(name) : undefined;
      if (!name || !info) return;
      const args = argListOf(node);
      for (const fact of info.sinks) {
        for (const a of argsForFactPy(args, fact)) {
          const m = taintMask(a, env);
          if (m & fact.sinkClass) { emitCrossFileSink(node, a, name, info.fromModule, fact); break; }
          if (wasCleared(m, fact.sinkClass)) suppressedOut?.push({ id: fact.id, line: lineOf(node) });
        }
      }
    };

    // fn name -> (tainted param index -> classes tainted at the call site)
    const seededParams = new Map<string, Map<number, number>>();

    const checkArgumentInjectionPy = (node: SyntaxNode, env: Env, taintMask: TaintMaskFnPy) => {
      const found = findArgumentInjectionCulpritPy(node, importMap, n => taintMask(n, env));
      if (!found) return;
      emit("argument-injection", node, sourceLabelPy(found.culprit), found.calleeName,
        `Attacker-controlled value '${sourceLabelPy(found.culprit)}' is passed as its own argv element to ${found.calleeName}(...) with no preceding '--' -- if it starts with '-', the target program reads it as a FLAG, not data (e.g. rsync's --rsh, tar's --checkpoint-action), regardless of shell-quoting`);
    };

    // Sink checks and same-file call-site seeding for one `call` node, with
    // the env at that point. Statement structure, branching, assignments and
    // nested functions are the shared walker's job (createWalkerPy).
    const onCall = (node: SyntaxNode, env: Env, taintMask: TaintMaskFnPy) => {
      checkArgumentInjectionPy(node, env, taintMask);
      checkCrossFileSinks(node, env, taintMask);
      const fnCallee = node.childForFieldName("function");
      // a function chosen from globals() by an attacker-supplied name is then called
      if (fnCallee?.type === "identifier" && dynDispatch.has(fnCallee.text)) {
        const key = dynDispatch.get(fnCallee.text)!;
        if (taintMask(key, env) & classOf("eval-exec")) emit("eval-exec", node, sourceLabelPy(key), "dynamic globals() function call");
      }
      // attacker-controlled FORMAT STRING: "{user.__class__...}".format(...)
      if (fnCallee?.type === "attribute" && attributeParts(fnCallee).attribute === "format") {
        const recvNode = attributeParts(fnCallee).object;
        if (recvNode && taintMask(recvNode, env) & classOf("ssti")) {
          emit("ssti", node, sourceLabelPy(recvNode), "str.format",
            `Attacker-controlled format string '${sourceLabelPy(recvNode)}' is passed to str.format — replacement fields like {user.__class__.__init__.__globals__} read arbitrary attributes`);
        }
      }
      const match = matchSinkPy(node, importMap, evalAliases);
      if (match) {
        const cls = classOf(match.id);
        let taintedArg: SyntaxNode | undefined;
        let cleared = false;
        let positionCleared: SyntaxNode | undefined;
        let positionEmitted = false;
        if (match.id === "ssrf" && match.args[0]) {
          const url = assessSsrfUrl(decomposeConcatExprPy(match.args[0]), n => taintMask(n, env));
          if (url.verdict === "vulnerable") {
            const culprit = url.culprit!;
            emit("ssrf", node, sourceLabelPy(culprit), match.sinkExpr, url.encoded
              ? `URL-encoded value '${sourceLabelPy(culprit)}' is placed in the host position — encoding does not stop an attacker choosing the host`
              : undefined);
            positionEmitted = true;
          }
          if (url.verdict === "safe") { positionCleared = match.args[0]; cleared = true; }
        }
        if (match.id === "sql-injection" && match.args[0]) {
          const sql = assessSqlInjection(decomposeConcatExprPy(match.args[0]), n => taintMask(n, env));
          if (sql.verdict === "vulnerable") {
            const culprit = sql.culprit!;
            emit("sql-injection", node, sourceLabelPy(culprit), match.sinkExpr, sql.escaped
              ? `Escaped value '${sourceLabelPy(culprit)}' is placed outside a quoted string literal (an identifier, or an unquoted numeric position) — string-escaping only neutralizes characters that break out of a quoted literal`
              : undefined);
            positionEmitted = true;
          }
          if (sql.verdict === "safe") { positionCleared = match.args[0]; cleared = true; }
        }
        for (const a of positionEmitted ? [] : match.args) {
          if (a === positionCleared) continue;   // host pinned by a literal, or the SQL query text already proved safe
          const m = taintMask(a, env);
          if (m & cls) { taintedArg = a; break; }
          if (wasCleared(m, cls)) cleared = true;
        }
        if (taintedArg) emit(match.id, node, sourceLabelPy(taintedArg), match.sinkExpr);
        else if (match.id === "xss" && match.args.some(a => escapedInScriptContext(a, env, taintMask))) {
          const a = match.args.find(x => escapedInScriptContext(x, env, taintMask))!;
          emit("xss", node, sourceLabelPy(a), match.sinkExpr,
            "HTML-escaped value is interpolated inside a <script> block — HTML escaping does not neutralize JavaScript string context (a backslash still breaks out)");
        } else if (match.id === "xss" && match.args.some(a => escapedInUnquotedAttrContext(a, env, taintMask))) {
          const a = match.args.find(x => escapedInUnquotedAttrContext(x, env, taintMask))!;
          emit("xss", node, sourceLabelPy(a), match.sinkExpr,
            "HTML-escaped value is interpolated into an UNQUOTED HTML attribute — HTML escaping doesn't add the missing quotes, so a space still starts a new attribute (e.g. ' onmouseover=alert(1)')");
        } else if (cleared) suppressedOut?.push({ id: match.id, line: lineOf(node) });
        // every exploitable argument is a proven constant: the pattern layer's same-line hit is vetoed too
        else if (match.args.length > 0 && match.args.every(a => provenLiteralPy(a, env))) suppressedOut?.push({ id: match.id, line: lineOf(node) });
      }
      const fnNode = node.childForFieldName("function");
      const seedName = resolveLocalCalleePy(fnNode, localFns);
      if (seedName) {
        const fnName = seedName;
        const fn = localFns.get(fnName)!;
        const shift = selfShift(fn, fnNode?.type === "attribute", fnNode?.type === "attribute" ? attributeParts(fnNode).object : null);
        const args = argListOf(node);
        const taintedIdx = new Map<number, number>();
        for (const shape of fn.paramShapes) {
          if (shape.index < shift) continue;
          let m = 0;
          for (const a of boundArgsPy(args, shape, shift)) m |= taintMask(a, env) & ALL;
          if (m) taintedIdx.set(shape.index, (taintedIdx.get(shape.index) ?? 0) | m);
        }
        if (taintedIdx.size > 0) {
          const existing = seededParams.get(fnName) ?? new Map<number, number>();
          for (const [i, m] of taintedIdx) existing.set(i, (existing.get(i) ?? 0) | m);
          seededParams.set(fnName, existing);
        }
      }
    };

    const SECRET_NAME_RE_PY = /^(?:secret|token|password|passwd|api_?key|hmac|signature|digest|csrf\w*|\w*_?secret|\w*_?token|\w*_?password|\w*_?api_?key)$/i;
    const nameOfOperandPy = (n: SyntaxNode): string | null => {
      if (n.type === "identifier") return n.text;
      if (n.type === "attribute") return attributeParts(n).attribute;
      return null;
    };
    // Flask views registered without a decorator: `bp.add_url_rule("/x", "x", _view)` / `add_url_rule(..., view_func=_view)`
    const registeredViews = new Set<string>();
    const collectRegisteredViews = (n: SyntaxNode) => {
      if (n.type === "call") {
        const f = n.childForFieldName("function");
        if (f?.type === "attribute" && attributeParts(f).attribute === "add_url_rule") {
          const args = argListOf(n);
          const viaKeyword = args.find(a => a.type === "keyword_argument" && a.childForFieldName("name")?.text === "view_func")?.childForFieldName("value");
          const third = args.filter(a => a.type !== "keyword_argument")[2];
          for (const v of [viaKeyword, third]) if (v?.type === "identifier") registeredViews.add(v.text);
        }
      }
      for (const c of n.namedChildren) if (c) collectRegisteredViews(c);
    };
    collectRegisteredViews(root);
    const isRequestHandler = (fn: SyntaxNode): boolean => {
      const deco = fn.parent?.type === "decorated_definition"
        ? fn.parent.namedChildren.filter(c => c?.type === "decorator").map(c => c!.text) : [];
      if (deco.some(t => FASTAPI_DECORATOR_RE.test(t))) return false; // FastAPI serializes returns as JSON
      // a parameter NAMED request is only a handler's in a framework whose handlers return an HTML string; a library
      // helper (`def merge_setting(request_setting, ...)`) or a FastAPI/Starlette dependency returns a value, not a page
      return deco.some(t => /^@\s*\w+(?:\.\w+)*\.route\s*\(/.test(t)) || (HTML_RETURN_FRAMEWORK_RE.test(root.text) && paramNamesOf(fn).some(isRequestName)) || registeredViews.has(fn.childForFieldName("name")?.text ?? "");
    };
    const NON_HTML_RETURNS = new Set([
      "dictionary", "list", "tuple", "set", "list_comprehension", "dictionary_comprehension", "set_comprehension",
      "generator_expression", "integer", "float", "true", "false", "none",
    ]);
    const NON_HTML_CALLEES = new Set(["jsonify", "json.dumps", "redirect", "render_template", "send_file", "abort", "Response", "make_response", "HttpResponse", "HTMLResponse", "JsonResponse"]);

    const recordSticky = (n: SyntaxNode, env: Env, taintMask: TaintMaskFnPy) => {
      let target: SyntaxNode | null = null;
      let mask = 0;
      if (n.type === "call") {
        const f = n.childForFieldName("function");
        if (f?.type === "attribute" && PY_MUTATING_METHODS.has(attributeParts(f).attribute ?? "")) {
          target = rootIdentifierPy(attributeParts(f).object);
          mask = argListOf(n).reduce((m, a) => (a.type === "lambda" ? m : m | taintMask(a, env)), 0);
        }
      } else if (n.type === "assignment" || n.type === "augmented_assignment") {
        const left = n.childForFieldName("left");
        const right = n.childForFieldName("right");
        if (left && right && (left.type === "subscript" || left.type === "attribute" || left.type === "identifier")) {
          target = rootIdentifierPy(left);
          mask = taintMask(right, env);
        }
      }
      if (!target || !(mask & ALL) || !modulePyNames.has(target.text) || isLocalNamePy(target)) return;
      if (!enclosingFunctionPy(n)) return; // only writes made INSIDE a function are cross-request state
      const next = (sticky.get(target.text) ?? 0) | (mask & ALL);
      if (next !== (sticky.get(target.text) ?? 0)) { sticky.set(target.text, next); stickyDirty = true; }
    };

    // Model-instance variable tracking (same-file, one hop): `u = UserModel(name=x)` / `u =
    // UserModel.objects.get(...)` binds u to the model it came from, so a LATER `u.save()` (with no
    // receiver text mentioning the model at all) still knows which model to write to.
    const modelInstanceVarsPy = new Map<string, string>();
    const recordModelInstanceVarPy = (n: SyntaxNode) => {
      if (!storedProvenance || n.type !== "assignment") return;
      const left = n.childForFieldName("left");
      const right = n.childForFieldName("right");
      if (left?.type !== "identifier" || right?.type !== "call") return;
      const fn = right.childForFieldName("function");
      if (fn?.type === "identifier" && storedProvenance.modelReceivers.has(fn.text)) {
        modelInstanceVarsPy.set(left.text, storedProvenance.modelReceivers.get(fn.text)!);
        return;
      }
      if (fn?.type !== "attribute") return;
      const { object: managerExpr, attribute: method } = attributeParts(fn);
      if (!method || managerExpr?.type !== "attribute") return;
      const { object: recv, attribute: manager } = attributeParts(managerExpr);
      if (manager !== "objects" || recv?.type !== "identifier") return;
      if (!MODEL_WRITE_METHODS_PY.has(method) && !MODEL_READ_METHODS_PY.has(method)) return;
      const modelKey = storedProvenance.modelReceivers.get(recv.text);
      if (modelKey !== undefined) modelInstanceVarsPy.set(left.text, modelKey);
    };

    /** Persisting a value to a model this batch can name is a taint SOURCE for whoever reads that model
     * back later -- see taintCore.ts's StoredProvenanceIO docblock. `.save()` on a known model-instance
     * variable folds in whatever taintMask's existing field-sensitive tracking already knows about it
     * (its own base mask plus any `recv.field =` assignments); a direct `objects.create(...)`-style call's
     * payload is its own arguments. */
    const recordModelWritePy = (n: SyntaxNode, env: Env, taintMask: TaintMaskFnPy) => {
      if (!storedProvenance || n.type !== "call") return;
      const fn = n.childForFieldName("function");
      if (fn?.type !== "attribute") return;
      const { object: recv, attribute: method } = attributeParts(fn);
      const fold = (modelKey: string, mask: number) => {
        if (!(mask & ALL)) return;
        storedProvenance.writesOut.set(modelKey, (storedProvenance.writesOut.get(modelKey) ?? 0) | (mask & ALL));
      };
      if (method && MODEL_SAVE_METHODS_PY.has(method) && recv?.type === "identifier") {
        const modelKey = modelInstanceVarsPy.get(recv.text);
        if (modelKey !== undefined) fold(modelKey, taintMask(recv, env));
        return;
      }
      if (!method || !MODEL_WRITE_METHODS_PY.has(method) || recv?.type !== "attribute") return;
      const { object: modelRecv, attribute: manager } = attributeParts(recv);
      if (manager !== "objects" || modelRecv?.type !== "identifier") return;
      const modelKey = storedProvenance.modelReceivers.get(modelRecv.text);
      if (modelKey !== undefined) fold(modelKey, argListOf(n).reduce((m, a) => m | taintMask(a, env), 0));
    };

    const onNode = (n: SyntaxNode, env: Env, taintMask: TaintMaskFnPy) => {
      if (n.type === "assignment") {
        const left = n.childForFieldName("left");
        const right = n.childForFieldName("right");
        if (left?.type === "subscript" && right) {
          const target = left.childForFieldName("value");
          const targetText = target ? calleeTextPy(target) : null;
          // response.headers["X"] = tainted
          if (targetText && (targetText === "headers" || targetText.endsWith(".headers"))) {
            const m = taintMask(right, env);
            if (m & classOf("header-injection")) emit("header-injection", n, sourceLabelPy(right), "response.headers[...]");
            else if (wasCleared(m, classOf("header-injection"))) suppressedOut?.push({ id: "header-injection", line: lineOf(n) });
          }
          // session[k] = v (Flask's session / flask.session, Django's request.session) with the request choosing the
          // key or the value: request data saved as trusted server-side state (CWE-501)
          if (targetText && (targetText === "session" || targetText.endsWith(".session"))) {
            const key = left.childForFieldName("subscript");
            const km = key ? taintMask(key, env) : 0;
            const vm = taintMask(right, env);
            if ((km | vm) & ALL) emit("trust-boundary", n, sourceLabelPy(km & ALL ? key! : right), `${targetText}[...]`);
          }
          // for k, v in tainted.items(): target[k] = v  -- the request decides which keys the object gets
          const idx = left.childForFieldName("subscript");
          if (idx?.type === "identifier" && right.type === "identifier") {
            for (let cur: SyntaxNode | null = n.parent; cur && cur.type !== "function_definition"; cur = cur.parent) {
              if (cur.type !== "for_statement") continue;
              const names = bindingIdentifiersPy(cur.childForFieldName("left"));
              const iter = cur.childForFieldName("right");
              if (names.includes(idx.text) && names.includes(right.text) && iter?.type === "call" &&
                  attributeParts(iter.childForFieldName("function") ?? iter).attribute === "items" &&
                  (taintMask(idx, env) & ALL) && (taintMask(right, env) & ALL)) {
                emit("mass-assignment", n, sourceLabelPy(iter), "dict merge",
                  `Attacker-controlled dictionary '${sourceLabelPy(iter)}' is copied key-by-key onto '${target ? sourceLabelPy(target) : "target"}' — the client decides which keys (role, is_admin, ...) get set; copy an explicit allowlist`);
                break;
              }
            }
          }
        }
      }
      // WTForms `form.populate_obj(model)` in a request handler: a Flask-WTF form binds request.form by itself, and
      // populate_obj copies every submitted field onto the model (role, is_admin... if the form declares them)
      if (n.type === "call") {
        const fnN = n.childForFieldName("function");
        const ap = fnN?.type === "attribute" ? attributeParts(fnN) : null;
        const target = n.childForFieldName("arguments")?.namedChildren.find(c => !!c && c.type !== "keyword_argument");
        const formRhs = ap?.attribute === "populate_obj" && ap.object?.type === "identifier" ? lastAssigned.get(ap.object.text) : undefined;
        const formClass = formRhs?.type === "call" ? formRhs.childForFieldName("function")?.text ?? "" : "";
        let handler: SyntaxNode | null = n.parent;
        while (handler && handler.type !== "function_definition") handler = handler.parent;
        const routed = handler?.parent?.type === "decorated_definition"
          && /\.(?:route|get|post|put|patch)\s*\(/.test(handler.parent.namedChildren.filter(c => c?.type === "decorator").map(c => c!.text).join("\n"));
        if (target && /Form$/.test(formClass) && routed) {
          emit("mass-assignment", n, target.text, "form.populate_obj",
            `${formClass} binds the submitted request form and populate_obj copies every field it declares onto '${target.text}' — the client sets any of them; assign the editable fields explicitly`);
        }
      }
      if (n.type === "comparison_operator") {
        const [l, r] = n.namedChildren;
        const opText = l && r ? n.text.slice(l.endIndex - n.startIndex, r.startIndex - n.startIndex).trim() : "";
        if (l && r && (opText === "==" || opText === "!=")) {
          for (const [secretSide, other] of [[l, r], [r, l]] as const) {
            const name = nameOfOperandPy(secretSide);
            if (!name || !SECRET_NAME_RE_PY.test(name) || isLiteralPy(other)) continue;
            if (taintMask(other, env) & ALL) {
              emit("timing-attack", n, sourceLabelPy(other), "==",
                `Secret '${sourceLabelPy(secretSide)}' is compared to attacker-supplied '${sourceLabelPy(other)}' with an ordinary equality operator — use hmac.compare_digest`);
              break;
            }
          }
        }
      }
      if (n.type === "assignment") {
        const l = n.childForFieldName("left");
        const r = n.childForFieldName("right");
        if (l?.type === "identifier" && r) lastAssigned.set(l.text, r);
      }
      if (n.type === "call" || n.type === "assignment" || n.type === "augmented_assignment") recordSticky(n, env, taintMask);
      if (n.type === "assignment") recordModelInstanceVarPy(n);
      if (n.type === "call") recordModelWritePy(n, env, taintMask);
    };

    // A request handler's returned string IS the HTML response body (Flask): tainted -> reflected XSS
    const onReturn = (expr: SyntaxNode, env: Env, taintMask: TaintMaskFnPy) => {
      const fn = enclosingFunctionPy(expr);
      if (!fn || !isRequestHandler(fn) || NON_HTML_RETURNS.has(expr.type) || !isStringyReturn(expr)) return;
      if (expr.type === "call") {
        const callee = expr.childForFieldName("function");
        if (callee && NON_HTML_CALLEES.has(calleeTextPy(callee) ?? "")) return;
      }
      const m = taintMask(expr, env);
      if (m & classOf("xss")) emit("xss", expr, sourceLabelPy(expr), "handler return value");
    };

    const walker = createWalkerPy({ localFns, propagating, root, descendFunctions: true, onCall, onNode, onReturn, sticky, crossFileShapes, storedProvenance, sourceCall, passMethods });
    const walk = (node: SyntaxNode, env: Env, django: boolean) => walker.walk(node, env, django);

    // A helper that reads a module-level container back (`def load(key): return STATE.get(key)`) returns request
    // input once that container holds some: its summary was built before any was stored, so add it now (index -1).
    const refreshStickyReturns = () => {
      for (const [name, fn] of localFns) {
        let own = 0;
        createWalkerPy({ localFns, propagating, root, descendFunctions: false, sticky, crossFileShapes, sourceCall, passMethods,
          onReturn: (expr, env, tm) => { if (expr) own |= tm(expr, env); } }).walk(fn.body, new Map(), false);
        own &= ALL;
        const cur = propagating.get(name) ?? new Map<number, number>();
        if (!own || ((cur.get(-1) ?? 0) | own) === (cur.get(-1) ?? 0)) continue;
        propagating.set(name, new Map([...cur, [-1, (cur.get(-1) ?? 0) | own]]));
      }
    };
    walk(root, new Map(), false);
    // A container written by a function declared AFTER the one that reads it: walk again with what the
    // first pass learned (findings dedupe by id+line).
    for (let i = 0; i < FIXED_POINT_CAP && stickyDirty; i++) {
      stickyDirty = false;
      refreshStickyReturns();
      walk(root, new Map(), false);
    }

    // A hand-rolled JWT payload decode in a file that never verifies a signature. The evidence is structural, not
    // textual: a function that splits a TOKEN-named value on ".", base64-decodes a part and JSON-parses it, while no
    // call anywhere in the file verifies a signature (library verify/decode, hmac, constant-time compare). A custom
    // verifier is therefore recognised for what it does, whether or not a JWT library is imported, and a base64+JSON
    // parse of some unrelated blob is not a JWT at all (no dotted token being taken apart).
    {
      const calls: SyntaxNode[] = [];
      const fns: SyntaxNode[] = [];
      const collect = (n: SyntaxNode) => {
        if (n.type === "call") calls.push(n);
        if (n.type === "function_definition") fns.push(n);
        for (const c of n.namedChildren) if (c) collect(c);
      };
      collect(root);
      const calleeOf = (c: SyntaxNode) => { const f = c.childForFieldName("function"); return f ? calleeTextPy(f) ?? "" : ""; };
      const VERIFYING = /(?:^|\.)(?:compare_digest|verify|verify_signature|check_signature|decode_complete|checkpw)$|^hmac\.(?:new|digest)$|^jwt\.decode$|^jose\.|^authlib\.|itsdangerous|Serializer$/;
      const verifiesSomewhere = calls.some(c => VERIFYING.test(calleeOf(c)));
      // a JWT / JOSE library imported at all means verification is the library's job somewhere in this file
      const jwtLibraryImported = root.namedChildren.some(n => !!n && (n.type === "import_statement" || n.type === "import_from_statement")
        && /^(?:import|from)\s+(?:jwt|jose|authlib|itsdangerous|jwcrypto)\b/.test(n.text));
      if (!verifiesSomewhere && !jwtLibraryImported) {
        const TOKEN_NAME = /token|jwt|bearer|authorization|credential/i;
        for (const fn of fns) {
          const inFn: SyntaxNode[] = [];
          const gather = (n: SyntaxNode) => { if (n.type === "call") inFn.push(n); for (const c of n.namedChildren) if (c) gather(c); };
          gather(fn);
          const splitsToken = inFn.some(c => {
            const f = c.childForFieldName("function");
            if (f?.type !== "attribute" || attributeParts(f).attribute !== "split") return false;
            const a0 = argListOf(c)[0];
            if (!a0 || a0.type !== "string" || stringLiteralContentPy(a0) !== ".") return false;
            const recv = attributeParts(f).object;
            return !!recv && (TOKEN_NAME.test(recv.text) || isTaintSourceExprPy(recv, true) || (recv.type === "identifier" && paramNamesOf(fn).includes(recv.text)));
          });
          const decodes = inFn.some(c => /(?:^|\.)(?:urlsafe_)?b64decode$/.test(calleeOf(c)));
          const parses = inFn.some(c => /(?:^|\.)loads$/.test(calleeOf(c)));
          if (splitsToken && decodes && parses) {
            emit("jwt-none-alg", fn.childForFieldName("name") ?? fn, "token", "manual JWT decode",
              "JWT payload is base64-decoded and JSON-parsed by hand and nothing in the file verifies a signature — claims (role, sub, ...) are attacker-controlled; use jwt.decode(..., algorithms=[...]) with a key");
          }
        }
      }
    }

    collectBolaFindingsPy(localFns, findings, seen, filePath);

    // Second pass, bounded worklist (see astTaint.ts's identical structure
    // for the full rationale): re-walking a seeded function can itself seed
    // FURTHER functions via the same call-site logic above, discovering a
    // second/third hop -- bounded by MAX_PROPAGATION_ROUNDS_PY rather than
    // left as an unbounded/accidental side effect of Map iteration order.
    const walkedSignaturesPy = new Set<string>();
    for (let outer = 0; outer < FIXED_POINT_CAP; outer++) {
      for (let round = 0; round < MAX_PROPAGATION_ROUNDS_PY; round++) {
        const toWalk = Array.from(seededParams.entries());
        let changed = false;
        for (const [fnName, idxSet] of toWalk) {
          const fn = localFns.get(fnName);
          if (!fn) continue;
          const signature = `${fnName}:${[...idxSet].sort((a, b) => a[0] - b[0]).map(([i, m]) => `${i}=${m}`).join(",")}`;
          if (walkedSignaturesPy.has(signature)) continue;
          walkedSignaturesPy.add(signature);
          changed = true;
          const env: Env = new Map();
          for (const [idx, m] of idxSet) {
            const shape = fn.paramShapes[idx];
            if (shape) env.set(shape.name, m);
          }
          walk(fn.body, env, false);
        }
        if (!changed) break;
      }
      // A helper walked with a tainted argument stored it in a module-level container (`store(key, value)` doing
      // `STATE[key] = value`): every function reading the container back must see it -- walk the file again.
      if (!stickyDirty) break;
      for (let i = 0; i < FIXED_POINT_CAP && stickyDirty; i++) {
        stickyDirty = false;
        refreshStickyReturns();
        walk(root, new Map(), false);
      }
    }

    return findings;
  } catch (err) {
    console.error(`[astTaintPython] threw scanning ${filePath}:`, err);
    recordEngineFailure(filePath, "analysis-failed");
    return [];
  }
}

export function astTaintPySeverity(id: AstTaintPyId): "critical" | "high" | "medium" {
  return SEVERITY[id];
}
export function astTaintPyLabel(id: AstTaintPyId): string {
  return LABEL[id];
}
