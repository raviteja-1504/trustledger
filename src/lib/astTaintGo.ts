/**
 * Real AST-based taint engine for Go — Phase 4 of the multi-language OWASP
 * Top 10 hardening effort (see astTaint.ts for Phase 1/JS-TS and
 * astTaintPython.ts for Phase 2/Python, whose five-stage architecture --
 * sources, sinks, propagation, interprocedural, findings -- this file
 * mirrors using web-tree-sitter + tree-sitter-wasms' prebuilt
 * tree-sitter-go.wasm grammar, same as Python's Phase 2 engine).
 *
 * Same warm-cache contract as astTaintPython.ts: WASM instantiation is
 * genuinely async, but analyzeFile()/runScan() in scanner.ts are used
 * synchronously from ~90 call sites -- this module fires WASM init at
 * import time and exposes a synchronous parse function that returns null
 * until the parser is warm. Production awaits warmGoTaintEngine() from
 * src/instrumentation.ts; a cold serverless instance that misses the
 * warm-up window gets regex-only results for that one request, never a
 * crash or a wrong answer.
 *
 * Runs ADDITIVELY alongside every existing Go regex/named-taint detector in
 * scanner.ts (extractTaintedVars' Go branch, findNamedTaintCommandInjectionGo,
 * findNamedTaintIDORGo, findSSRFGoNewRequest, etc.) -- none of those are
 * touched, removed, or replaced. Reuses existing finding ids (sql-injection,
 * command-injection, ssrf, path-traversal, open-redirect,
 * insecure-deserialization, idor), all already wired through cweMap.ts, so
 * no new UI wiring is needed.
 *
 * Deliberately scoped to real data-flow (source-reaches-sink) questions
 * only. Explicitly EXCLUDED, matching astTaintJava.ts's own precedent of
 * leaving "hardening-absence" checks to the regex layer: insecure-randomness,
 * weak-crypto, cookie-no-httponly/cookie-no-secure, pii-in-logs. None of
 * those ask "does tainted input reach a sink" -- they ask "is a hardening
 * flag set/absent" -- and the existing regex detectors for them
 * (findInsecureRandomnessGoFunc, the http.Cookie{} struct-literal branch,
 * etc.) are the structurally right tool, unchanged by this phase.
 *
 * Also deliberately excluded this phase (see the approved plan for the
 * reasoning): cross-file taint (same-file only, matching Python/Java) and
 * sanitizer/de-taint recognition (same "nothing ever de-taints" model as
 * every other engine here -- makeIsTaintedGo's combinators are all
 * `||`/`.some()`).
 *
 * The IDOR check is a deliberate AST-taint + line-window-context hybrid,
 * not pure AST: whether a nearby line contains an ownership-check keyword
 * is reused as-is from scanner.ts's IDOR_AUTH_CHECK_NEARBY_RE (passed in by
 * the caller), consistent with astTaintJava.ts's own BOLA detector mixing a
 * structural AST fact (a tainted id reaching a lookup sink) with a
 * non-AST suppression check (annotation/keyword presence) -- "is there an
 * ownership check nearby" is not a fact a parser alone can answer.
 */

// eslint-disable-next-line @typescript-eslint/no-var-requires
const { Parser, Language } = require("web-tree-sitter") as typeof import("web-tree-sitter");
import { recordEngineFailure } from "./taint/engineFailures";
import type { Node as SyntaxNode, Language as LanguageT, Parser as ParserT } from "web-tree-sitter";
import { ensureTreeSitterInit, rootIfShallowEnough } from "./treeSitterRuntime";
import {
  ALL, FIXED_POINT_CAP, INJECTION, SHADOW, SinkClass, applyClears, applyGuards, buildBackwardTraceGeneric, classOf, cloneEnv, guardedNames, mergeSinkFacts, crossFileTrace, displayFnName, factStepsFromTrace, dropOnPathDuplicates, walkIfChain, walkLoop, walkSwitch, wasCleared,
  combineUrlFacets, urlPartFacet, urlPrefixFacets,
  type Branch, type Guard, type ParamSinkFact, type SuppressedSink, type TaintEnv, type TraceResolver, type TraceStep,
} from "./taint/taintCore";
import { NodeCache } from "./taint/nodeCache";
import { sanitizerClears } from "./taint/sanitizers";
import { propagatorNames } from "./taint/models/propagators";
import { sinkModelFor } from "./taint/models/sinks";
import { anchoredPatternClears } from "./taint/charClass";
import { authzVerdict, classifyGuardName, type AuthzKind } from "./taint/principal";

// See astTaintPython.ts's identical helper for why: require.resolve(...)
// from inside webpack-bundled code doesn't do real filesystem resolution,
// even for an externalized package -- it returns webpack's internal
// numeric module id instead of a path. __non_webpack_require__ escapes
// that, giving a real on-disk path to read raw .wasm bytes from.
declare const __non_webpack_require__: NodeJS.Require | undefined;
function nodeRequire(): NodeJS.Require {
  // eslint-disable-next-line no-undef
  return typeof __non_webpack_require__ !== "undefined" ? __non_webpack_require__ : require;
}

export type AstTaintGoId =
  | "sql-injection" | "command-injection" | "ssrf" | "path-traversal"
  | "open-redirect" | "insecure-deserialization" | "idor"
  | "xss" | "header-injection" | "redos" | "ssti" | "eval-exec" | "mass-assignment" | "nosql-injection"
  | "ldap-injection" | "xpath-injection" | "timing-attack" | "jwt-none-alg" | "weak-crypto" | "argument-injection" | "log-injection"
  | "trust-boundary" | "insecure-file-upload" | "input-validation" | "race-condition" | "csrf" | "integer-overflow";

const GO_LOG_TAILS_RE = /^(?:Print|Printf|Println|Fatal|Fatalf|Fatalln|Panic|Panicf|Panicln|Info|Infof|Infow|Warn|Warnf|Warnw|Warning|Warningf|Error|Errorf|Errorw|Debug|Debugf|Debugw|Trace|Tracef)$/;
const GO_LOGGER_RE = /^(?:log|logger|\w*[Ll]ogger|sugar|logrus|klog|glog)$/;

export interface AstTaintGoFinding {
  id:         AstTaintGoId;
  line:       number;
  detail:     string;
  sourceExpr: string;
  sinkExpr:   string;
  // Source -> sink trace (best-effort, see taintCore.ts's TraceStep/buildBackwardTraceGeneric docblocks).
  trace?: TraceStep[];
  /** Set when the sink is inside another package's function (a cross-package summary hit): where it really is. */
  calleeSink?: { file: string; line: number; sinkExpr: string; via: string[] };
  /** Found only by treating a function's string parameters as input (nothing in the file calls it): lower confidence. */
  entryPointSeeded?: boolean;
  /**
   * Found through a call whose callee could not be tied to ONE function (a receiver of unknown type with several
   * same-named methods): the taint is real, the path through THIS method is not established. Why, for the evidence.
   */
  ambiguousCall?: string;
}

/** Cross-package inputs (see computeGoFuncSinkFacts). */
export interface GoScanOptions {
  /** `pkg.Func` / `pkg.Type.Method` -> the parameter -> sink facts of that exported function in another file. */
  crossFileFacts?: ReadonlyMap<string, readonly ParamSinkFact[]>;
  /** `pkg.Func` / `pkg.Type.Method` -> [(paramIndex, survivingMask)] for functions whose return value carries
   * taint from a parameter. Computed by collectGoPassThroughFunctions in scanner.ts; enables tracking taint
   * through cross-package helper calls like `q := store.BuildQuery(id)` → `db.Exec(q)`. */
  crossFileShapes?: ReadonlyMap<string, readonly [number, number][]>;
  /** Summary mode: skip the whole-file walk and instead walk each listed declaration with only parameter
   * `index` seeded (index -1 = nothing seeded, the baseline); results land in `seedResults`, one per run. */
  seedRuns?: Array<{ decl: SyntaxNode; index: number }>;
  seedResults?: AstTaintGoFinding[][];
}

// ── Parser lifecycle (warm-cache pattern -- see astTaintPython.ts's docblock) ──

let langPromise: Promise<LanguageT> | null = null;
let parserPool: ParserT | null = null;

function initGoParser(): Promise<LanguageT> {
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
      const wasmPath = path.join(nodeModulesDir, "tree-sitter-wasms", "out", "tree-sitter-go.wasm");
      const lang = await Language.load(new Uint8Array(fs.readFileSync(wasmPath)));
      const p = new Parser();
      p.setLanguage(lang);
      parserPool = p;
      console.log("[astTaintGo] Go AST taint engine ready");
      return lang;
    })().catch(err => {
      console.error("[astTaintGo] WASM init failed -- Go AST taint scanning disabled, regex detectors unaffected:", err);
      throw err;
    });
  }
  return langPromise;
}
// Fire at module import time, skipped under Jest for the same reason
// astTaintPython.ts skips it: dozens of unrelated test files transitively
// import this module via scanner.ts, none of which await this promise.
// astTaintGo.test.ts calls warmGoTaintEngine() explicitly in beforeAll instead.
if (!process.env.JEST_WORKER_ID) {
  void initGoParser().catch(() => { /* already logged above */ });
}

export function isGoParserReady(): boolean {
  return parserPool !== null;
}

/** Awaits WASM readiness. Call from instrumentation.ts (prod) or a test beforeAll. */
export async function warmGoTaintEngine(): Promise<void> {
  await initGoParser().catch(() => { /* already logged; callers just proceed regex-only */ });
}

export function parseGoSourceSync(content: string, filePath: string): SyntaxNode | null {
  if (!parserPool) return null;
  try {
    return rootIfShallowEnough(parserPool.parse(content)?.rootNode, "astTaintGo", filePath);
  } catch (err) {
    console.error(`[astTaintGo] parse threw for ${filePath}:`, err);
    recordEngineFailure(filePath, "parse-failed");
    return null;
  }
}

// ── Enclosing-function lookup (shared with reachability.ts's resolver) ──────

/** Deepest tree-sitter node whose source range spans 0-based row `row`. */
export function findNodeAtRowGo(root: SyntaxNode, row: number): SyntaxNode {
  let node = root;
  for (;;) {
    const child = node.namedChildren.find(c => c && row >= c.startPosition.row && row <= c.endPosition.row);
    if (!child) return node;
    node = child;
  }
}

/**
 * Walks up to the nearest enclosing function_declaration (a package-level
 * `func foo(...)`) or method_declaration (a receiver method,
 * `func (s *Server) foo(...)`) and reads its `name` field -- present on
 * both node types, confirmed directly against the pinned tree-sitter-go
 * grammar (method_declaration's name field returns a field_identifier
 * rather than an identifier, but .text works identically either way).
 * Matches callGraph.ts's regex-based tryMatchFunc() naming convention
 * closely enough for reachability.ts's name-based lookup to work for both
 * shapes -- unlike Python's resolver, this is NOT restricted to
 * column-0/module-level: Go has no separate "class method" concept the way
 * Python does, so there's no equivalent ambiguity to guard against.
 */
export function findEnclosingFunctionNameGo(node: SyntaxNode): string {
  let cur: SyntaxNode | null = node;
  while (cur) {
    if (cur.type === "function_declaration" || cur.type === "method_declaration") {
      const nameNode = cur.childForFieldName("name");
      if (nameNode) return nameNode.text;
    }
    cur = cur.parent;
  }
  return "unknown";
}

// ── Taint sources ─────────────────────────────────────────────────────────
// Call-shaped, not property-shaped like JS/Python -- Go's idiom is
// r.URL.Query().Get("id"), not a bare attribute access. Matches the exact
// source vocabulary scanner.ts's TAINT_SOURCES/extractTaintedVars Go branch
// already covers, so this engine matches, never narrows, existing recall.

const GIN_ECHO_FIBER_METHODS = new Set(["Param", "Params", "Query", "QueryParam", "PostForm"]);

/** Resolves a selector_expression/identifier chain to dotted text, e.g.
 * `r.URL.Query` -> "r.URL.Query". Mirrors calleeText/calleeTextPy exactly. */
function calleeTextGo(node: SyntaxNode): string | null {
  if (node.type === "identifier" || node.type === "field_identifier") return node.text;
  if (node.type === "selector_expression") {
    const operand = node.childForFieldName("operand");
    const field = node.childForFieldName("field");
    if (!operand || !field) return null;
    const base = calleeTextGo(operand);
    return base ? `${base}.${field.text}` : null;
  }
  return null;
}

function argListOfGo(call: SyntaxNode): SyntaxNode[] {
  const args = call.childForFieldName("arguments");
  if (!args) return [];
  return args.namedChildren.filter((n): n is SyntaxNode => !!n);
}

// r.URL.Query().Get(...) / r.Header.Get(...) embed a CALL in the middle of
// their own selector chain (`.Query()` returns a url.Values, `.Get` is then
// called on THAT) -- calleeTextGo structurally can't resolve through a call
// node, so these are recognized by matching the call's own raw source text
// directly instead. The request variable is any parameter typed *http.Request
// (collected per scan into goSourceCallRe), not only one literally named `r`.
const GIN_ECHO_FIBER_SOURCE_METHODS = new Set([
  "Param", "Params", "Query", "QueryParam", "QueryParams", "PostForm", "PostFormArray", "DefaultQuery", "DefaultPostForm", "FormFile",
  "GetHeader", "Cookie", "FormValue", "FormParams", "GetRawData", "Body",
  // gin
  "GetQuery", "GetPostForm", "QueryMap", "QueryArray", "PostFormMap", "GetQueryArray", "GetQueryMap", "GetPostFormArray", "GetPostFormMap",
  // iris
  "URLParam", "URLParamDefault", "URLParamTrim", "URLParamEscape", "URLParams", "PostValue", "PostValueDefault", "PostValueTrim", "PostValues",
  "FormValueDefault", "FormValues", "GetCookie", "GetBody",
]);
/** Accessors only fiber's Ctx has under these names (`c.Get` on gin / echo reads a value a middleware stored, `c.Path()` the route pattern). */
const FIBER_ONLY_SOURCE_METHODS = new Set(["Get", "Cookies", "Hostname", "OriginalURL", "Path", "BaseURL", "BodyRaw", "GetReqHeaders", "Queries", "AllParams", "Subdomains"]);
/**
 * What a beego / revel controller's own receiver reads: `c.GetString("n")`, `c.Input().Get("n")`, `c.Ctx.Input.Query("n")`,
 * `c.Params.Get("n")`, `c.Params.Query.Get("n")`, `c.Request.FormValue("n")` ... (the receiver is stripped before matching).
 */
const CONTROLLER_SOURCE_CALL_RE_GO = new RegExp(String.raw`^(?:GetString|GetStrings|GetFile|GetFiles|Input\(\)\.(?:Get|Query)|Ctx\.Input\.(?:Query|Param|Header|Cookie|Refer|UserAgent|URI|URL|Host|Site|Domain|Params)|Ctx\.GetCookie|Ctx\.Request\.(?:FormValue|PostFormValue|Header\.(?:Get|Values)|Cookie|Referer|UserAgent|URL\.Query\(\)\.Get)|Params\.(?:Get|GetAll|Query\.Get|Form\.Get|Route\.Get|Values)|Request\.(?:GetHttpHeader|GetQuery|GetForm|GetBody|GetPath|GetRequestURI|GetReferer|GetUserAgent|GetHost|FormValue|PostFormValue|Header\.(?:Get|Values)|Cookie|URL\.Query\(\)\.Get))\s*\(`);
const CONTROLLER_SOURCE_SELECTOR_RE_GO = /^(?:Ctx\.Input\.RequestBody|Params\.(?:Query|Form|Route|Values|Files|Fixed)|Request\.(?:Form|PostForm|URL\.(?:Path|RawQuery)|Header|Body|Host|RequestURI))$/;
/** `ctx.Params().Get("n")`, `ctx.Cookies().Get("n")` ... : a call in the middle of the chain, so no dotted callee name resolves. */
const CHAINED_CTX_SOURCE_RE_GO = new RegExp(String.raw`^([A-Za-z_]\w*)\.(?:Params\(\)\.(?:Get|GetString|GetTrim|GetEscape|GetStringDefault)|QueryParams\(\)\.Get|Cookies\(\)\.Get|Input\(\)\.(?:Get|Query))\(`);

function isTaintSourceExprGo(node: SyntaxNode): boolean {
  if (node.type === "call_expression") {
    if (goSourceCallRe.test(node.text)) return true;
    const fn = node.childForFieldName("function");
    const text = fn ? calleeTextGo(fn) : null;
    if (!text) {
      if (/^mux\.Vars\s*\(/.test(node.text)) return true;
      const chained = CHAINED_CTX_SOURCE_RE_GO.exec(node.text.replace(/\s+/g, ""));
      return !!chained && (isFrameworkCtxGo(chained[1]) || goCtx.controllerVars.has(chained[1]));
    }
    // chi.URLParam(r, "id")
    if (text === "chi.URLParam" || text === "chi.URLParamFromCtx" || text.endsWith(".URLParam")) return true;
    if (text === "mux.Vars") return true;
    // gin/echo/fiber: c.Param("id") / ctx.Query("id") / ec.QueryParam("id") / c.PostForm("id") on the handler's context
    const dot = text.indexOf(".");
    if (dot > 0 && text.indexOf(".", dot + 1) < 0 && isFrameworkCtxGo(text.slice(0, dot))) {
      const method = text.slice(dot + 1);
      if (GIN_ECHO_FIBER_SOURCE_METHODS.has(method) || GIN_ECHO_FIBER_METHODS.has(method)) return true;
      if (FIBER_ONLY_SOURCE_METHODS.has(method) && isFiberCtxGo(text.slice(0, dot), node)) return true;
    }
    if (dot > 0 && goCtx.controllerVars.has(text.slice(0, dot)) && CONTROLLER_SOURCE_CALL_RE_GO.test(`${text.slice(dot + 1)}(`)) return true;
    return false;
  }
  if (node.type === "selector_expression") {
    const flat = node.text.replace(/\s+/g, "");
    if (goSourceSelectorRe.test(flat)) return true;
    const dot = flat.indexOf(".");
    return dot > 0 && goCtx.controllerVars.has(flat.slice(0, dot)) && CONTROLLER_SOURCE_SELECTOR_RE_GO.test(flat.slice(dot + 1));
  }
  if (node.type === "index_expression") {
    const operand = node.childForFieldName("operand");
    // mux.Vars(r)["id"] -- operand is itself a call_expression, not a
    // resolvable dotted name; check that shape directly via raw text too
    // (same embedded-call reason as the call sources above).
    if (operand?.type === "call_expression" && /^mux\.Vars\s*\(/.test(operand.text)) return true;
    // r.Header["X-Name"]
    const text = operand ? calleeTextGo(operand) : null;
    if (text === "r.Header" || text?.endsWith(".Header")) return true;
    return false;
  }
  return false;
}

// ── Sink dispatch table ──────────────────────────────────────────────────
// sql-injection and idor are handled as separate, independent checks (see
// scanAstTaintGo below), not through this table -- a single .QueryRow(...)
// call can legitimately be BOTH a sql-injection candidate (if its QUERY
// STRING argument, args[0], is tainted -- built via concatenation/Sprintf)
// AND an idor candidate (if its bind-parameter id argument is tainted with
// no ownership check nearby) -- two different questions about two different
// arguments of the same call, not mutually exclusive categories a single
// dispatch table entry could represent.

interface SinkMatch { id: AstTaintGoId; sinkExpr: string; args: SyntaxNode[] }

// ── Go recall helpers (sources, passthroughs, scope, sinks) ──────────────────

interface GoScanCtx {
  writerVars: Set<string>;      // parameters typed http.ResponseWriter
  frameworkPkgs: Set<string>;   // import names of web-framework packages (gin / echo / fiber), aliases included
  pluginVars: Set<string>;      // variables assigned from plugin.Open(...)
  gobVars: Set<string>;         // variables assigned from gob.NewDecoder(...)
  htmlEscapers: Set<string>;    // local funcs that replace "<" with an entity
  sensitiveStructs: Set<string>;   // struct types with role/admin-like fields
  varStructTypes: Map<string, string>; // variable -> declared struct type name
  frameworkCtxVars: Set<string>;   // parameters typed as a gin / echo / fiber handler context, whatever their name
  otherTypedVars: Set<string>;     // parameters of any other declared type (a `c Cfg` is not a framework context)
  fiberPkgs: Set<string>;          // import names of the fiber package (its Ctx has header / cookie / path accessors the others lack)
  controllerVars: Set<string>;     // receivers of methods on a beego / revel controller type (a struct embedding the framework's Controller)
  ormKinds: Set<string>;           // the query-builder libraries this file imports: gorm, pop, beegoorm, ent
  templatePkgs: Set<string>;       // local names of text/template and html/template, aliases included (`text_template "text/template"`)
}
const emptyGoCtx = (): GoScanCtx => ({
  writerVars: new Set(["w"]), frameworkPkgs: new Set(), pluginVars: new Set(), gobVars: new Set(), htmlEscapers: new Set(),
  sensitiveStructs: new Set(), varStructTypes: new Map(), frameworkCtxVars: new Set(), otherTypedVars: new Set(),
  fiberPkgs: new Set(), controllerVars: new Set(), ormKinds: new Set(), templatePkgs: new Set(),
});
// gin, echo, fiber, iris, buffalo (also aliased: `g "github.com/gin-gonic/gin"` then `ctx *g.Context`)
const FRAMEWORK_IMPORT_RE_GO = /(?:^|\/)(?:gin-gonic\/gin|labstack\/echo(?:\/v\d+)?|gofiber\/fiber(?:\/v\d+)?|kataras\/iris(?:\/v\d+)?(?:\/context)?|gobuffalo\/buffalo)$/;
const FIBER_IMPORT_RE_GO = /(?:^|\/)gofiber\/fiber(?:\/v\d+)?$/;
const FRAMEWORK_TYPE_PKG_RE_GO = /^(?:gin|echo|fiber|iris|buffalo)$/;
/** A struct that embeds a framework controller is a handler set: its methods' receivers read the request. */
const CONTROLLER_EMBED_RE_GO = /^\*?(?:[A-Za-z_]\w*\.)?Controller$/;
/** The query-builder libraries whose condition / ordering / grouping methods take SQL text. */
const ORM_IMPORTS_GO: Array<[RegExp, string]> = [
  [/(?:^|\/)(?:gorm\.io\/gorm|jinzhu\/gorm|go-xorm\/xorm|xorm\.io\/xorm|uptrace\/bun)(?:\/|$)/, "gorm"],
  [/(?:^|\/)gobuffalo\/pop(?:\/|$)/, "gorm"],
  [/(?:^|\/)(?:beego\/beego(?:\/v\d+)?\/client\/orm|astaxie\/beego\/orm)(?:\/|$)/, "beegoorm"],
  [/(?:^|\/)entgo\.io\/ent\/dialect\/sql(?:\/|$)|(?:^|\/)facebook\/ent\/dialect\/sql(?:\/|$)/, "ent"],
];

/** A handler's framework context: a parameter typed as one, or -- with no declared type seen -- the usual `c`. */
function isFrameworkCtxGo(name: string): boolean {
  return goCtx.frameworkCtxVars.has(name) || (FRAMEWORK_CTX_RE.test(name) && !goCtx.otherTypedVars.has(name));
}

// function node -> parameter / receiver name -> its declared type (the first one of that name), and file root -> package-level `var` name -> its first spec:
// both used to be searched again, from the top, on every declaredTypeGo call
const goParamTypesCache = new NodeCache<Map<string, string | null>>();
function goParamTypesIn(fn: SyntaxNode): Map<string, string | null> {
  const hit = goParamTypesCache.get(fn);
  if (hit) return hit;
  const out = new Map<string, string | null>();
  for (const list of [fn.childForFieldName("parameters"), fn.childForFieldName("receiver")]) {
    for (const prm of list?.namedChildren ?? []) {
      if (prm?.type !== "parameter_declaration") continue;
      for (const nm of prm.childrenForFieldName("name")) if (nm && !out.has(nm.text)) out.set(nm.text, prm.childForFieldName("type")?.text ?? null);
    }
  }
  goParamTypesCache.set(fn, out);
  return out;
}
const goPackageVarsCache = new NodeCache<Map<string, { typeText: string | null; value: SyntaxNode | null }>>();
function goPackageVarsIn(root: SyntaxNode): Map<string, { typeText: string | null; value: SyntaxNode | null }> {
  const hit = goPackageVarsCache.get(root);
  if (hit) return hit;
  const out = new Map<string, { typeText: string | null; value: SyntaxNode | null }>();
  for (const decl of root.namedChildren) {
    if (decl?.type !== "var_declaration") continue;
    for (const spec of findAllNodesGo(decl, "var_spec")) {
      const entry = { typeText: spec.childForFieldName("type")?.text ?? null, value: spec.childForFieldName("value")?.namedChildren[0] ?? null };
      for (const nm of spec.childrenForFieldName("name")) if (nm && !out.has(nm.text)) out.set(nm.text, entry);
    }
  }
  goPackageVarsCache.set(root, out);
  return out;
}

// function node -> variable name -> its bindings (`var x T`, `x := v`) in source order, built by ONE walk of the body. declaredTypeGo used to walk the
// whole function again for every variable it was asked about. `lits` are the closures (inside the body) a binding sits in: it is only visible from code inside all of them.
interface GoBinding { pos: number; lits: Array<[number, number]>; typeText: string | null; value: SyntaxNode | null }
const goBindingsCache = new NodeCache<Map<string, GoBinding[]>>();
function goBindingsIn(fn: SyntaxNode): Map<string, GoBinding[]> {
  const hit = goBindingsCache.get(fn);
  if (hit) return hit;
  const out = new Map<string, GoBinding[]>();
  const add = (name: string, b: GoBinding) => { const l = out.get(name); if (l) l.push(b); else out.set(name, [b]); };
  const lits: Array<[number, number]> = [];
  const visit = (n: SyntaxNode) => {
    const isLit = n.type === "func_literal";
    if (isLit) lits.push([n.startIndex, n.endIndex]);
    if (n.type === "var_spec") {
      const typeText = n.childForFieldName("type")?.text ?? null;
      const value = n.childForFieldName("value")?.namedChildren[0] ?? null;
      for (const nm of n.childrenForFieldName("name")) if (nm) add(nm.text, { pos: n.startIndex, lits: [...lits], typeText, value });
    } else if (n.type === "short_var_declaration") {
      const names = n.childForFieldName("left")?.namedChildren ?? [];
      const r = n.childForFieldName("right");
      const seen = new Set<string>();
      names.forEach((x, i) => {
        if (!x || seen.has(x.text)) return;
        seen.add(x.text);
        add(x.text, { pos: n.startIndex, lits: [...lits], typeText: null, value: r?.namedChildren[i] ?? null });
      });
    }
    for (const c of n.namedChildren) if (c) visit(c);
    if (isLit) lits.pop();
  };
  const body = fn.childForFieldName("body");
  if (body) visit(body);
  goBindingsCache.set(fn, out);
  return out;
}

/**
 * The declared type of `name` as seen from `at`: the nearest enclosing function (closures walk outward) that binds it
 * as a parameter / receiver, `var x T`, `x := T{}` / `&T{}` / `new(T)` / `T(v)` / `v.(T)` / `f()` of a function with one declared
 * result -- else the package-level `var`. Null when it cannot be told. Each function has its own answer, so a
 * variable called `w` that is a `*bytes.Buffer` here and an `http.ResponseWriter` there is never confused.
 */
function declaredTypeGo(name: string, at: SyntaxNode, depth = 0): string | null {
  if (depth > 4) return null;
  const rootOf = (n: SyntaxNode) => { let r = n; while (r.parent) r = r.parent; return r; };
  const infer = (expr: SyntaxNode | null | undefined): string | null => {
    if (!expr) return null;
    if (expr.type === "unary_expression" && expr.child(0)?.text === "&") { const t = infer(expr.namedChildren[0]); return t ? `*${t}` : null; }
    if (expr.type === "composite_literal") return expr.childForFieldName("type")?.text ?? null;
    if (expr.type === "type_assertion_expression") return expr.childForFieldName("type")?.text ?? null;
    if (expr.type === "identifier") return declaredTypeGo(expr.text, expr, depth + 1);
    if (expr.type === "call_expression") {
      const f = expr.childForFieldName("function");
      if (f?.type === "identifier") {
        if (f.text === "new") { const a = argListOfGo(expr)[0]; return a ? `*${a.text}` : null; }
        const decl = rootOf(expr).namedChildren.find(d => d?.type === "function_declaration" && d.childForFieldName("name")?.text === f.text);
        const result = decl?.childForFieldName("result");
        if (result && result.type !== "parameter_list") return result.text;
        if (/^[A-Z]\w*$/.test(f.text) && !decl) return f.text;                   // a conversion T(v)
      }
    }
    return null;
  };
  for (let fn: SyntaxNode | null = enclosingFnGo(at); fn; fn = fn.parent ? enclosingFnGo(fn.parent) : null) {
    const params = goParamTypesIn(fn);
    if (params.has(name)) return params.get(name)!;
    // the last binding of `name` in this function that comes before `at` and is visible from it (a binding inside a closure that does not enclose `at` is not)
    const bindings = goBindingsIn(fn).get(name);
    if (bindings) {
      for (let i = bindings.length - 1; i >= 0; i--) {
        const b = bindings[i];
        if (b.pos >= at.startIndex) continue;
        if (!b.lits.every(([s, e]) => s <= at.startIndex && at.endIndex <= e)) continue;
        return b.typeText ?? infer(b.value);
      }
    }
  }
  const pkgVar = goPackageVarsIn(rootOf(at)).get(name);
  return pkgVar ? pkgVar.typeText ?? infer(pkgVar.value) : null;
}

/** Is this expression an HTTP response writer *by type* (not by name)? A framework context's `c.Writer` counts. */
function isResponseWriterGo(expr: SyntaxNode, at: SyntaxNode): boolean {
  const e = expr.type === "unary_expression" && expr.child(0)?.text === "&" ? expr.namedChildren[0] : expr;
  if (!e) return false;
  // echo / buffalo `c.Response()`: the response the handler writes to
  if (e.type === "call_expression") {
    const m = /^([A-Za-z_]\w*)\.Response\(\)$/.exec(e.text.replace(/\s+/g, ""));
    return !!m && isFrameworkCtxAtGo(m[1], at);
  }
  if (e.type === "identifier") return /(?:^|[*.])ResponseWriter$/.test(declaredTypeGo(e.text, at) ?? "");
  if (e.type === "selector_expression") {
    const op = e.childForFieldName("operand");
    return e.childForFieldName("field")?.text === "Writer" && op?.type === "identifier" && isFrameworkCtxAtGo(op.text, at);
  }
  return false;
}
/** isFrameworkCtxGo, but judged from the declaration visible at `at` when there is one. */
function isFrameworkCtxAtGo(name: string, at: SyntaxNode): boolean {
  const t = declaredTypeGo(name, at);
  if (t) { const m = /^\*?([A-Za-z_]\w*)\.(?:Context|Ctx)$/.exec(t); return !!m && (FRAMEWORK_TYPE_PKG_RE_GO.test(m[1]) || goCtx.frameworkPkgs.has(m[1])); }
  return isFrameworkCtxGo(name);
}
/** Is `name` a fiber handler's context (judged from its declared type)? */
function isFiberCtxGo(name: string, at: SyntaxNode): boolean {
  const m = /^\*?([A-Za-z_]\w*)\.Ctx$/.exec(declaredTypeGo(name, at) ?? "");
  return !!m && (m[1] === "fiber" || goCtx.fiberPkgs.has(m[1]));
}
// Per-scan facts. Scans are synchronous, so a module-level slot set at scan start is safe.
let goCtx: GoScanCtx = emptyGoCtx();
let goSourceCallRe = /^(?:r|req|request|c\.Request)\.(?:URL\.Query\(\)|(?:Header\.(?:Get|Values)|FormValue|PostFormValue|FormFile|Cookie|Referer|UserAgent|BasicAuth|PathValue)\s*\()/;
let goSourceSelectorRe = /^(?:r|req|request|c\.Request)\.(?:URL\.(?:Path|RawQuery|RawPath|Fragment)|Form|PostForm|MultipartForm|Body|Host|RequestURI|Header|Trailer)$/;
const escapeRe = (s: string) => s.replace(/[.*+?^${}()|[\]\\]/g, "\\$&");
function setGoRequestVars(names: Iterable<string>, fields: Iterable<string> = [], ctxNames: Iterable<string> = []): void {
  const alt = ["r", "req", "request", ...names].map(escapeRe).join("|");
  // a framework context's request: gin / revel `c.Request`, echo / buffalo / iris `c.Request()`, beego `c.Ctx.Request`
  const ctxAlt = ["c", "ctx", "context", "ec", "gc", ...ctxNames].map(escapeRe).join("|");
  const reqOfCtx = `(?:c\\.Request|(?:${ctxAlt})\\.(?:Ctx\\.)?Request(?:\\(\\))?)`;
  // a struct field holding the request (`type Req struct { r *http.Request }`), read through any receiver: `q.r.URL...`
  const fieldList = [...fields].map(escapeRe);
  const root = fieldList.length ? `(?:${alt}|${reqOfCtx}|(?:[A-Za-z_]\\w*\\.)+(?:${fieldList.join("|")}))` : `(?:${alt}|${reqOfCtx})`;
  goSourceCallRe = new RegExp(`^${root}\\.(?:URL\\.Query\\(\\)|(?:Header\\.(?:Get|Values)|FormValue|PostFormValue|FormFile|Cookie|Referer|UserAgent|BasicAuth|PathValue)\\s*\\()`);
  goSourceSelectorRe = new RegExp(`^${root}\\.(?:URL\\.(?:Path|RawQuery|RawPath|Fragment)|Form|PostForm|MultipartForm|Body|Host|RequestURI|Header|Trailer)$`);
}

// Stdlib/utility calls whose RESULT carries the taint of their arguments (string, path, URL, JSON and
// container plumbing that neither validates nor neutralizes anything). Opaque calls stay untainted.
const GO_PASSTHROUGH = propagatorNames("go", "call-args");
const GO_DECODERS = propagatorNames("go", "decoder");
const GO_BASE64_RE = /(?:^|\.)base64\.\w+\.(?:DecodeString|EncodeToString)$|(?:^|\.)base64\.(?:StdEncoding|URLEncoding|RawStdEncoding|RawURLEncoding)\.(?:DecodeString|EncodeToString)$/;
// Methods whose result also includes their ARGUMENTS (replacement text) and container mutators.
const GO_ARG_CARRYING_METHODS = propagatorNames("go", "method-args");
const GO_MUTATORS = propagatorNames("go", "mutator");
const GO_BUILTIN_METHOD_NAMES = new Set([
  "Get", "Set", "Add", "Del", "Write", "WriteString", "Read", "Close", "Query", "Exec", "Execute", "Encode", "Decode",
  "String", "Error", "Join", "Split", "Replace", "Sprintf", "Format", "Lookup", "Open", "Run", "Do", "Next", "Scan",
]);

/** Root identifier of a selector/index/paren/star/address expression (`a.b[c].d` -> a). */
function rootIdentGo(n: SyntaxNode | null | undefined): SyntaxNode | null {
  let cur: SyntaxNode | null | undefined = n;
  while (cur) {
    if (cur.type === "identifier") return cur;
    if (cur.type === "selector_expression" || cur.type === "index_expression") cur = cur.childForFieldName("operand");
    else if (cur.type === "parenthesized_expression" || cur.type === "unary_expression" || cur.type === "slice_expression") cur = cur.namedChildren[0] ?? null;
    else if (cur.type === "call_expression") cur = cur.childForFieldName("function");
    else return null;
  }
  return null;
}

const localNamesCacheGo = new NodeCache<Set<string>>();
/** Names bound inside a function (params, :=, var, range, type-switch alias). Nested function bodies excluded. */
function localNamesOfGo(fn: SyntaxNode): Set<string> {
  const cached = localNamesCacheGo.get(fn);
  if (cached) return cached;
  const names = new Set<string>(paramNamesOfGo(fn));
  const body = fn.childForFieldName("body");
  const visit = (n: SyntaxNode) => {
    if (n.type === "func_literal") { for (const p of paramNamesOfGo(n)) names.add(p); }
    if (n.type === "short_var_declaration") {
      for (const id of identifiersOf(n.childForFieldName("left") ?? n)) names.add(id.text);
    } else if (n.type === "var_spec") {
      for (const nm of n.childrenForFieldName("name")) if (nm) names.add(nm.text);
    } else if (n.type === "range_clause") {
      for (const id of identifiersOf(n.childForFieldName("left") ?? n)) names.add(id.text);
    } else if (n.type === "type_switch_statement") {
      for (const id of identifiersOf(n.childForFieldName("alias") ?? n)) names.add(id.text);
    }
    for (const c of n.namedChildren) if (c) visit(c);
  };
  if (body) visit(body);
  localNamesCacheGo.set(fn, names);
  return names;
}

/** Is identifier `id` bound by an enclosing function (a parameter or local) rather than at package level? */
function isLocalNameGo(id: SyntaxNode): boolean {
  for (let cur: SyntaxNode | null = id.parent; cur; cur = cur.parent) {
    if ((cur.type === "function_declaration" || cur.type === "method_declaration" || cur.type === "func_literal") &&
        localNamesOfGo(cur).has(id.text)) return true;
  }
  return false;
}
function enclosingFnGo(n: SyntaxNode): SyntaxNode | null {
  for (let cur: SyntaxNode | null = n.parent; cur; cur = cur.parent) {
    if (cur.type === "function_declaration" || cur.type === "method_declaration" || cur.type === "func_literal") return cur;
  }
  return null;
}
/** Is `id` a PARAMETER of an enclosing function (a callback the caller supplied)? */
function isParamOfEnclosingFnGo(id: SyntaxNode): boolean {
  for (let cur: SyntaxNode | null = id.parent; cur; cur = cur.parent) {
    if ((cur.type === "function_declaration" || cur.type === "method_declaration" || cur.type === "func_literal") &&
        paramNamesOfGo(cur).includes(id.text)) return true;
  }
  return false;
}

/** The out-parameter a decode-style call fills (`json.Unmarshal(data, &v)`, `dec.Decode(&v)`, `c.ShouldBindJSON(&v)`). */
function findOutParamGo(call: SyntaxNode, env: TaintEnv, mask: (n: SyntaxNode, e: TaintEnv) => number): { root: string; mask: number } | null {
  const fn = call.childForFieldName("function");
  if (!fn) return null;
  const args = argListOfGo(call);
  const text = calleeTextGo(fn);
  const rootOf = (a: SyntaxNode | undefined) => rootIdentGo(a)?.text ?? null;
  if (text && /^(?:json|xml|yaml|toml|msgpack)\.Unmarshal$/.test(text) && args[1]) {
    const m = mask(args[0], env);
    const r = rootOf(args[1]);
    return r && (m & ALL) ? { root: r, mask: m } : null;
  }
  // chi's render.Bind(r, &v) / render.Decode(r, &v) / render.DecodeJSON(r.Body, &v): the request body decoded into v
  if (text && /^render\.(?:Bind|Decode|DecodeJSON|DecodeXML|DecodeForm)$/.test(text) && args[1]) {
    const r = rootOf(args[1]);
    return r ? { root: r, mask: ALL } : null;
  }
  if (fn.type === "selector_expression") {
    const field = fn.childForFieldName("field")?.text ?? "";
    const operand = fn.childForFieldName("operand");
    if (field === "Decode" && args[0] && operand) {
      const m = mask(operand, env);
      const r = rootOf(args[0]);
      return r && (m & ALL) ? { root: r, mask: m } : null;
    }
    const opText = operand?.text ?? "";
    // gin / echo / fiber / iris / buffalo: c.ShouldBindJSON(&v), c.Bind(&v), c.BodyParser(&v), ctx.ReadJSON(&v) ...; beego: c.ParseForm(&v)
    if (/^(?:ShouldBind\w*|Bind\w*|BodyParser|QueryParser|ParamsParser|ReqHeaderParser|Read(?:JSON|Query|Form|Body|Params|URL|XML|YAML|MsgPack|Protobuf)|ParseForm)$/.test(field) && args[0] &&
        (/^(?:c|ctx|context)$/.test(opText) || goCtx.frameworkCtxVars.has(opText) || goCtx.controllerVars.has(opText))) {
      const r = rootOf(args[0]);
      return r ? { root: r, mask: ALL } : null;
    }
  }
  return null;
}

const NOSQL_TAILS_GO = new Set(["FindOne", "Find", "UpdateOne", "UpdateMany", "DeleteOne", "DeleteMany", "Aggregate", "CountDocuments", "ReplaceOne", "FindOneAndUpdate", "FindOneAndDelete", "FindOneAndReplace"]);
const NOSQL_RECEIVER_RE_GO = /coll|mongo|\bdb\b|users?\b|orders?\b|accounts?\b|store|repo/i;
/** Operators whose STRING operand is itself code or a pattern: a tainted string there is injectable. */
const NOSQL_STRING_OPERATORS_GO = new Set(["$where", "$regex", "$function", "$accumulator", "$expr"]);
/** Value expressions whose static type may be a map/interface (a decoded `body["user"]` can be `{"$ne": ""}`),
 * as opposed to calls, concatenations and struct fields, which in practice are typed scalars. */
const DYNAMIC_VALUE_TYPES_GO = new Set(["identifier", "index_expression", "type_assertion_expression", "parenthesized_expression"]);

/**
 * The parts of a mongo filter/update document that can carry attacker-chosen operators. Go is typed: a string
 * value in `bson.M{"code": c.Code}` is matched literally and cannot become `{"$ne": ""}`, so a composite
 * literal only exposes (a) values under a code/pattern operator, (b) nested documents, recursively, and (c)
 * values that may be dynamic (DYNAMIC_VALUE_TYPES_GO: a decoded map or one of its entries). A non-literal
 * document is exposed whole.
 */
function nosqlInjectablePartsGo(doc: SyntaxNode): SyntaxNode[] {
  // `filter := bson.M{...}; coll.Find(ctx, filter)`: judge the literal it was built as (if it is never added to)
  if (doc.type === "identifier") {
    const def = lastAssignmentGo(doc.text, doc);
    const fn = enclosingFnGo(doc);
    const writes = fn ? findAllNodesGo(fn, "index_expression").filter(ix => ix.childForFieldName("operand")?.text === doc.text &&
      ix.parent?.type === "expression_list" && ix.parent.parent?.type === "assignment_statement") : [];
    if (def?.type === "composite_literal" && writes.length === 0) return nosqlInjectablePartsGo(def);
  }
  if (doc.type !== "composite_literal") return [doc];
  const out: SyntaxNode[] = [];
  const body = doc.namedChildren.find(c => c?.type === "literal_value");
  if (!body) return [doc];
  // primitive.Regex{Pattern: p}: the pattern is the query
  if (/(?:^|\.)Regex$/.test(doc.childForFieldName("type")?.text ?? "")) {
    return body.namedChildren.flatMap(el => (el ? [el.type === "keyed_element" ? el.namedChildren[el.namedChildren.length - 1] ?? el : el] : []));
  }
  for (const el of body.namedChildren) {
    if (el?.type !== "keyed_element") continue;
    const kids = el.namedChildren.filter((c): c is SyntaxNode => !!c);
    const keyNode = kids[0], valNode = kids[kids.length - 1];
    if (!valNode || kids.length < 2) continue;
    const keyExpr = keyNode.type === "literal_element" ? keyNode.namedChildren[0] ?? keyNode : keyNode;
    const key = goStringLiteralValue(keyExpr);
    const val = valNode.type === "literal_element" ? valNode.namedChildren[0] ?? valNode : valNode;
    // bson.M{field: v}: a caller-chosen key can be an operator itself ("$where")
    if (key === null && keyExpr.type !== "field_identifier" && !/^[A-Z]/.test(keyExpr.text)) out.push(keyExpr);
    if (key !== null && NOSQL_STRING_OPERATORS_GO.has(key)) out.push(val);
    else if (val.type === "composite_literal") out.push(...nosqlInjectablePartsGo(val));
    else if (DYNAMIC_VALUE_TYPES_GO.has(val.type) && !isStringTypedGo(val)) out.push(val);
  }
  // bson.D{{Key: "k", Value: v}} -- positional elements
  for (const el of body.namedChildren) {
    if (el?.type !== "literal_element") continue;
    const inner = el.namedChildren[0];
    if (inner?.type === "literal_value") {
      const keyed = inner.namedChildren.filter((c): c is SyntaxNode => c?.type === "keyed_element");
      const positional = inner.namedChildren.filter((c): c is SyntaxNode => c?.type === "literal_element");
      const k = keyed.find(e => e.namedChildren[0]?.text === "Key");
      const v = keyed.find(e => e.namedChildren[0]?.text === "Value");
      // {Key: "k", Value: v} or the unkeyed {"k", v}
      const kv = k ? goStringLiteralValue(k.namedChildren[k.namedChildren.length - 1]?.namedChildren[0] ?? k)
        : positional.length === 2 ? goStringLiteralValue(positional[0].namedChildren[0] ?? positional[0]) : null;
      const vv = v?.namedChildren[v.namedChildren.length - 1] ?? (positional.length === 2 ? positional[1] : undefined);
      const vNode = vv?.type === "literal_element" ? vv.namedChildren[0] ?? vv : vv;
      if (!vNode) continue;
      if (kv !== null && NOSQL_STRING_OPERATORS_GO.has(kv)) out.push(vNode);
      else if (vNode.type === "composite_literal") out.push(...nosqlInjectablePartsGo(vNode));
      else if (DYNAMIC_VALUE_TYPES_GO.has(vNode.type) && !isStringTypedGo(vNode)) out.push(vNode);
    }
  }
  return out;
}
/** Calls that return a plain string (request accessors, string helpers): their result is matched literally by mongo. */
const STRING_RESULT_CALL_RE_GO = /(?:^|\.)(?:Get|FormValue|PostFormValue|Param|Query|DefaultQuery|PostForm|DefaultPostForm|GetHeader|QueryParam|FormValue|Cookie|Sprintf|Itoa|Quote|TrimSpace|Trim|TrimPrefix|TrimSuffix|ToLower|ToUpper|ReplaceAll|Replace|Join|Repeat|EscapeString|QueryEscape|PathEscape)$/;
/** Is this value statically a string (so it can't be a `{"$ne": ...}` operator document)? */
function isStringTypedGo(n: SyntaxNode, depth = 0): boolean {
  if (depth > 4) return false;
  if (n.type === "interpreted_string_literal" || n.type === "raw_string_literal") return true;
  if (n.type === "parenthesized_expression") return !!n.namedChildren[0] && isStringTypedGo(n.namedChildren[0], depth + 1);
  if (n.type === "binary_expression" && n.childForFieldName("operator")?.type === "+") {
    return [n.childForFieldName("left"), n.childForFieldName("right")].some(x => !!x && isStringTypedGo(x, depth + 1));
  }
  if (n.type === "call_expression") {
    // the callee's own text: `r.URL.Query().Get` has a call inside its selector chain
    const t = (n.childForFieldName("function")?.text ?? "").replace(/\s+/g, "");
    if (t === "string") return true;
    return STRING_RESULT_CALL_RE_GO.test(t) && !/\.Cookie$/.test(t);
  }
  if (n.type === "identifier") {
    const fn = enclosingFnGo(n);
    // `func h(name string)` / `var name string`
    for (const p of fn?.childForFieldName("parameters")?.namedChildren ?? []) {
      if (p?.type === "parameter_declaration" && p.childrenForFieldName("name").some(nm => nm?.text === n.text)) return p.childForFieldName("type")?.text === "string";
    }
    const def = lastAssignmentGo(n.text, n);
    return !!def && isStringTypedGo(def, depth + 1);
  }
  return false;
}

// The conventional names of a gin/echo/fiber handler's context parameter.
const FRAMEWORK_CTX_RE = /^(?:c|ctx|context|gc|ec)$/;
const FRAMEWORK_FILE_TAILS = new Set(["File", "FileAttachment", "Attachment", "Inline", "SendFile", "Download", "ServeFile", "ServeFileWithRate"]);
/** Query-builder methods whose argument is SQL text (a condition, an ordering, a grouping, a column) rather than a bound value. */
const ORM_FRAGMENT_TAILS_GO = new Set(["Where", "Or", "Not", "Having", "Joins", "Select", "Order", "Group", "Table", "Distinct", "Pluck", "Update", "UpdateColumn", "RawQuery"]);
const BEEGO_ORM_TAILS_GO = new Set(["Where", "And", "Or", "OrderBy", "GroupBy", "Having", "From", "InnerJoin", "LeftJoin", "RightJoin", "Select"]);
const ENT_SELECTOR_TAILS_GO = new Set(["OrderBy", "GroupBy", "Select", "Having", "From"]);
/** First / Find / Take / Last / Delete(dest, cond, args...): `cond` is SQL text. */
const ORM_COND_TAILS_GO = new Set(["First", "Find", "Take", "Last", "Delete"]);

/** The arguments of a query-builder call that carry SQL text, or null when the call is not one. A struct / map condition is bound by the library, never text. */
function ormSqlArgsGo(call: SyntaxNode, tail: string, args: SyntaxNode[], text: string): SyntaxNode[] | null {
  const kinds = goCtx.ormKinds;
  const isStructured = (a: SyntaxNode | undefined) => !a || a.type === "composite_literal" || (a.type === "unary_expression" && a.namedChildren[0]?.type === "composite_literal");
  if (kinds.has("ent")) {
    if (/^sql\.(?:ExprP|Expr|Raw)$/.test(text) && args[0]) return [args[0]];
    const fnNode = call.childForFieldName("function");
    const recv = fnNode?.type === "selector_expression" ? fnNode.childForFieldName("operand") : null;
    if (tail === "WriteString" && recv?.type === "identifier" && /(?:^|[*.])sql\.Builder$/.test(declaredTypeGo(recv.text, call) ?? "") && args[0]) return [args[0]];
    if (ENT_SELECTOR_TAILS_GO.has(tail) && recv?.type === "identifier" && /(?:^|[*.])sql\.Selector$/.test(declaredTypeGo(recv.text, call) ?? "")) return args;
  }
  if (kinds.has("gorm")) {
    if (ORM_FRAGMENT_TAILS_GO.has(tail) && args[0] && !isStructured(args[0]) && !(tail === "Select" && args[0].type === "unary_expression")) return [args[0]];
    if (ORM_COND_TAILS_GO.has(tail) && args.length >= 2 && !isStructured(args[1])) return [args[1]];
  }
  if (kinds.has("beegoorm") && BEEGO_ORM_TAILS_GO.has(tail) && args.length > 0) return args.filter(a => !isStructured(a));
  return null;
}
const FS_SINKS_GO = new Set([
  "Open", "Create", "OpenFile", "ReadFile", "WriteFile", "Remove", "RemoveAll", "Mkdir", "MkdirAll", "Rename", "Stat",
  "Lstat", "ReadDir", "Chmod", "Chdir", "Truncate", "Symlink", "Link", "Chown", "Readlink", "Chtimes", "Lchown", "CopyFS",
]);
const TWO_PATH_FS_GO = new Set(["os.Rename", "os.Link", "os.Symlink"]);
/** `text_template.New("t").Parse(src)` / `tpl.ParseFiles(path)` where the package was imported under another name. */
function templateParseViaAliasGo(rawText: string): boolean {
  if (goCtx.templatePkgs.size === 0) return false;
  const heads = [...goCtx.templatePkgs].map(a => a.replace(/[^\w]/g, "")).filter(Boolean).join("|");
  return !!heads && new RegExp("^(?:" + heads + ")\\.(?:(?:New|Must)\\b[\\s\\S]*\\.)?(?:Parse|ParseFiles|ParseGlob)$").test(rawText);
}
const TEMPLATE_PARSE_RE_GO = /^(?:text\/)?template\.(?:New|Must)\b[\s\S]*\.(?:Parse|ParseFiles|ParseGlob)$/;
const SENSITIVE_FIELD_RE_GO = /^(?:role|roles|admin|is_?admin|permissions?|privileges?|scope|scopes|is_?staff|superuser|is_?superuser|groups?)$/i;
const SECRET_NAME_RE_GO = /^(?:[A-Za-z_]*(?:secret|token|password|passwd|apikey|api_key|hmac|signature)[A-Za-z_0-9]*)$/i;

const SHELL_PROGRAMS_GO = /^(?:(?:\/usr)?\/bin\/)?(?:sh|bash|zsh|dash|ksh)$|^(?:cmd|cmd\.exe|powershell|powershell\.exe|pwsh)$/i;
/** Programs whose options only change how their own arguments are echoed back: an injected option is harmless. */
const OPTION_SAFE_PROGRAMS_GO = /^(?:(?:\/usr)?\/bin\/)?(?:echo|basename|dirname|true|false)$/;
const SHELL_COMMAND_FLAGS_GO = /^(?:-c|\/c|\/k|-command|-encodedcommand)$/i;

/**
 * exec.Command(name, arg...) / exec.CommandContext(ctx, name, arg...) runs no shell: each arg is passed to the
 * program verbatim. `command` = what can inject a COMMAND (the program, or everything after an explicit shell's
 * `-c`); `argv` = the other elements, which can only inject an OPTION (a leading `-`) -- none after a literal `--`.
 */
function execCommandArgvGo(call: SyntaxNode): { command: SyntaxNode[]; argv: SyntaxNode[] } | null {
  const fnText = calleeTextGo(call.childForFieldName("function") ?? call);
  const all = argListOfGo(call);
  const list = fnText === "exec.CommandContext" ? all.slice(1) : all;
  if (!list[0]) return null;
  const lit = list.map(a => goStringLiteralValue(a));
  const flagAt = lit[0] !== null && SHELL_PROGRAMS_GO.test(lit[0] ?? "")
    ? lit.findIndex((s, i) => i > 0 && s !== null && SHELL_COMMAND_FLAGS_GO.test(s)) : -1;
  if (flagAt > 0) return { command: [list[0], ...list.slice(flagAt + 1)], argv: [] };
  const endOfOptions = lit.findIndex((s, i) => i > 0 && s === "--");
  return { command: [list[0]], argv: list.slice(1, endOfOptions > 0 ? endOfOptions : undefined) };
}

/** A format literal whose every verb prints its value quoted or as a number (%q, %d, %x ...): no raw %s / %v. */
function onlyQuotingVerbsGo(fmtArg: SyntaxNode | undefined): boolean {
  if (fmtArg?.type !== "interpreted_string_literal") return false;
  const verbs = fmtArg.text.match(/%[-+# 0-9.*]*[a-zA-Z]/g) ?? [];
  return verbs.length > 0 && verbs.every(v => !/[sv]$/.test(v));
}

/** os.Stderr, log.Writer(), or a file opened (os.OpenFile / os.Create) on a path that names a log. */
function isLogWriterGo(w: SyntaxNode, at: SyntaxNode): boolean {
  if (/^(?:os\.Stderr|log\.Writer\(\))$/.test(w.text.replace(/\s+/g, ""))) return true;
  if (w.type !== "identifier") return false;
  const def = lastAssignmentGo(w.text, at);
  const fn = def?.type === "call_expression" ? calleeTextGo(def.childForFieldName("function") ?? def) : null;
  const path = def && fn && /^os\.(?:OpenFile|Create)$/.test(fn) ? goStringLiteralValue(argListOfGo(def)[0] ?? def) : null;
  return !!path && /(?:^|\/)logs?\/|\.log$/i.test(path);
}

/**
 * The name argument of the reflection lookup (`lookup` = MethodByName / FieldByName) that `recv` is the result of --
 * directly (`v.MethodByName(n).Call(...)`, through `.Elem()`) or through a variable (`m := v.MethodByName(n); m.Call(...)`).
 */
function reflectLookupNameGo(recv: SyntaxNode | null, at: SyntaxNode, lookup: string, depth = 0): SyntaxNode | null {
  if (!recv || depth > 3) return null;
  if (recv.type === "call_expression") {
    const f = recv.childForFieldName("function");
    if (f?.type === "selector_expression" && f.childForFieldName("field")?.text === lookup) return argListOfGo(recv)[0] ?? null;
    return null;
  }
  if (recv.type === "identifier") return reflectLookupNameGo(lastAssignmentGo(recv.text, at), at, lookup, depth + 1);
  return null;
}

function matchSinkGo(call: SyntaxNode): SinkMatch | null {
  const fnNode = call.childForFieldName("function");
  if (!fnNode) return null;
  const rawText = fnNode.text.replace(/\s+/g, "");
  const text = calleeTextGo(fnNode) ?? rawText;
  const parts = text.split(".");
  const head = parts[0];
  const tail = parts[parts.length - 1];
  const args = argListOfGo(call);
  const receiverText = parts.slice(0, -1).join(".");

  if (text === "exec.Command" || text === "exec.CommandContext") {
    const cmd = execCommandArgvGo(call);
    return cmd ? { id: "command-injection", sinkExpr: text, args: cmd.command } : null;
  }
  // HTTP clients and dialers: the sink models (taint/models/sinks.ts) say which argument is the URL / address --
  // Post's content type and body, PostForm's values, are sent TO it
  const modelled = sinkModelFor("go", text);
  if (modelled) return { id: modelled.model.rule as AstTaintGoId, sinkExpr: text, args: modelled.positions.map(i => args[i]).filter((a): a is SyntaxNode => !!a) };
  // c := &http.Client{}; c.Get(u): the receiver is a client by its declared type, whatever it is called
  if (/^(?:Get|Post|Head|PostForm)$/.test(tail) && args[0] && fnNode.type === "selector_expression" && fnNode.childForFieldName("operand")?.type === "identifier" &&
      /^\*?http\.Client$/.test(declaredTypeGo(receiverText, call) ?? "")) {
    return { id: "ssrf", sinkExpr: text, args: [args[0]] };
  }
  if ((head === "os" && FS_SINKS_GO.has(tail)) || (head === "ioutil" && (tail === "ReadFile" || tail === "WriteFile" || tail === "ReadDir")) ||
      /^filepath\.Walk(?:Dir)?$/.test(text) || text === "os.DirFS") {
    // os.Rename(old, new) / os.Link / os.Symlink(target, link): both arguments name a path (a request-chosen
    // destination or link is the write that escapes); every other call's path is its first argument
    return { id: "path-traversal", sinkExpr: text, args: TWO_PATH_FS_GO.has(text) ? args.slice(0, 2) : args.slice(0, 1).length ? args.slice(0, 1) : args };
  }
  // filepath.Join / Clean / Abs / Rel / EvalSymlinks and path.Join only BUILD a path: taint passes through them (see
  // GO_PASSTHROUGH) and the file operation that finally uses the result is the sink.
  if (text === "os.OpenRoot" && args[0]) return { id: "path-traversal", sinkExpr: text, args: [args[0]] };
  if (text === "http.ServeFile" && args[2]) return { id: "path-traversal", sinkExpr: text, args: [args[2]] };
  // Web-framework helpers on the handler's context (gin, echo, fiber): serve a file from a path, or redirect.
  if (fnNode.type === "selector_expression" && fnNode.childForFieldName("operand")?.type === "identifier" ? isFrameworkCtxAtGo(receiverText, call) : isFrameworkCtxGo(receiverText)) {
    if (FRAMEWORK_FILE_TAILS.has(tail) && args[0]) return { id: "path-traversal", sinkExpr: text, args: [args[0]] };
    // gin c.SaveUploadedFile(file, dst) / fiber c.SaveFile(file, dst): writes to dst
    if ((tail === "SaveUploadedFile" || tail === "SaveFile") && args[1]) return { id: "path-traversal", sinkExpr: text, args: [args[1]] };
    // gin/echo Redirect(code, location); fiber Redirect(location[, code])
    if (tail === "Redirect") {
      const target = args.length >= 2 && /^\d+$|StatusFound|StatusMovedPermanently|StatusSeeOther|StatusTemporaryRedirect|StatusPermanentRedirect/.test(args[0].text) ? args[1] : args[0];
      return target ? { id: "open-redirect", sinkExpr: text, args: [target] } : null;
    }
  }
  // beego / revel controllers: c.Redirect(url), c.Ctx.Redirect(code, url), c.Ctx.WriteString(html), c.Ctx.Output.Body(html), c.RenderHTML(html), c.RenderFileName(path)
  if (goCtx.controllerVars.has(head) && parts.length >= 2) {
    const rest = parts.slice(1).join(".");
    if (rest === "Redirect" && args[0]) return { id: "open-redirect", sinkExpr: text, args: [args[0]] };
    if (rest === "Ctx.Redirect" && args[1]) return { id: "open-redirect", sinkExpr: text, args: [args[1]] };
    if ((rest === "Ctx.WriteString" || rest === "Ctx.Output.Body" || rest === "RenderHTML") && args[0]) return { id: "xss", sinkExpr: text, args: [args[0]] };
    if ((rest === "Ctx.Output.Download" || rest === "RenderFileName" || rest === "Ctx.Output.Download") && args[0]) return { id: "path-traversal", sinkExpr: text, args: [args[0]] };
  }
  // chi's render.HTML(w, r, html)
  if (text === "render.HTML" && args[2]) return { id: "xss", sinkExpr: text, args: [args[2]] };
  if (text === "http.Redirect") {
    // http.Redirect(w, r, target, code) -- target is the 3rd positional arg.
    return args[2] ? { id: "open-redirect", sinkExpr: text, args: [args[2]] } : null;
  }
  if (tail === "Redirect" && /^(?:c|ctx)$/.test(receiverText) && args.length > 0) {
    return { id: "open-redirect", sinkExpr: text, args: [args[args.length - 1]] };
  }
  // XSS: writes to the response body
  if (/^fmt\.Fprint(?:f|ln)?$/.test(text) && args[0] && isResponseWriterGo(args[0], call)) {
    return { id: "xss", sinkExpr: text, args: args.slice(1) };
  }
  if (text === "io.WriteString" && args[0] && isResponseWriterGo(args[0], call) && args[1]) return { id: "xss", sinkExpr: text, args: [args[1]] };
  if ((tail === "Write" || tail === "WriteString") && fnNode.type === "selector_expression" && isResponseWriterGo(fnNode.childForFieldName("operand")!, call)) {
    return { id: "xss", sinkExpr: text, args };
  }
  if (/^(?:String|HTML|SendString|Send|WriteString|Write|Data)$/.test(tail) && parts.length === 2 && (/^(?:c|ctx)$/.test(receiverText) || isFrameworkCtxGo(receiverText)) && args.length > 0) {
    // gin c.HTML(200, "page.html", data) renders a named template, which escapes its data; echo c.HTML(200, html) and iris ctx.HTML(html) write it raw
    if (tail === "HTML" && args.length >= 3 && /^(?:\d+|http\.Status\w+)$/.test(args[0].text)) return null;
    // gin c.Data(200, "text/html", body): raw bytes under the content type the handler names
    if (tail === "Data") return args.length >= 3 && /html/i.test(args[1].text) ? { id: "xss", sinkExpr: text, args: [args[2]] } : null;
    return { id: "xss", sinkExpr: text, args: args.slice(-1) };
  }
  if (/^template\.(?:HTML|JS|JSStr|URL|CSS|HTMLAttr)$/.test(text) && args[0]) return { id: "xss", sinkExpr: text, args: [args[0]] };
  // fmt.Fprintf(os.Stderr / log.Writer() / an appended .log file, ...): the process's log, written raw
  if (/^fmt\.Fprint(?:f|ln)?$/.test(text) && args[0] && isLogWriterGo(args[0], call)) {
    // fmt.Fprintf(w, "by %q", u): %q quotes (escapes CR/LF), like log.Printf below
    if (text === "fmt.Fprintf" && onlyQuotingVerbsGo(args[1])) return null;
    return { id: "log-injection", sinkExpr: text, args: args.slice(1) };
  }
  // slog.Info("msg " + x, "k", v): the default handler prints the message raw; key/value attributes are quoted
  if (receiverText === "slog" && /^(?:Info|Warn|Error|Debug|Log)$/.test(tail) && args[0]) {
    return { id: "log-injection", sinkExpr: text, args: [tail === "Log" ? args[2] ?? args[0] : args[0]] };
  }
  // log.Printf("login failed for %s", user): a CR/LF in it forges a separate entry (zap/slog/zerolog fields are structured)
  if (GO_LOG_TAILS_RE.test(tail) && GO_LOGGER_RE.test(receiverText)) {
    // log.Printf("user=%q", u): %q quotes (escapes CR/LF); only %s / %v verbs print a value raw
    const verbs = args[0]?.type === "interpreted_string_literal" ? args[0].text.match(/%[-+# 0-9.*]*[a-zA-Z]/g) ?? [] : null;
    const quotedOnly = verbs !== null && verbs.length > 0 && verbs.every(v => !/[sv]$/.test(v));
    const msgs = quotedOnly ? [] : args.filter(a => !/^(?:zap|slog|zerolog)\.\w+\(/.test(a.text));
    if (msgs.length) return { id: "log-injection", sinkExpr: text, args: msgs };
  }
  // HTTP header injection
  if (/^(?:[\w.]+)\.Header\(\)\.(?:Set|Add)$/.test(rawText) || /^(?:c|ctx)\.(?:Header|SetHeader)$/.test(text) || (goCtx.fiberPkgs.size > 0 && /^(?:c|ctx)\.Set$/.test(text))) {
    if (args.length >= 2) return { id: "header-injection", sinkExpr: text, args };
  }
  // SSRF via raw text (client.Do is handled elsewhere)
  // SQL entry points
  if (["QueryContext", "ExecContext", "QueryRowContext", "PrepareContext"].includes(tail) && args[1]) {
    return { id: "sql-injection", sinkExpr: text, args: [args[1]] };
  }
  if (["Prepare", "Raw", "Rebind", "Queryx", "QueryRowx", "MustExec", "NamedExec", "NamedQuery"].includes(tail) && args[0] && parts.length > 1) {
    return { id: "sql-injection", sinkExpr: text, args: [args[0]] };
  }
  if ((tail === "Select" || tail === "Get") && args.length >= 2 && /(?:^|\.)(?:db|tx|DB|sqlx)$/.test(receiverText)) {
    return { id: "sql-injection", sinkExpr: text, args: [args[1]] };
  }
  // gorm / pop / xorm / bun / beego orm / ent: the condition, order, group and column arguments are SQL text
  if (goCtx.ormKinds.size > 0 && parts.length > 1 || goCtx.ormKinds.has("ent") && /^sql\./.test(text)) {
    const sqlArgs = ormSqlArgsGo(call, tail, args, text);
    if (sqlArgs && sqlArgs.length > 0) return { id: "sql-injection", sinkExpr: text, args: sqlArgs };
  }
  // user-controlled regular expression
  if (/^regexp\.(?:MustCompile|Compile|MatchString|Match|MustCompilePOSIX|CompilePOSIX)$/.test(text) && args[0]) {
    return { id: "redos", sinkExpr: text, args: [args[0]] };
  }
  // template text controlled by the caller
  if ((TEMPLATE_PARSE_RE_GO.test(rawText) || templateParseViaAliasGo(rawText)) && args[0]) return { id: "ssti", sinkExpr: text, args: [args[0]] };
  // dynamic code / reflection
  if (text === "plugin.Open" && args[0]) return { id: "eval-exec", sinkExpr: text, args: [args[0]] };
  if (tail === "Lookup" && goCtx.pluginVars.has(receiverText) && args[0]) return { id: "eval-exec", sinkExpr: text, args: [args[0]] };
  // reflection: looking a method up runs nothing; calling it does. The attacker-chosen NAME is what matters.
  if ((tail === "Call" || tail === "CallSlice") && fnNode.type === "selector_expression") {
    const name = reflectLookupNameGo(fnNode.childForFieldName("operand"), call, "MethodByName");
    if (name) return { id: "eval-exec", sinkExpr: text, args: [name] };
  }
  if ((tail === "RunString" || tail === "Eval") && args[0] && parts.length > 1) return { id: "eval-exec", sinkExpr: text, args: [args[0]] };
  // ... and looking a field up writes nothing; Set / SetString / SetInt / SetBool / SetMapIndex on it does
  if (/^Set(?:String|Int|Uint|Float|Bool|Bytes|Complex|MapIndex)?$/.test(tail) && fnNode.type === "selector_expression") {
    const name = reflectLookupNameGo(fnNode.childForFieldName("operand"), call, "FieldByName");
    if (name) return { id: "mass-assignment", sinkExpr: text, args: [name] };
  }
  // NoSQL (mongo-style) with an operator-capable filter document
  if (parts.length > 1 && NOSQL_TAILS_GO.has(tail) && NOSQL_RECEIVER_RE_GO.test(receiverText) && args.length > 0) {
    // (ctx, filter[, update|opts...]): the documents after the context, never the context itself.
    const docs = args.length > 1 && /(?:^|\.)(?:TODO|Background)\(\)$|^ctx$|[cC]tx$|[cC]ontext\(\)$/.test(args[0].text) ? args.slice(1) : args;
    return { id: "nosql-injection", sinkExpr: text, args: docs.flatMap(nosqlInjectablePartsGo) };
  }
  // LDAP
  if (text === "ldap.NewSearchRequest" && args.length >= 7) return { id: "ldap-injection", sinkExpr: text, args: [args[6]] };
  if (parts.length === 1 && /^(?:ldap_?[sS]earch|search_?[lL]dap|ldapQuery|LDAPSearch|ldapFind)$/.test(tail) && args[0]) {
    return { id: "ldap-injection", sinkExpr: text, args: [args[0]] };
  }
  // XPath
  if (/^(?:xpath\.(?:Compile|MustCompile)|xmlquery\.(?:Find|FindOne)|htmlquery\.(?:Find|FindOne))$/.test(text)) {
    const expr = /^xpath\./.test(text) ? args[0] : args[1];
    if (expr) return { id: "xpath-injection", sinkExpr: text, args: [expr] };
  }
  if (parts.length === 1 && /^(?:xpath_?[qQ]uery|select_?[xX][pP]ath|evaluate_?[xX][pP]ath|run_?[xX][pP]ath|xpathSearch)$/.test(tail) && args[0]) {
    return { id: "xpath-injection", sinkExpr: text, args: [args[0]] };
  }
  return null;
}

// String shapes: a `+` chain / Sprintf that builds SQL, LDAP or XPath text around an untrusted operand.
const SQL_START_RE_GO = /^\s*(?:select|insert|update|delete|with|call|exec(?:ute)?|merge|replace)\b/i;
const LDAP_SHAPE_RE_GO = /\(\s*[&|!]?\s*(?:\(\s*)?[\w.-]+\s*(?:=|~=|>=|<=)\s*$/;
const XPATH_SHAPE_RE_GO = /\/\/?[\w*@.:-]+(?:\/[\w*@.:()-]+)*\[[^\]]*=\s*['"]?$/;
const SCRIPT_CONTEXT_RE_GO = /<script\b[^>]*>(?:(?!<\/script>)[\s\S])*$/i;
// Inside a still-open tag with a bare `attr=` right at the end and no quote before the hole --
// HTML-escaping doesn't add the missing quotes an unquoted attribute value needs (see astTaint.ts's
// identical JS/TS check's own docblock for the full reasoning).
const UNQUOTED_ATTR_CONTEXT_RE_GO = /<[a-zA-Z][-\w]*(?:\s+[-\w]+(?:=(?:"[^"]*"|'[^']*'|[^\s>]*))?)*\s+[-\w]+=\s*$/;

function goStringLiteralValue(n: SyntaxNode): string | null {
  if (n.type === "interpreted_string_literal") return n.text.slice(1, -1);
  if (n.type === "raw_string_literal") return n.text.slice(1, -1);
  if (n.type === "parenthesized_expression" && n.namedChildren[0]) return goStringLiteralValue(n.namedChildren[0]);
  return null;
}
/** Flatten a `a + b + c` chain into its operands, or null when it is not a pure `+` chain. */
function concatOperandsGo(n: SyntaxNode): SyntaxNode[] | null {
  if (n.type !== "binary_expression" || n.childForFieldName("operator")?.type !== "+") return null;
  const l = n.childForFieldName("left");
  const r = n.childForFieldName("right");
  if (!l || !r) return null;
  const left = l.type === "binary_expression" ? concatOperandsGo(l) : [l];
  return left ? [...left, r] : null;
}

function findAllNodesGo(root: SyntaxNode, type: string, acc: SyntaxNode[] = []): SyntaxNode[] {
  if (root.type === type) acc.push(root);
  for (const c of root.namedChildren) if (c) findAllNodesGo(c, type, acc);
  return acc;
}

/** SQL injection is a QUERY-TEXT question, not an any-argument one: only
 * args[0] (the query string) is checked -- a tainted bind-parameter value
 * (args[1+], the normal, safe use of parameterization) is never itself
 * "sql-injection", it's what the separate idor check below cares about. */
function matchSqlInjectionGo(call: SyntaxNode): SinkMatch | null {
  const fnNode = call.childForFieldName("function");
  const text = fnNode ? calleeTextGo(fnNode) : null;
  if (!text) return null;
  const tail = text.split(".").pop();
  if (tail !== "Query" && tail !== "QueryRow" && tail !== "Exec") return null;
  // stmt.Exec(x) on a prepared statement: the query text is fixed, every argument is a bind value
  const recv = fnNode?.type === "selector_expression" ? fnNode.childForFieldName("operand") : null;
  if (recv?.type === "identifier" && isPreparedStmtGo(recv)) return null;
  // a receiver whose type is declared in this file with its OWN method of that name is not database/sql
  if (recv?.type === "identifier") {
    const rt = declaredTypeGo(recv.text, call)?.replace(/^\*/, "");
    if (rt && /^[A-Za-z_]\w*$/.test(rt) && localTypeDeclaresMethodGo(call, rt, tail)) return null;
  }
  const args = argListOfGo(call);
  return args[0] ? { id: "sql-injection", sinkExpr: text, args: [args[0]] } : null;
}

function localTypeDeclaresMethodGo(at: SyntaxNode, typeName: string, method: string): boolean {
  let root: SyntaxNode = at;
  while (root.parent) root = root.parent;
  return root.namedChildren.some(d => d?.type === "method_declaration" && d.childForFieldName("name")?.text === method && receiverOfMethodGo(d)?.type === typeName);
}

const PREPARE_TAILS_GO = /^(?:Prepare|PrepareContext|Preparex|PreparexContext|PrepareNamed|PrepareNamedContext|Stmt|StmtContext)$/;
/** Is `id` a prepared statement: bound from `db.Prepare(...)` / `tx.Stmt(...)`, or a `*sql.Stmt` parameter? */
function isPreparedStmtGo(id: SyntaxNode): boolean {
  const def = lastAssignmentGo(id.text, id);
  if (def?.type === "call_expression") {
    const t = calleeTextGo(def.childForFieldName("function") ?? def);
    return !!t && PREPARE_TAILS_GO.test(t.split(".").pop() ?? "");
  }
  const fn = enclosingFnGo(id);
  for (const list of fn ? [fn.childForFieldName("parameters"), fn.childForFieldName("receiver")] : []) {
    for (const p of list?.namedChildren ?? []) {
      if (p?.type === "parameter_declaration" && p.childrenForFieldName("name").some(nm => nm?.text === id.text)) {
        return /(?:^|\.)(?:Stmt|NamedStmt)$/.test((p.childForFieldName("type")?.text ?? "").replace(/^\*/, ""));
      }
    }
  }
  return false;
}

/**
 * The value `name` was last bound to before `at` in its function (`x := v`, `x = v`, `var x = v`, the first
 * target of `x, err := f()`), or at package level when the function never binds it. Null when unknown.
 */
function lastAssignmentGo(name: string, at: SyntaxNode): SyntaxNode | null {
  const fn = enclosingFnGo(at);
  let scope: SyntaxNode | null = fn?.childForFieldName("body") ?? null;
  let best: SyntaxNode | null = null;
  const consider = (names: readonly SyntaxNode[], values: readonly SyntaxNode[]) => {
    const i = names.findIndex(n => n.text === name);
    if (i < 0) return;
    best = values.length === names.length ? values[i] ?? null : i === 0 ? values[0] ?? null : null;
  };
  const visit = (n: SyntaxNode) => {
    if (n.startIndex >= at.startIndex && scope !== null) return;
    if (n.type === "func_literal" && n.id !== fn?.id) return;
    if (n.type === "short_var_declaration" || n.type === "assignment_statement") {
      const l = n.childForFieldName("left"), r = n.childForFieldName("right");
      if (l && r) consider(l.namedChildren.filter((c): c is SyntaxNode => !!c), r.namedChildren.filter((c): c is SyntaxNode => !!c));
    } else if (n.type === "var_spec" || n.type === "const_spec") {
      const v = n.childForFieldName("value");
      consider(n.childrenForFieldName("name").filter((c): c is SyntaxNode => !!c), v?.namedChildren.filter((c): c is SyntaxNode => !!c) ?? []);
    }
    for (const c of n.namedChildren) if (c) visit(c);
  };
  if (scope) visit(scope);
  if (best || fn && localNamesOfGo(fn).has(name)) return best;
  // package-level `var` / `const`
  let root: SyntaxNode = at;
  while (root.parent) root = root.parent;
  scope = null;
  for (const decl of root.namedChildren) if (decl && (decl.type === "var_declaration" || decl.type === "const_declaration")) visit(decl);
  return best;
}

/** `m["k"]` with a literal key on a local map -> its env slot `m["k"]`, else null. */
function literalKeySlotGo(n: SyntaxNode): string | null {
  const operand = n.childForFieldName("operand");
  const index = n.childForFieldName("index");
  const key = index ? goStringLiteralValue(index) ?? (index.type === "int_literal" ? index.text : null) : null;
  return operand?.type === "identifier" && key !== null ? `${operand.text}[${JSON.stringify(key)}]` : null;
}
const KEYED_MARK_GO = (map: string) => `\u0000keyed:${map}`;

// ── Proven constants (pattern-layer veto) ──
// A slot is a PROVEN constant at a point when it was assigned a literal on some path reaching it and nothing else on
// any path: two env markers, each joined by union like every other key. Parameters and anything never assigned carry
// neither, so they are never "proven". The regex layer's SQL rules fire on any concatenation; when the engine proves
// the query text is a constant it vetoes that line (suppressedOut).
const LIT_MARK_GO = (slot: string) => `\u0000lit:${slot}`;
const NONLIT_MARK_GO = (slot: string) => `\u0000nonlit:${slot}`;
function markAssignedGo(env: Env, slot: string, literal: boolean): void {
  if (literal) { env.set(LIT_MARK_GO(slot), 0); env.delete(NONLIT_MARK_GO(slot)); }
  else { env.set(NONLIT_MARK_GO(slot), 0); env.delete(LIT_MARK_GO(slot)); }
}
/** A map literal (`map[string]string{"a": "x"}`, or a name bound only to one) whose values are all literals. */
function isLiteralValuedMapGo(n: SyntaxNode, root: SyntaxNode): boolean {
  if (!isLiteralCollectionGo(n, root)) return false;
  const lit = n.type === "identifier" ? lastAssignmentGo(n.text, n) : n;
  const body = lit?.type === "composite_literal" ? lit.childForFieldName("body") : null;
  const els = body?.namedChildren.filter((c): c is SyntaxNode => !!c) ?? [];
  return els.length > 0 && els.every(el => el.type === "keyed_element" && !!el.namedChildren[1] && isLiteralGo(el.namedChildren[1]));
}
function provenLiteralGo(n: SyntaxNode | null, env: Env, depth = 0): boolean {
  if (!n || depth > 6) return false;
  const slotProven = (slot: string) => env.has(LIT_MARK_GO(slot)) && !env.has(NONLIT_MARK_GO(slot));
  switch (n.type) {
    case "interpreted_string_literal": case "raw_string_literal": case "int_literal": case "float_literal": case "rune_literal": case "true": case "false":
      return true;
    case "parenthesized_expression": return provenLiteralGo(n.namedChildren[0] ?? null, env, depth + 1);
    case "binary_expression":
      return n.childForFieldName("operator")?.type === "+" && provenLiteralGo(n.childForFieldName("left"), env, depth + 1) && provenLiteralGo(n.childForFieldName("right"), env, depth + 1);
    case "identifier": {
      if (slotProven(n.text)) return true;
      if (!n.parent || env.has(NONLIT_MARK_GO(n.text))) return false;
      // a package-level const
      const def = isLocalNameGo(n) ? null : lastAssignmentGo(n.text, n);
      return !!def && def.parent?.parent?.type === "const_spec" && isLiteralGo(def);
    }
    case "selector_expression": { const p = calleeTextGo(n); return !!p && slotProven(p); }
    case "index_expression": {
      const slot = literalKeySlotGo(n);
      if (slot && env.has(LIT_MARK_GO(slot))) return slotProven(slot);
      const operand = n.childForFieldName("operand");
      return !!operand && isLiteralValuedMapGo(operand, n.tree.rootNode);
    }
    case "call_expression": {
      const t = calleeTextGo(n.childForFieldName("function") ?? n);
      return !!t && /^(?:strconv\.Itoa|fmt\.Sprint|fmt\.Sprintf|strings\.ToLower|strings\.ToUpper|strings\.TrimSpace)$/.test(t) && argListOfGo(n).every(a => provenLiteralGo(a, env, depth + 1));
    }
    default: return false;
  }
}

/** Is the variable this Join call is bound to later passed (by name) to a file sink this engine models? */
function boundPathReachesFsSinkGo(call: SyntaxNode): boolean {
  let decl: SyntaxNode | null = call.parent;
  while (decl && decl.type !== "short_var_declaration" && decl.type !== "assignment_statement" && decl.type !== "var_spec") decl = decl.parent;
  const target = decl?.childForFieldName("left")?.namedChildren[0] ?? decl?.childForFieldName("name");
  const fn = enclosingFnGo(call);
  if (!target || target.type !== "identifier" || !fn) return false;
  const mentions = new RegExp(`\\b${escapeRe(target.text)}\\b`);
  return findAllNodesGo(fn, "call_expression").some(c => c.startIndex > call.endIndex &&
    matchSinkGo(c)?.id === "path-traversal" && matchSinkGo(c)?.sinkExpr !== "filepath.Join" && argListOfGo(c).some(a => mentions.test(a.text)));
}

/** Is `call` an argument (through passthrough wrappers) of a file operation this engine models as a path sink? */
function isInsideFsSinkCallGo(call: SyntaxNode): boolean {
  for (let p: SyntaxNode | null = call.parent; p; p = p.parent) {
    if (p.type === "call_expression") {
      const m = matchSinkGo(p);
      if (m?.id === "path-traversal") return true;
      const t = calleeTextGo(p.childForFieldName("function") ?? p);
      if (t && (GO_PASSTHROUGH.has(t) || t === "filepath.EvalSymlinks")) continue;
      return false;
    }
    if (p.type !== "argument_list" && p.type !== "expression_list" && p.type !== "parenthesized_expression") return false;
  }
  return false;
}

/** Is this call's value (through passthrough wrappers like filepath.Clean) bound to a variable rather than used inline? */
function joinResultIsBoundGo(call: SyntaxNode): boolean {
  let cur: SyntaxNode = call;
  for (let p = cur.parent; p; cur = p, p = p.parent) {
    if (p.type === "expression_list" || p.type === "argument_list" || p.type === "parenthesized_expression") continue;
    if (p.type === "call_expression") {
      const t = calleeTextGo(p.childForFieldName("function") ?? p);
      if (t && (GO_PASSTHROUGH.has(t) || t === "filepath.EvalSymlinks")) continue;
      return false;
    }
    return p.type === "short_var_declaration" || p.type === "assignment_statement" || p.type === "var_spec";
  }
  return false;
}

/** Mirrors GO_IDOR_SINK_RE's three shapes (db.QueryRow/.First/.Where),
 * checking only the LAST argument (the id-like bind parameter), independent
 * of matchSqlInjectionGo's args[0]-only check above. */
function matchIdorGo(call: SyntaxNode): SinkMatch | null {
  const fnNode = call.childForFieldName("function");
  const text = fnNode ? calleeTextGo(fnNode) : null;
  if (!text) return null;
  const tail = text.split(".").pop();
  if (tail !== "QueryRow" && tail !== "First" && tail !== "Where") return null;
  const args = argListOfGo(call);
  const last = args[args.length - 1];
  if (!last || isCredentialLookupGo(args[0], last)) return null;
  return { id: "idor", sinkExpr: text, args: [last] };
}

/** `SELECT user_id FROM sessions WHERE token = ?` with `cookie.Value`: resolving the caller's own credential (the
 * session cookie, a bearer / API token) is authentication, not access to an object the client picked. */
function isCredentialLookupGo(query: SyntaxNode | undefined, bound: SyntaxNode): boolean {
  // `c.Value` where `c, err := r.Cookie("sid")`
  const cookieVar = /^(\w+)\.Value$/.exec(bound.text)?.[1];
  if (cookieVar && new RegExp(`\\b${cookieVar}\\s*(?:,\\s*\\w+\\s*)?:?=\\s*[\\w.]+\\.Cookie\\s*\\(`).test(enclosingFnGo(bound)?.text ?? "")) return true;
  if (bound.type === "identifier" && /^(?:\w*(?:token|session|sess|sid|cookie|api_?key|apikey|bearer|jwt)\w*)$/i.test(bound.text)) return true;
  return !!query && /\bWHERE\s+[\w.]*(?:token|session_id|sid|api_?key|apikey|secret)\w*\s*=\s*[?$@:]/i.test(query.text);
}

// ── Authorization analysis (Decision 4) ─────────────────────────────────
// Real structural check mirroring astTaintJava.ts's collectBolaFindings,
// ADDED alongside (not replacing) the existing idorAuthCheckNearby regex
// callback below -- both must fail to suppress for an idor finding to fire,
// so this can only ever REDUCE false positives further, never introduce
// new ones, and needs zero scanner.ts wiring changes (the callback stays
// exactly as-is). Dominance-aware: the comparison must precede the sink and
// put it on the continuing path (see ownershipDominatesGo), not merely exist
// somewhere in the enclosing function.

/** Gin/Echo/Fiber principal-lookup vocabulary -- the same specific tokens
 * IDOR_AUTH_CHECK_NEARBY_RE (scanner.ts) already matches as line text
 * (`c.MustGet(...)`, `c.GetString("user"/"userId"/"userID"/"uid")`), now
 * matched structurally against a real call_expression instead. */
function isPrincipalShapedGo(node: SyntaxNode): boolean {
  if (node.type !== "call_expression") return false;
  const fn = node.childForFieldName("function");
  const text = fn ? calleeTextGo(fn) : null;
  if (!text) return false;
  if (text.endsWith(".MustGet")) return true;
  if (text.endsWith(".GetString")) {
    const raw = argListOfGo(node)[0]?.text ?? "";
    return /^["'](?:user|userId|userID|user_id|uid)["']$/i.test(raw);
  }
  return false;
}

const GO_FUNCTION_NODES = new Set(["function_declaration", "method_declaration", "func_literal"]);

function findEnclosingFunctionNodeGo(node: SyntaxNode): SyntaxNode | null {
  let cur: SyntaxNode | null = node;
  while (cur) {
    if (GO_FUNCTION_NODES.has(cur.type)) return cur;
    cur = cur.parent;
  }
  return null;
}

// Calls that never return -- an arm ending in one cannot continue.
const TERMINATING_CALLS_GO = new Set([
  "panic", "os.Exit", "log.Fatal", "log.Fatalf", "log.Fatalln", "log.Panic", "log.Panicf", "log.Panicln",
]);

/** True when control cannot fall out of the end of `n` (return / panic-like
 * call, a block containing one, or an if whose every arm does). */
function statementTerminatesGo(n: SyntaxNode | null): boolean {
  if (!n) return false;
  if (n.type === "return_statement") return true;
  if (n.type === "expression_statement") {
    const call = n.namedChildren[0];
    if (call?.type === "call_expression") {
      const fn = call.childForFieldName("function");
      const text = fn ? calleeTextGo(fn) : null;
      return !!text && TERMINATING_CALLS_GO.has(text);
    }
    return false;
  }
  if (n.type === "block") return n.namedChildren.some(c => statementTerminatesGo(c));
  if (n.type === "if_statement") {
    const alt = n.childForFieldName("alternative");
    return !!alt && statementTerminatesGo(n.childForFieldName("consequence")) && statementTerminatesGo(alt);
  }
  return false;
}

interface SideGo { holds: "true" | "false"; kind: AuthzKind }

/** A guard call in the condition, judged by name (classifyGuardName) -- ownership-level when it's handed
 * `id` itself, role-level otherwise (`if (!accessControl.CanAccess(id, principal))` vs
 * `if (!user.HasRole("admin"))`). */
function guardCallSideGo(cond: SyntaxNode, id: string): SideGo | null {
  if (cond.type !== "call_expression") return null;
  const fn = cond.childForFieldName("function");
  const name = fn?.type === "selector_expression" ? fn.childForFieldName("field")?.text : fn?.type === "identifier" ? fn.text : null;
  const kind = name ? classifyGuardName(name) : null;
  if (!kind) return null;
  const mentionsId = argListOfGo(cond).some(a => a.type === "identifier" && a.text === id);
  return { holds: "true", kind: kind === "role" && mentionsId ? "ownership" : kind };
}

/** Which side(s) of `cond` establish OWNERSHIP OR ROLE evidence for `id` -- `==` holds on the true side,
 * `!=` on the false side; `!`/`&&`/`||` compose like validation guards do. An identifier condition
 * (`isOwner`) resolves ONE hop to its last preceding assignment. A bare guard-call condition (not itself
 * a comparison) carries whatever classifyGuardName says it does. */
function ownershipSidesGo(cond: SyntaxNode, id: string, fnBody: SyntaxNode, resolve = true): SideGo[] {
  const isId = (n: SyntaxNode | null) => !!n && n.type === "identifier" && n.text === id;
  const flip = (s: SideGo): SideGo => ({ holds: s.holds === "true" ? "false" : "true", kind: s.kind });
  switch (cond.type) {
    case "parenthesized_expression": {
      const inner = cond.namedChildren[0];
      return inner ? ownershipSidesGo(inner, id, fnBody, resolve) : [];
    }
    case "unary_expression": {
      if (cond.child(0)?.type !== "!") return [];
      const inner = cond.namedChildren[0];
      return inner ? ownershipSidesGo(inner, id, fnBody, resolve).map(flip) : [];
    }
    case "binary_expression": {
      const op = cond.childForFieldName("operator")?.type;
      const l = cond.childForFieldName("left");
      const r = cond.childForFieldName("right");
      if (!l || !r) return [];
      if (op === "==" || op === "!=") {
        const hit = (isId(l) && isPrincipalShapedGo(r)) || (isId(r) && isPrincipalShapedGo(l));
        return hit ? [{ holds: op === "==" ? "true" : "false", kind: "ownership" }] : [];
      }
      if (op === "&&") return [...ownershipSidesGo(l, id, fnBody, resolve), ...ownershipSidesGo(r, id, fnBody, resolve)].filter(s => s.holds === "true");
      if (op === "||") return [...ownershipSidesGo(l, id, fnBody, resolve), ...ownershipSidesGo(r, id, fnBody, resolve)].filter(s => s.holds === "false");
      return [];
    }
    case "call_expression": {
      const fn = cond.childForFieldName("function");
      if (fn?.type === "selector_expression" && fn.childForFieldName("field")?.text === "Equal") {
        const operand = fn.childForFieldName("operand");
        const arg0 = argListOfGo(cond)[0] ?? null;
        if ((isId(operand) && arg0 && isPrincipalShapedGo(arg0)) || (isId(arg0) && operand && isPrincipalShapedGo(operand))) return [{ holds: "true", kind: "ownership" }];
      }
      const guard = guardCallSideGo(cond, id);
      return guard ? [guard] : [];
    }
    case "identifier": {
      if (!resolve) return [];
      let best: SyntaxNode | null = null;
      const visit = (n: SyntaxNode) => {
        if ((n.type === "short_var_declaration" || n.type === "assignment_statement") && n.endIndex <= cond.startIndex) {
          const left = n.childForFieldName("left");
          const right = n.childForFieldName("right");
          const ids = left ? left.namedChildren.filter(c => !!c) : [];
          if (ids.length === 1 && ids[0]!.text === cond.text && right?.namedChildren.length === 1) {
            if (!best || n.endIndex > best.endIndex) best = right.namedChildren[0]!;
          }
        }
        for (const c of n.namedChildren) if (c) visit(c);
      };
      visit(fnBody);
      return best ? ownershipSidesGo(best, id, fnBody, false) : [];
    }
    default:
      return [];
  }
}

/**
 * Does an ownership OR role comparison for `id` DOMINATE `sink`? It must (a) sit in an if condition that
 * precedes the sink in source order and (b) put the sink on the continuing path: the sink is in the arm
 * where the comparison establishes the evidence, or the arm where it does not always terminates and the
 * sink comes after the whole if. A comparison that is unused, follows the lookup, or guards a different
 * branch no longer suppresses. Returns the KIND of evidence that dominated, or null if nothing does.
 */
function ownershipDominatesGo(sink: SyntaxNode, id: string, fnBody: SyntaxNode): AuthzKind | null {
  const contains = (outer: SyntaxNode | null, inner: SyntaxNode) =>
    !!outer && outer.startIndex <= inner.startIndex && inner.endIndex <= outer.endIndex;
  const kindOf = (sides: SideGo[], holds: "true" | "false"): AuthzKind => {
    const matching = sides.filter(s => s.holds === holds);
    return matching.some(s => s.kind === "ownership") ? "ownership" : "role";
  };
  // A role-only match does not stop the search: a LATER guard clause in the same function might still
  // establish real ownership, which must win over an earlier role-only match, not be shadowed by it.
  let found: AuthzKind | null = null;
  const record = (kind: AuthzKind) => { if (kind === "ownership" || !found) found = kind; };
  const visit = (n: SyntaxNode) => {
    if (found === "ownership") return;
    if (n.type === "if_statement") {
      const cond = n.childForFieldName("condition");
      const cons = n.childForFieldName("consequence");
      const alt = n.childForFieldName("alternative");
      if (cond && cond.endIndex <= sink.startIndex) {
        const sides = ownershipSidesGo(cond, id, fnBody);
        const afterIf = sink.startIndex >= n.endIndex && contains(n.parent, sink);
        if (sides.some(s => s.holds === "true") && (contains(cons, sink) || (afterIf && statementTerminatesGo(alt)))) record(kindOf(sides, "true"));
        if (sides.some(s => s.holds === "false") && (contains(alt, sink) || (afterIf && statementTerminatesGo(cons)))) record(kindOf(sides, "false"));
      }
    }
    if ((found as AuthzKind | null) !== "ownership") for (const c of n.namedChildren) if (c) visit(c);
  };
  visit(fnBody);
  return found;
}

/** Only meaningful when the tainted resource-id expression fed to the sink
 * is itself a bare identifier -- a compound expression (a selector, a call)
 * has no single name a separate comparison elsewhere could reference by,
 * same "bare identifier only" scoping astTaintJava.ts's bareIdentifierOf
 * uses for its own one-hop backward check. Returns the KIND of evidence
 * found (a role check is real but does not prove ownership of THIS object). */
function structuralOwnershipEvidenceGo(sinkNode: SyntaxNode, resourceIdExpr: SyntaxNode): AuthzKind | null {
  if (resourceIdExpr.type !== "identifier") return null;
  const enclosingFn = findEnclosingFunctionNodeGo(sinkNode);
  const fnBody = enclosingFn?.childForFieldName("body");
  if (!fnBody) return null;
  return ownershipDominatesGo(sinkNode, resourceIdExpr.text, fnBody);
}

// ── Taint environment / propagation ─────────────────────────────────────────
// Flat, OR-shaped, no de-tainting -- same explicit design as astTaint.ts /
// astTaintPython.ts / astTaintJava.ts. Nothing in makeIsTaintedGo ever
// clears a taint flag once set.

type Env = TaintEnv;
// fn name -> (param index -> sink classes that survive to its return value)
type PropagatingGo = Map<string, Map<number, number>>;
interface ParamShape { name: string; index: number }
interface LocalFn { paramShapes: ParamShape[]; body: SyntaxNode }

function paramShapesOfGo(fn: SyntaxNode): ParamShape[] {
  const params = fn.childForFieldName("parameters");
  if (!params) return [];
  const shapes: ParamShape[] = [];
  let index = 0;
  for (const p of params.namedChildren) {
    if (!p || (p.type !== "parameter_declaration" && p.type !== "variadic_parameter_declaration")) continue;
    // `a, b string` is ONE declaration binding two parameters; an unnamed
    // parameter (`func(string)`) still occupies a position.
    const names = p.childrenForFieldName("name").filter((n): n is SyntaxNode => !!n);
    if (names.length === 0) { index++; continue; }
    for (const nm of names) shapes.push({ name: nm.text, index: index++ });
  }
  return shapes;
}

/** fmt.Sprintf / fmt.Errorf / fmt.Sprint -- any %-placeholder arg's taint
 * propagates to the call's own result, a generic "known formatting
 * function" passthrough (not sink-specific -- the SQL-injection sink match
 * happens separately, at whatever call wraps this one). */
function isFormatCall(text: string): boolean {
  return text === "fmt.Sprintf" || text === "fmt.Errorf" || text === "fmt.Sprint" || text === "fmt.Sprintln";
}

// ── Sanitizer/de-taint recognition ──────────────────────────────────────
// Sanitizers live in taint/sanitizers.ts, keyed by the sink classes each one
// actually neutralizes. strconv.Atoi/ParseInt/ParseFloat/ParseBool used to be
// deliberately taint-PRESERVING here (so an IDOR check on the converted id
// still fired); they now clear every INJECTION class (a %d into SQL is not
// injectable) while keeping the CONTROL bit, which is exactly what the IDOR
// check asks for -- no special case needed at the IDOR site beyond its class.

function makeTaintMaskGo(
  localFns: Map<string, LocalFn>, propagating: PropagatingGo, sticky?: Map<string, number>,
  crossPackageMask?: (fn: SyntaxNode, args: SyntaxNode[], maskOf: (n: SyntaxNode, e: Env) => number, env: Env) => number,
) {
  let fnValueDepth = 0;
  const orArgs = (args: SyntaxNode[], env: Env): number =>
    args.reduce((m, a) => (a.type === "func_literal" ? m : m | taintMask(a, env)), 0);

  const callMask = (node: SyntaxNode, env: Env): number => {
    const fn = node.childForFieldName("function");
    const args = argListOfGo(node);
    const text = fn ? calleeTextGo(fn) : null;
    if (text) {
      // Known sanitizer: the argument's taint passes THROUGH minus only the
      // classes it neutralizes. Checked BEFORE the format-call passthrough
      // and every other taint-increasing branch below, so a sanitized value
      // can't be re-tainted by one of them in this same call.
      const clears = sanitizerClears("go", text, args.map(a => a.text));
      // (an argument-dependent entry that clears nothing here -- a ReplaceAll of "<" -- stays an ordinary passthrough)
      if (clears !== null && clears !== 0) return args[0] ? applyClears(taintMask(args[0], env), clears) : 0;
      // a local function that replaces "<" with an HTML entity is structurally an escaper
      if (goCtx.htmlEscapers.has(text)) return args[0] ? applyClears(taintMask(args[0], env), classOf("xss")) : 0;
      if (isFormatCall(text)) {
        const m = args.reduce((acc, a) => acc | taintMask(a, env), 0);
        // fmt.Sprintf("user=%q", u): every value quoted (CR/LF escaped) or numeric -- no raw line break in the result
        return text === "fmt.Sprintf" && onlyQuotingVerbsGo(args[0]) ? applyClears(m, SinkClass.HEADER) : m;
      }
      // Curated stdlib passthroughs; a decoder re-taints what an earlier encoder cleared.
      if (GO_PASSTHROUGH.has(text) || GO_BASE64_RE.test(text)) {
        const m = orArgs(args, env);
        return GO_DECODERS.has(text) || /DecodeString$/.test(text) ? (m & ALL) | ((m >>> SHADOW) & ALL) : m;
      }
    }
    // builtins and type conversions: string(x), []byte(x), append(a, b...), copy
    if (fn?.type === "identifier" && (fn.text === "string" || fn.text === "append" || fn.text === "copy") && !localFns.has(fn.text)) {
      return args.reduce((m, a) => m | taintMask(a, env), 0);
    }
    if (fn && fn.type !== "identifier" && fn.type !== "selector_expression" && fn.type !== "func_literal" &&
        fn.type !== "call_expression" && fn.type !== "parenthesized_expression") {
      return orArgs(args, env); // `[]byte(x)` and other conversions
    }
    // A call to a local function known to propagate taint from SPECIFIC
    // params to its return value (see computeReturnTaintPropagatingGo),
    // limited to the classes that survive the callee's own body. Also resolves
    // `obj.method(x)` to a local method by name.
    // (several keys -- a method of a receiver whose type is unknown -- combine: any of them may run)
    {
      let m = 0;
      for (const key of calleeKeysGo(fn, localFns)) {
        const propIdx = propagating.get(key);
        if (!propIdx) continue;
        const shapes = localFns.get(key)?.paramShapes ?? [];
        for (const [i, surviving] of propIdx) {
          // index -1: what the function returns whatever it is passed (it reads the request itself)
          if (i === -1) m |= surviving;
          else if (shapes[i] !== undefined && args[i] !== undefined) m |= taintMask(args[i], env) & surviving;
        }
      }
      if (m) return m;
    }
    // Cross-file return-value shapes: a call to an imported pkg.Func whose param propagates to its return value.
    // Checked after same-file local functions so a local override is preferred, before selector passthrough below.
    if (crossPackageMask && fn) {
      const cm = crossPackageMask(fn, args, taintMask, env);
      if (cm) return cm;
    }
    // calling a value: an IIFE / `f()()` / a closure held in a variable returns what it captured;
    // calling a callback PARAMETER is (recall-biased) as tainted as what it is called with
    if (fn && (fn.type === "call_expression" || fn.type === "func_literal" || fn.type === "parenthesized_expression")) {
      const inner = fn.type === "parenthesized_expression" ? fn.namedChildren[0] : fn;
      if (inner) return taintMask(inner, env);
    }
    if (fn?.type === "identifier" && !propagating.has(fn.text)) {
      if (isParamOfEnclosingFnGo(fn)) return orArgs(args, env);
      const held = env.get(fn.text) ?? 0;
      if (held) return held;
    }
    // Passthrough method call on an already-tainted receiver
    // (dec.Decode(), strings.TrimSpace(x) via selector on a tainted var); a few methods
    // (Replacer.Replace) also carry their arguments.
    if (fn?.type === "selector_expression") {
      const operand = fn.childForFieldName("operand");
      const field = fn.childForFieldName("field")?.text ?? "";
      const recv = operand ? taintMask(operand, env) : 0;
      // u.EscapedPath() / u.RequestURI() on a parsed URL: path (and query) only
      if ((field === "EscapedPath" || field === "RequestURI") && operand?.type === "identifier" && urlParseNamesGo(operand).length > 1) return applyClears(recv, SinkClass.REDIRECT | SinkClass.SSRF);
      return recv | (GO_ARG_CARRYING_METHODS.has(field) ? orArgs(args, env) : 0);
    }
    return 0;
  };

  const taintMask = (node: SyntaxNode, env: Env): number => {
    if (isTaintSourceExprGo(node)) return ALL;
    if (node.type === "identifier") {
      let m = env.get(node.text) ?? 0;
      const st = sticky?.get(node.text);
      if (st && !isLocalNameGo(node)) m |= st;
      // a bare object also carries the fields written onto it (`u.host = h; u`), a map what it holds under literal keys
      const prefix = node.text + ".", keyed = node.text + "[";
      for (const [k, v] of env) if (v && (k.startsWith(prefix) || k.startsWith(keyed))) m |= v;
      return m;
    }
    if (node.type === "binary_expression") {
      const op = node.childForFieldName("operator")?.type;
      const left = node.childForFieldName("left");
      const right = node.childForFieldName("right");
      if (op === "+" && left && right) return taintMask(left, env) | taintMask(right, env);
      // `n * 4` / `n << 2`: still a size the request chose; comparisons and bitwise tests yield nothing
      if (left && right && op && /^(?:\*|-|\/|%|<<|>>)$/.test(op)) return (taintMask(left, env) | taintMask(right, env)) & SinkClass.CONTROL;
      return 0;
    }
    if (node.type === "call_expression") return callMask(node, env);
    if (node.type === "index_expression") {
      // `m["k"]` on a map written under literal keys: that key's slot (plus the map itself), not the other keys
      const slot = literalKeySlotGo(node);
      if (slot && env.has(KEYED_MARK_GO(slot.slice(0, slot.indexOf("["))))) return (env.get(slot) ?? 0) | (env.get(slot.slice(0, slot.indexOf("["))) ?? 0);
    }
    if (node.type === "index_expression" || node.type === "slice_expression" || node.type === "type_assertion_expression" ||
        node.type === "type_conversion_expression") {
      const operand = node.childForFieldName("operand") ?? node.namedChildren[0];
      return operand ? taintMask(operand, env) : 0;
    }
    // Field-sensitive read: a bare selector like `user.Name` ORs the full
    // dotted-path composite key (set by the selector-expression assignment
    // handling in `walk`'s short_var_decl/assignment_statement branch below)
    // with the operand's own mask -- pure recall gain. The ROOT identifier
    // contributes only its own mask so field sensitivity survives.
    if (node.type === "selector_expression") {
      const path = calleeTextGo(node);
      const operand = node.childForFieldName("operand");
      const opMask = operand?.type === "identifier"
        ? (env.get(operand.text) ?? 0) | (sticky && !isLocalNameGo(operand) ? (sticky.get(operand.text) ?? 0) : 0)
        : operand ? taintMask(operand, env) : 0;
      const m = (path ? (env.get(path) ?? 0) : 0) | opMask;
      // u.Path / u.RawPath after u, _ := url.Parse(x): the path only -- no scheme or host to send anyone elsewhere
      const fld = node.childForFieldName("field")?.text;
      if ((fld === "Path" || fld === "RawPath") && operand?.type === "identifier" && urlParseNamesGo(operand).length > 1) return applyClears(m, SinkClass.REDIRECT | SinkClass.SSRF);
      return m;
    }
    if (node.type === "unary_expression" || node.type === "variadic_argument") {
      const operand = node.namedChildren[0];
      return operand ? taintMask(operand, env) : 0;
    }
    if (node.type === "parenthesized_expression") {
      const inner = node.namedChildren[0];
      return inner ? taintMask(inner, env) : 0;
    }
    if (node.type === "literal_element") {
      const inner = node.namedChildren[0];
      return inner ? taintMask(inner, env) : 0;
    }
    if (node.type === "composite_literal") {
      const body = node.childForFieldName("body");
      if (!body) return 0;
      const mask = body.namedChildren.reduce((m: number, el) => {
        if (!el) return m;
        if (el.type === "keyed_element") return el.namedChildren[1] ? m | taintMask(el.namedChildren[1], env) : m;
        return m | taintMask(el, env); // unkeyed literal element (slice/array literal entries)
      }, 0);
      // `FindOne(db, &ArticleModel{Slug: slug})`: a named struct handed straight to a call is a gorm struct condition,
      // which the ORM parameterises -- the values travel as bind arguments, never as SQL text. Only when it IS the
      // argument: a struct that is returned or assigned and read back field by field (`f.Name`) keeps its taint.
      // A map, slice or bson document is not that.
      const up = node.parent?.type === "unary_expression" ? node.parent.parent : node.parent;
      const ty = node.childForFieldName("type")?.text ?? "";
      if (up?.type === "argument_list" && /^[A-Za-z_][\w.]*$/.test(ty) && !/^(?:bson|bsonx|primitive|gin|fiber|echo)\./.test(ty)) {
        return applyClears(mask, classOf("sql-injection"));
      }
      return mask;
    }
    // A function VALUE carries whatever it captured: `func() string { return v }` returns v when called.
    // Bounded (shallow) so nested literals stay cheap.
    if (node.type === "func_literal") {
      if (fnValueDepth >= 2) return 0;
      const body = node.childForFieldName("body");
      if (!body) return 0;
      const lenv = cloneEnv(env);
      for (const p of paramNamesOfGo(node)) lenv.set(p, 0);
      let m = 0;
      fnValueDepth++;
      try {
        createWalkerGo({
          localFns, propagating, root: node.tree.rootNode, descendFunctions: false,
          onReturn: (e, en, mk) => { m |= mk(e, en); },
        }).walk(body, lenv);
      } finally { fnValueDepth--; }
      return m;
    }
    return 0;
  };
  return taintMask;
}

type TaintMaskFnGo = ReturnType<typeof makeTaintMaskGo>;

/**
 * For each of `fn`'s parameters INDEPENDENTLY, does `fn`'s return value
 * become tainted? Returns the set of propagating parameter INDICES, not a
 * per-function boolean -- identical reasoning to computeReturnTaintPropagating
 * (astTaint.ts) / computeReturnTaintPropagatingPy (astTaintPython.ts): sound
 * because makeIsTaintedGo is purely OR-shaped, so seeding a superset of
 * params can only ever taint a superset of what seeding a subset taints.
 * Go's multi-value returns (`return a, b`) are checked as "any returned
 * expression tainted" -- conservative, matches this engine's recall-biased
 * philosophy elsewhere.
 *
 * Nested calls inside `fn`'s own body are resolved using whatever
 * `isTaintedFn` the caller passes in (Decision 3) -- no longer hardcoded to
 * a fresh empty-map evaluator internally. See buildPropagatingMapGo below,
 * which threads a bounded, round-capped view of the file's own in-progress
 * propagating map instead.
 */
function computeReturnTaintPropagatingGo(
  fn: LocalFn, localFns: Map<string, LocalFn>, propagating: PropagatingGo, root: SyntaxNode,
  positionalOut?: (positions: Map<number, Map<number, number>>) => void,
): Map<number, number> {
  // param index -> sink classes that still survive to the return value
  const propagatingIdx = new Map<number, number>();
  // return position -> param index (-1: none needed) -> classes surviving to THAT value (see PositionalGo)
  const positions = new Map<number, Map<number, number>>();
  const atPos = (pos: number, idx: number, m: number) => {
    if (!(m & ALL)) return;
    const p = positions.get(pos) ?? new Map<number, number>();
    p.set(idx, (p.get(idx) ?? 0) | (m & ALL));
    positions.set(pos, p);
  };
  let multi = false;
  for (const shape of fn.paramShapes) {
    let surviving = 0;
    const walker = createWalkerGo({
      localFns, propagating, root, descendFunctions: false,
      // Go's multi-value returns (`return a, b`): any returned expression counts -- and, per position, for
      // `a, b := f(x)` (see PositionalGo).
      onReturn: (expr, env, mask, pos) => { const m = mask(expr, env); surviving |= m; atPos(pos, shape.index, m); if (pos > 0) multi = true; },
    });
    const env: Env = new Map();
    env.set(shape.name, ALL);
    walker.walk(fn.body, env);
    // Low bits only: the shadow half is per-scan bookkeeping, not a summary.
    surviving &= ALL;
    if (surviving) propagatingIdx.set(shape.index, surviving);
  }
  // nothing seeded: a helper that reads the request itself (`func getUserInput(r *http.Request) string { return
  // r.URL.Query().Get("u") }`) returns input whatever its caller passes -- recorded under index -1
  let intrinsic = 0;
  createWalkerGo({ localFns, propagating, root, descendFunctions: false,
    onReturn: (expr, env, mask, pos) => { const m = mask(expr, env); intrinsic |= m; atPos(pos, -1, m); if (pos > 0) multi = true; } })
    .walk(fn.body, new Map());
  if (intrinsic & ALL) propagatingIdx.set(-1, intrinsic & ALL);
  if (multi) positionalOut?.(positions);
  return propagatingIdx;
}

/**
 * Functions returning several values: function key -> return position -> param index (-1: whatever it is passed)
 * -> classes that reach THAT value. `user, pass := split(x)` binds each target from its own position, so a constant
 * first value stays clean and a tainted second value is not dropped. Per scan (scans are synchronous).
 */
type PositionalGo = Map<string, Map<number, Map<number, number>>>;
let goPositional: PositionalGo = new Map();

// Caps every bounded fixed-point loop below (same-file propagating-map
// convergence and the call-site-seeding worklist) -- named and shared for
// the same reason astTaint.ts's own MAX_PROPAGATION_ROUNDS is, and matching
// its value exactly.
const MAX_PROPAGATION_ROUNDS = FIXED_POINT_CAP;

/**
 * Builds the same-file propagating-param map via a bounded fixed-point
 * iteration instead of one pass with every nested call opaque (Decision 3),
 * mirroring astTaint.ts's/astTaintPython.ts's/astTaintJava.ts's own
 * buildPropagatingMap. Sound without extra cycle-breaking machinery because
 * propagation is monotonic (each round only ever ADDS indices, never
 * removes one, and every function's index set is bounded by its own
 * parameter count) -- convergence is never in doubt, the round cap only
 * bounds worst-case cost on a large file's call graph.
 */
function buildPropagatingMapGo(localFns: Map<string, LocalFn>, root: SyntaxNode): PropagatingGo {
  const propagating: PropagatingGo = new Map();
  goPositional = new Map();
  for (let round = 0; round < MAX_PROPAGATION_ROUNDS; round++) {
    let changed = false;
    for (const [name, fn] of localFns) {
      const found = computeReturnTaintPropagatingGo(fn, localFns, propagating, root, positions => {
        // monotonic, like the summary itself
        const mine = goPositional.get(name) ?? new Map<number, Map<number, number>>();
        for (const [pos, byIdx] of positions) {
          const p = mine.get(pos) ?? new Map<number, number>();
          for (const [i, m] of byIdx) { if (((p.get(i) ?? 0) | m) !== (p.get(i) ?? 0)) { p.set(i, (p.get(i) ?? 0) | m); changed = true; } }
          mine.set(pos, p);
        }
        goPositional.set(name, mine);
      });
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

function sourceLabelGo(node: SyntaxNode): string {
  return node.text.replace(/\s+/g, " ").slice(0, 60);
}

/** Parameter names by call position (an unnamed parameter still takes its slot, as ""). */
function positionalParamsGo(fn: SyntaxNode): string[] {
  const out: string[] = [];
  for (const s of paramShapesOfGo(fn)) out[s.index] = s.name;
  return Array.from(out, n => n ?? "");
}

/** `func (u *Unsafe) Run(...)` -> "Unsafe" (and its receiver's name, "u"); null for a plain function. */
function receiverOfMethodGo(decl: SyntaxNode): { type: string; name: string | null } | null {
  if (decl.type !== "method_declaration") return null;
  const p = findAllNodesGo(decl.childForFieldName("receiver") ?? decl, "parameter_declaration")[0];
  const type = p?.childForFieldName("type")?.text.replace(/^\*/, "").replace(/\[.*$/, "");
  return type ? { type, name: p?.childForFieldName("name")?.text ?? null } : null;
}

/**
 * Every function and method of the file under its own identity: a function by name, a method as `Type.Method` --
 * two types' `Process` methods are two summaries (and two bodies), never one overwriting the other.
 */
function collectLocalFunctionsGo(root: SyntaxNode): Map<string, LocalFn> {
  const fns = new Map<string, LocalFn>();
  const visit = (node: SyntaxNode) => {
    if (node.type === "function_declaration" || node.type === "method_declaration") {
      const name = node.childForFieldName("name")?.text;
      const body = node.childForFieldName("body");
      const recv = receiverOfMethodGo(node);
      const key = recv ? `${recv.type}.${name}` : name;
      if (name && key && body && !fns.has(key)) fns.set(key, { paramShapes: paramShapesOfGo(node), body });
    }
    for (const c of node.namedChildren) if (c) visit(c);
  };
  visit(root);
  return fns;
}

/**
 * The local function(s) a call's callee can run, as collectLocalFunctionsGo keys: `f(x)` its function; `v.M(x)` the
 * method of v's type when known -- a composite literal (`Unsafe{}.M`), a variable built as one (`s := &Unsafe{}`,
 * `new(Unsafe)`, `var s Unsafe`), or the enclosing method's own receiver -- else every same-named method of the file
 * (any may be the one; a library method name is not guessed at). Callers that need exactly one check the length.
 */
function calleeKeysGo(fn: SyntaxNode | null | undefined, localFns: Map<string, LocalFn>): string[] {
  if (!fn) return [];
  if (fn.type === "identifier") return localFns.has(fn.text) ? [fn.text] : [];
  if (fn.type !== "selector_expression") return [];
  const field = fn.childForFieldName("field")?.text;
  const operand = fn.childForFieldName("operand");
  if (!field || !operand) return [];
  let type: string | undefined;
  let unwrapped: SyntaxNode = operand;
  while (unwrapped.type === "parenthesized_expression" && unwrapped.namedChildren[0]) unwrapped = unwrapped.namedChildren[0]!;
  const lit = unwrapped.type === "unary_expression" ? unwrapped.namedChildren[0] : unwrapped;
  if (lit?.type === "composite_literal") type = lit.childForFieldName("type")?.text;
  else if (operand.type === "call_expression") {
    // `maker().Process(x)`: the declared result type of a function of this file
    const mf = operand.childForFieldName("function");
    let root: SyntaxNode = operand;
    while (root.parent) root = root.parent;
    const decl = mf?.type === "identifier" ? root.namedChildren.find(d => d?.type === "function_declaration" && d.childForFieldName("name")?.text === mf.text) : undefined;
    const result = decl?.childForFieldName("result");
    if (result && result.type !== "parameter_list" && /^\*?[A-Za-z_]\w*$/.test(result.text)) type = result.text;
  } else if (operand.type === "identifier") {
    const decl = findEnclosingFunctionNodeGo(fn);
    const own = decl ? receiverOfMethodGo(decl) : null;
    const declared = declaredTypeGo(operand.text, fn);
    type = own && own.name === operand.text ? own.type : declared ? declared.replace(/^\*/, "") : goCtx.varStructTypes.get(operand.text);
  }
  if (type) {
    const key = `${type.replace(/^\*/, "")}.${field}`;
    if (localFns.has(key)) return [key];
  }
  if (GO_BUILTIN_METHOD_NAMES.has(field)) return [];
  return [...localFns.keys()].filter(k => k.endsWith(`.${field}`) && k.indexOf(".") === k.length - field.length - 1);
}

const SEVERITY: Record<AstTaintGoId, "critical" | "high" | "medium"> = {
  "sql-injection": "critical", "command-injection": "critical", "ssrf": "critical",
  "path-traversal": "critical", "insecure-deserialization": "critical",
  "open-redirect": "medium", "idor": "medium",
  "xss": "critical", "header-injection": "high", "redos": "high", "ssti": "critical", "eval-exec": "critical",
  "mass-assignment": "high", "nosql-injection": "critical", "ldap-injection": "critical", "xpath-injection": "critical",
  "timing-attack": "medium", "jwt-none-alg": "critical", "weak-crypto": "high", "argument-injection": "high",
  "log-injection": "medium",
  "trust-boundary": "medium", "insecure-file-upload": "high", "input-validation": "medium", "race-condition": "medium", "csrf": "medium", "integer-overflow": "high",
};
const LABEL: Record<AstTaintGoId, string> = {
  "sql-injection": "SQL Injection", "command-injection": "Command Injection",
  "ssrf": "Server-Side Request Forgery", "path-traversal": "Path Traversal",
  "insecure-deserialization": "Insecure Deserialization",
  "open-redirect": "Open Redirect", "idor": "Insecure Direct Object Reference",
  "xss": "Reflected XSS", "header-injection": "HTTP Header Injection", "redos": "ReDoS — Regex DoS",
  "ssti": "Server-Side Template Injection", "eval-exec": "Arbitrary Code Execution", "mass-assignment": "Mass Assignment",
  "nosql-injection": "NoSQL Injection", "ldap-injection": "LDAP Injection", "xpath-injection": "XPath Injection",
  "timing-attack": "Timing Attack", "jwt-none-alg": "JWT Signature Not Verified", "weak-crypto": "Weak Cryptography",
  "argument-injection": "Argument Injection", "log-injection": "Log Injection",
  "trust-boundary": "Trust Boundary Violation", "insecure-file-upload": "Unrestricted File Upload",
  "input-validation": "Unchecked Array Index", "race-condition": "Data Race", "csrf": "Cross-Site Request Forgery", "integer-overflow": "Uncontrolled Size",
};

/** Unwraps short_var_declaration/assignment_statement's left/right fields,
 * both of which the grammar ALWAYS wraps in an expression_list -- even for
 * a single identifier on the left (confirmed directly: `x := ...` produces
 * `left: (expression_list (identifier))`, never a bare identifier field). */
function identifiersOf(exprList: SyntaxNode): SyntaxNode[] {
  return exprList.namedChildren.filter((n): n is SyntaxNode => !!n && n.type === "identifier");
}

/** Assignment LHS targets (Decision 1, write side): identifier OR
 * selector_expression (`obj.field`, confirmed directly: `user.Name = x`
 * parses as `left: (expression_list (selector_expression ...))`, not an
 * identifier -- previously entirely invisible to identifiersOf, so
 * `user.Name = x` silently updated no env entry at all). Any other LHS
 * shape (index_expression, etc.) stays unrecognized/untracked, same as
 * before -- scoped to static dotted-property access only. */
function assignmentTargetsOfGo(exprList: SyntaxNode): SyntaxNode[] {
  return exprList.namedChildren.filter((n): n is SyntaxNode =>
    !!n && (n.type === "identifier" || n.type === "selector_expression"));
}

/** Env lookup key for an assignment target: plain text for an identifier,
 * the full dotted path (calleeTextGo) for a selector_expression -- the same
 * key shape the new field-sensitive read case in makeIsTaintedGo checks. */
function assignmentKeyOfGo(target: SyntaxNode): string | null {
  return target.type === "identifier" ? target.text : calleeTextGo(target);
}

// ── Narrow validation guards ────────────────────────────────────────────────
// Same policy as the other engines: only unambiguous proofs that a bare
// identifier is safe -- literal equality, literal-collection membership
// (`slices.Contains`, or the `_, ok := allowed[x]` map idiom), strict numeric
// parses (`_, err := strconv.Atoi(x)` then `err != nil`). NOT recognized:
// regex matches, prefix checks, custom validators.

/** A name bound by a validating statement, resolved when it shows up in a condition. */
interface ValidationAliasGo { target: string; kind: "ok" | "err" }

const STRICT_PARSE_CALLS_GO = new Set(["strconv.Atoi", "strconv.ParseInt", "strconv.ParseUint", "strconv.ParseFloat", "strconv.ParseBool"]);
const NUMERIC_TYPES_GO = new Set([
  "int", "int8", "int16", "int32", "int64", "uint", "uint8", "uint16", "uint32", "uint64",
  "float32", "float64", "bool",
]);

function isLiteralGo(n: SyntaxNode): boolean {
  if (n.type === "literal_element") return !!n.namedChildren[0] && isLiteralGo(n.namedChildren[0]);
  if (n.type === "parenthesized_expression") return !!n.namedChildren[0] && isLiteralGo(n.namedChildren[0]);
  return ["interpreted_string_literal", "raw_string_literal", "int_literal", "float_literal", "rune_literal"].includes(n.type);
}

/** `[]string{"a","b"}` / `map[string]bool{"a": true}` (all keys/elements literal), or an
 * identifier EVERY binding of which, file-wide, is such a literal (a name that is
 * ever rebound to something else is not trusted). */
function isLiteralCollectionGo(n: SyntaxNode, root: SyntaxNode, depth = 0): boolean {
  if (n.type === "composite_literal") {
    const body = n.childForFieldName("body");
    if (!body) return false;
    const els = body.namedChildren.filter((c): c is SyntaxNode => !!c);
    return els.length > 0 && els.every(el => {
      if (el.type === "keyed_element") return !!el.namedChildren[0] && isLiteralGo(el.namedChildren[0]);
      return isLiteralGo(el);
    });
  }
  if (n.type === "identifier" && depth === 0) {
    const bindings: SyntaxNode[] = [];
    let opaque = false;
    const visit = (x: SyntaxNode) => {
      if (x.type === "var_spec") {
        const names = x.childrenForFieldName("name").filter(c => !!c);
        const value = x.childForFieldName("value");
        if (names.some(nm => nm!.text === n.text)) {
          if (names.length === 1 && value?.namedChildren.length === 1) bindings.push(value.namedChildren[0]!);
          else opaque = true;
        }
      } else if (x.type === "short_var_declaration" || x.type === "assignment_statement") {
        const left = x.childForFieldName("left");
        const right = x.childForFieldName("right");
        const ids = left?.namedChildren.filter(c => !!c) ?? [];
        if (ids.some(i => i!.type === "identifier" && i!.text === n.text)) {
          if (ids.length === 1 && right?.namedChildren.length === 1) bindings.push(right.namedChildren[0]!);
          else opaque = true;
        }
      }
      for (const c of x.namedChildren) if (c) visit(c);
    };
    visit(root);
    return !opaque && bindings.length > 0 && bindings.every(b => isLiteralCollectionGo(b, root, 1));
  }
  return false;
}

function invertGo(g: Guard): Guard {
  return { ...g, holds: g.holds === "true" ? "false" : "true" };
}

/**
 * The classes a "this sequence is not in the value" check makes safe: without `..` a path can't climb out of its
 * directory; without a quote the value can't close a quoted SQL/XPath string literal; without `<` it can't open a
 * tag. Null for any other substring -- it proves nothing.
 */
function substringGuardClearsGo(sub: string): number | null {
  let clears = 0;
  // (no path clearing for "..": an absolute path `/etc/passwd` or `C:\\x` escapes any base directory without one)
  if (sub.includes("'") || sub.includes('"')) clears |= SinkClass.SQL | SinkClass.XPATH;
  if (sub.includes("<")) clears |= SinkClass.XSS;
  return clears || null;
}

/** The pattern text of a regexp held in `re` (`re := regexp.MustCompile(\`...\`)`, local or package-level). */
function regexpPatternOfGo(re: SyntaxNode): string | null {
  const def = re.type === "identifier" ? lastAssignmentGo(re.text, re) : re;
  if (def?.type !== "call_expression") return null;
  const t = calleeTextGo(def.childForFieldName("function") ?? def);
  const a = argListOfGo(def)[0];
  return t && /^regexp\.(?:MustCompile|Compile)$/.test(t) && a ? goStringLiteralValue(a) : null;
}

/** A slice / array value (indexing it out of range panics), not a map: its declaration or last assignment says so. */
function isSliceValueGo(id: SyntaxNode): boolean {
  const def = lastAssignmentGo(id.text, id);
  if (def) return /^(?:\[\d*\]|make\(\s*\[\])/.test(def.text.trim()) || def.type === "composite_literal" && /^\[/.test(def.text);
  // a package-level `var name = []T{...}` / `var name [N]T`
  let root: SyntaxNode = id;
  while (root.parent) root = root.parent;
  const re = new RegExp(`\\bvar\\s+${escapeRe(id.text)}\\s*(?:=\\s*)?\\[\\d*\\]`);
  return re.test(root.text);
}

/** Does `arg` (or the local it names, one or two hops back) use an uploaded file's client-chosen name? */
function mentionsUploadFilenameGo(arg: SyntaxNode, at: SyntaxNode, depth = 0): boolean {
  if (/\.Filename\b/.test(arg.text)) return true;
  if (depth >= 2) return false;
  return findAllNodesGo(arg, "identifier").some(i => {
    const def = lastAssignmentGo(i.text, at);
    return !!def && def !== arg && mentionsUploadFilenameGo(def, at, depth + 1);
  });
}

/** `p` and the value it was parsed from, for `p, err := url.Parse(src)` (else just `p`). */
function urlParseNamesGo(p: SyntaxNode): string[] {
  const def = lastAssignmentGo(p.text, p);
  const t = def?.type === "call_expression" ? calleeTextGo(def.childForFieldName("function") ?? def) : null;
  const src = t && /^url\.(?:Parse|ParseRequestURI)$/.test(t) ? argListOfGo(def!)[0] : null;
  return src?.type === "identifier" ? [p.text, src.text] : [p.text];
}

type ConstGo = number | boolean | string;
const NOT_CONST_GO: unique symbol = Symbol("not-const");
/** Compile-time value of a constant expression (`7*42 > 200`, `len("abc") > 5`, a local bound once to one). */
function constValueGo(n: SyntaxNode | null, depth = 0): ConstGo | typeof NOT_CONST_GO {
  if (!n || depth > 8) return NOT_CONST_GO;
  switch (n.type) {
    case "int_literal": { const v = Number(n.text.replace(/_/g, "")); return Number.isFinite(v) ? v : NOT_CONST_GO; }
    case "true": return true;
    case "false": return false;
    case "interpreted_string_literal": case "raw_string_literal": return goStringLiteralValue(n) ?? NOT_CONST_GO;
    case "parenthesized_expression": return constValueGo(n.namedChildren[0] ?? null, depth + 1);
    case "unary_expression": {
      const v = constValueGo(n.namedChildren[0] ?? null, depth + 1);
      const op = n.child(0)?.type;
      if (op === "!" && typeof v === "boolean") return !v;
      if (op === "-" && typeof v === "number") return -v;
      return NOT_CONST_GO;
    }
    case "call_expression": {
      // len("abcdefghij")
      const a = argListOfGo(n);
      const v = calleeTextGo(n.childForFieldName("function") ?? n) === "len" && a.length === 1 ? constValueGo(a[0], depth + 1) : NOT_CONST_GO;
      return typeof v === "string" ? v.length : NOT_CONST_GO;
    }
    case "identifier": {
      // bound exactly once (`num := len("abc")`) and never reassigned
      const fn = enclosingFnGo(n);
      const body = fn?.childForFieldName("body");
      if (!body) return NOT_CONST_GO;
      const writes = findAllNodesGo(body, "identifier").filter(i => i.text === n.text && (i.parent?.type === "expression_list" &&
        (i.parent.parent?.type === "short_var_declaration" || i.parent.parent?.type === "assignment_statement") && i.parent.parent.childForFieldName("left")?.id === i.parent.id ||
        i.parent?.type === "inc_statement" || i.parent?.type === "dec_statement" || i.parent?.type === "unary_expression" && i.parent.child(0)?.type === "&"));
      if (writes.length !== 1) return NOT_CONST_GO;
      const def = lastAssignmentGo(n.text, n);
      return def ? constValueGo(def, depth + 1) : NOT_CONST_GO;
    }
    case "binary_expression": {
      const op = n.childForFieldName("operator")?.type;
      const a = constValueGo(n.childForFieldName("left"), depth + 1);
      if (a === NOT_CONST_GO) return a;
      if (op === "&&" && typeof a === "boolean") return a ? constValueGo(n.childForFieldName("right"), depth + 1) : false;
      if (op === "||" && typeof a === "boolean") return a ? true : constValueGo(n.childForFieldName("right"), depth + 1);
      const b = constValueGo(n.childForFieldName("right"), depth + 1);
      if (b === NOT_CONST_GO) return b;
      if (op === "==") return a === b;
      if (op === "!=") return a !== b;
      if (typeof a === "number" && typeof b === "number") {
        switch (op) {
          case "+": return a + b; case "-": return a - b; case "*": return a * b;
          case "/": return b === 0 ? NOT_CONST_GO : Math.trunc(a / b);
          case "%": return b === 0 ? NOT_CONST_GO : a % b;
          case "<": return a < b; case ">": return a > b; case "<=": return a <= b; case ">=": return a >= b;
        }
      }
      if (typeof a === "string" && typeof b === "string" && op === "+") return a + b;
      return NOT_CONST_GO;
    }
    default: return NOT_CONST_GO;
  }
}

/** `[]byte(x)` / `string(x)` -> x (either parse shape); anything else unchanged. */
function unwrapByteConversionGo(a: SyntaxNode | undefined): SyntaxNode | null {
  if (!a) return null;
  if (a.type === "type_conversion_expression") return a.childForFieldName("operand");
  if (a.type === "call_expression" && /^(?:\[\]byte|string)$/.test(a.childForFieldName("function")?.text ?? "")) return argListOfGo(a)[0] ?? null;
  return a;
}

/**
 * `if ip.IsLoopback() || ip.IsPrivate() || ip.IsLinkLocalUnicast() { return }` after `ip := net.ParseIP(u.Hostname())`
 * (u from url.Parse(x)): where the condition is false, x names a public address -- not loopback, private or the
 * link-local cloud metadata range. All three checks are required.
 */
function publicIpGuardGo(cond: SyntaxNode): Guard[] {
  const checks = new Map<string, Set<string>>();
  for (const c of findAllNodesGo(cond, "call_expression")) {
    const f = c.childForFieldName("function");
    const recv = f?.type === "selector_expression" ? f.childForFieldName("operand") : null;
    const m = f?.type === "selector_expression" ? f.childForFieldName("field")?.text : null;
    if (recv?.type === "identifier" && m) (checks.get(recv.text) ?? checks.set(recv.text, new Set()).get(recv.text)!).add(m);
  }
  const out: Guard[] = [];
  for (const [ip, ms] of checks) {
    if (!["IsLoopback", "IsPrivate", "IsLinkLocalUnicast"].every(m => ms.has(m))) continue;
    const def = lastAssignmentGo(ip, cond);
    if (def?.type !== "call_expression" || calleeTextGo(def.childForFieldName("function") ?? def) !== "net.ParseIP") continue;
    const arg = argListOfGo(def)[0];
    // ParseIP(host) / ParseIP(u.Hostname()) / ParseIP(u.Host)
    const hostSel = arg?.type === "call_expression" ? arg.childForFieldName("function") : arg;
    const owner = hostSel?.type === "selector_expression" && /^(?:Hostname|Host)$/.test(hostSel.childForFieldName("field")?.text ?? "") ? hostSel.childForFieldName("operand") : null;
    const names = owner?.type === "identifier" ? urlParseNamesGo(owner) : arg?.type === "identifier" ? [arg.text] : [];
    for (const name of names) out.push({ name, holds: "false", clears: SinkClass.SSRF });
  }
  return out;
}

/**
 * Does a prefix a cleaned path is checked against end at a directory? `"/srv/up/"`, `base + "/"` do; a literal
 * without the slash -- or a Clean/Abs/Join result, which never ends in one -- doesn't. undefined when the base can't
 * be seen (`base + string(os.PathSeparator)`: trusted, as before).
 */
function prefixEndsAtDirGo(n: SyntaxNode, at: SyntaxNode, depth = 0): boolean | undefined {
  if (depth > 2) return undefined;
  const lit = goStringLiteralValue(n);
  if (lit !== null) return /[\\/]$/.test(lit);
  if (n.type === "binary_expression" && n.childForFieldName("operator")?.type === "+") {
    const r = n.childForFieldName("right");
    return r ? prefixEndsAtDirGo(r, at, depth + 1) : undefined;
  }
  if (n.type === "call_expression") {
    const callee = calleeTextGo(n.childForFieldName("function") ?? n) ?? "";
    if (/^(?:filepath\.(?:Clean|Abs|EvalSymlinks|Join)|path\.(?:Clean|Join))$/.test(callee)) return false;
  }
  if (n.type === "identifier") {
    const def = lastAssignmentGo(n.text, at);
    return def && def !== n ? prefixEndsAtDirGo(def, at, depth + 1) : undefined;
  }
  return undefined;
}

function guardsOfConditionGo(cond: SyntaxNode, root: SyntaxNode, aliases: ReadonlyMap<string, ValidationAliasGo>): Guard[] {
  switch (cond.type) {
    case "parenthesized_expression": {
      const inner = cond.namedChildren[0];
      return inner ? guardsOfConditionGo(inner, root, aliases) : [];
    }
    case "unary_expression": {
      if (cond.child(0)?.type !== "!") return [];
      const inner = cond.namedChildren[0];
      return inner ? guardsOfConditionGo(inner, root, aliases).map(invertGo) : [];
    }
    case "identifier": {
      const a = aliases.get(cond.text);
      // `_, ok := allowed[x]; if ok {` -- x is a member of a literal allowlist
      return a?.kind === "ok" ? [{ name: a.target, holds: "true" }] : [];
    }
    case "binary_expression": {
      const op = cond.childForFieldName("operator")?.type;
      const l = cond.childForFieldName("left");
      const r = cond.childForFieldName("right");
      if (!l || !r) return [];
      if (op === "&&") {
        const gate = hostGateGuardGo(l, r, root);
        if (gate) return gate;
        const gs = [...guardsOfConditionGo(l, root, aliases), ...guardsOfConditionGo(r, root, aliases)].filter(g => g.holds === "true");
        return [...gs, ...combineUrlFacets(gs, "true")];
      }
      if (op === "||") {
        const gs = [...guardsOfConditionGo(l, root, aliases), ...guardsOfConditionGo(r, root, aliases)].filter(g => g.holds === "false");
        return [...gs, ...combineUrlFacets(gs, "false"), ...publicIpGuardGo(cond)];
      }
      // i < len(xs) / i >= len(xs) / i <= 9: an upper bound -- the index can no longer run past the slice
      if (op === "<" || op === "<=" || op === ">" || op === ">=") {
        const isBound = (b: SyntaxNode) => /^len\(/.test(b.text) || /^\d+$/.test(b.text) || /^cap\(/.test(b.text);
        if (l.type === "identifier" && isBound(r)) return [{ name: l.text, holds: op === "<" || op === "<=" ? "true" : "false", clears: SinkClass.CONTROL }];
        if (r.type === "identifier" && isBound(l)) return [{ name: r.text, holds: op === ">" || op === ">=" ? "true" : "false", clears: SinkClass.CONTROL }];
      }
      if (op === "==" || op === "!=") {
        const holdsWhenEqual: "true" | "false" = op === "==" ? "true" : "false";
        // u.Host == "" / u.Scheme == "" after u, _ := url.Parse(x): URL facets on x
        const sel = l.type === "selector_expression" && r.type === "interpreted_string_literal" && goStringLiteralValue(r) === "" ? l : null;
        const part = sel?.childForFieldName("field")?.text;
        const owner = sel?.childForFieldName("operand");
        if (owner?.type === "identifier" && (part === "Host" || part === "Scheme")) {
          return urlParseNamesGo(owner).flatMap(n => urlPartFacet(n, part === "Host" ? "host" : "scheme", holdsWhenEqual));
        }
        if (l.type === "identifier" && isLiteralGo(r)) return [{ name: l.text, holds: holdsWhenEqual }];
        if (r.type === "identifier" && isLiteralGo(l)) return [{ name: r.text, holds: holdsWhenEqual }];
        // `err == nil` / `err != nil` after `_, err := strconv.Atoi(x)`
        if (l.type === "identifier" && r.type === "nil") {
          const a = aliases.get(l.text);
          if (a?.kind === "err") return [{ name: a.target, holds: op === "==" ? "true" : "false" }];
        }
      }
      return [];
    }
    case "index_expression": {
      // `if !allowed[x]` -- a literal map[string]bool allowlist
      const operand = cond.childForFieldName("operand");
      const index = cond.childForFieldName("index");
      if (!operand || !index || !isLiteralCollectionGo(operand, root)) return [];
      if (index.type === "identifier") return [{ name: index.text, holds: "true" }];
      // `allowed[u.Host]` / `allowed[u.Hostname()]` after `u, _ := url.Parse(src)`: the destination is vetted
      const hostOf = index.type === "call_expression" ? index.childForFieldName("function") : index;
      const p = hostOf?.type === "selector_expression" ? hostOf.childForFieldName("operand") : null;
      const fld = hostOf?.type === "selector_expression" ? hostOf.childForFieldName("field")?.text : null;
      if (p?.type === "identifier" && (fld === "Host" || fld === "Hostname")) {
        return urlParseNamesGo(p).map(name => ({ name, holds: "true" as const, clears: SinkClass.SSRF | SinkClass.REDIRECT }));
      }
      return [];
    }
    case "call_expression": {
      const fn = cond.childForFieldName("function");
      const text = fn ? calleeTextGo(fn) : null;
      const args = argListOfGo(cond);
      if (text === "slices.Contains" && args.length === 2 && args[1].type === "identifier" && isLiteralCollectionGo(args[0], root)) {
        return [{ name: args[1].text, holds: "true" }];
      }
      // strings.Contains(x, "://"): a URL facet (see combineUrlFacets)
      if (text === "strings.Contains" && args.length === 2 && args[0].type === "identifier" && goStringLiteralValue(args[1]) === "://") {
        return urlPrefixFacets(args[0].text, "://", "contains");
      }
      // strings.HasSuffix(u.Hostname(), ".example.com") after u, _ := url.Parse(x): a subdomain of a fixed domain (the
      // leading dot matters -- "example.com" alone also matches "evilexample.com")
      if (text === "strings.HasSuffix" && args.length === 2 && /^\.[\w.-]+\.[a-z]{2,}$/i.test(goStringLiteralValue(args[1]) ?? "")) {
        const s = args[0].type === "call_expression" ? args[0].childForFieldName("function") : args[0];
        const owner = s?.type === "selector_expression" && /^(?:Hostname|Host)$/.test(s.childForFieldName("field")?.text ?? "") ? s.childForFieldName("operand") : null;
        if (owner?.type === "identifier") return urlParseNamesGo(owner).map(name => ({ name, holds: "true" as const, clears: SinkClass.SSRF | SinkClass.REDIRECT }));
      }
      // strings.HasPrefix(x, "/") / (x, "//") / (x, "https://example.com/"): URL facets
      if (text === "strings.HasPrefix" && args.length === 2 && args[0].type === "identifier" && /^(?:\/\/?|https?:\/\/.*)$/.test(goStringLiteralValue(args[1]) ?? "")) {
        return urlPrefixFacets(args[0].text, goStringLiteralValue(args[1])!, "starts");
      }
      // filepath.IsLocal(x): x is relative, lexically inside its directory and not a reserved name -- when true
      if (text === "filepath.IsLocal" && args.length === 1 && args[0].type === "identifier") {
        return [{ name: args[0].text, holds: "true", clears: SinkClass.PATH }];
      }
      // rel, err := filepath.Rel(base, p); strings.HasPrefix(rel, "..") -- when false, p stays inside base (lexically)
      if (text === "strings.HasPrefix" && args.length === 2 && args[0].type === "identifier" && goStringLiteralValue(args[1]) === "..") {
        const def = lastAssignmentGo(args[0].text, cond);
        const rt = def?.type === "call_expression" ? calleeTextGo(def.childForFieldName("function") ?? def) : null;
        const target = rt === "filepath.Rel" ? argListOfGo(def!)[1] : undefined;
        if (target?.type === "identifier") return [{ name: target.text, holds: "false", clears: SinkClass.PATH }];
      }
      // strings.Contains(x, "..") -- when false, x lacks that sequence
      if (text === "strings.Contains" && args.length === 2 && args[0].type === "identifier") {
        const sub = goStringLiteralValue(args[1]);
        const clears = sub !== null ? substringGuardClearsGo(sub) : null;
        return clears ? [{ name: args[0].text, holds: "false", clears }] : [];
      }
      // strings.HasPrefix(p, base) after p := filepath.Clean/Abs/Join(...): p resolves inside base -- when base ends at
      // a directory ("/srv/up/", base + string(os.PathSeparator)); "/srv/up" also admits the sibling /srv/up_evil
      if (text === "strings.HasPrefix" && args.length === 2 && args[0].type === "identifier") {
        const def = lastAssignmentGo(args[0].text, cond);
        const dt = def?.type === "call_expression" ? calleeTextGo(def.childForFieldName("function") ?? def) : null;
        if (dt && /^(?:filepath\.(?:Clean|Abs|EvalSymlinks|Join)|path\.(?:Clean|Join))$/.test(dt) && prefixEndsAtDirGo(args[1], cond) !== false) {
          return [{ name: args[0].text, holds: "true", clears: SinkClass.PATH }];
        }
        // HasPrefix(next, "/app/"): a path on this origin -- "/" then a name character can't become "//host" or "/\host"
        const prefix = goStringLiteralValue(args[1]);
        return prefix !== null && /^\/[\w.-]/.test(prefix) ? [{ name: args[0].text, holds: "true", clears: SinkClass.REDIRECT }] : [];
      }
      // hmac.Equal(sig, expected) where expected is the MAC of x (`mac.Write([]byte(x))`): x was signed by the server
      if ((text === "hmac.Equal" || text === "subtle.ConstantTimeCompare") && args.length === 2) {
        const fnNode = enclosingFnGo(cond);
        const macs = new Set<string>();
        for (const c of fnNode ? findAllNodesGo(fnNode, "short_var_declaration") : []) {
          const v = c.childForFieldName("right")?.namedChildren[0];
          const t = v?.type === "call_expression" ? calleeTextGo(v.childForFieldName("function") ?? v) : null;
          const id = c.childForFieldName("left")?.namedChildren[0];
          if (t === "hmac.New" && id) macs.add(id.text);
        }
        const signed: Guard[] = [];
        for (const c of fnNode && macs.size ? findAllNodesGo(fnNode, "call_expression") : []) {
          const f2 = c.childForFieldName("function");
          if (f2?.type !== "selector_expression" || f2.childForFieldName("field")?.text !== "Write" || !macs.has(f2.childForFieldName("operand")?.text ?? "")) continue;
          const root2 = rootIdentGo(unwrapByteConversionGo(argListOfGo(c)[0]));
          if (root2) signed.push({ name: root2.text, holds: "true", clears: SinkClass.REDIRECT | SinkClass.SSRF });
        }
        return signed;
      }
      // re.MatchString(x) / regexp.MatchString(`^[a-z0-9]+$`, x)
      const field = fn?.type === "selector_expression" ? fn.childForFieldName("field")?.text : null;
      if (field === "MatchString" && args.length >= 1) {
        const subject = args[args.length - 1];
        const pattern = text === "regexp.MatchString" ? goStringLiteralValue(args[0]) : regexpPatternOfGo(fn!.childForFieldName("operand")!);
        const clears = pattern !== null ? anchoredPatternClears(pattern) : null;
        return subject.type === "identifier" && clears ? [{ name: subject.text, holds: "true", clears }] : [];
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
// taint/taintCore.ts); an arm ending in return/panic is dropped from the
// join, and code after a terminating statement is dead and not walked.

interface WalkHooksGo {
  localFns: Map<string, LocalFn>;
  propagating: PropagatingGo;
  root: SyntaxNode;
  /** Sink checks / call-site seeding for one call_expression, with the env at that point. */
  onCall?: (node: SyntaxNode, env: Env, taintMask: TaintMaskFnGo) => void;
  /** Called for each returned value, with the env on that path. */
  /** `pos`: which of a multi-value return's values `expr` is (0 for a single value). */
  onReturn?: (expr: SyntaxNode, env: Env, taintMask: TaintMaskFnGo, pos: number) => void;
  /** Walk nested function bodies (main scan) or ignore them (summaries). */
  descendFunctions: boolean;
  /** Package-level container memory shared across functions (main scan only). */
  sticky?: Map<string, number>;
  /** Called for an arm a constant condition proves never runs. */
  onDead?: (node: SyntaxNode) => void;
  /** Called for every visited node with the env at that point (string shapes, comparisons, mutation recording). */
  onNode?: (node: SyntaxNode, env: Env, taintMask: TaintMaskFnGo) => void;
  /** Cross-file return-value shapes: given a cross-package call's fn node, args, maskOf, and env, returns the
   * propagated taint class mask (0 when no cross-file shape applies). Set by scanAstTaintGo from crossFileShapes. */
  crossPackageMask?: (fn: SyntaxNode, args: SyntaxNode[], maskOf: (n: SyntaxNode, e: Env) => number, env: Env) => number;
}

function paramNamesOfGo(fn: SyntaxNode): string[] {
  const names: string[] = [];
  for (const list of [fn.childForFieldName("receiver"), fn.childForFieldName("parameters")]) {
    if (!list) continue;
    for (const p of list.namedChildren) {
      if (!p || (p.type !== "parameter_declaration" && p.type !== "variadic_parameter_declaration")) continue;
      for (const nm of p.childrenForFieldName("name")) if (nm) names.push(nm.text);
    }
  }
  return names;
}

function createWalkerGo(h: WalkHooksGo) {
  const taintMask = makeTaintMaskGo(h.localFns, h.propagating, h.sticky, h.crossPackageMask);
  // >0 while walking an immediately-invoked / go / defer literal in the CURRENT scope (its returns are not ours)
  let inline = 0;
  // Names bound by a validating statement (`_, ok := allowed[x]`), per function.
  let aliases = new Map<string, ValidationAliasGo>();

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
    for (const p of paramNamesOfGo(fn)) fenv.set(p, 0);
    const saved = aliases;
    aliases = new Map();
    walk(body, fenv);
    aliases = saved;
  };

  const rememberAliases = (names: readonly SyntaxNode[], rightVals: readonly SyntaxNode[]) => {
    for (const n of names) aliases.delete(n.text);
    if (names.length !== 2 || rightVals.length !== 1) return;
    const rhs = rightVals[0];
    const okName = names[1].text;
    if (rhs.type === "index_expression") {
      const operand = rhs.childForFieldName("operand");
      const index = rhs.childForFieldName("index");
      if (operand && index?.type === "identifier" && isLiteralCollectionGo(operand, h.root)) {
        aliases.set(okName, { target: index.text, kind: "ok" });
      }
    } else if (rhs.type === "call_expression") {
      const fn = rhs.childForFieldName("function");
      const text = fn ? calleeTextGo(fn) : null;
      const arg0 = argListOfGo(rhs)[0];
      if (text && STRICT_PARSE_CALLS_GO.has(text) && arg0?.type === "identifier") {
        aliases.set(okName, { target: arg0.text, kind: "err" });
      }
    }
  };

  /** Bind `targets` (env keys, null = unrecognized/blank) from `rightVals`; `compound` ORs with the existing value. */
  const bind = (targets: readonly (string | null)[], rightVals: readonly SyntaxNode[], env: Env, compound: boolean) => {
    const put = (key: string | null, mask: number, rhs: SyntaxNode | null) => {
      if (!key) return;
      const literal = !!rhs && provenLiteralGo(rhs, env) && (!compound || (env.has(LIT_MARK_GO(key)) && !env.has(NONLIT_MARK_GO(key))));
      env.set(key, compound ? mask | (env.get(key) ?? 0) : mask);
      markAssignedGo(env, key, literal);
    };
    // `user, pass := split(x)` with a local function's per-position summary: each target from its own value
    const rhsCall = targets.length > 1 && rightVals.length === 1 && rightVals[0].type === "call_expression" ? rightVals[0] : null;
    const posKeys = rhsCall ? calleeKeysGo(rhsCall.childForFieldName("function"), h.localFns).filter(k => goPositional.has(k)) : [];
    if (rhsCall && posKeys.length) {
      const args = argListOfGo(rhsCall);
      targets.forEach((key, i) => {
        let m = 0;
        for (const k of posKeys) for (const [idx, surv] of goPositional.get(k)!.get(i) ?? []) m |= idx === -1 ? surv : args[idx] ? taintMask(args[idx], env) & surv : 0;
        if (key) put(key, m, rhsCall);
      });
      return;
    }
    if (targets.length > 0 && rightVals.length === 1) {
      // Single RHS value (possibly Go's multi-return form binding N LHS
      // targets to one call's multiple return values) -- only the FIRST
      // target is marked tainted, never trailing ones (by strong Go
      // convention those are `err`/`ok`, not real data).
      put(targets[0], taintMask(rightVals[0], env), rightVals[0]);
      targets.slice(1).forEach(k => { if (k) markAssignedGo(env, k, false); });
      // r.FormFile returns (file, header, err): the header -- its Filename, Header -- is the client's too
      if (targets[1] && /\.FormFile\s*\(/.test(rightVals[0].text) && !/^c\./.test(rightVals[0].text)) put(targets[1], taintMask(rightVals[0], env), rightVals[0]);
    } else {
      // Positional 1:1 multi-assignment (`a, b = x, y`) -- assign independently.
      targets.forEach((key, i) => { if (rightVals[i]) put(key, taintMask(rightVals[i], env), rightVals[i]); });
    }
  };

  const walk = (node: SyntaxNode, env: Env): boolean => {
    switch (node.type) {
      case "function_declaration":
      case "method_declaration":
      case "func_literal":
        if (h.descendFunctions) walkFunction(node, env);
        return false;

      case "source_file":
      case "block":
        return walkStmts(node.namedChildren, env);

      case "expression_statement": {
        for (const c of node.namedChildren) if (c) walk(c, env);
        return statementTerminatesGo(node);
      }

      case "if_statement": {
        const branches: Branch[] = [];
        let cur: SyntaxNode | null = node;
        while (cur && cur.type === "if_statement") {
          const init = cur.childForFieldName("initializer");
          const cond = cur.childForFieldName("condition");
          const cons = cur.childForFieldName("consequence");
          // `if 7*42 > 200 {`: a constant condition decides the arm (no initializer to evaluate)
          const cv = !init && cond ? constValueGo(cond) : NOT_CONST_GO;
          if (cv === true) {
            const alt: SyntaxNode | null = cur.childForFieldName("alternative");
            if (alt) h.onDead?.(alt);
            branches.push({ body: (e) => (cons ? walk(cons, e) : false) });
            break;
          }
          if (cv === false) {
            if (cons) h.onDead?.(cons);
            const alt: SyntaxNode | null = cur.childForFieldName("alternative");
            if (alt && alt.type !== "if_statement") { branches.push({ body: (e) => walk(alt, e) }); break; }
            cur = alt;
            continue;
          }
          branches.push({
            visitCond: (e) => { if (init) walk(init, e); if (cond) walk(cond, e); },
            guards: () => (cond ? guardsOfConditionGo(cond, h.root, aliases) : []),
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

      case "for_statement": {
        const body = node.childForFieldName("body");
        const head = node.namedChildren.find(c => !!c && c.id !== body?.id) ?? null;
        if (head?.type === "range_clause") {
          const right = head.childForFieldName("right");
          if (right) walk(right, env);
          const rmask = right ? taintMask(right, env) : 0;
          const targets = (head.childForFieldName("left")?.namedChildren ?? []).filter((c): c is SyntaxNode => !!c && c.type === "identifier");
          // Two targets = (index/key, value): the value carries the element's taint.
          const carrier = targets.length === 2 ? [targets[1]] : targets;
          for (const t of targets) env.set(t.text, 0);
          for (const t of carrier) if (t.text !== "_") env.set(t.text, rmask);
          return walkLoop(env, (e) => (body ? walk(body, e) : false));
        }
        let update: SyntaxNode | null = null;
        if (head?.type === "for_clause") {
          const init = head.childForFieldName("initializer");
          const cond = head.childForFieldName("condition");
          update = head.childForFieldName("update");
          if (init) walk(init, env);
          if (cond) walk(cond, env);
        } else if (head) {
          walk(head, env);
        }
        return walkLoop(env, (e) => {
          const t = body ? walk(body, e) : false;
          if (!t && update) walk(update, e);
          return t;
        });
      }

      case "expression_switch_statement": {
        const init = node.childForFieldName("initializer");
        if (init) walk(init, env);
        const value = node.childForFieldName("value");
        if (value) walk(value, env);
        const subject = value?.type === "identifier" ? value.text : null;
        const clauses = node.namedChildren.filter(c => c?.type === "expression_case" || c?.type === "default_case");
        return walkSwitch(env, clauses.map(cl => {
          const caseValue = cl!.childForFieldName("value");
          const values = (caseValue?.namedChildren ?? []).filter((c): c is SyntaxNode => !!c);
          const stmts = cl!.namedChildren.filter(c => !!c && c.id !== caseValue?.id);
          return {
            isDefault: cl!.type === "default_case",
            pre: (e: Env) => {
              // `switch x { case "a", "b": ... }` -- inside, x IS one of the literals.
              if (subject && values.length > 0 && values.every(isLiteralGo)) applyGuards(e, [subject]);
              // tagless `switch { case x == "a": ... }` -- each case is a condition.
              if (!value) for (const v of values) applyGuards(e, guardedNames(guardsOfConditionGo(v, h.root, aliases), "true"));
            },
            body: (e: Env) => walkStmts(stmts, e),
          };
        }));
      }

      case "type_switch_statement": {
        const init = node.childForFieldName("initializer");
        if (init) walk(init, env);
        const value = node.childForFieldName("value");
        if (value) walk(value, env);
        const subject = value?.type === "identifier" ? value.text : null;
        const aliasNames = (node.childForFieldName("alias")?.namedChildren ?? []).filter((c): c is SyntaxNode => !!c).map(c => c.text);
        const vmask = value ? taintMask(value, env) : 0;
        for (const a of aliasNames) env.set(a, vmask);
        const clauses = node.namedChildren.filter(c => c?.type === "type_case" || c?.type === "default_case");
        return walkSwitch(env, clauses.map(cl => {
          const types = cl!.childrenForFieldName("type").filter((c): c is SyntaxNode => !!c);
          const typeIds = new Set(types.map(t => t.id));
          const stmts = cl!.namedChildren.filter(c => !!c && !typeIds.has(c.id));
          return {
            isDefault: cl!.type === "default_case",
            // `case int, float64:` -- a strict numeric/bool type check
            pre: (e: Env) => {
              if (types.length > 0 && types.every(t => NUMERIC_TYPES_GO.has(t.text))) applyGuards(e, subject ? [subject, ...aliasNames] : aliasNames);
            },
            body: (e: Env) => walkStmts(stmts, e),
          };
        }));
      }

      case "select_statement": {
        const clauses = node.namedChildren.filter(c => c?.type === "communication_case" || c?.type === "default_case");
        return walkSwitch(env, clauses.map(cl => {
          const comm = cl!.childForFieldName("communication");
          const stmts = cl!.namedChildren.filter(c => !!c && c.id !== comm?.id);
          return {
            isDefault: cl!.type === "default_case",
            pre: (e: Env) => { if (comm) walk(comm, e); },
            body: (e: Env) => walkStmts(stmts, e),
          };
        }));
      }

      case "return_statement": {
        for (const c of node.namedChildren) if (c) walk(c, env);
        const child = node.namedChildren[0];
        const values = child?.type === "expression_list" ? child.namedChildren : child ? [child] : [];
        if (inline === 0) values.forEach((v, pos) => { if (v) h.onReturn?.(v, env, taintMask, pos); });
        return true;
      }

      default:
        break;
    }

    if (node.type === "short_var_declaration" || node.type === "assignment_statement") {
      const left = node.childForFieldName("left");
      const right = node.childForFieldName("right");
      if (left && right) {
        const op = node.text.slice(left.endIndex - node.startIndex, right.startIndex - node.startIndex).trim();
        const targets = assignmentTargetsOfGo(left);
        rememberAliases(identifiersOf(left), right.namedChildren.filter((n): n is SyntaxNode => !!n));
        bind(targets.map(assignmentKeyOfGo), right.namedChildren.filter((n): n is SyntaxNode => !!n), env,
          op !== "=" && op !== ":=");
        // `m[k] = v`: the container now holds the value (additive: a write never de-taints) -- under a literal
        // key, in that key's own slot, so `m["other"]` doesn't read it
        const rightList = right.namedChildren.filter((n): n is SyntaxNode => !!n);
        left.namedChildren.forEach((t, i) => {
          if (t?.type !== "index_expression") return;
          const root = rootIdentGo(t);
          const rv = rightList[i] ?? rightList[0];
          const slot = literalKeySlotGo(t);
          if (slot && rv) {
            env.set(slot, taintMask(rv, env));
            env.set(KEYED_MARK_GO(slot.slice(0, slot.indexOf("["))), 0);
            markAssignedGo(env, slot, provenLiteralGo(rv, env));
          } else if (root && rv) env.set(root.text, (env.get(root.text) ?? 0) | taintMask(rv, env));
        });
        // `req := T{ID: param}`: each field in its own slot, so a later `req.ID = "1"` replaces just that one
        const targetIds = left.namedChildren.filter((n): n is SyntaxNode => !!n);
        if (targetIds.length === 1 && targetIds[0].type === "identifier" && rightList.length === 1) {
          const lit = rightList[0].type === "unary_expression" ? rightList[0].namedChildren[0] : rightList[0];
          const body = lit?.type === "composite_literal" ? lit.childForFieldName("body") : null;
          const fields = body?.namedChildren.filter((el): el is SyntaxNode => el?.type === "keyed_element") ?? [];
          const fieldName = (el: SyntaxNode) => { const k = el.namedChildren[0]; const id = k?.type === "literal_element" ? k.namedChildren[0] : k; return id && (id.type === "identifier" || id.type === "field_identifier") ? id.text : null; };
          if (fields.length > 0 && fields.length === (body?.namedChildren.filter(Boolean).length ?? 0) && fields.every(el => fieldName(el) !== null)) {
            const name = targetIds[0].text;
            for (const el of fields) {
              const val = el.namedChildren[el.namedChildren.length - 1];
              if (!val) continue;
              env.set(`${name}.${fieldName(el)}`, taintMask(val, env));
              markAssignedGo(env, `${name}.${fieldName(el)}`, provenLiteralGo(val, env));
            }
            env.set(name, 0);
          }
        }
      }
    }

    // `ch <- v`: the channel now carries the value
    if (node.type === "send_statement") {
      const root = rootIdentGo(node.childForFieldName("channel"));
      const val = node.childForFieldName("value");
      if (root && val) env.set(root.text, (env.get(root.text) ?? 0) | taintMask(val, env));
    }

    // `var q = "SELECT ... " + id`
    if (node.type === "var_spec") {
      const names = node.childrenForFieldName("name").filter((n): n is SyntaxNode => !!n);
      const value = node.childForFieldName("value");
      if (names.length > 0 && value) {
        rememberAliases(names, value.namedChildren.filter((n): n is SyntaxNode => !!n));
        bind(names.map(n => n.text), value.namedChildren.filter((n): n is SyntaxNode => !!n), env, false);
      }
    }

    if (node.type === "call_expression") {
      const fnNode = node.childForFieldName("function");
      const callArgs = argListOfGo(node);
      // An immediately-invoked / go / defer function literal runs in THIS scope: its writes flow out.
      if (fnNode?.type === "func_literal") {
        for (const a of callArgs) walk(a, env);
        const argMasks = callArgs.map(a => taintMask(a, env));
        const body = fnNode.childForFieldName("body");
        if (body) {
          const names = paramNamesOfGo(fnNode);
          const saved = names.map(n => env.get(n));
          names.forEach((n, i) => env.set(n, argMasks[i] ?? 0));
          inline++;
          walk(body, env);
          inline--;
          names.forEach((n, i) => { const sv = saved[i]; if (sv === undefined) env.delete(n); else env.set(n, sv); });
        }
        h.onNode?.(node, env, taintMask);
        return false;
      }
      h.onCall?.(node, env, taintMask);
      // `dec.Decode(&v)` / `json.Unmarshal(data, &v)` / `c.ShouldBindJSON(&v)`: the out-parameter now holds the input
      const out = findOutParamGo(node, env, taintMask);
      if (out) env.set(out.root, (env.get(out.root) ?? 0) | out.mask);
      // `b.WriteString(x)` / `fmt.Fprint(&b, x)`: the receiver / buffer now holds the arguments
      if (fnNode?.type === "selector_expression" && GO_MUTATORS.has(fnNode.childForFieldName("field")?.text ?? "")) {
        const root = rootIdentGo(fnNode.childForFieldName("operand"));
        if (root && !goCtx.writerVars.has(root.text)) env.set(root.text, (env.get(root.text) ?? 0) | callArgs.reduce((m, a) => m | taintMask(a, env), 0));
      }
      if (fnNode && /^fmt\.Fprint(?:f|ln)?$/.test(calleeTextGo(fnNode) ?? "") && callArgs[0]) {
        const root = rootIdentGo(callArgs[0]);
        if (root && !goCtx.writerVars.has(root.text)) env.set(root.text, (env.get(root.text) ?? 0) | callArgs.slice(1).reduce((m, a) => m | taintMask(a, env), 0));
      }
    }
    h.onNode?.(node, env, taintMask);

    for (const c of node.namedChildren) if (c) walk(c, env);
    return false;
  };

  return { walk, taintMask };
}

/**
 * Walks the whole tree once: tracks taint through env, seeds tainted
 * parameters into same-file callees on tainted call sites (one hop, mirrors
 * Phase 1/2/3), and matches sink call expressions against a tainted
 * argument (or, for insecure-deserialization, a tainted receiver).
 */
/**
 * Cipher USE that is weak whatever the key (not taint-based), per function:
 *  - a 64-bit-block or broken cipher (Blowfish, CAST5, TEA, XTEA; DES/RC4 are the call-site rule's);
 *  - ECB: a cipher.Block's Encrypt/Decrypt called block by block in a loop, with no mode (GCM, CBC, CTR, ...) in sight;
 *  - a fixed IV / nonce: `make([]byte, n)` or a literal handed to a mode or to gcm.Seal, never filled from crypto/rand;
 *  - repeating-key XOR "encryption": `data[i] ^= key[i%len(key)]`.
 */
/**
 * Before this request, in the same function: `ips, _ := net.LookupIP(u.Hostname())` and a loop over the ips that refuses
 * a private one -- `if ip.IsLoopback() || ip.IsPrivate() || ip.IsLinkLocalUnicast() { return }`, or a local helper named
 * for it (`if isPrivate(ip) { return }`). Then the URL the request uses (`u`, its source, `u.String()`) names a public
 * address. The loop must come first and must leave the handler (return / http.Error + return) on a private address.
 */
function resolvedAddressesVettedGo(sink: SyntaxNode, urlArg: SyntaxNode): boolean {
  const fn = findEnclosingFunctionNodeGo(sink);
  if (!fn) return false;
  for (const loop of findAllNodesGo(fn, "for_statement")) {
    if (loop.startIndex > sink.startIndex) continue;
    const range = findAllNodesGo(loop, "range_clause")[0];
    const ipsName = range?.childForFieldName("right")?.text;
    const ipName = range?.childForFieldName("left")?.namedChildren.at(-1)?.text;
    if (!ipsName || !ipName) continue;
    // ips := net.LookupIP(u.Hostname()) / net.LookupHost(u.Hostname()) / resolver.LookupIPAddr(ctx, host)
    const def = lastAssignmentGo(ipsName, loop);
    if (def?.type !== "call_expression" || !/^net\.Lookup(?:IP|Host|IPAddr)$|\.LookupIPAddr$|\.LookupNetIP$/.test(calleeTextGo(def.childForFieldName("function") ?? def) ?? "")) continue;
    const hostArg = argListOfGo(def).at(-1);
    const sel = hostArg?.type === "call_expression" ? hostArg.childForFieldName("function") : hostArg;
    const owner = sel?.type === "selector_expression" ? sel.childForFieldName("operand") : null;
    if (owner?.type !== "identifier") continue;
    // the loop body refuses a private address and leaves
    const body = loop.childForFieldName("body")?.text ?? "";
    const allThree = ["IsLoopback", "IsPrivate", "IsLinkLocalUnicast"].every(m => new RegExp(`\\b${ipName}\\.${m}\\(`).test(body));
    const helper = new RegExp(`\\b\\w*(?:[Pp]rivate|[Ii]nternal|[Bb]locked|[Rr]eserved)\\w*\\(\\s*${ipName}\\s*\\)`).test(body);
    if (!(allThree || helper) || !/\breturn\b/.test(body)) continue;
    const names = new Set([owner.text, ...urlParseNamesGo(owner)]);
    if (findAllNodesGo(urlArg, "identifier").some(i => names.has(i.text)) || names.has(urlArg.text)) return true;
  }
  return false;
}

/**
 * `u.Host != "" && u.Host != X` / `u.Host != "" && !allowed[u.Host]` after `u, _ := url.Parse(src)` -- the usual
 * reject-other-hosts gate. Its FALSE side (where code goes on after rejecting) proves the destination is relative or
 * the vetted host: a literal or an allow-list vets it for redirects and requests alike; the request's own host (or
 * any other expression) only for redirects.
 */
function hostGateGuardGo(l: SyntaxNode, r: SyntaxNode, root: SyntaxNode): Guard[] | null {
  const hostOf = (n: SyntaxNode | null | undefined): SyntaxNode | null => {
    const s = n?.type === "call_expression" ? n.childForFieldName("function") : n;
    if (s?.type !== "selector_expression") return null;
    const fld = s.childForFieldName("field")?.text;
    const owner = s.childForFieldName("operand");
    return owner?.type === "identifier" && (fld === "Host" || fld === "Hostname") ? owner : null;
  };
  const opOf = (b: SyntaxNode) => b.childForFieldName("operator")?.type;
  if (l.type !== "binary_expression" || opOf(l) !== "!=") return null;
  const owner = hostOf(l.childForFieldName("left"));
  if (!owner || goStringLiteralValue(l.childForFieldName("right") ?? l) !== "") return null;
  let clears = 0;
  if (r.type === "binary_expression" && opOf(r) === "!=" && hostOf(r.childForFieldName("left"))?.text === owner.text) {
    const other = r.childForFieldName("right");
    clears = other?.type === "interpreted_string_literal" ? SinkClass.SSRF | SinkClass.REDIRECT : SinkClass.REDIRECT;
  } else if (r.type === "unary_expression" && r.childForFieldName("operator")?.type === "!") {
    const idx = r.childForFieldName("operand");
    if (idx?.type === "index_expression" && hostOf(idx.childForFieldName("index"))?.text === owner.text) {
      const coll = idx.childForFieldName("operand");
      clears = coll && isLiteralCollectionGo(coll, root) ? SinkClass.SSRF | SinkClass.REDIRECT : SinkClass.REDIRECT;
    }
  }
  return clears ? urlParseNamesGo(owner).map(name => ({ name, holds: "false" as const, clears })) : null;
}

/** `abs, _ := filepath.Abs(x)`, or a value the enclosing function requires to start with a literal "/..." prefix. */
function isAbsolutePathGo(arg: SyntaxNode, at: SyntaxNode): boolean {
  if (arg.type !== "identifier") return false;
  const fn = findEnclosingFunctionNodeGo(at);
  const text = fn?.text ?? "";
  const name = arg.text.replace(/[.*+?^${}()|[\]\\]/g, "\\$&");
  return new RegExp(`\\b${name}\\s*(?:,\\s*\\w+)?\\s*:?=\\s*filepath\\.Abs\\(`).test(text)
    || new RegExp(`strings\\.HasPrefix\\(\\s*${name}\\s*,\\s*"/`).test(text);
}

function weakCipherUsesGo(root: SyntaxNode): Array<{ node: SyntaxNode; expr: string; detail: string }> {
  const out: Array<{ node: SyntaxNode; expr: string; detail: string }> = [];
  const fileText = root.text;
  // encrypt-then-MAC or an AEAD anywhere in the file: the stream/CBC modes below are authenticated there
  const authenticated = /\bhmac\.New\b|\bpoly1305\.|\bcipher\.NewGCM\w*\b|chacha20poly1305\./.test(fileText);
  for (const fn of [...findAllNodesGo(root, "function_declaration"), ...findAllNodesGo(root, "method_declaration")]) {
    const body = fn.childForFieldName("body");
    if (!body) continue;
    const text = body.text;
    const takesBlock = /\bcipher\.Block\b/.test(fn.childForFieldName("parameters")?.text ?? "");
    const calls = findAllNodesGo(body, "call_expression");
    const callee = (c: SyntaxNode) => c.childForFieldName("function")?.text ?? "";
    const argsOf = (c: SyntaxNode) => (c.childForFieldName("arguments")?.namedChildren ?? []).filter((a): a is SyntaxNode => !!a);
    const enclosingGoFnName = fn.childForFieldName("name")?.text ?? "";
    for (const c of calls) {
      if (/^(?:blowfish|cast5|tea|xtea)\.NewCipher$/.test(callee(c))) {
        out.push({ node: c, expr: callee(c), detail: `${callee(c)} is a 64-bit-block / broken cipher — use AES-GCM or ChaCha20-Poly1305` });
      }
    }
    // ECB: block.Encrypt(dst[i:...], src[i:...]) over the data in a loop, on a cipher.Block (a hand-rolled CTR encrypts a
    // counter block, not slices of the plaintext)
    for (const loop of findAllNodesGo(body, "for_statement")) {
      const ecb = findAllNodesGo(loop, "call_expression").find(c => /\.(?:Encrypt|Decrypt)$/.test(callee(c)) && argsOf(c).length === 2 && argsOf(c).every(a => a.type === "slice_expression"));
      if (ecb && (takesBlock || /\b(?:aes|des|blowfish|twofish)\.New(?:TripleDES)?Cipher\b/.test(text))) {
        out.push({ node: ecb, expr: callee(ecb), detail: "The block cipher is applied block by block with no mode (ECB) — identical plaintext blocks give identical ciphertext; use AES-GCM" });
        break;
      }
    }
    // a fixed IV / nonce
    for (const c of calls) {
      const fnName = callee(c);
      const ivArg = /^cipher\.(?:NewCBCEncrypter|NewCBCDecrypter|NewCTR|NewCFBEncrypter|NewCFBDecrypter|NewOFB)$/.test(fnName) ? argsOf(c)[1]
        : /\.Seal$/.test(fnName) && argsOf(c).length === 4 ? argsOf(c)[1] : undefined;
      // an unauthenticated mode: the ciphertext can be altered undetected (and CBC padding becomes an oracle).
      // Suppress when the enclosing function name signals a protocol-mandated or legacy-compat context
      // (e.g. migrateLegacyData, decryptPKCS8Key, partnerEncrypt) where CBC is required by an external spec.
      if (!authenticated && /^cipher\.(?:NewCBCEncrypter|NewCBCDecrypter|NewCTR|NewCFBEncrypter|NewCFBDecrypter|NewOFB)$/.test(fnName)
          && !/(?:legacy|compat|migrat|pkcs|pbes|interop|partner|payment|gateway|mandate|backcompat|backward)/i.test(enclosingGoFnName)) {
        out.push({ node: c, expr: fnName, detail: `${fnName} encrypts without authentication and nothing in this file adds a MAC — an attacker can modify the ciphertext undetected (CBC padding errors become a decryption oracle); use AES-GCM, or encrypt-then-HMAC` });
      }
      if (!ivArg || ivArg.type !== "identifier") continue;
      const iv = ivArg.text;
      // declared in the function or at package level (`var iv = []byte("staticivstaticiv")`)
      const fixed = new RegExp(`\\b${iv}\\s*:?=\\s*(?:make\\(\\s*\\[\\]byte|\\[\\]byte\\s*\\(\\s*"|\\[\\]byte\\s*\\{)`);
      const declared = fixed.test(text) || fixed.test(fileText);
      const randomized = new RegExp(`\\b(?:rand\\.Read|io\\.ReadFull\\s*\\(\\s*rand\\.Reader\\s*,)\\s*\\(?\\s*${iv}\\b`).test(text);
      if (declared && !randomized) {
        out.push({ node: c, expr: fnName, detail: `'${iv}' is a fixed IV/nonce (never filled from crypto/rand) — every message is encrypted under the same IV; generate it with io.ReadFull(rand.Reader, ${iv})` });
      }
    }
    // repeating-key XOR
    // a repeating key (`key[i%len(key)]`) or a single key byte (`b ^ key`) XORed into data inside a loop
    const KEYISH = /^\w*(?:key|secret|pass)\w*$/i;
    const xorKey = (t: string) => /\[\s*\w+\s*%\s*len\(\s*\w*(?:key|secret|pass)\w*\s*\)\s*\]/i.test(t);
    const inLoop = (n: SyntaxNode) => { for (let p = n.parent; p && p !== body; p = p.parent) if (p.type === "for_statement") return true; return false; };
    const xor = findAllNodesGo(body, "assignment_statement").find(a => /\^=/.test(a.text) && (xorKey(a.text) || KEYISH.test(a.childForFieldName("right")?.text ?? "")) && inLoop(a))
      ?? findAllNodesGo(body, "binary_expression").find(b => b.childForFieldName("operator")?.text === "^" && inLoop(b)
        && (xorKey(b.text) || KEYISH.test(b.childForFieldName("left")?.text ?? "") || KEYISH.test(b.childForFieldName("right")?.text ?? "")));
    if (xor) out.push({ node: xor, expr: "XOR with a repeating key", detail: "Data is \"encrypted\" by XOR with a repeating key — trivially reversible from a little known plaintext; use AES-GCM" });
  }
  return out;
}

export function scanAstTaintGo(
  content: string, filePath: string, presparsed?: SyntaxNode | null,
  idorAuthCheckNearby?: (line: number) => boolean,
  // Sinks whose argument was tainted for the sink's class but positively
  // cleared by a sanitizer (see astTaint.ts) -- lets scanner.ts drop the
  // regex layer's duplicate for a flow this engine proved safe.
  suppressedOut?: SuppressedSink[],
  opts?: GoScanOptions,
): AstTaintGoFinding[] {
  try {
    const root = presparsed ?? parseGoSourceSync(content, filePath);
    if (!root) return [];
    const crossFileFacts = opts?.crossFileFacts;
    const crossFileShapes = opts?.crossFileShapes;
    // Import local name -> the imported package's last path segment (Go's default package name, which is
    // what a cross-package summary is keyed by). `.` and `_` imports bind no qualifier.
    const importedPkgs = new Map<string, string>();
    // Import local name -> the full import path (what tells two packages named `util` apart).
    const importedPaths = new Map<string, string>();
    // variable / field name -> the import local name its type's package was imported under
    const qualifierOfVar = new Map<string, string>();
    const qualifierOfField = new Map<string, string>();
    // Variable -> `pkg.Type` for values of another package's type (`svc *models.Store`, `s := &models.Store{}`).
    const qualifiedVarTypes = new Map<string, string>();
    // Struct field -> `pkg.Type` (`type Server struct { Store *models.Store }`, then `s.Store.Find(x)`).
    const qualifiedFieldTypes = new Map<string, string>();
    if ((crossFileFacts && crossFileFacts.size > 0) || (crossFileShapes && crossFileShapes.size > 0)) {
      for (const spec of findAllNodesGo(root, "import_spec")) {
        const path = goStringLiteralValue(spec.childForFieldName("path") ?? spec) ?? "";
        const seg = path.split("/").pop() ?? "";
        const alias = spec.childForFieldName("name");
        if (alias && alias.type !== "package_identifier") continue;
        const local = alias?.text ?? seg;
        if (local && seg) { importedPkgs.set(local, seg); importedPaths.set(local, path); }
      }
    }

    // Per-scan facts: request/writer variables, escapers, plugin/gob variables, structs with role-like fields.
    goCtx = emptyGoCtx();
    // import local name of a web framework package (gin / echo / fiber), aliases included
    const frameworkPkgs = goCtx.frameworkPkgs;
    const controllerPkgs = new Set<string>();
    for (const spec of findAllNodesGo(root, "import_spec")) {
      const path = goStringLiteralValue(spec.childForFieldName("path") ?? spec) ?? "";
      for (const [re, kind] of ORM_IMPORTS_GO) if (re.test(path)) goCtx.ormKinds.add(kind);
      const alias = spec.childForFieldName("name");
      const local = alias?.type === "package_identifier" ? alias.text : path.split("/").filter(s => !/^v\d+$/.test(s)).pop() ?? "";
      if (path === "text/template" || path === "html/template") goCtx.templatePkgs.add(local);
      if (/(?:^|\/)(?:beego\/beego(?:\/v\d+)?(?:\/server\/web)?|astaxie\/beego|revel\/revel)$/.test(path)) controllerPkgs.add(local);
      if (FIBER_IMPORT_RE_GO.test(path)) goCtx.fiberPkgs.add(local);
      if (!FRAMEWORK_IMPORT_RE_GO.test(path)) continue;
      frameworkPkgs.add(local);
    }
    // structs that embed a framework controller (beego.Controller, *revel.Controller), directly or through a base controller of this file
    const controllerTypes = new Set<string>();
    if (controllerPkgs.size > 0) {
      const specs = findAllNodesGo(root, "type_spec");
      for (let pass = 0; pass < 3; pass++) {
        for (const ts of specs) {
          const nm = ts.childForFieldName("name")?.text;
          const st = ts.childForFieldName("type");
          if (!nm || st?.type !== "struct_type" || controllerTypes.has(nm)) continue;
          for (const fd of findAllNodesGo(st, "field_declaration")) {
            if (fd.childrenForFieldName("name").length > 0) continue;
            const ft = (fd.childForFieldName("type")?.text ?? "").replace(/^\*/, "");
            const q = /^([A-Za-z_]\w*)\.Controller$/.exec(ft);
            if ((q && controllerPkgs.has(q[1])) || controllerTypes.has(ft)) controllerTypes.add(nm);
          }
        }
      }
      for (const md of findAllNodesGo(root, "method_declaration")) {
        const rp = md.childForFieldName("receiver")?.namedChildren.find(x => x?.type === "parameter_declaration");
        const rt = (rp?.childForFieldName("type")?.text ?? "").replace(/^\*/, "");
        const nm = rp?.childForFieldName("name")?.text;
        if (nm && controllerTypes.has(rt)) goCtx.controllerVars.add(nm);
      }
    }
    const requestVars: string[] = [];
    const requestFields: string[] = [];
    const findDecls = (n: SyntaxNode) => {
      if (n.type === "parameter_declaration") {
        const type = n.childForFieldName("type")?.text ?? "";
        const names = n.childrenForFieldName("name").filter((x): x is SyntaxNode => !!x).map(x => x.text);
        if (/http\.Request$/.test(type)) requestVars.push(...names);
        if (/http\.ResponseWriter$/.test(type)) for (const nm of names) goCtx.writerVars.add(nm);
        // the package's default name counts too (a file whose imports aren't all in view)
        const fw = /^\*?([A-Za-z_]\w*)\.(?:Context|Ctx)$/.exec(type);
        const isFw = !!fw && (frameworkPkgs.has(fw[1]) || FRAMEWORK_TYPE_PKG_RE_GO.test(fw[1]));
        for (const nm of names) (isFw ? goCtx.frameworkCtxVars : goCtx.otherTypedVars).add(nm);
        const q = /^\*?([A-Za-z_]\w*)\.([A-Za-z_]\w*)$/.exec(type);
        if (q && importedPkgs.has(q[1])) for (const nm of names) { qualifiedVarTypes.set(nm, `${importedPkgs.get(q[1])}.${q[2]}`); qualifierOfVar.set(nm, q[1]); }
      } else if (n.type === "short_var_declaration") {
        const rhs = n.childForFieldName("right")?.text ?? "";
        const ids = identifiersOf(n.childForFieldName("left") ?? n);
        const q = /^&?([A-Za-z_]\w*)\.([A-Za-z_]\w*)\{/.exec(rhs);
        if (q && ids[0] && importedPkgs.has(q[1])) { qualifiedVarTypes.set(ids[0].text, `${importedPkgs.get(q[1])}.${q[2]}`); qualifierOfVar.set(ids[0].text, q[1]); }
        if (/^plugin\.Open\(/.test(rhs) && ids[0]) goCtx.pluginVars.add(ids[0].text);
        if (/gob\.NewDecoder\(/.test(rhs) && ids[0]) goCtx.gobVars.add(ids[0].text);
        const composite = /^&?([A-Za-z_]\w*)\{/.exec(rhs) ?? /^new\(([A-Za-z_]\w*)\)/.exec(rhs);
        if (composite && ids[0]) goCtx.varStructTypes.set(ids[0].text, composite[1]);
      } else if (n.type === "var_spec") {
        const nm = n.childrenForFieldName("name")[0];
        const t = n.childForFieldName("type");
        if (nm && t?.type === "type_identifier") goCtx.varStructTypes.set(nm.text, t.text);
      } else if (n.type === "type_spec") {
        const nm = n.childForFieldName("name")?.text;
        const st = n.childForFieldName("type");
        if (nm && st?.type === "struct_type") {
          for (const fd of findAllNodesGo(st, "field_declaration")) {
            const q = /^\*?([A-Za-z_]\w*)\.([A-Za-z_]\w*)$/.exec(fd.childForFieldName("type")?.text ?? "");
            if (q && importedPkgs.has(q[1])) {
              for (const f of fd.childrenForFieldName("name")) if (f) { qualifiedFieldTypes.set(f.text, `${importedPkgs.get(q[1])}.${q[2]}`); qualifierOfField.set(f.text, q[1]); }
            }
            if (/^\*?http\.Request$/.test(fd.childForFieldName("type")?.text ?? "")) {
              for (const f of fd.childrenForFieldName("name")) if (f) requestFields.push(f.text);
            }
            const tag = fd.childForFieldName("tag")?.text ?? "";
            if (/json:"-"/.test(tag)) continue;
            for (const f of fd.childrenForFieldName("name")) if (f && SENSITIVE_FIELD_RE_GO.test(f.text)) goCtx.sensitiveStructs.add(nm);
          }
        }
      } else if (n.type === "function_declaration") {
        const name = n.childForFieldName("name")?.text;
        const body = n.childForFieldName("body");
        if (name && body) {
          const lits = new Set(findAllNodesGo(body, "interpreted_string_literal").map(l => l.text));
          if (lits.has('"<"') && (lits.has('"&lt;"') || lits.has('"&#60;"') || lits.has('"&#x3C;"'))) goCtx.htmlEscapers.add(name);
        }
      }
      for (const c of n.namedChildren) if (c) findDecls(c);
    };
    findDecls(root);
    setGoRequestVars(requestVars, requestFields, [...goCtx.frameworkCtxVars, ...goCtx.controllerVars]);

    const localFns = collectLocalFunctionsGo(root);
    const propagating = buildPropagatingMapGo(localFns, root);

    // Package-level container memory: taint appended/stored into a package-level slice/map by one handler is
    // visible to every handler that reads it back (stored XSS, second-order SQL).
    const sticky = new Map<string, number>();
    let stickyDirty = false;
    const modulePkgNames = new Set<string>();
    for (const st of root.namedChildren) {
      if (st?.type !== "var_declaration") continue;
      for (const vs of findAllNodesGo(st, "var_spec")) for (const nm of vs.childrenForFieldName("name")) if (nm) modulePkgNames.add(nm.text);
    }

    const findings: AstTaintGoFinding[] = [];
    const seen = new Set<string>();
    const lineOf = (node: SyntaxNode): number => node.startPosition.row + 1;

    // Source -> sink trace (see taintCore.ts's buildBackwardTraceGeneric docblock). No cross-file
    // support here (Go's is explicitly out of scope -- see crossFile.ts's own docblock), so this
    // resolver has no crossFileHop and the slice always stays inside this one file.
    const traceResolver: TraceResolver<SyntaxNode> = {
      enclosingScope: findEnclosingFunctionNodeGo,
      position: n => n.startIndex,
      line: lineOf,
      text: n => n.text,
      assignmentsIn: (scope) => {
        const out: Array<{ name: string; position: number; rhsText: string; line: number }> = [];
        const visit = (n: SyntaxNode) => {
          if (n !== scope && GO_FUNCTION_NODES.has(n.type)) return; // a nested closure's own assignments aren't this scope's
          if (n.type === "short_var_declaration" || n.type === "assignment_statement") {
            // `left`/`right` are expression_list nodes (even for a single target -- confirmed via
            // assignmentTargetsOfGo's own identical unwrap elsewhere in this file); only the
            // single-target `x := expr` / `x = expr` shape is worth resolving here (a multi-value
            // `a, b := f()` has no one RHS expression per name to point at).
            const left = n.childForFieldName("left");
            const right = n.childForFieldName("right");
            const lTarget = left?.namedChildren.length === 1 ? left.namedChildren[0] : null;
            const rExpr = right?.namedChildren.length === 1 ? right.namedChildren[0] : null;
            if (lTarget?.type === "identifier" && rExpr) out.push({ name: lTarget.text, position: n.startIndex, rhsText: rExpr.text, line: lineOf(rExpr) });
          } else if (n.type === "range_clause") {
            // `for job := range jobs`: each loop variable is an element of what it ranges over
            const right = n.childForFieldName("right");
            for (const id of identifiersOf(n.childForFieldName("left") ?? n)) if (right) out.push({ name: id.text, position: n.startIndex, rhsText: right.text, line: lineOf(n) });
          }
          for (const c of n.namedChildren) if (c) visit(c);
        };
        visit(scope);
        return out;
      },
      // a closure's captured names come from the function it is written in
      outerScope: (scope) => (scope.type === "func_literal" && scope.parent ? findEnclosingFunctionNodeGo(scope.parent) : null),
      // a package-level variable (a channel, a map, a value) written in one function and read in another
      globalWrites: (name) => {
        if (!modulePkgNames.has(name)) return [];
        const out: Array<{ scope: SyntaxNode | null; position: number; line: number; rhsText: string; label: string }> = [];
        for (const s of findAllNodesGo(root, "send_statement")) {
          const val = s.childForFieldName("value");
          if (rootIdentGo(s.childForFieldName("channel"))?.text === name && val) out.push({ scope: findEnclosingFunctionNodeGo(s), position: s.startIndex, line: lineOf(s), rhsText: val.text, label: s.text });
        }
        for (const a of findAllNodesGo(root, "assignment_statement")) {
          const target = a.childForFieldName("left")?.namedChildren[0];
          const val = a.childForFieldName("right")?.namedChildren[0];
          if (target && val && rootIdentGo(target)?.text === name && findEnclosingFunctionNodeGo(a)) out.push({ scope: findEnclosingFunctionNodeGo(a), position: a.startIndex, line: lineOf(a), rhsText: val.text, label: a.text });
        }
        return out.sort((x, y) => x.position - y.position);
      },
      // interprocedural trace hooks (see buildBackwardTraceGeneric)
      scopeInfo: (scope) => {
        if (scope.type !== "function_declaration" && scope.type !== "method_declaration") return null;
        const name = scope.childForFieldName("name")?.text;
        return name ? { name, params: positionalParamsGo(scope), line: lineOf(scope) } : null;
      },
      functionInfo: (name) => {
        const decl = [...findAllNodesGo(root, "function_declaration"), ...findAllNodesGo(root, "method_declaration")]
          .find(d => d.childForFieldName("name")?.text === name);
        const body = decl?.childForFieldName("body");
        if (!decl || !body) return null;
        const returns: Array<{ text: string; position: number; line: number }> = [];
        const visit = (n: SyntaxNode) => {
          if (n.type === "func_literal") return; // a closure's returns are its own
          if (n.type === "return_statement") {
            const list = n.namedChildren.find(c => c?.type === "expression_list") ?? n.namedChildren[0];
            const first = list?.type === "expression_list" ? list.namedChildren[0] : list;
            if (first) returns.push({ text: first.text, position: first.startIndex, line: lineOf(first) });
          }
          for (const c of n.namedChildren) if (c) visit(c);
        };
        visit(body);
        return { scope: decl, params: positionalParamsGo(decl), line: lineOf(decl), returns };
      },
      callSitesOf: (name) => {
        const calls = findAllNodesGo(root, "call_expression");
        const direct = calls.filter(c => { const f = c.childForFieldName("function"); return (f?.type === "identifier" && f.text === name) || (f?.type === "selector_expression" && f.childForFieldName("field")?.text === name); });
        // passed as a value (`dispatch(path, save)`): the receiving function's calls of that parameter (`writer(path)`)
        // are calls of this one
        const viaValue = calls.flatMap(c => {
          const callee = c.childForFieldName("function");
          const decl = callee?.type === "identifier" ? localFns.get(callee.text) : undefined;
          const at = argListOfGo(c).findIndex(a => a.type === "identifier" && a.text === name);
          const param = decl && at >= 0 ? decl.paramShapes.find(s => s.index === at)?.name : undefined;
          if (!decl || !param) return [];
          return findAllNodesGo(decl.body, "call_expression").filter(x => x.childForFieldName("function")?.type === "identifier" && x.childForFieldName("function")!.text === param);
        });
        return [...direct, ...viaValue].map(c => ({ scope: findEnclosingFunctionNodeGo(c), position: c.startIndex, line: lineOf(c), text: c.text }));
      },
    };

    const emit = (id: AstTaintGoId, node: SyntaxNode, sourceExpr: string, sinkExpr: string, detailOverride?: string) => {
      const line = lineOf(node);
      const key = `${id}:${line}`;
      if (seen.has(key)) return;
      seen.add(key);
      findings.push({
        id, line, sinkExpr, sourceExpr,
        detail: detailOverride ?? `Tainted expression '${sourceExpr}' flows into ${sinkExpr}(...) — real data-flow match, not a line-pattern guess`,
        trace: buildBackwardTraceGeneric(filePath, node, sourceExpr, sinkExpr, traceResolver),
      });
    };

    // fn name -> (tainted param index -> classes tainted at the call site)
    const seededParams = new Map<string, Map<number, number>>();
    // functions seeded ONLY through calls that could not be tied to one callee -> why (the first such call)
    const ambiguousSeeds = new Map<string, string>();

    // Local functions passed as values to local functions: callee -> its parameter -> the functions bound to it
    // (`dispatch(path, save)` binds dispatch's `writer` to save).
    const fnValueArgs = new Map<string, Map<string, Set<string>>>();
    for (const c of findAllNodesGo(root, "call_expression")) {
      const callee = c.childForFieldName("function");
      const decl = callee?.type === "identifier" ? localFns.get(callee.text) : undefined;
      if (!decl) continue;
      argListOfGo(c).forEach((a, i) => {
        const param = decl.paramShapes.find(s => s.index === i)?.name;
        if (a.type !== "identifier" || !localFns.has(a.text) || !param) return;
        const byParam = fnValueArgs.get(callee!.text) ?? new Map<string, Set<string>>();
        byParam.set(param, (byParam.get(param) ?? new Set<string>()).add(a.text));
        fnValueArgs.set(callee!.text, byParam);
      });
    }
    const passedAsValue = new Set([...fnValueArgs.values()].flatMap(m => [...m.values()].flatMap(s => [...s])));

    // First argument tainted for `id`'s class, if any. When none is but one
    // was tainted-then-positively-cleared, records a suppression instead
    // (for the regex-layer veto).
    const sinkHit = (
      node: SyntaxNode, args: readonly SyntaxNode[], id: AstTaintGoId | "idor",
      env: Env, taintMask: TaintMaskFnGo,
    ): SyntaxNode | undefined => {
      const cls = classOf(id);
      let cleared = false;
      for (const a of args) {
        const m = taintMask(a, env);
        if (m & cls) return a;
        if (wasCleared(m, cls)) cleared = true;
      }
      if (cleared) suppressedOut?.push({ id, line: lineOf(node) });
      return undefined;
    };

    // `pkg.Func` / `pkg.Type.Method` summary key for a call into another package, if the callee resolves.
    const crossPackageKey = (fn: SyntaxNode): string | null => {
      // a bare call of a function this file doesn't define: another file of the same package (directory)
      if (fn.type === "identifier") return localFns.has(fn.text) ? null : samePackageKeyGo(filePath, fn.text);
      const field = fn.childForFieldName("field")?.text;
      const operand = fn.childForFieldName("operand");
      if (!field || !operand) return null;
      // `local` = the import name the package was imported under; `rest` = `Func` or `Type.Method`
      const keyFor = (local: string | undefined, rest: string): string | null => {
        const pkg = local ? importedPkgs.get(local) : undefined;
        if (!local || !pkg) return null;
        const dirs = crossFileFacts ? factDirsOfGo(crossFileFacts).get(pkg) : undefined;
        if (!dirs || dirs.size <= 1) return `${pkg}.${rest}`;          // one package of that name in the batch: unambiguous
        // several: the import path names exactly one directory of the batch (module prefix aside), or the call is unresolved
        const importedFrom = importedPaths.get(local) ?? "";
        const matched: string[] = [];
        for (const d of dirs) if (importedFrom === d || importedFrom.endsWith("/" + d)) matched.push(d);
        return matched.length === 1 ? `${matched[0]}::${pkg}.${rest}` : null;
      };
      if (operand.type === "identifier") {
        const t = qualifiedVarTypes.get(operand.text);
        if (t) return keyFor(qualifierOfVar.get(operand.text), `${t.slice(t.indexOf(".") + 1)}.${field}`);
        return keyFor(operand.text, field);
      }
      if (operand.type === "selector_expression") {
        const name = operand.childForFieldName("field")?.text ?? "";
        const t = qualifiedFieldTypes.get(name);
        return t ? keyFor(qualifierOfField.get(name), `${t.slice(t.indexOf(".") + 1)}.${field}`) : null;
      }
      return null;
    };

    // A call whose tainted argument reaches a sink inside another package's exported function.
    const checkCrossPackageCall = (node: SyntaxNode, fn: SyntaxNode, args: readonly SyntaxNode[], env: Env, taintMask: TaintMaskFnGo) => {
      const key = crossPackageKey(fn);
      let list = key ? crossFileFacts?.get(key) : undefined;
      // Interface dispatch fallback: when the receiver is typed as an interface (e.g. db.Repo), the exact key
      // "db.Repo.FindByName" is not in facts (which are keyed by the concrete type "db.PgRepo.FindByName").
      // Fall back to any fact in the same package with the same method name, covering all concrete impls.
      if (!list && key && crossFileFacts) {
        const methodDot = key.lastIndexOf(".");
        if (methodDot > 0) {
          const methodName = key.slice(methodDot + 1);
          const typePartKey = key.slice(0, methodDot);
          const typeDot = typePartKey.lastIndexOf(".");
          if (typeDot >= 0) {
            const pkgPrefix = typePartKey.slice(0, typeDot + 1); // "pkg." or "dir::pkg."
            const suffix = "." + methodName;
            const fallback: ParamSinkFact[] = [];
            for (const [k, v] of crossFileFacts) {
              if (k !== key && k.endsWith(suffix)) {
                const kTypeKey = k.slice(0, k.lastIndexOf("."));
                if (kTypeKey.startsWith(pkgPrefix)) fallback.push(...v);
              }
            }
            if (fallback.length > 0) list = fallback;
          }
        }
      }
      if (!key || !list) return;
      for (const fact of list) {
        const passed = fact.isRest ? args.slice(fact.index) : args[fact.index] ? [args[fact.index]] : [];
        // A document built at the call site is judged the same way the sink itself judges one.
        const bound = fact.id === "nosql-injection" ? passed.flatMap(nosqlInjectablePartsGo) : passed;
        for (const a of bound) {
          const m = taintMask(a, env);
          if (!(m & fact.sinkClass)) {
            if (wasCleared(m, fact.sinkClass)) suppressedOut?.push({ id: fact.id, line: lineOf(node) });
            continue;
          }
          const line = lineOf(node);
          const dedupKey = `${fact.id}:${line}`;
          if (seen.has(dedupKey)) break;
          seen.add(dedupKey);
          const source = sourceLabelGo(a);
          const via = fact.via.length > 1 ? ` (${fact.via.map(displayFnName).join(" -> ")})` : "";
          // The caller's path to this call (the generic builder closes on the call itself), then the callee's own.
          const callerTrace = buildBackwardTraceGeneric(filePath, node, source, key, traceResolver);
          callerTrace[callerTrace.length - 1] = { ...callerTrace[callerTrace.length - 1], snippet: fn.text };
          const trace = crossFileTrace(callerTrace, key, fact);
          findings.push({
            id: fact.id as AstTaintGoId, line, sourceExpr: source, sinkExpr: `${key}() -> ${fact.sinkExpr}`,
            detail: `Tainted expression '${source}' is passed to ${key}(...), which reaches ${fact.sinkExpr}(...) at ${fact.file}:${fact.line} [crosses package boundary${via}] — real data-flow match across files, not a line-pattern guess`,
            trace,
            calleeSink: { file: fact.file, line: fact.line, sinkExpr: fact.sinkExpr, via: fact.via },
          });
          break;
        }
      }
    };

    // Cross-file return-value shapes: `pkg.BuildQuery(id)` where BuildQuery's param propagates to its return.
    // Built lazily only when crossFileShapes is non-empty; crossPackageKey uses the importedPkgs closure.
    const crossPackageReturnMask: WalkHooksGo["crossPackageMask"] | undefined =
      crossFileShapes && crossFileShapes.size > 0 ? (fn, args, maskOf, env) => {
        const key = crossPackageKey(fn);
        if (!key) return 0;
        const shapes = crossFileShapes.get(key);
        if (!shapes) return 0;
        let m = 0;
        for (const [i, surviving] of shapes) {
          if (i === -1) { m |= surviving; continue; }
          if (args[i]) m |= maskOf(args[i], env) & surviving;
        }
        return m;
      } : undefined;

    // Sink checks and same-file call-site seeding for one call_expression, with
    // the env at that point. Statement structure, branching, assignments and
    // nested functions are the shared walker's job (createWalkerGo).
    const onCall = (node: SyntaxNode, env: Env, taintMask: TaintMaskFnGo) => {
      const fn = node.childForFieldName("function");
      const args = argListOfGo(node);
      if (crossFileFacts && crossFileFacts.size > 0 && (fn?.type === "selector_expression" || fn?.type === "identifier")) checkCrossPackageCall(node, fn, args, env, taintMask);

      // session.Set("role", role) / sessionManager.Put(ctx, "role", role): request data stored as trusted state
      if (fn?.type === "selector_expression" && /^(?:Set|Put)$/.test(fn.childForFieldName("field")?.text ?? "")
          && /^(?:sess|session|s?ession\w*|sessionManager|sm|store)$/i.test(fn.childForFieldName("operand")?.text ?? "") && args.length >= 2) {
        const v = args[args.length - 1];
        if (taintMask(v, env) & ALL) emit("trust-boundary", node, sourceLabelGo(v), fn.text,
          `Request data '${sourceLabelGo(v)}' is stored in the session — code that reads it back trusts it as server-set state; validate it (or derive it server-side) first`);
      }
      // make([]byte, n) / make([]T, 0, n) with an attacker-chosen n and no upper bound: one request allocates gigabytes
      if (fn?.type === "identifier" && fn.text === "make" && args.length >= 2) {
        const size = args.slice(1).find(a => taintMask(a, env) & SinkClass.CONTROL);
        if (size) emit("integer-overflow", node, sourceLabelGo(size), "make",
          `Attacker-controlled size '${sourceLabelGo(size)}' allocates memory with no upper bound checked first — one request can exhaust the process; cap it (if n > max { ... })`);
      }
      const match = matchSinkGo(node);
      // the upload's own client-chosen name used as the destination path (os.Create(filepath.Join(dir, header.Filename)))
      if (match?.id === "path-traversal" && match.args.some(a => (taintMask(a, env) & ALL) && mentionsUploadFilenameGo(a, node))) {
        emit("insecure-file-upload", node, "header.Filename", match.sinkExpr,
          `The uploaded file is saved under the name the client sent — any extension (a .php / .html served back) and, unless cleaned, any directory; generate the name server-side and check the type`);
      }
      // `p := filepath.Join(base, name)`: building a path reads nothing -- p is judged where it is used
      const isJoinCall = calleeTextGo(node.childForFieldName("function") ?? node) === "filepath.Join";
      if (isJoinCall) {
        // no finding here; the file call that uses the path carries it -- and when that call is one this engine
        // models, it answers for the regex layer's Join-line finding too
        const consumed = joinResultIsBoundGo(node) ? boundPathReachesFsSinkGo(node) : isInsideFsSinkCallGo(node);
        if (consumed) suppressedOut?.push({ id: "path-traversal", line: lineOf(node) });
      } else if (match) {
        const taintedArg = sinkHit(node, match.args, match.id, env, taintMask);
        if (taintedArg && match.id === "ssrf" && resolvedAddressesVettedGo(node, taintedArg)) suppressedOut?.push({ id: "ssrf", line: lineOf(node) });
        else if (taintedArg) emit(match.id, node, sourceLabelGo(taintedArg), match.sinkExpr);
        // Tainted data only in arguments that can't be exploited here (a request body, an argv element with
        // no shell): a positive proof for this sink, so the regex layer's line-level duplicate is dropped.
        else if (args.some(a => !match.args.some(m => m.startIndex === a.startIndex) && (taintMask(a, env) & ALL))) {
          suppressedOut?.push({ id: match.id, line: lineOf(node) });
        }
        // every argument a proven constant (`arg = "-la"` on the only path that runs)
        else if (args.length > 0 && args.every(a => provenLiteralGo(a, env))) suppressedOut?.push({ id: match.id, line: lineOf(node) });
        // request data that reaches the sink only as a value stripped of this sink's class (strconv.Atoi -> Itoa):
        // attacker-controlled, but proven unable to inject here
        else if (args.some(a => { const m = taintMask(a, env); return (m & SinkClass.CONTROL) !== 0 || wasCleared(m, classOf(match.id)); })
          && !args.some(a => taintMask(a, env) & classOf(match.id))) {
          suppressedOut?.push({ id: match.id, line: lineOf(node) });
        }
      }
      if (match?.id === "command-injection") {
        const argv = execCommandArgvGo(node)?.argv ?? [];
        const program = goStringLiteralValue(execCommandArgvGo(node)?.command[0] ?? node);
        const hit = program !== null && OPTION_SAFE_PROGRAMS_GO.test(program) ? undefined
          : argv.find((a, i) => {
            const m = taintMask(a, env);
            if ((m & SinkClass.CONTROL) === 0 || (m & SinkClass.CMD) === 0) return false;
            // the value of a long option (`"--format", format`): consumed as that option's argument, whatever it starts with
            if (i > 0 && /^--[A-Za-z][\w-]*$/.test(goStringLiteralValue(argv[i - 1]) ?? "")) return false;
            // an absolute path (filepath.Abs, or checked to start with "/..."): it can't start with "-"
            return !isAbsolutePathGo(a, node);
          });
        if (hit) {
          emit("argument-injection", node, sourceLabelGo(hit), match.sinkExpr,
            `Tainted expression '${sourceLabelGo(hit)}' is passed to ${match.sinkExpr}(...) as an argv element with no preceding "--" — no shell runs, but a value starting with "-" is read as an option by the program`);
        }
      }

      const sqlMatch = matchSqlInjectionGo(node);
      if (sqlMatch) {
        const hit = sinkHit(node, [sqlMatch.args[0]], "sql-injection", env, taintMask);
        if (hit) emit("sql-injection", node, sourceLabelGo(sqlMatch.args[0]), sqlMatch.sinkExpr);
        else if (provenLiteralGo(sqlMatch.args[0], env)) suppressedOut?.push({ id: "sql-injection", line: lineOf(node) });
      }

      // IDOR asks "is this id attacker-CONTROLLED", not "is it injectable":
      // classOf("idor") is the CONTROL bit, which numeric coercion
      // (strconv.Atoi(c.Param("id"))) deliberately does not clear.
      const idorMatch = matchIdorGo(node);
      if (idorMatch && sinkHit(node, [idorMatch.args[0]], "idor", env, taintMask)) {
        if (!(idorAuthCheckNearby?.(lineOf(node)) ?? false)) {
          const structuralKind = structuralOwnershipEvidenceGo(node, idorMatch.args[0]);
          const verdict = authzVerdict(new Set(structuralKind ? [structuralKind] : []));
          if (verdict !== "proven") {
            emit("idor", node, sourceLabelGo(idorMatch.args[0]), idorMatch.sinkExpr,
              verdict === "role-only"
                ? `Tainted expression '${sourceLabelGo(idorMatch.args[0])}' flows into ${idorMatch.sinkExpr}(...) behind a role/permission check, but nothing establishes that the caller owns THIS object — a role limits who can reach the endpoint, not which objects they may read or change`
                : undefined);
          }
        }
      }

      const fnTextAll = fn ? calleeTextGo(fn) : null;
      // weak digests / ciphers (not taint-based)
      if (fnTextAll && /^(?:md5\.(?:Sum|New)|sha1\.(?:Sum|New)|des\.NewCipher|des\.NewTripleDESCipher|rc4\.NewCipher)$/.test(fnTextAll)) {
        // md5/sha1 are routinely used as non-security checksums (ETag, cache key, dedup).
        // Suppress when the enclosing function name indicates a non-security context.
        const goHashNonSecurity = /^(?:md5|sha1)\./.test(fnTextAll)
          && /\b(?:cache|etag|e_tag|checksum|check_sum|fingerprint|dedup|content_hash|hash_key|cacheKey|hashKey|digest_key|bucket|shard|partition|s3key|object_key|b2key|blob_key)\b/i
            .test(findEnclosingFunctionNameGo(node));
        if (!goHashNonSecurity) {
          emit("weak-crypto", node, fnTextAll, fnTextAll,
            `${fnTextAll} is a broken/weak primitive — use SHA-256+ (and bcrypt/argon2 for passwords) or AES-GCM`);
        }
      }
      // decoding a request into a struct that has role/admin-like fields: the client chooses them
      const outParam = findOutParamGo(node, env, taintMask);
      if (outParam) {
        const typeName = goCtx.varStructTypes.get(outParam.root);
        if (typeName && goCtx.sensitiveStructs.has(typeName)) {
          emit("mass-assignment", node, outParam.root, fnTextAll ?? "Decode",
            `Request data is decoded straight into '${outParam.root}' (${typeName}), which has role/admin-like fields — the client can set them; decode into a DTO with only the allowed fields`);
        }
      }
      // fmt.Sprintf("SELECT ... '%s'", x) and friends: string shapes built around untrusted operands
      const isFprintf = fnTextAll === "fmt.Fprintf";
      if (fnTextAll && (isFormatCall(fnTextAll) || isFprintf)) {
        const base = isFprintf ? 1 : 0; // Fprintf(w, format, args...)
        const fmtArg = args[base];
        const lit = fmtArg ? goStringLiteralValue(fmtArg) : null;
        if (lit !== null) {
          const segs = lit.split(/%[-+# 0-9.*]*[a-zA-Z]/);
          const parts: Array<{ lit?: string; expr?: SyntaxNode }> = [];
          segs.forEach((seg, i) => {
            parts.push({ lit: seg });
            if (i < segs.length - 1) parts.push(args[base + 1 + i] ? { expr: args[base + 1 + i] } : { lit: "" });
          });
          checkShapes(node, parts, env, taintMask);
        }
      }

      // dec.Decode(...) -- receiver-tainted, not arg-tainted: fires if
      // `dec` itself is tainted (built from gob.NewDecoder(r.Body) or
      // similar via the propagation rule right below), args are irrelevant.
      if (fn?.type === "selector_expression" && fn.childForFieldName("field")?.text === "Decode") {
        const operand = fn.childForFieldName("operand");
        if (operand && (/gob\.NewDecoder\(/.test(operand.text) || goCtx.gobVars.has(operand.text)) &&
            sinkHit(node, [operand], "insecure-deserialization", env, taintMask)) {
          emit("insecure-deserialization", node, sourceLabelGo(operand), calleeTextGo(fn) ?? "Decode");
        }
      }

      // gob.NewDecoder(EXPR) -- taints the assignment target if EXPR ends
      // in .Body/.Conn (an untrusted stream). The enclosing
      // short_var_declaration/assignment_statement's OWN top-level handling
      // (above, in this same walk call) already ran and set this target
      // to `false` via isTainted(gob.NewDecoder(...), env) -- which can
      // never recognize this call as tainted, since gob.NewDecoder isn't a
      // recognized source/format-call/local-propagating-fn/tainted-receiver
      // shape. This deeper, later visit (recursing into the RHS) corrects
      // that to `true` once we're structurally certain the source stream
      // is untrusted -- runs after and intentionally overwrites the
      // outer pass's `false`, not a race.
      if (fn) {
        const fnText = calleeTextGo(fn);
        if (fnText === "gob.NewDecoder" && args[0]) {
          const argText = calleeTextGo(args[0]) ?? "";
          if (argText.endsWith(".Body") || argText.endsWith(".Conn")) {
            const parent = node.parent?.type === "expression_list" ? node.parent.parent : node.parent;
            if (parent && (parent.type === "short_var_declaration" || parent.type === "assignment_statement")) {
              const left = parent.childForFieldName("left");
              const ids = left ? identifiersOf(left) : [];
              if (ids[0]) env.set(ids[0].text, ALL);
            }
          }
        }
        // http.NewRequest(method, url, body) / NewRequestWithContext(ctx,
        // method, url, body) -- same "correct the outer pass's false"
        // pattern as gob.NewDecoder above: taints the assignment target
        // if the URL argument is tainted, so the later client.Do(req)
        // sink (via matchSinkGo's passthrough-on-tainted-receiver, since
        // .Do's own function selector's operand `client` isn't itself
        // tainted -- `req`, its ARGUMENT, is) resolves correctly. client.Do
        // is matched generically below via the same receiver-tainted
        // shape as Decode, since neither is arg-tainted in the usual sense.
        if ((fnText === "http.NewRequest" || fnText === "http.NewRequestWithContext") && args.length > 0) {
          const urlArg = fnText === "http.NewRequestWithContext" ? args[2] : args[1];
          const urlMask = urlArg ? taintMask(urlArg, env) : 0;
          if (urlArg && (urlMask & ALL)) {
            const parent = node.parent?.type === "expression_list" ? node.parent.parent : node.parent;
            if (parent && (parent.type === "short_var_declaration" || parent.type === "assignment_statement")) {
              const left = parent.childForFieldName("left");
              const ids = left ? identifiersOf(left) : [];
              if (ids[0]) env.set(ids[0].text, urlMask);
            }
          }
        }
      }

      // client.Do(req) -- ssrf sink where the DANGER is the receiver's
      // (`client`'s) call target, but the actual taint lives on the
      // ARGUMENT (`req`), not the receiver itself -- the inverse shape
      // from Decode's receiver-tainted check above.
      if (fn?.type === "selector_expression" && fn.childForFieldName("field")?.text === "Do" && args[0]) {
        if (sinkHit(node, [args[0]], "ssrf", env, taintMask)) emit("ssrf", node, sourceLabelGo(args[0]), calleeTextGo(fn) ?? "Do");
      }

      // Same-file interprocedural seeding (one hop) -- mirrors
      // astTaint.ts/astTaintPython.ts exactly.
      // only a call that runs exactly one function / method of this file
      const resolved = calleeKeysGo(fn, localFns);
      const directName = resolved.length === 1 ? resolved[0] : null;
      // an unresolved receiver with several same-named methods: any may run, so each is seeded (conservative) -- and
      // flagged, so what is found through it is not presented as an exact call path
      const ambiguousNames = resolved.length > 1 && fn?.type === "selector_expression" ? resolved : [];
      // a call of a function-valued parameter (`writer(path)` in `dispatch(path, save)`): a call of the function bound to it
      const encName = fn?.type === "identifier" && !localFns.has(fn.text) ? findEnclosingFunctionNodeGo(node)?.childForFieldName("name")?.text : undefined;
      const boundNames = encName ? [...(fnValueArgs.get(encName)?.get(fn!.text) ?? [])] : [];
      for (const seedName of [directName, ...boundNames, ...ambiguousNames]) if (seedName && localFns.has(seedName)) {
        const fnName = seedName;
        if (ambiguousNames.includes(seedName) && directName === null && !boundNames.includes(seedName)) {
          if (!seededParams.has(fnName)) ambiguousSeeds.set(fnName, `receiver type of ${fn?.text ?? "the call"} is not resolved: ${resolved.join(" and ")} are all candidates`);
        } else ambiguousSeeds.delete(fnName);
        const localFn = localFns.get(fnName)!;
        const taintedIdx = new Map<number, number>();
        args.forEach((arg, i) => {
          const m = taintMask(arg, env) & ALL;
          if (!m) return;
          if (localFn.paramShapes.some(s => s.index === i)) taintedIdx.set(i, (taintedIdx.get(i) ?? 0) | m);
        });
        if (taintedIdx.size > 0) {
          const existing = seededParams.get(fnName) ?? new Map<number, number>();
          for (const [i, m] of taintedIdx) existing.set(i, (existing.get(i) ?? 0) | m);
          seededParams.set(fnName, existing);
        }
      }
    };

    /** A string built around an untrusted operand: SQL / LDAP / XPath text, or an escaped value inside <script>. */
    const checkShapes = (
      node: SyntaxNode, parts: Array<{ lit?: string; expr?: SyntaxNode }>, env: Env, mask: TaintMaskFnGo,
    ) => {
      let prefix = "";
      for (const p of parts) {
        if (p.lit !== undefined) { prefix += p.lit; continue; }
        const m = mask(p.expr!, env);
        const src = sourceLabelGo(p.expr!);
        if ((m & classOf("sql-injection")) && SQL_START_RE_GO.test(prefix)) {
          emit("sql-injection", node, src, "SQL string construction",
            `Untrusted '${src}' is concatenated into a SQL statement — use bind parameters (db.Query(query, args...))`);
        }
        if ((m & classOf("ldap-injection")) && LDAP_SHAPE_RE_GO.test(prefix)) {
          emit("ldap-injection", node, src, "LDAP filter construction",
            `Untrusted '${src}' is concatenated into an LDAP filter — escape it with ldap.EscapeFilter`);
        }
        if ((m & classOf("xpath-injection")) && XPATH_SHAPE_RE_GO.test(prefix)) {
          emit("xpath-injection", node, src, "XPath expression construction",
            `Untrusted '${src}' is concatenated into an XPath expression — use parameterized XPath`);
        }
        if (wasCleared(m, classOf("xss")) && SCRIPT_CONTEXT_RE_GO.test(prefix)) {
          emit("xss", node, src, "HTML string",
            `HTML-escaped value '${src}' is placed inside a <script> block — HTML escaping does not neutralize JavaScript string context`);
        }
        if (wasCleared(m, classOf("xss")) && UNQUOTED_ATTR_CONTEXT_RE_GO.test(prefix)) {
          emit("xss", node, src, "HTML string",
            `HTML-escaped value '${src}' is interpolated into an UNQUOTED HTML attribute — HTML escaping doesn't add the missing quotes, so a space still starts a new attribute (e.g. ' onmouseover=alert(1)')`);
        }
        prefix += "\u0000";
      }
    };

    const goNameOf = (n: SyntaxNode): string | null =>
      n.type === "identifier" ? n.text : n.type === "selector_expression" ? n.childForFieldName("field")?.text ?? null : null;

    const recordSticky = (n: SyntaxNode, env: Env, mask: TaintMaskFnGo) => {
      const pairs: Array<{ target: SyntaxNode; m: number }> = [];
      if (n.type === "assignment_statement") {
        const left = n.childForFieldName("left");
        const right = n.childForFieldName("right");
        const rightList = right?.namedChildren.filter((x): x is SyntaxNode => !!x) ?? [];
        left?.namedChildren.forEach((t, i) => {
          const root = t ? rootIdentGo(t) : null;
          const rv = rightList[i] ?? rightList[0];
          if (root && rv) pairs.push({ target: root, m: mask(rv, env) });
        });
      } else if (n.type === "send_statement") {
        const root = rootIdentGo(n.childForFieldName("channel"));
        const val = n.childForFieldName("value");
        if (root && val) pairs.push({ target: root, m: mask(val, env) });
      } else if (n.type === "call_expression") {
        const f = n.childForFieldName("function");
        if (f?.type === "selector_expression" && GO_MUTATORS.has(f.childForFieldName("field")?.text ?? "")) {
          const root = rootIdentGo(f.childForFieldName("operand"));
          if (root) pairs.push({ target: root, m: argListOfGo(n).reduce((acc, a) => acc | mask(a, env), 0) });
        }
      }
      for (const { target, m } of pairs) {
        if (!(m & ALL) || !modulePkgNames.has(target.text) || isLocalNameGo(target) || !enclosingFnGo(target)) continue;
        const next = (sticky.get(target.text) ?? 0) | (m & ALL);
        if (next !== (sticky.get(target.text) ?? 0)) { sticky.set(target.text, next); stickyDirty = true; }
      }
    };

    const onNode = (n: SyntaxNode, env: Env, mask: TaintMaskFnGo) => {
      if (n.type === "binary_expression") {
        const operands = concatOperandsGo(n);
        if (operands) {
          checkShapes(n, operands.map(o => { const lit = goStringLiteralValue(o); return lit !== null ? { lit } : { expr: o }; }), env, mask);
        }
        // secret == untrusted: a non-constant-time comparison is a timing oracle
        const op = n.childForFieldName("operator")?.type;
        const l = n.childForFieldName("left");
        const r = n.childForFieldName("right");
        if ((op === "==" || op === "!=") && l && r) {
          for (const [secretSide, other] of [[l, r], [r, l]] as const) {
            const name = goNameOf(secretSide);
            if (!name || !SECRET_NAME_RE_GO.test(name) || isLiteralGo(other)) continue;
            if (mask(other, env) & ALL) {
              emit("timing-attack", n, sourceLabelGo(other), "==",
                `Secret '${sourceLabelGo(secretSide)}' is compared to attacker-supplied '${sourceLabelGo(other)}' with == — use subtle.ConstantTimeCompare`);
              break;
            }
          }
        }
      }
      if (n.type === "assignment_statement") {
        const left = n.childForFieldName("left")?.namedChildren[0];
        const right = n.childForFieldName("right")?.namedChildren[0];
        const idx = left?.type === "index_expression" ? left.childForFieldName("index") : null;
        if (idx?.type === "identifier" && right?.type === "identifier") {
          for (let cur: SyntaxNode | null = n.parent; cur && cur.type !== "function_declaration" && cur.type !== "method_declaration" && cur.type !== "func_literal"; cur = cur.parent) {
            if (cur.type !== "for_statement") continue;
            const rc = cur.namedChildren.find(c => c?.type === "range_clause");
            const names = rc ? identifiersOf(rc.childForFieldName("left") ?? rc).map(x => x.text) : [];
            const iter = rc?.childForFieldName("right");
            if (rc && iter && names.includes(idx.text) && names.includes(right.text) && (mask(iter, env) & ALL)) {
              emit("mass-assignment", n, sourceLabelGo(iter), "map merge",
                `Every entry of the attacker-controlled map '${sourceLabelGo(iter)}' is copied onto the target — the client decides which keys (role, admin, ...) get set; copy an explicit allowlist`);
              break;
            }
          }
        }
      }
      if (n.type === "assignment_statement") {
        // session.Values["role"] = role (gorilla/sessions): request data stored as server-side state later code trusts
        const target = n.childForFieldName("left")?.namedChildren[0];
        const value = n.childForFieldName("right")?.namedChildren[0];
        const operand = target?.type === "index_expression" ? target.childForFieldName("operand") : null;
        if (operand?.type === "selector_expression" && operand.childForFieldName("field")?.text === "Values" && value && (mask(value, env) & ALL)) {
          emit("trust-boundary", n, sourceLabelGo(value), `${operand.text}[...]`,
            `Request data '${sourceLabelGo(value)}' is stored in the session as '${target!.text}' — code that reads it back trusts it as server-set state; validate it (or derive it server-side) first`);
        }
      }
      // items[i] (read or write) with an attacker-chosen i and no bounds check: an index out of range panics the handler
      if (n.type === "index_expression") {
        const operand = n.childForFieldName("operand");
        const index = n.childForFieldName("index");
        if (operand?.type === "identifier" && index && isSliceValueGo(operand) && (mask(index, env) & SinkClass.CONTROL)) {
          emit("input-validation", n, sourceLabelGo(index), `${operand.text}[...]`,
            `Attacker-controlled index '${sourceLabelGo(index)}' selects an element of '${operand.text}' with no bounds check — an out-of-range value panics the request (and a negative one always does); check 0 <= i < len(${operand.text})`);
        }
      }
      if (n.type === "assignment_statement" || n.type === "send_statement" || n.type === "call_expression") recordSticky(n, env, mask);
    };

    // Code a constant condition proves never runs: whatever the regex layer sees there is not reachable.
    const onDead = (dead: SyntaxNode) => {
      for (let line = dead.startPosition.row + 1; line <= dead.endPosition.row + 1; line++) {
        for (const id of Object.keys(SEVERITY)) suppressedOut?.push({ id, line });
      }
    };
    const walker = createWalkerGo({ localFns, propagating, root, descendFunctions: true, onCall, onNode, onDead, sticky, crossPackageMask: crossPackageReturnMask });

    const drainSeeded = () => {
      const walkedSignatures = new Set<string>();
      for (let round = 0; round < MAX_PROPAGATION_ROUNDS; round++) {
        const toWalk = Array.from(seededParams.entries());
        let changed = false;
        for (const [fnName, idxSet] of toWalk) {
          const fn = localFns.get(fnName);
          if (!fn) continue;
          const signature = `${fnName}:${[...idxSet].sort((a, b) => a[0] - b[0]).map(([i, m]) => `${i}=${m}`).join(",")}`;
          if (walkedSignatures.has(signature)) continue;
          walkedSignatures.add(signature);
          changed = true;
          const env: Env = new Map();
          for (const [idx, m] of idxSet) {
            const shape = fn.paramShapes.find(s => s.index === idx);
            if (shape) env.set(shape.name, m);
          }
          const before = findings.length;
          walker.walk(fn.body, env);
          const why = ambiguousSeeds.get(fnName);
          if (why) for (let i = before; i < findings.length; i++) findings[i] = { ...findings[i], ambiguousCall: why };
        }
        if (!changed) break;
      }
    };

    if (opts?.seedRuns) {
      const results: AstTaintGoFinding[][] = [];
      for (const run of opts.seedRuns) {
        findings.length = 0;
        seen.clear();
        seededParams.clear();
        const body = run.decl.childForFieldName("body");
        const shape = paramShapesOfGo(run.decl).find(s => s.index === run.index);
        if (body) {
          walker.walk(body, shape ? new Map([[shape.name, ALL]]) : new Map());
          drainSeeded();
        }
        results.push([...findings]);
      }
      opts.seedResults = results;
      return [];
    }

    walker.walk(root, new Map());
    // A container written by a handler declared AFTER the one that reads it: walk again with what the first
    // pass learned (findings dedupe by id+line).
    for (let i = 0; i < FIXED_POINT_CAP && stickyDirty; i++) {
      stickyDirty = false;
      walker.walk(root, new Map());
    }

    // Second pass, bounded worklist (Decision 3): re-walk any local function
    // whose params were seeded tainted by a call site above, so sinks inside
    // the callee are reachable. Re-walking can itself seed FURTHER functions
    // (or grow an already-seeded function's own index set) via the same
    // seeding logic above, which is exactly how a second/third hop (A calls
    // B calls C) gets discovered -- explicitly capped at
    // MAX_PROPAGATION_ROUNDS instead of relying on live-Map-iteration order
    // for its multi-hop convergence, mirroring astTaint.ts's/
    // astTaintPython.ts's/astTaintJava.ts's own bounded worklists.
    // `walkedSignatures` skips re-walking a function with a seed set
    // identical to one already walked, while still allowing a re-walk once
    // that function's seed set has genuinely grown.
    drainSeeded();

    // Entry points: a function nothing in this file calls -- a helper or library API (`getUser(db, username string)`)
    // whose callers live elsewhere -- with its string-like parameters taken as untrusted input. Handlers (they read the
    // request themselves), main/init and tests are not. What only this finds is marked entryPointSeeded (lower
    // confidence) -- the caller may well pass a constant.
    // (the called name is the selector's field whatever its operand is: `Logger{}.Process(x)` and `maker().Process(x)` have no dotted text)
    const calledHere = new Set(findAllNodesGo(root, "call_expression").map(c => {
      const f = c.childForFieldName("function");
      return f?.type === "selector_expression" ? f.childForFieldName("field")?.text ?? "" : f?.type === "identifier" ? f.text : calleeTextGo(f ?? c)?.split(".").pop() ?? "";
    }));
    const beforeEntry = findings.length;
    for (const decl of [...findAllNodesGo(root, "function_declaration"), ...findAllNodesGo(root, "method_declaration")]) {
      const name = decl.childForFieldName("name")?.text ?? "";
      const body = decl.childForFieldName("body");
      const params = decl.childForFieldName("parameters");
      // (passed as a value to a function of this file: its calls through that value are calls -- see fnValueArgs)
      if (!body || !params || calledHere.has(name) || passedAsValue.has(name) || /^(?:main|init|Test\w*|Benchmark\w*|Fuzz\w*|Example\w*)$/.test(name)) continue;
      if (/http\.Request\b|\*gin\.Context|echo\.Context|\*fiber\.Ctx/.test(params.text)) continue;
      const env: Env = new Map();
      for (const shape of paramShapesOfGo(decl)) {
        const pd = findAllNodesGo(params, "parameter_declaration").find(p => p.childrenForFieldName("name").some(n => n?.text === shape.name));
        if (/^(?:string|\[\]byte|\[\]string|interface\{\}|any)$/.test(pd?.childForFieldName("type")?.text ?? "")) env.set(shape.name, ALL);
      }
      if (env.size === 0) continue;
      walker.walk(body, env);
    }
    drainSeeded();
    for (let i = beforeEntry; i < findings.length; i++) findings[i] = { ...findings[i], entryPointSeeded: true };

    // A hand-rolled JWT payload decode in a function that never verifies a signature. Verification is evidence of
    // what THAT function does (a library Parse / Verify, an HMAC or signature check) or of a helper of this file it
    // calls -- an imported JWT package, or a verifying function elsewhere in the file, proves nothing about this one.
    {
      const VERIFIES_RE = /\bjwt\.(?:Parse\w*|Verify\w*)\(|\bjws\.(?:Verify|Parse)\w*\(|\bjwt\.ParseWithClaims\(|hmac\.(?:New|Equal)\(|\.Verify\w*\(|VerifyPKCS1v15|VerifyPSS|ecdsa\.Verify|ed25519\.Verify|ConstantTimeCompare/;
      const allDecls = [...findAllNodesGo(root, "function_declaration"), ...findAllNodesGo(root, "method_declaration")];
      const declByName = new Map(allDecls.map(d => [d.childForFieldName("name")?.text ?? "", d]));
      const verifiesFn = (d: SyntaxNode, depth = 0): boolean => {
        if (VERIFIES_RE.test(d.text)) return true;
        if (depth >= 2) return false;
        return findAllNodesGo(d, "call_expression").some(c => {
          const f = c.childForFieldName("function");
          const callee = f?.type === "identifier" ? f.text : f?.type === "selector_expression" ? f.childForFieldName("field")?.text : undefined;
          const target = callee ? declByName.get(callee) : undefined;
          return !!target && target !== d && verifiesFn(target, depth + 1);
        });
      };
      for (const fnDecl of findAllNodesGo(root, "function_declaration")) {
        const t = fnDecl.text;
        if (verifiesFn(fnDecl)) continue;
        if (/strings\.Split\([\s\S]*?"\."\s*\)/.test(t) && /base64\.\w+\.DecodeString/.test(t) && /json\.Unmarshal/.test(t)) {
          emit("jwt-none-alg", fnDecl.childForFieldName("name") ?? fnDecl, "token", "manual JWT decode",
            "JWT payload is base64-decoded and JSON-parsed by hand and the file never verifies a signature — claims (role, sub, ...) are attacker-controlled; verify with a JWT library");
        }
      }
    }

    // Data race: a package-level variable written from a goroutine with no lock / atomic / channel in sight -- two
    // requests (or the two goroutines) write it at once; a concurrent map write crashes the process.
    for (const gs of findAllNodesGo(root, "go_statement")) {
      const lit = findAllNodesGo(gs, "func_literal")[0];
      const body = lit?.childForFieldName("body");
      const fnBody = enclosingFnGo(gs)?.text ?? "";
      if (!body || /\.(?:R?Lock|Unlock)\(\)|\batomic\.|<-|sync\.Map\b|\.Do\(/.test(body.text) || /\.R?Lock\(\)[\s\S]*\bgo\s+func/.test(fnBody)) continue;
      for (const st of [...findAllNodesGo(body, "assignment_statement"), ...findAllNodesGo(body, "inc_statement"), ...findAllNodesGo(body, "dec_statement")]) {
        const target = st.type === "assignment_statement" ? st.childForFieldName("left")?.namedChildren[0] : st.namedChildren[0];
        const root2 = target ? rootIdentGo(target) : null;
        if (!root2 || !modulePkgNames.has(root2.text) || isLocalNameGo(root2)) continue;
        emit("race-condition", st, root2.text, "goroutine write",
          `Package-level '${root2.text}' is written from a goroutine with no mutex, atomic or channel — concurrent writes race (a concurrent map write aborts the process); guard it with a sync.Mutex or use sync.Map / atomic`);
        break;
      }
    }

    // CSRF: a handler that authenticates by a session cookie and changes state, with no CSRF token, Origin /
    // Referer check or SameSite cookie anywhere in sight. (A token in an Authorization header is no CSRF risk, and a
    // handler with no cookie / session use is left alone: its auth may sit in middleware this file doesn't show.)
    const usesSessionLib = /gorilla\/sessions|alexedwards\/scs|gin-contrib\/sessions|sessions\.NewCookieStore/.test(content);
    const csrfDefended = /csrf|xsrf|nosurf|SameSite|"Origin"|Referer\(\)|"Referer"/i;
    // Routers a CSRF middleware wraps (`csrf.Protect(k)(mux)`, `nosurf.New(mux)`, `r.Use(csrf.Middleware)`) and which router each
    // handler is registered on. A handler on a wrapped router is protected; one registered on another router is not;
    // a handler this file does not register is judged as before (a CSRF middleware call anywhere in the file).
    const CSRF_MW_RE = /csrf|xsrf|nosurf/i;
    const wrappedRouters = new Set<string>();
    let csrfMiddlewareApplied = false;
    const registeredOn = new Map<string, Set<string>>();
    for (const call of findAllNodesGo(root, "call_expression")) {
      const f = call.childForFieldName("function");
      const text = f ? calleeTextGo(f) ?? f.text : "";
      const args = argListOfGo(call);
      if (f?.type === "call_expression" && CSRF_MW_RE.test(f.text)) {                  // csrf.Protect(key)(mux)
        csrfMiddlewareApplied = true;
        for (const a of args) if (a.type === "identifier") wrappedRouters.add(a.text);
      } else if (CSRF_MW_RE.test(text) && /\.(?:New|Handler|Wrap)$|^nosurf\.New$/.test(text)) {
        csrfMiddlewareApplied = true;
        for (const a of args) if (a.type === "identifier") wrappedRouters.add(a.text);
      }
      if (f?.type === "selector_expression") {
        const router = f.childForFieldName("operand")?.text ?? "";
        const method = f.childForFieldName("field")?.text ?? "";
        if (method === "Use" && args.some(a => CSRF_MW_RE.test(a.text))) { csrfMiddlewareApplied = true; wrappedRouters.add(router); }
        if (/^(?:Handle|HandleFunc|GET|POST|PUT|PATCH|DELETE|Any|Post|Get|Put|Delete)$/.test(method)) {
          for (const a of args.slice(1)) {
            const h = a.type === "identifier" ? a.text : a.type === "call_expression" ? argListOfGo(a)[0]?.text : undefined;
            if (h) (registeredOn.get(h) ?? registeredOn.set(h, new Set()).get(h)!).add(router);
          }
        }
      }
    }
    const csrfProtectedByRouter = (handler: string): boolean | null => {
      const routers = registeredOn.get(handler);
      if (!routers || !csrfMiddlewareApplied) return null;                               // not decidable from this file
      return [...routers].every(r => wrappedRouters.has(r));
    };
    for (const fnDecl of [...findAllNodesGo(root, "function_declaration"), ...findAllNodesGo(root, "method_declaration")]) {
      const t = fnDecl.text;
      const params = fnDecl.childForFieldName("parameters")?.text ?? "";
      if (!/http\.ResponseWriter|\*gin\.Context|echo\.Context|\*fiber\.Ctx/.test(params)) continue;
      if (!/\.Cookie\(|session/i.test(t) && !usesSessionLib) continue;
      if (!/\b(?:Exec|ExecContext)\(|\b(?:UPDATE|INSERT|DELETE)\b|\.(?:Save|Create|Delete|Updates?)\(/.test(t)) continue;
      const handlerName = fnDecl.childForFieldName("name")?.text ?? "";
      const byRouter = csrfProtectedByRouter(handlerName);
      if (byRouter === true) continue;                                  // registered only on routers a CSRF middleware wraps
      // (decidable and not protected: the file-head "csrf" word of an import no longer excuses it)
      if (csrfDefended.test(t) || (byRouter === null && csrfDefended.test(content.slice(0, 3000)))) continue;
      emit("csrf", fnDecl.childForFieldName("name") ?? fnDecl, "session cookie", "state-changing handler",
        "This handler changes state on the strength of a session cookie alone — another site can make the browser send it (CSRF); require a CSRF token (gorilla/csrf, nosurf), check Origin, or set the cookie SameSite=Strict");
    }

    for (const w of weakCipherUsesGo(root)) emit("weak-crypto", w.node, w.expr, w.expr, w.detail);

    return findings;
  } catch (err) {
    console.error(`[astTaintGo] threw scanning ${filePath}:`, err);
    recordEngineFailure(filePath, "analysis-failed");
    return [];
  }
}

/** Findings that are not "this argument reaches that sink" (an ownership gap, a weak primitive, a hand-rolled
 * JWT decode, a secret comparison) -- a caller passing tainted data into the function doesn't re-raise them. */
const NON_FLOW_IDS_GO: ReadonlySet<string> = new Set(["idor", "weak-crypto", "jwt-none-alg", "timing-attack"]);

/**
 * Cross-package parameter -> sink facts for every exported function (`pkg.Func`) and exported method
 * (`pkg.Type.Method`) in one file, computed with the scan's own sink logic: each parameter is walked alone
 * (plus same-file helpers it reaches, and `incoming` facts for calls into further packages). A finding the
 * function produces with NOTHING seeded (it reads its own request) is not a parameter's fact, so each run is
 * diffed against that baseline. Keys use the file's `package` name, which is what an importer's default
 * qualifier (the import path's last segment) names.
 */
export function computeGoFuncSinkFacts(
  content: string, filePath: string, root: SyntaxNode, incoming: ReadonlyMap<string, readonly ParamSinkFact[]>,
): Map<string, ParamSinkFact[]> {
  const out = new Map<string, ParamSinkFact[]>();
  try {
    const pkg = root.namedChildren.find(c => c?.type === "package_clause")?.namedChildren.find(c => c?.type === "package_identifier")?.text;
    if (!pkg) return out;
    const decls: Array<{ decl: SyntaxNode; key: string; alsoKey?: string; shapes: ParamShape[] }> = [];
    for (const decl of root.namedChildren) {
      if (!decl || (decl.type !== "function_declaration" && decl.type !== "method_declaration")) continue;
      const name = decl.childForFieldName("name")?.text;
      if (!name || !decl.childForFieldName("body")) continue;
      const shapes = paramShapesOfGo(decl);
      if (shapes.length === 0) continue;
      // a plain function is also called by bare name from the other files of its package (= its directory), exported
      // or not, `main` included: `runHostnameDiagnostic(host)` in controller.go, defined in diagnostics.go
      const samePkg = decl.type === "function_declaration" ? samePackageKeyGo(filePath, name) : undefined;
      const exported = /^[A-Z]/.test(name) && pkg !== "main";
      if (!exported) {
        if (samePkg) decls.push({ decl, key: samePkg, shapes });
        continue;
      }
      let owner = pkg;
      if (decl.type === "method_declaration") {
        const recvType = decl.childForFieldName("receiver")?.namedChildren[0]?.childForFieldName("type")?.text ?? "";
        const t = /^\*?([A-Za-z_]\w*)/.exec(recvType)?.[1];
        if (!t) continue;
        owner = `${pkg}.${t}`;
      }
      decls.push({ decl, key: `${owner}.${name}`, alsoKey: samePkg, shapes });
      // (an exported function with no facts still registers its directory below, so ambiguity is visible to importers)
    }
    if (decls.length === 0) return out;
    const seedRuns = decls.flatMap(d => [{ decl: d.decl, index: -1 }, ...d.shapes.map(s => ({ decl: d.decl, index: s.index }))]);
    const opts: GoScanOptions = { crossFileFacts: incoming, seedRuns };
    scanAstTaintGo(content, filePath, root, undefined, undefined, opts);
    const results = opts.seedResults ?? [];
    let r = 0;
    const lines = content.split("\n");
    const localFunctionRanges = root.namedChildren
      .filter((c): c is SyntaxNode => c?.type === "function_declaration" || c?.type === "method_declaration")
      .map(c => ({ name: c.childForFieldName("name")?.text ?? "", start: c.startPosition.row + 1, end: c.endPosition.row + 1 }))
      .filter(f => f.name);
    for (const d of decls) {
      const baseline = new Set((results[r++] ?? []).map(f => `${f.id}:${f.line}`));
      const facts: ParamSinkFact[] = [];
      for (const shape of d.shapes) {
        // One fact per real sink, with the path inside this function (see astTaintJava.ts's twin).
        for (const f of dropOnPathDuplicates(results[r++] ?? [])) {
          if (baseline.has(`${f.id}:${f.line}`) || NON_FLOW_IDS_GO.has(f.id)) continue;
          const where = f.calleeSink;
          mergeSinkFacts(facts, [{
            index: shape.index, isRest: false, id: f.id, sinkClass: classOf(f.id),
            sinkExpr: where?.sinkExpr ?? f.sinkExpr, file: where?.file ?? filePath, line: where?.line ?? f.line,
            via: [d.key, ...(where?.via ?? [])],
            steps: f.trace?.length ? factStepsFromTrace(f.trace, d.key, filePath, d.decl.startPosition.row + 1, shape.name,
              { fnEnd: d.decl.endPosition.row + 1, functions: localFunctionRanges, lines }) : undefined,
          }]);
        }
      }
      if (facts.length === 0) {
        if (!d.key.startsWith("@")) { const q = `${dirOfGo(filePath)}::${d.key}`; if (!out.has(q)) out.set(q, []); }
        continue;
      }
      for (const key of [d.key, d.alsoKey, d.key.startsWith("@") ? undefined : `${dirOfGo(filePath)}::${d.key}`]) {
        if (!key) continue;
        const list = out.get(key) ?? [];
        mergeSinkFacts(list, facts);
        out.set(key, list);
      }
    }
  } catch (err) {
    console.error(`[astTaintGo] threw computing function sink facts for ${filePath}:`, err);
    recordEngineFailure(filePath, "analysis-failed");
  }
  return out;
}

/**
 * Cross-file return-value shapes for exported functions: `pkg.Func` -> [(paramIndex, survivingMask)].
 * Mirrors `computeJavaPassThroughMethods` for Go. Runs `buildPropagatingMapGo` over the parsed file so
 * it can be called without the full scan pipeline; called from `collectGoPassThroughFunctions` in scanner.ts.
 */
export function computeGoPassThroughFunctions(
  content: string, filePath: string, root: SyntaxNode,
): Map<string, [number, number][]> {
  const out = new Map<string, [number, number][]>();
  try {
    const pkg = root.namedChildren.find(c => c?.type === "package_clause")?.namedChildren.find(c => c?.type === "package_identifier")?.text;
    if (!pkg) return out;
    const localFns = collectLocalFunctionsGo(root);
    const propagating = buildPropagatingMapGo(localFns, root);
    for (const decl of root.namedChildren) {
      if (!decl || (decl.type !== "function_declaration" && decl.type !== "method_declaration")) continue;
      const name = decl.childForFieldName("name")?.text;
      if (!name || !/^[A-Z]/.test(name) || pkg === "main") continue;
      let key: string;
      let propagatingKey: string;
      if (decl.type === "method_declaration") {
        const recvType = decl.childForFieldName("receiver")?.namedChildren[0]?.childForFieldName("type")?.text ?? "";
        const t = /^\*?([A-Za-z_]\w*)/.exec(recvType)?.[1];
        if (!t) continue;
        key = `${pkg}.${t}.${name}`;
        propagatingKey = `${t}.${name}`;
      } else {
        key = `${pkg}.${name}`;
        propagatingKey = name;
      }
      const entry = propagating.get(propagatingKey);
      if (!entry) continue;
      const shapes: [number, number][] = [];
      for (const [idx, mask] of entry) shapes.push([idx, mask]);
      if (shapes.length > 0) out.set(key, shapes);
    }
  } catch (err) {
    console.error(`[astTaintGo] threw computing passthrough functions for ${filePath}:`, err);
  }
  return out;
}

function dirOfGo(filePath: string): string {
  return filePath.replace(/\\/g, "/").replace(/\/[^/]*$/, "");
}

const factDirsCacheGo = new WeakMap<object, Map<string, Set<string>>>();
/** package name -> the directories of the batch that declare a package of that name (read off `dir::pkg.Name` keys). */
function factDirsOfGo(facts: ReadonlyMap<string, unknown>): Map<string, Set<string>> {
  let out = factDirsCacheGo.get(facts);
  if (!out) {
    out = new Map();
    for (const key of facts.keys()) {
      const i = key.indexOf("::");
      if (i < 0) continue;
      const pkg = key.slice(i + 2).split(".")[0];
      (out.get(pkg) ?? out.set(pkg, new Set()).get(pkg)!).add(key.slice(0, i));
    }
    factDirsCacheGo.set(facts, out);
  }
  return out;
}

/** A function's same-package summary key: Go's package is its directory, so `@<dir>/<name>` (see crossPackageKey). */
function samePackageKeyGo(filePath: string, name: string): string {
  const dir = filePath.replace(/\\/g, "/").replace(/\/[^/]*$/, "");
  return `@${dir}/${name}`;
}

export function astTaintGoSeverity(id: AstTaintGoId): "critical" | "high" | "medium" {
  return SEVERITY[id];
}
export function astTaintGoLabel(id: AstTaintGoId): string {
  return LABEL[id];
}
