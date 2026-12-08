/**
 * Real AST-based taint engine for PHP — sixth and final language in this
 * multi-phase effort (see astTaint.ts for JS/TS, astTaintPython.ts for
 * Python, astTaintJava.ts for Java, astTaintGo.ts for Go, astTaintCSharp.ts
 * for C#, whose five-stage architecture -- sources, sinks, propagation,
 * interprocedural, findings -- this file mirrors).
 *
 * Parsing mechanics mirror astTaintGo.ts's/astTaintCSharp.ts's web-tree-sitter
 * warm-cache pattern, using tree-sitter-wasms' prebuilt tree-sitter-php.wasm
 * grammar (already bundled in this repo's existing dependency -- no new
 * package needed, confirmed the same way C#'s grammar was).
 *
 * The taint-walker shape follows Go's/Python's/C#'s recursive descent, NOT
 * Java's flat fold -- confirmed by direct empirical probing of the real
 * grammar: a fluent chain like `db()->query($sql)->fetch()` nests
 * RECURSIVELY (the outer `member_call_expression`'s receiver is itself
 * another `member_call_expression`), the same shape astTaintGo.ts/
 * astTaintCSharp.ts already recurse through. Unlike every other language
 * handled so far, PHP has THREE distinct call-expression node types instead
 * of one generic "invocation with a callee expression" shape --
 * `function_call_expression` (bare `foo(...)`), `member_call_expression`
 * (`$obj->method(...)`), and `scoped_call_expression` (`Class::method(...)`)
 * -- each carrying its own `name` field for the function/method being
 * called directly, confirmed via direct probing, not assumed.
 *
 * Several real, PHP-specific adaptations from the Java/C# template,
 * reasoned through directly rather than copied blind:
 *  - PHP has no separate variable-declaration statement -- `$x = $y;` is
 *    the SAME `assignment_expression` node whether `$x` is a brand-new
 *    local or a re-assignment (PHP variables are not statically declared).
 *    So, unlike every other engine here, there is no separate
 *    local-declaration-statement handler; assignment_expression alone
 *    covers both.
 *  - PHP has no parameter-attribute source convention the way Spring's
 *    @PathVariable/ASP.NET's [FromQuery] do -- taint instead originates
 *    UNIFORMLY from superglobal access ($_GET/$_POST/etc) anywhere in the
 *    walk, including inside an assignment's right-hand side, so no
 *    per-function param-seeding step is needed at all (a genuine
 *    simplification versus Java's/C#'s SPRING_SOURCE_ANNOTATIONS-seeded
 *    environment).
 *  - The BOLA/authorization detector's isEndpoint/resourceId/suppression
 *    signals can't be attribute-based (no [Authorize]/@PreAuthorize
 *    equivalent without cross-referencing a separate routes file, out of
 *    scope) -- resourceId params are identified by NAME convention
 *    (id/userId/user_id), matching the SAME breadth the existing
 *    findNamedTaintIDORPHP regex detector already accepts (not gated on
 *    any "is this a route handler" class/attribute signal either, so this
 *    doesn't regress recall versus the regex baseline), and suppression is
 *    detected structurally via a real call to Auth::check()/auth()->check()/
 *    auth()->user() found anywhere in the method body, rather than an
 *    annotation.
 *  - Severity tiering (read vs write) uses a name-convention heuristic
 *    (get/show/index/view/find -> read; everything else, including unknown
 *    names -> write, the conservative default when unsure) since PHP
 *    methods have no HTTP-verb attribute to read directly.
 *
 * Runs ADDITIVELY alongside every existing PHP regex/named-taint detector
 * in scanner.ts (findNamedTaintDeserializationPHP, findDeserializationPHPWrapped,
 * findPHPPharDeserialization, findSQLInjectionPHPInterpolated,
 * findSQLInjectionPHPMultilineBuild, findNamedTaintCommandInjectionPHP,
 * findNamedTaintPathTraversalPHP, findPHPFileInclusion, findNamedTaintSSRFPHP,
 * findNamedTaintXSSPHP, findNamedTaintIDORPHP, findPHPMissingSessionGuard)
 * -- none of those are touched, removed, or replaced. Reuses existing
 * finding ids (sql-injection, command-injection, xss, ssrf, path-traversal,
 * open-redirect, insecure-deserialization, file-inclusion,
 * bola-missing-ownership-check), all already wired through cweMap.ts/
 * sarif.ts/githubComment.ts, so no new UI wiring is needed.
 *
 * Deliberately excludes, matching every prior engine's own precedent:
 * hardening-absence checks (php-missing-session-guard stays regex-only,
 * it's a "no nearby guard" question, not a data-flow one), Laravel Blade /
 * WordPress mixed HTML+PHP template parsing (this engine parses plain .php
 * only), branch/CFG-aware authorization analysis, cross-file propagation,
 * and modeling a framework-less top-level script's superglobal access as
 * an implicit whole-file entry point (a genuinely different reachability
 * shape than every other language's function-centric one -- accepted,
 * documented gap, not silently missed).
 */

// eslint-disable-next-line @typescript-eslint/no-var-requires
const { Parser, Language } = require("web-tree-sitter") as typeof import("web-tree-sitter");
import { recordEngineFailure } from "./taint/engineFailures";
import type { Node as SyntaxNode, Language as LanguageT, Parser as ParserT } from "web-tree-sitter";
import { ensureTreeSitterInit, rootIfShallowEnough } from "./treeSitterRuntime";
import {
  ALL, FIXED_POINT_CAP, SHADOW, SinkClass, applyClears, applySanitizer, applyGuards, buildBackwardTraceGeneric, classOf, cloneEnv, mergeSinkFacts, crossFileTrace, displayFnName, factStepsFromTrace, dropOnPathDuplicates, walkIfChain, walkLoop, walkSwitch, walkTry, wasCleared,
  KIND_POSITION_SENSITIVE, combineUrlFacets, urlPrefixFacets, type Branch, type Guard, type ParamSinkFact, type SuppressedSink, type TaintEnv, type TraceResolver, type TraceStep,
} from "./taint/taintCore";
import { NodeCache } from "./taint/nodeCache";
import { anchoredPatternClears, delimitedPatternBody } from "./taint/charClass";
import { constLocalsFromText, evalConstExpr, recordPrunedArm, type ConstVal } from "./taint/constEval";
import { sanitizerClears, NUMERIC_CLEARS } from "./taint/sanitizers";
import { propagatorNames } from "./taint/models/propagators";
import { sinkLabel, sinkModelFor } from "./taint/models/sinks";
import { assessSqlInjection, type UrlPart } from "./taint/sinkShape";
import { authzVerdict, classifyGuardName, isMutatingLookup, isOwnerField, mentionsRoleFeature, type AuthzKind } from "./taint/principal";

declare const __non_webpack_require__: NodeJS.Require | undefined;
function nodeRequire(): NodeJS.Require {
  // eslint-disable-next-line no-undef
  return typeof __non_webpack_require__ !== "undefined" ? __non_webpack_require__ : require;
}

export type AstTaintPHPId =
  | "sql-injection" | "command-injection" | "xss" | "ssrf" | "path-traversal"
  | "open-redirect" | "insecure-deserialization" | "file-inclusion"
  | "bola-missing-ownership-check" | "header-injection" | "ldap-injection"
  | "nosql-injection" | "xpath-injection"
  | "eval-exec" | "ssti" | "mass-assignment" | "redos" | "timing-attack" | "jwt-none-alg" | "log-injection"
  | "variable-overwrite" | "type-juggling" | "insecure-file-upload";

export interface AstTaintPHPFinding {
  id:         AstTaintPHPId;
  line:       number;
  detail:     string;
  sourceExpr: string;
  sinkExpr:   string;
  severityOverride?: "critical" | "high" | "medium";
  // Source -> sink trace (best-effort, see taintCore.ts's TraceStep/buildBackwardTraceGeneric docblocks).
  trace?: TraceStep[];
  /** Set when the sink is inside a function defined in an included file: where it really is. */
  calleeSink?: { file: string; line: number; sinkExpr: string; via: string[] };
}

// ── Parser lifecycle (warm-cache pattern -- see astTaintCSharp.ts's identical docblock) ──

let langPromise: Promise<LanguageT> | null = null;
let parserPool: ParserT | null = null;

function initPhpParser(): Promise<LanguageT> {
  if (!langPromise) {
    langPromise = (async () => {
      await ensureTreeSitterInit();
      // eslint-disable-next-line @typescript-eslint/no-var-requires
      const fs = require("fs") as typeof import("fs");
      // eslint-disable-next-line @typescript-eslint/no-var-requires
      const path = require("path") as typeof import("path");
      const webTreeSitterEntry = nodeRequire().resolve("web-tree-sitter");
      const nodeModulesDir = path.dirname(path.dirname(webTreeSitterEntry));
      const wasmPath = path.join(nodeModulesDir, "tree-sitter-wasms", "out", "tree-sitter-php.wasm");
      const lang = await Language.load(new Uint8Array(fs.readFileSync(wasmPath)));
      const p = new Parser();
      p.setLanguage(lang);
      parserPool = p;
      console.log("[astTaintPHP] PHP AST taint engine ready");
      return lang;
    })().catch(err => {
      console.error("[astTaintPHP] WASM init failed -- PHP AST taint scanning disabled, regex detectors unaffected:", err);
      throw err;
    });
  }
  return langPromise;
}
if (!process.env.JEST_WORKER_ID) {
  void initPhpParser().catch(() => { /* already logged above */ });
}

export function isPhpParserReady(): boolean {
  return parserPool !== null;
}

export async function warmPhpTaintEngine(): Promise<void> {
  await initPhpParser().catch(() => { /* already logged; callers just proceed regex-only */ });
}

export function parsePhpSourceSync(content: string, filePath: string): SyntaxNode | null {
  if (!parserPool) return null;
  try {
    return rootIfShallowEnough(parserPool.parse(content)?.rootNode, "astTaintPHP", filePath);
  } catch (err) {
    console.error(`[astTaintPHP] parse threw for ${filePath}:`, err);
    recordEngineFailure(filePath, "parse-failed");
    return null;
  }
}

// ── Enclosing-function lookup (shared with reachability.ts's resolver) ──────

export function findNodeAtRowPHP(root: SyntaxNode, row: number): SyntaxNode {
  let node = root;
  for (;;) {
    const child = node.namedChildren.find(c => c && row >= c.startPosition.row && row <= c.endPosition.row);
    if (!child) return node;
    node = child;
  }
}

export function findEnclosingFunctionNamePHP(node: SyntaxNode): string {
  let cur: SyntaxNode | null = node;
  while (cur) {
    if (cur.type === "function_definition" || cur.type === "method_declaration") {
      const nameNode = cur.childForFieldName("name");
      if (nameNode) return nameNode.text;
    }
    cur = cur.parent;
  }
  return "unknown";
}

// ── CST helpers ──────────────────────────────────────────────────────────

/** The bare identifier inside a `$name` variable_name node, without the
 * sigil -- e.g. for `$id`, returns "id". */
function variableBareName(node: SyntaxNode): string | null {
  const nameNode = node.namedChildren.find(c => c && c.type === "name");
  return nameNode ? nameNode.text : null;
}

/** Resolves a member-access/scoped-call/call chain to dotted text, e.g.
 * `$user->profile` -> "user.profile", `Database::find` -> "Database.find".
 * Recursive, matching this file's own docblock on why (confirmed directly
 * that PHP's call chains nest, unlike Java's flat primarySuffix array). */
function calleeTextPHP(node: SyntaxNode): string | null {
  if (node.type === "name") return node.text;
  if (node.type === "variable_name") return variableBareName(node);
  if (node.type === "member_access_expression" || node.type === "member_call_expression" || node.type === "scoped_call_expression") {
    const base = node.namedChildren[0];
    const nameField = node.childForFieldName("name");
    if (!base || !nameField) return null;
    const baseText = calleeTextPHP(base);
    return baseText ? `${baseText}.${nameField.text}` : null;
  }
  return null;
}

/** `argument` nodes wrap the real expression as their single named child,
 * no field name -- confirmed directly. Unwraps one level, matching every
 * other engine's argListOf* convention. `arguments` itself is a named
 * FIELD on function_call_expression/member_call_expression/
 * scoped_call_expression, but confirmed directly NOT field-named on
 * object_creation_expression (`new X(...)`) -- the positional fallback
 * below covers that case too, rather than needing a second helper. */
function argListOfPHP(call: SyntaxNode): SyntaxNode[] {
  const args = call.childForFieldName("arguments")
    ?? call.namedChildren.find((c): c is SyntaxNode => !!c && c.type === "arguments");
  if (!args) return [];
  // (a named argument `name: value` holds its label first and its value last)
  return args.namedChildren
    .filter((n): n is SyntaxNode => !!n && n.type === "argument")
    .map(a => a.namedChildren[a.namedChildren.length - 1])
    .filter((n): n is SyntaxNode => !!n);
}

/** The label of a named argument (`filter: $x` -> "filter"), else null. `a` is the value argListOfPHP returned. */
function argNamePHP(a: SyntaxNode): string | null {
  const arg = a.parent;
  if (arg?.type !== "argument" || arg.namedChildren.length < 2) return null;
  const first = arg.namedChildren[0];
  return first?.type === "name" ? first.text : null;
}

/**
 * The call-site expressions bound to one parameter, by PHP's rules: positional arguments by order, named arguments by
 * name (in any order), a variadic parameter every trailing positional argument, an unpacked `...$args` as possibly
 * supplying any parameter not given explicitly. A parameter the call leaves out binds nothing: its default is the
 * callee's own constant, not caller-controlled.
 */
function boundArgsPHP(args: readonly SyntaxNode[], shape: ParamShape): SyntaxNode[] {
  const positional: SyntaxNode[] = [];
  let named: SyntaxNode | undefined;
  const unpacked: SyntaxNode[] = [];
  for (const a of args) {
    const n = argNamePHP(a);
    if (n !== null) { if (n === shape.name) named = a; continue; }
    if (a.type === "variadic_unpacking" || a.parent?.namedChildren[0]?.type === "variadic_unpacking") { unpacked.push(a); continue; }
    positional.push(a);
  }
  if (shape.isVariadic) return [...positional.slice(shape.index), ...unpacked];
  const byPosition = positional[shape.index];
  if (byPosition) return [byPosition];
  if (named) return [named];
  return unpacked;
}

function findAllNodes(root: SyntaxNode, type: string, acc: SyntaxNode[] = []): SyntaxNode[] {
  if (root.type === type) acc.push(root);
  for (const c of root.namedChildren) if (c) findAllNodes(c, type, acc);
  return acc;
}

function lineOf(node: SyntaxNode): number {
  return node.startPosition.row + 1;
}

const PHP_SCRIPT_CONTEXT_RE = /<script\b[^>]*>(?:(?!<\/script>)[\s\S])*$/i;
// See astTaint.ts's identical JS/TS check's own docblock for the full reasoning: HTML-escaping
// doesn't add the quotes an unquoted attribute value needs.
const PHP_UNQUOTED_ATTR_CONTEXT_RE = /<[a-zA-Z][-\w]*(?:\s+[-\w]+(?:=(?:"[^"]*"|'[^']*'|[^\s>]*))?)*\s+[-\w]+=\s*$/;

/** A PHP string literal's value (plain `'...'` or a non-interpolated `"..."`), or null. */
function phpStringValue(n: SyntaxNode): string | null {
  if (n.type === "string") return n.namedChildren.filter(c => c?.type === "string_content").map(c => c!.text).join("");
  if (n.type === "encapsed_string" && n.namedChildren.every(c => !!c && (c.type === "string_content" || c.type === "escape_sequence"))) {
    return n.namedChildren.map(c => c!.text).join("");
  }
  return null;
}
/** Flatten a `a . b . c` concatenation chain into its operands, or null when it is not a pure `.` chain. */
function phpConcatOperands(n: SyntaxNode): SyntaxNode[] | null {
  if (n.type !== "binary_expression" || n.childForFieldName("operator")?.type !== ".") return null;
  const l = n.childForFieldName("left");
  const r = n.childForFieldName("right");
  if (!l || !r) return null;
  const left = l.type === "binary_expression" && l.childForFieldName("operator")?.type === "." ? phpConcatOperands(l) : [l];
  return left ? [...left, r] : null;
}

// ── Taint sources ────────────────────────────────────────────────────────

const SUPERGLOBAL_NAMES = new Set(["_GET", "_POST", "_REQUEST", "_COOKIE", "_FILES", "_SERVER"]);
// Laravel: $request->input(...)/->query(...)/->get(...)/->all(...) -- names far too common to be a source on any
// receiver (`$cache->get()`, `$repo->all()`, `$pdo->query()`), so only on a request: see isLaravelRequestReceiverPHP.
const LARAVEL_REQUEST_METHODS = new Set(["input", "query", "all", "post", "get"]);
const REQUEST_VAR_NAME_RE_PHP = /^(?:request|req|httpRequest)$/i;

/** The receiver of a Laravel accessor is a request: a parameter typed as one, `$request` / `$req`,
 * `$this->request`, or the `request()` helper. */
function isLaravelRequestReceiverPHP(recv: SyntaxNode | null | undefined, at: SyntaxNode): boolean {
  if (!recv) return false;
  if (recv.type === "variable_name") {
    const name = variableBareName(recv);
    if (!name) return false;
    const type = paramTypeOfPHP(name, at);
    return type ? REQUEST_TYPE_RE_PHP.test(type) : REQUEST_VAR_NAME_RE_PHP.test(name);
  }
  if (recv.type === "member_access_expression") return REQUEST_VAR_NAME_RE_PHP.test(recv.childForFieldName("name")?.text ?? "");
  if (recv.type === "function_call_expression") return recv.childForFieldName("function")?.text === "request";
  return false;
}
// Accessors that read client input on a parameter TYPED as a request (`Request $request`, PSR-7
// `ServerRequestInterface $request`, an app's own `ApiRequest $req`): Laravel's cookie()/header()/route()/file(),
// PSR-7's getQueryParams()/getParsedBody()/..., and the common param()/post()/cookie()/header() wrapper shape.
const TYPED_REQUEST_METHODS = new Set([
  "param", "params", "post", "cookie", "cookies", "header", "headers", "file", "files", "route", "json", "body", "bodyStr",
  "getContent", "getQueryParams", "getParsedBody", "getCookieParams", "getUploadedFiles", "getHeader", "getHeaderLine",
  "getHeaders", "getBody", "getUri", "getServerParams", "getAttribute", "getQueryString", "getRequestUri", "getPathInfo",
]);
const REQUEST_TYPE_RE_PHP = /(?:^|\\)\w*Request(?:Interface)?$/;

/** `$req->param('x')` on a parameter typed as a request (see TYPED_REQUEST_METHODS). */
function isTypedRequestAccessorPHP(n: SyntaxNode): boolean {
  if (n.type !== "member_call_expression") return false;
  const method = n.childForFieldName("name")?.text ?? "";
  if (!TYPED_REQUEST_METHODS.has(method) && !LARAVEL_REQUEST_METHODS.has(method)) return false;
  const recv = n.namedChildren[0];
  const name = recv?.type === "variable_name" ? variableBareName(recv) : null;
  const type = name ? paramTypeOfPHP(name, n) : null;
  return !!type && REQUEST_TYPE_RE_PHP.test(type);
}

/** The declared type of `$name`'s parameter in the function enclosing `at` (`Request $request` -> "Request"), or null. */
function paramTypeOfPHP(name: string, at: SyntaxNode): string | null {
  for (let cur: SyntaxNode | null = at.parent; cur; cur = cur.parent) {
    if (cur.type !== "function_definition" && cur.type !== "method_declaration" && cur.type !== "anonymous_function_creation_expression" && cur.type !== "arrow_function") continue;
    for (const p of cur.childForFieldName("parameters")?.namedChildren ?? []) {
      const nm = p?.childForFieldName("name");
      if (nm?.type === "variable_name" && variableBareName(nm) === name) return p!.childForFieldName("type")?.text.replace(/^\?/, "") ?? null;
    }
    return null;
  }
  return null;
}

// Set into env by \`extract($tainted)\` -- see makeTaintMaskPHP's variable_name case. An impossible PHP
// variable name, so it can never collide with a real one.
const PHP_WILDCARD_VAR = "\\u0000wildcard";

// Static/utility functions whose RESULT carries the taint of their arguments (string/array plumbing that
// neither validates nor neutralizes anything). Opaque calls stay untainted, exactly as before.
const PHP_PASSTHROUGH = propagatorNames("php", "call-args");
// Decoders re-taint what a sanitizer cleared (encode-then-decode round trip) -- SHADOW-bit retaint,
// matching every other engine's identical decoder table.
const PHP_DECODERS = propagatorNames("php", "decoder");
const PHP_SECRET_NAME_RE = /secret|token|password|passwd|apikey|api_key|hmac|signature/i;

/**
 * Accessors of a request object, whichever framework it comes from: Laravel / Symfony / Slim / PSR-7, CodeIgniter 4, Yii, CakePHP, Phalcon,
 * Magento, Laminas, Drupal. They are only sources on a RECEIVER that is a request (isRequestReceiverPHP): `->get()` alone is far too common.
 * The sanitized getters (getInt, getAlpha, getDigits, getBoolean) are deliberately absent.
 */
const REQUEST_ACCESSORS_PHP = new Set([
  "get", "post", "input", "query", "all", "param", "params", "getParam", "getParams", "getQuery", "getPost", "getPostValue", "getQueryParam", "getQueryParams",
  "getBodyParam", "getBodyParams", "getParsedBody", "getData", "getCookie", "getCookieParams", "getCookies", "getHeader", "getHeaderLine", "getHeaders", "getServer",
  "getServerParams", "getJSON", "getJson", "getJsonRawBody", "getRawBody", "getRawInput", "getContent", "getGet", "getGetPost", "getVar", "getPut", "getPatch",
  "getFiles", "getUploadedFiles", "getAttribute", "getAttributes", "getPathInfo", "getRequestUri", "getQueryString", "getRequestString", "getBody", "getUserAgent",
  "cookie", "header", "file", "json", "route", "bodyStr", "only", "except", "string", "str", "getFile", "getRequestParam", "getArgument", "getArguments",
]);
/** `$request->query->get('x')`, `->request->get`, `->cookies->get`, `->headers->get`, `->attributes->get`, `->server->get` (Symfony, Drupal, Yii's headers / cookies). */
const REQUEST_BAGS_PHP = new Set(["query", "request", "cookies", "headers", "attributes", "files", "server"]);
const REQUEST_BAG_METHODS_PHP = new Set(["get", "all", "getIterator", "keys", "getValue", "getString"]);
/** CodeIgniter 3 `$this->input->get('x')` and Joomla `$app->input->get('x')` / `$jinput->getString('x')`. */
const INPUT_OBJECT_METHODS_PHP = new Set([
  "get", "post", "get_post", "post_get", "cookie", "server", "request_headers", "get_request_header", "raw_input_stream", "input_stream",
  "getString", "getRaw", "getHtml", "getArray", "getVar", "getUsername", "getPath", "getBase64", "getStringArray",
]);
const INPUT_BAGS_PHP = new Set(["post", "get", "server", "cookie", "files", "json", "env", "request"]);
const CI3_URI_METHODS_PHP = new Set(["segment", "rsegment", "uri_string", "ruri_string", "segment_array", "slash_segment", "assoc_to_uri"]);
const LAMINAS_PARAMS_METHODS_PHP = new Set(["fromQuery", "fromPost", "fromRoute", "fromHeader", "fromFiles"]);
/** Request properties read as arrays (CakePHP 2/3: `$this->request->query['f']`, `->data`, `->params`). */
const REQUEST_PROP_RE_PHP = /(?:^|->)(?:_?request|req)->(?:query|data|params|post|get|cookies|files|server)$/;
const REQUEST_CALL_NAMES_PHP = new Set(["getRequest", "getCurrentRequest", "request", "getMasterRequest", "getMainRequest", "getInput"]);

/** Is `recv` a request: a typed parameter / `$request`, `->request`, `->getRequest()`, `Yii::$app->request`, `\Drupal::request()`, `request()`. */
function isRequestReceiverPHP(recv: SyntaxNode | null | undefined, at: SyntaxNode): boolean {
  if (!recv) return false;
  if (recv.type === "variable_name") {
    const name = variableBareName(recv);
    if (!name) return false;
    const type = paramTypeOfPHP(name, at);
    if (type) return REQUEST_TYPE_RE_PHP.test(type);
    if (REQUEST_VAR_NAME_RE_PHP.test(name)) return true;
    // `$r = Yii::$app->request;` / `$in = $this->getRequest();`
    const def = lastAssignmentPHP(name, at);
    return !!def && def.type !== "variable_name" && isRequestReceiverPHP(def, at);
  }
  if (recv.type === "member_access_expression") return /^_?(?:request|req)$/.test(recv.childForFieldName("name")?.text ?? "");
  if (recv.type === "member_call_expression" || recv.type === "scoped_call_expression" || recv.type === "function_call_expression") {
    const nm = recv.type === "function_call_expression" ? recv.childForFieldName("function")?.text.replace(/^.*\\/, "") : recv.childForFieldName("name")?.text;
    if (nm && REQUEST_CALL_NAMES_PHP.has(nm)) return true;
    // service('request')
    return recv.type === "function_call_expression" && nm === "service" && /['"]request['"]/.test(recv.text);
  }
  return false;
}

/**
 * A call that returns what the client sent, through a framework's request API: the mask it carries (ALL, or ALL less the classes the call's own
 * options already neutralise), or null when it is not one.
 */
function frameworkInputMaskPHP(node: SyntaxNode): number | null {
  if (node.type !== "member_call_expression") return null;
  const method = node.childForFieldName("name")?.text;
  const recv = node.namedChildren[0];
  if (!method || !recv) return null;
  if (isRequestReceiverPHP(recv, node)) return REQUEST_ACCESSORS_PHP.has(method) ? ALL : null;
  const recvName = recv.type === "member_access_expression" ? recv.childForFieldName("name")?.text ?? "" : "";
  const recvBase = recv.type === "member_access_expression" ? recv.namedChildren[0] : null;
  // $request->query->get('x')
  if (REQUEST_BAGS_PHP.has(recvName) && REQUEST_BAG_METHODS_PHP.has(method) && isRequestReceiverPHP(recvBase, node)) return ALL;
  // $this->input->get('x') (CodeIgniter 3, Joomla) and $app->input->post->get('x')
  const isInputObj = recvName === "input" || (recv.type === "variable_name" && /^\$?(?:jinput|input)$/.test(recv.text))
    || (INPUT_BAGS_PHP.has(recvName) && recvBase?.type === "member_access_expression" && recvBase.childForFieldName("name")?.text === "input");
  if (isInputObj && INPUT_OBJECT_METHODS_PHP.has(method)) {
    const args = argListOfPHP(node);
    // CodeIgniter's get('x', TRUE) runs xss_clean; Joomla's getHtml filters markup
    if (method === "getHtml" || /^TRUE$/i.test(args[1]?.text ?? "")) return ALL & ~SinkClass.XSS;
    return ALL;
  }
  if (recvName === "uri" && CI3_URI_METHODS_PHP.has(method)) return ALL;
  // Laminas: $this->params()->fromQuery('x')
  if (recv.type === "member_call_expression" && recv.childForFieldName("name")?.text === "params" && LAMINAS_PARAMS_METHODS_PHP.has(method)) return ALL;
  return null;
}
/** `JRequest::getVar('x')` / `Input::get('x')` / `Request::input('x')` (Joomla 2-3, Laravel facades). */
function frameworkStaticInputPHP(node: SyntaxNode): boolean {
  if (node.type !== "scoped_call_expression") return false;
  const cls = (node.childForFieldName("scope")?.text ?? "").replace(/^.*\\/, "");
  const method = node.childForFieldName("name")?.text ?? "";
  if (cls === "JRequest") return /^(?:getVar|getString|get|getRaw|getArray|getHtml|getWord)$/.test(method);
  if (cls === "Input" || cls === "Request") return /^(?:get|input|post|query|all|cookie|header|file|json|only|except|string)$/.test(method);
  return false;
}
/** Functions that return client input without an argument naming a superglobal. */
const INPUT_FUNCTIONS_PHP = new Set(["get_query_var", "getallheaders", "apache_request_headers", "filter_input_array"]);

function isTaintSourceExprPHP(node: SyntaxNode): boolean {
  // $this->request->query['f'] (CakePHP): a request property read through a subscript
  if (node.type === "subscript_expression") {
    const b = node.namedChildren[0];
    if (b?.type === "member_access_expression" && REQUEST_PROP_RE_PHP.test(b.text.replace(/\s+/g, ""))) return true;
  }
  if (node.type === "member_access_expression" && REQUEST_PROP_RE_PHP.test(node.text.replace(/\s+/g, ""))) return true;
  if (node.type !== "subscript_expression") return false;
  const base = node.namedChildren[0];
  if (!base || base.type !== "variable_name") return false;
  const varName = variableBareName(base);
  return !!varName && SUPERGLOBAL_NAMES.has(varName);
}

// ── Sanitizer/de-taint recognition ──────────────────────────────────────
// Now lives in taint/sanitizers.ts, keyed by the sink classes each one
// actually neutralizes (htmlspecialchars clears XSS, not SQL/command/path),
// with filter_var depending on its filter constant and method-style
// sanitizers limited to the real ones (mysqli->real_escape_string,
// PDO->quote) instead of matching any `->htmlspecialchars`. Numeric CASTS --
// `(int)$x` -- are modeled in makeTaintMaskPHP below.
const PHP_NUMERIC_CAST_TYPES = new Set(["int", "integer", "float", "double", "bool", "boolean"]);

// ── Sink dispatch tables ─────────────────────────────────────────────────

const SEVERITY: Record<AstTaintPHPId, "critical" | "high" | "medium"> = {
  "sql-injection": "critical", "command-injection": "critical", "xss": "critical",
  "ssrf": "critical", "path-traversal": "critical", "insecure-deserialization": "critical",
  "file-inclusion": "critical", "open-redirect": "medium",
  "bola-missing-ownership-check": "high",
  "header-injection": "critical", "ldap-injection": "critical", "log-injection": "medium",
  "nosql-injection": "critical", "xpath-injection": "critical",
  "eval-exec": "critical", "ssti": "critical", "mass-assignment": "high", "redos": "high",
  "timing-attack": "medium", "jwt-none-alg": "critical",
  "variable-overwrite": "high", "type-juggling": "medium", "insecure-file-upload": "high",
};
const LABEL: Record<AstTaintPHPId, string> = {
  "sql-injection": "SQL Injection", "command-injection": "Command Injection", "xss": "Reflected XSS",
  "ssrf": "Server-Side Request Forgery", "path-traversal": "Path Traversal",
  "insecure-deserialization": "Insecure Deserialization", "file-inclusion": "PHP File Inclusion",
  "open-redirect": "Open Redirect",
  "bola-missing-ownership-check": "Broken Object Level Authorization (AST-verified)",
  "header-injection": "HTTP Header Injection", "ldap-injection": "LDAP Injection", "log-injection": "Log Injection",
  "nosql-injection": "NoSQL Injection", "xpath-injection": "XPath Injection",
  "eval-exec": "Arbitrary Code Execution", "ssti": "Server-Side Template Injection",
  "mass-assignment": "Mass Assignment", "redos": "ReDoS — Regex DoS", "timing-attack": "Timing Attack",
  "jwt-none-alg": "JWT Signature Not Verified",
  "variable-overwrite": "Variable Overwrite", "type-juggling": "Type Juggling", "insecure-file-upload": "Unrestricted File Upload",
};

// ── Taint environment / propagation ─────────────────────────────────────

type Env = TaintEnv;
// function name -> (param index -> sink classes that survive to its return value)
type PropagatingPHP = Map<string, Map<number, number>>;
interface ParamShape {
  name: string; index: number;
  /** `...$rest`: takes every trailing argument. */
  isVariadic?: boolean;
  /** `$x = default`: a call may leave it out. */
  hasDefault?: boolean;
}
interface LocalFunction {
  name: string;
  /** Parameters the framework fills from the request: route / action arguments of a controller method, Slim's `$args`. */
  sourceParams?: string[];
  paramShapes: ParamShape[];
  resourceIdParamNames: Set<string>;
  authMeta: FuncAuthMeta;
  body: SyntaxNode | null;
}

interface EngineCtx {
  filePath: string;
  content: string;
  lines: string[];
  /** function start offset -> its single-assignment constant locals (see constValuePHP) */
  constLocals?: Map<number, Map<string, ConstVal>>;
  localFunctions: Map<string, LocalFunction>;
  propagatingParams: PropagatingPHP;
  // function name -> (tainted param index -> classes tainted at the call site)
  seededParams: Map<string, Map<number, number>>;
  // Sinks whose argument was tainted for the sink's class but positively
  // cleared by a sanitizer (see astTaint.ts) -- lets scanner.ts drop the
  // regex layer's duplicate for a flow this engine proved safe.
  suppressed?: SuppressedSink[];
  findings: AstTaintPHPFinding[];
  seen: Set<string>;
  // $var = new ClassName(...) -- variable-to-class-name tracking, mirroring
  // astTaintCSharp.ts's ctx.varTypes exactly. Used only to disambiguate a
  // same-named method call between an unrelated receiver type and a real
  // SQL driver (e.g. DOMXPath::query() vs a DB driver's ->query()) -- see
  // checkMemberCallSink's SQL_CALL_TAILS branch.
  varTypes: Map<string, string>;
  // File root -- lets guards resolve a literal-array variable/constant declared elsewhere in the file.
  root?: SyntaxNode;
  // `global $x;` memory: a variable one function writes and another reads via `global`, visible across
  // the whole file (second-order flows) -- mirrors astTaintCSharp.ts's ctx.sticky exactly.
  globalNames: Set<string>;
  sticky: Map<string, number>;
  stickyDirty: boolean;
  recordSticky: boolean;
  // Lower-cased function name -> parameter -> sink facts of functions defined in files this one includes
  // (see computePhpFunctionSinkFacts); a same-file definition always wins. Class methods are keyed
  // `class::method` and present even with no facts, so a call resolved to one is known to be user code.
  crossFileFacts?: ReadonlyMap<string, readonly ParamSinkFact[]>;
  /** Lower-cased `class::method` of every method declared in this file. */
  localClassMethods: Set<string>;
}

function emit(
  ctx: EngineCtx, id: AstTaintPHPId, node: SyntaxNode, sourceExpr: string, sinkExpr: string,
  severityOverride?: "critical" | "high" | "medium", detailOverride?: string,
) {
  const line = lineOf(node);
  // One finding per sink CALL: two calls of one class on a line are two findings (the scanner folds them into one
  // record per id+line and keeps both flows in its detail). A shape finding and a call finding on the same line are one
  // flow seen twice, and stay one.
  const isCall = /^(?:function_call_expression|member_call_expression|scoped_call_expression|nullsafe_member_call_expression|object_creation_expression|include_expression|require_expression|include_once_expression|require_once_expression)$/.test(node.type);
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
    trace: (phpTraceRoot = rootOfPHP(node), buildBackwardTraceGeneric(ctx.filePath, node, sourceExpr, sinkExpr, phpTraceResolver)),
  });
}

type TaintMaskFnPHP = (node: SyntaxNode, env: Env) => number;

function makeTaintMaskPHP(ctx: EngineCtx): TaintMaskFnPHP {
  // What a call of a function / method of this file returns, from its summary: index -1 is what it returns whatever
  // it is passed (it reads $_GET / the request itself), every other index an argument that survives to the return.
  // Several keys (a method call on a receiver of unknown class): any of them may run, so their results combine.
  const localReturnMask = (keys: readonly string[], args: SyntaxNode[], env: Env): number => {
    let m = 0;
    for (const key of keys) {
      const propIdx = ctx.propagatingParams.get(key);
      if (!propIdx) continue;
      const shapes = ctx.localFunctions.get(key)?.paramShapes ?? [];
      for (const [i, surviving] of propIdx) {
        if (i === -1) m |= surviving;
        else if (shapes[i] !== undefined) for (const a of boundArgsPHP(args, shapes[i])) m |= taintMask(a, env) & surviving;
      }
    }
    return m;
  };
  const taintMask = (node: SyntaxNode, env: Env): number => {
    if (isTaintSourceExprPHP(node)) return ALL;
    if (node.type === "variable_name") {
      const varName = variableBareName(node);
      // a bare superglobal (`foreach ($_POST as $k => $v)`) is attacker-controlled as a whole
      if (varName && SUPERGLOBAL_NAMES.has(varName)) return ALL;
      if (!varName) return 0;
      const bound = env.get(varName);
      // extract($tainted) makes every subsequently-read, not-otherwise-bound local variable
      // attacker-controlled -- see the assignment where PHP_WILDCARD_VAR is set.
      return bound !== undefined ? bound : (env.get(PHP_WILDCARD_VAR) ?? 0);
    }
    if (node.type === "name") return 0;
    if (node.type === "argument") {
      const inner = node.namedChildren[0];
      return inner ? taintMask(inner, env) : 0;
    }
    if (node.type === "cast_expression") {
      // (int)$x / (float)$x / (bool)$x -- a numeric cast neutralizes every
      // injection class (was silently taint-PRESERVING through the generic
      // fallback while intval($x) cleared, an inconsistency within this one
      // engine). Any other cast ((string)$x, (array)$x) passes through.
      const typeNode = node.childForFieldName("type") ?? node.namedChildren[0];
      const valueNode = node.childForFieldName("value") ?? node.namedChildren[node.namedChildren.length - 1];
      const inner = valueNode ? taintMask(valueNode, env) : 0;
      return typeNode && PHP_NUMERIC_CAST_TYPES.has(typeNode.text.trim().toLowerCase()) ? applyClears(inner, NUMERIC_CLEARS) : inner;
    }
    if (node.type === "binary_expression") {
      const op = node.childForFieldName("operator")?.type;
      const left = node.childForFieldName("left");
      const right = node.childForFieldName("right");
      if ((op === "." || op === "+" || op === "??") && left && right) return taintMask(left, env) | taintMask(right, env);
      return 0;
    }
    if (node.type === "conditional_expression") {
      // `c ? a : b` -- the condition steers control and is NOT part of the value;
      // the short form `c ?: b` yields c itself when truthy, so it carries.
      const cond = node.childForFieldName("condition");
      const cons = node.childForFieldName("body");
      const alt = node.childForFieldName("alternative");
      // a constant condition: only the arm that runs, the other's taint recorded as cleared
      const c = cons && alt ? constValuePHP(cond, ctx) : undefined;
      if (typeof c === "boolean") {
        const taken = taintMask(c ? cons! : alt!, env);
        const dead = taintMask(c ? alt! : cons!, env) & ALL & ~taken;
        return taken | (dead << SHADOW);
      }
      return (cons ? taintMask(cons, env) : cond ? taintMask(cond, env) : 0) | (alt ? taintMask(alt, env) : 0);
    }
    if (node.type === "match_expression") {
      // value = union of the arm results; the subject is not part of the value
      let m = 0;
      const block = node.childForFieldName("body");
      for (const arm of block?.namedChildren ?? []) {
        const result = arm?.childForFieldName("return_expression");
        if (result) m |= taintMask(result, env);
      }
      return m;
    }
    if (node.type === "subscript_expression") {
      // A literal-indexed element a guard has proven safe (`is_numeric($octet[0])`) has its own key.
      const key = elementKeyPHP(node);
      if (key && env.has(key)) return env.get(key)!;
      // `$routes[$name]` of an array literal holding no input: the index only chooses among the app's own values
      const base = node.namedChildren[0];
      const baseName = base?.type === "variable_name" ? variableBareName(base) : null;
      if (baseName && !env.get(baseName) && lastAssignmentPHP(baseName, node)?.type === "array_creation_expression") return 0;
    }
    if (node.type === "member_access_expression") {
      // Field-sensitive read: OR the full dotted path composite key (set by
      // the assignment write-side below) with the base's own mask -- pure
      // recall gain, never removes a class the fallback alone would find.
      const path = calleeTextPHP(node);
      const base = node.namedChildren[0];
      return (path ? (env.get(path) ?? 0) : 0) | (base ? taintMask(base, env) : 0);
    }
    if (node.type === "object_creation_expression") {
      return argListOfPHP(node).reduce((m, a) => m | taintMask(a, env), 0);
    }
    if (node.type === "function_call_expression") {
      const fnNode = node.childForFieldName("function");
      // `\App\build(...)` / `\htmlspecialchars(...)`: the function the qualified name ends in
      const fnName = builtinFunctionNamePHP(node, ctx);
      const userCall = (fnNode?.type === "name" || fnNode?.type === "qualified_name") && calleeKeysPHP(node, ctx).length > 0;
      const args = argListOfPHP(node);
      if (fnName) {
        // Known sanitizer: the argument's taint passes THROUGH minus only
        // the classes it neutralizes (filter_var depends on its constant).
        const clears = sanitizerClears("php", fnName, args.map(a => a.text));
        // a replace that removes nothing dangerous is plain string plumbing (passthrough below)
        if (clears !== null && !(clears === 0 && PHP_PASSTHROUGH.has(fnName))) {
          const data = args[sanitizerDataArgPHP(fnName, args.length)];
          return data ? applySanitizer(taintMask(data, env), clears) : 0;
        }
      }
      // filter_input(...) -- itself a source call, regardless of args.
      if (fnName === "filter_input" || (fnName && INPUT_FUNCTIONS_PHP.has(fnName))) return ALL;
      // Laravel's request('name') helper returns the input value
      if (fnName === "request" && args.length > 0) return ALL;
      // file_get_contents("php://input") -- reads the raw request body, attacker-controlled
      // regardless of args being a literal string.
      if (fnName === "file_get_contents" && /php:\/\/input/i.test(args[0]?.text ?? "")) return ALL;
      // the contents of an uploaded file are as attacker-controlled as the request body: file_get_contents($_FILES['f']['tmp_name'])
      if ((fnName === "file_get_contents" || fnName === "file" || fnName === "stream_get_contents") &&
          /\$_FILES\s*\[[^\]]+\]\s*\[\s*['"]tmp_name['"]\s*\]/.test(args[0]?.text ?? "")) return ALL;
      if (fnName || userCall) {
        const m = localReturnMask(calleeKeysPHP(node, ctx), args, env);
        if (m) return m;
      }
      // a function of an INCLUDED file that reads the request itself (computePhpFunctionSinkFacts publishes it as `src:<name>`)
      if (!userCall && (fnNode?.type === "name" || fnNode?.type === "qualified_name") && ctx.crossFileFacts?.size) {
        let m = 0;
        for (const fact of ctx.crossFileFacts.get(`src:${fnNode.text.replace(/^.*\\/, "").toLowerCase()}`) ?? []) {
          if (fact.index === -1) m |= fact.sinkClass;
          else if (args[fact.index]) m |= taintMask(args[fact.index], env) & fact.sinkClass;
        }
        if (m) return m;
      }
      // Curated string/array/JSON plumbing: the result carries its arguments' taint.
      if (fnName && PHP_PASSTHROUGH.has(fnName)) {
        const m = args.reduce((acc, a) => acc | taintMask(a, env), 0);
        return PHP_DECODERS.has(fnName) ? (m & ALL) | ((m >>> SHADOW) & ALL) : m;
      }
      // \`$fn(...)\` -- calling a variable as a function: its result depends on what the variable
      // itself holds (a closure captured from tainted data) and on what it is called with.
      if (!fnName && fnNode?.type === "variable_name") {
        const nm = variableBareName(fnNode);
        return args.reduce((m, a) => m | taintMask(a, env), nm ? (env.get(nm) ?? 0) : 0);
      }
      return 0;
    }
    if (node.type === "scoped_call_expression") {
      if (frameworkStaticInputPHP(node)) return ALL;
      const cls = (node.childForFieldName("scope")?.text ?? "").replace(/^.*\\/, "");
      const method = node.childForFieldName("name")?.text ?? "";
      const sargs = argListOfPHP(node);
      const sclears = sanitizerClears("php", `${cls}::${method}`, sargs.map(a => a.text));
      if (sclears !== null) return sargs[0] ? applySanitizer(taintMask(sargs[0], env), sclears) : 0;
    }
    if (node.type === "member_call_expression") {
      const methodName = node.childForFieldName("name")?.text;
      if (methodName) {
        const args = argListOfPHP(node);
        const clears = sanitizerClears("php", calleeTextPHP(node) ?? methodName, args.map(a => a.text));
        // PDO::quote() returns a complete quoted literal, safe in any SQL position -- unlike an escaper,
        // whose output is only safe once placed inside quotes.
        // quote() / qstr() / CodeIgniter's $this->db->escape() return a complete quoted literal, safe in any SQL position
        const quotes = methodName === "quote" || methodName === "qstr" || methodName === "quoteName" || (methodName === "escape" && /->db$/.test((node.namedChildren[0]?.text ?? "").replace(/\s+/g, "")));
        if (clears !== null) return args[0] ? (quotes ? applyClears : applySanitizer)(taintMask(args[0], env), clears) : 0;
      }
      const fwMask = frameworkInputMaskPHP(node);
      if (fwMask !== null) return fwMask;
      if (methodName && LARAVEL_REQUEST_METHODS.has(methodName) && isLaravelRequestReceiverPHP(node.namedChildren[0], node)) return ALL;
      if (methodName && TYPED_REQUEST_METHODS.has(methodName)) {
        const recv = node.namedChildren[0];
        const name = recv?.type === "variable_name" ? variableBareName(recv) : null;
        const type = name ? paramTypeOfPHP(name, node) : null;
        if (type && REQUEST_TYPE_RE_PHP.test(type)) return ALL;
      }
      // a method of this file (`$p->name()`, `$this->build($x)`): what its summary says it returns
      const own = methodName ? localReturnMask(calleeKeysPHP(node, ctx), argListOfPHP(node), env) : 0;
      // Generic passthrough: a method call on an already-tainted receiver
      // stays tainted (e.g. $dirty->trim()).
      const receiver = node.namedChildren[0];
      if (receiver) return own | taintMask(receiver, env);
      return own;
    }
    // Generic fallback -- recurse into every named child and OR-combine.
    // Confirmed directly (via probing "...{$id}..." encapsed_string
    // interpolation) that a bare `variable_name` interpolated into a
    // double-quoted string is a DIRECT named child, not wrapped in any
    // interpolation-specific node -- so this alone reaches it without a
    // special case, the same conclusion astTaintCSharp.ts's own docblock
    // reached for its own $"...{x}..." equivalent.
    let m = 0;
    for (const child of node.namedChildren) if (child) m |= taintMask(child, env);
    return m;
  };
  return taintMask;
}

/**
 * For each of `fn`'s parameters INDEPENDENTLY, does `fn`'s return value
 * become tainted? Returns the set of propagating parameter INDICES --
 * identical reasoning to every other engine's computeReturnTaintPropagating*.
 */
function computeReturnTaintPropagatingPHP(fn: LocalFunction, ctx: EngineCtx): Map<number, number> {
  // param index -> sink classes that still survive to the return value
  const propagatingIdx = new Map<number, number>();
  if (!fn.body) return propagatingIdx;
  for (const shape of fn.paramShapes) {
    let surviving = 0;
    // Path-sensitive: the mask is taken at EACH return with the env on that
    // path; a return inside a closure is not this function's. Sink checks run
    // against a throwaway ctx copy.
    const walker = createWalkerPHP({ ...ctx, findings: [], seen: new Set(), suppressed: undefined, seededParams: new Map() },
      { descendFunctions: false, onReturn: (expr, env, mask) => { surviving |= mask(expr, env); } });
    const env: Env = new Map();
    env.set(shape.name, ALL);
    walker.walk(fn.body, env);
    // Low bits only: the shadow half is per-scan bookkeeping, not a summary.
    surviving &= ALL;
    if (surviving) propagatingIdx.set(shape.index, surviving);
  }
  // nothing seeded: a helper that reads the request itself (`function get_user_input() { return $_GET['u']; }`)
  let intrinsic = 0;
  createWalkerPHP({ ...ctx, findings: [], seen: new Set(), suppressed: undefined, seededParams: new Map() },
    { descendFunctions: false, onReturn: (expr, env, mask) => { intrinsic |= mask(expr, env); } }).walk(fn.body, new Map());
  if (intrinsic & ALL) propagatingIdx.set(-1, intrinsic & ALL);
  return propagatingIdx;
}

const MAX_PROPAGATION_ROUNDS = FIXED_POINT_CAP;

function buildPropagatingMapPHP(localFunctions: Map<string, LocalFunction>, baseCtx: EngineCtx): PropagatingPHP {
  const propagating: PropagatingPHP = new Map();
  for (let round = 0; round < MAX_PROPAGATION_ROUNDS; round++) {
    let changed = false;
    const roundCtx: EngineCtx = { ...baseCtx, propagatingParams: propagating };
    for (const [name, fn] of localFunctions) {
      const found = computeReturnTaintPropagatingPHP(fn, roundCtx);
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

/** A call whose tainted argument reaches a sink inside a function defined in an included file. */
function checkCrossFileCallPHP(node: SyntaxNode, name: string, ctx: EngineCtx, taintMask: TaintMaskFnPHP, env: Env) {
  const list = ctx.crossFileFacts?.get(name.toLowerCase());
  if (!list) return;
  const args = argListOfPHP(node);
  const line = lineOf(node);
  for (const fact of list) {
    const bound = fact.isRest ? args.slice(fact.index) : args[fact.index] ? [args[fact.index]] : [];
    for (const a of bound) {
      const m = taintMask(a, env);
      if (!(m & fact.sinkClass)) {
        if (wasCleared(m, fact.sinkClass)) ctx.suppressed?.push({ id: fact.id, line });
        continue;
      }
      const dedupKey = `${fact.id}:${line}`;
      if (ctx.seen.has(dedupKey)) break;
      ctx.seen.add(dedupKey);
      const via = fact.via.length > 1 ? ` (${fact.via.map(displayFnName).join(" -> ")})` : "";
      // The caller's path to this call (the generic builder closes on the call itself), then the callee's own.
      phpTraceRoot = rootOfPHP(node);
      const callerTrace = buildBackwardTraceGeneric(ctx.filePath, node, a.text, name, phpTraceResolver);
      callerTrace[callerTrace.length - 1] = { ...callerTrace[callerTrace.length - 1], snippet: `${name}(...)` };
      const trace = crossFileTrace(callerTrace, name, fact);
      ctx.findings.push({
        id: fact.id as AstTaintPHPId, line, sourceExpr: a.text, sinkExpr: `${name}() -> ${fact.sinkExpr}`,
        detail: `Tainted expression '${a.text}' is passed to ${name}(...), which reaches ${fact.sinkExpr}(...) at ${fact.file}:${fact.line} [crosses file boundary via include${via}] — real data-flow match across files, not a line-pattern guess`,
        trace,
        calleeSink: { file: fact.file, line: fact.line, sinkExpr: fact.sinkExpr, via: fact.via },
      });
      break;
    }
  }
}

function seedLocalFunctionParams(calleeName: string, args: SyntaxNode[], env: Env, ctx: EngineCtx) {
  const callee = ctx.localFunctions.get(calleeName);
  if (!callee) return;
  const taintMask = makeTaintMaskPHP(ctx);
  const taintedIdx = new Map<number, number>();
  for (const shape of callee.paramShapes) {
    let m = 0;
    for (const a of boundArgsPHP(args, shape)) m |= taintMask(a, env) & ALL;
    if (m) taintedIdx.set(shape.index, m);
  }
  if (taintedIdx.size === 0) return;
  const existing = ctx.seededParams.get(calleeName) ?? new Map<number, number>();
  for (const [i, m] of taintedIdx) existing.set(i, (existing.get(i) ?? 0) | m);
  ctx.seededParams.set(calleeName, existing);
}

// ── Function/method collection ───────────────────────────────────────────

// Broadened from an exact 5-name set to also catch any snake_case "_id" or
// camelCase "Id" suffix (accountId, order_id, ...) -- the exact set missed
// real, common resource-id param names entirely. No `/i` flag: a
// case-insensitive `.*id` would also match ordinary words ending in those
// two letters (valid, avoid, grid); requiring either the underscore or the
// capital "I" keeps those safely excluded.
const RESOURCE_ID_PARAM_RE = /^(?:id|ID|.*_id|.*Id)$/;
const READ_NAME_RE = /^(?:get|show|index|view|find|list|search)/i;

interface FuncAuthMeta {
  hasResourceIdParam: boolean;
  verbTier: "read" | "write";
}

function paramShapesOf(paramList: SyntaxNode | undefined): ParamShape[] {
  const shapes: ParamShape[] = [];
  if (!paramList) return shapes;
  let index = 0;
  for (const param of paramList.namedChildren) {
    if (!param || (param.type !== "simple_parameter" && param.type !== "variadic_parameter" && param.type !== "property_promotion_parameter")) { continue; }
    const nameField = param.childForFieldName("name");
    const varName = nameField?.type === "variable_name" ? variableBareName(nameField) : null;
    if (varName) shapes.push({ name: varName, index, isVariadic: param.type === "variadic_parameter", hasDefault: param.childForFieldName("default_value") != null });
    index++;
  }
  return shapes;
}

/** Set while walking a WordPress add_shortcode callback: its return value is page HTML. */
let inShortcodeCallbackPHP = false;
/** `function ($request, $response, array $args)`: Slim route arguments (the third parameter). */
function slimArgsParamPHP(names: readonly string[]): string[] {
  return names.length >= 3 && names[2] === "args" && /^(?:response|res|resp|rsp)$/i.test(names[1]) ? ["args"] : [];
}
const CONTROLLER_BASE_RE_PHP = /\b(?:Controller|AbstractController|ControllerBase|CI_Controller|BaseController|ResourceController|AbstractActionController|AbstractRestfulController|Action|Resource|ApiController|RestController|Page)\b/;
const NON_INPUT_PARAM_NAME_RE_PHP = /^(?:request|req|response|res|resp|rsp|em|db|conn|connection|logger|container|app|di|session|cache|config|form|view|next|handler|args|e|ex|exception|event)$/i;
/** The parameters of a controller action that the framework binds from the route / query: untyped or string-typed, never a DI service or number. */
function actionSourceParamsPHP(decl: SyntaxNode): string[] {
  const list = decl.childForFieldName("parameters");
  if (!list) return [];
  const params = list.namedChildren.filter((p): p is SyntaxNode => !!p).map(p => ({
    name: variableBareName(p.childForFieldName("name") as SyntaxNode) ?? "",
    type: (p.childForFieldName("type")?.text ?? "").replace(/^\?/, ""),
  })).filter(p => p.name);
  const slim = slimArgsParamPHP(params.map(p => p.name));
  if (decl.type !== "method_declaration") return slim;
  let cls: SyntaxNode | null = decl.parent;
  while (cls && cls.type !== "class_declaration") cls = cls.parent;
  if (!cls) return slim;
  const mods = decl.namedChildren.filter(c => c?.type === "visibility_modifier").map(c => c!.text);
  if (mods.length > 0 && !mods.includes("public")) return slim;
  const method = decl.childForFieldName("name")?.text ?? "";
  if (/^_|^(?:before|after|initialize|onConstruct|boot|setUp|tearDown|index_?)$/i.test(method) && !/^actions?/i.test(method)) return slim;
  const className = cls.childForFieldName("name")?.text ?? "";
  const bases = cls.namedChildren.find(c => c?.type === "base_clause")?.text ?? "";
  if (!/(?:Controller|Actions?)$/.test(className) && !CONTROLLER_BASE_RE_PHP.test(bases)) return slim;
  const out = new Set(slim);
  for (const p of params) {
    if (NON_INPUT_PARAM_NAME_RE_PHP.test(p.name)) continue;
    if (p.type && !/^(?:string|array|mixed)$/i.test(p.type)) continue;
    out.add(p.name);
  }
  return [...out];
}

function extractFuncInfo(decl: SyntaxNode): LocalFunction | null {
  const nameNode = decl.childForFieldName("name");
  if (!nameNode) return null;
  const paramList = decl.childForFieldName("parameters") ?? undefined;
  const paramShapes = paramShapesOf(paramList);
  const resourceIdParamNames = new Set(paramShapes.filter(s => RESOURCE_ID_PARAM_RE.test(s.name)).map(s => s.name));
  const verbTier: "read" | "write" = READ_NAME_RE.test(nameNode.text) ? "read" : "write";
  const body = decl.childForFieldName("body") ?? null;
  return {
    name: nameNode.text, paramShapes, resourceIdParamNames, body, sourceParams: actionSourceParamsPHP(decl),
    authMeta: { hasResourceIdParam: resourceIdParamNames.size > 0, verbTier },
  };
}

interface NsRegion { start: number; end: number; ns: string; uses: Map<string, string> }
const nsRegionsCache = new NodeCache<NsRegion[]>();
const lowerFqn = (s: string) => s.replace(/^\\+/, "").toLowerCase();

/** The namespace regions of a file (`namespace A;` runs to the next declaration, `namespace A { }` to its brace), each with its `use` imports (lower-cased alias -> lower-cased FQN). */
function nsRegionsPHP(root: SyntaxNode): NsRegion[] {
  let regions = nsRegionsCache.get(root);
  if (regions) return regions;
  regions = [];
  const defs = root.namedChildren.filter((c): c is SyntaxNode => c?.type === "namespace_definition");
  const usesIn = (scope: SyntaxNode, from: number, to: number): Map<string, string> => {
    const uses = new Map<string, string>();
    for (const decl of scope.namedChildren) {
      if (!decl || decl.type !== "namespace_use_declaration" || decl.startIndex < from || decl.endIndex > to) continue;
      for (const clause of decl.namedChildren.filter(c => c?.type === "namespace_use_clause")) {
        const target = clause!.namedChildren.find(c => c?.type === "name" || c?.type === "qualified_name");
        if (!target) continue;
        const alias = clause!.namedChildren.find(c => c?.type === "namespace_aliasing_clause")?.namedChildren[0]?.text;
        const fqn = lowerFqn(target.text);
        uses.set((alias ?? target.text.split("\\").pop() ?? "").toLowerCase(), fqn);
      }
    }
    return uses;
  };
  if (defs.length === 0) regions.push({ start: 0, end: root.endIndex, ns: "", uses: usesIn(root, 0, root.endIndex) });
  else {
    if (defs[0].startIndex > 0) regions.push({ start: 0, end: defs[0].startIndex, ns: "", uses: usesIn(root, 0, defs[0].startIndex) });
    defs.forEach((d, i) => {
      const name = lowerFqn(d.childForFieldName("name")?.text ?? "");
      const body = d.childForFieldName("body");
      if (body) regions!.push({ start: d.startIndex, end: d.endIndex, ns: name, uses: usesIn(body, d.startIndex, d.endIndex) });
      else {
        const end = defs[i + 1]?.startIndex ?? root.endIndex;
        regions!.push({ start: d.endIndex, end, ns: name, uses: usesIn(root, d.endIndex, end) });
      }
    });
  }
  nsRegionsCache.set(root, regions);
  return regions;
}
function rootOfPHPNode(n: SyntaxNode): SyntaxNode { let r = n; while (r.parent) r = r.parent; return r; }
function nsRegionAtPHP(n: SyntaxNode): NsRegion {
  const root = rootOfPHPNode(n);
  const rs = nsRegionsPHP(root);
  return rs.find(r => r.start <= n.startIndex && n.startIndex <= r.end) ?? rs[0] ?? { start: 0, end: root.endIndex, ns: "", uses: new Map() };
}
/** A class name as written at `at` -> its lower-cased fully qualified name (imports and the current namespace applied). */
function resolveClassFqnPHP(written: string, at: SyntaxNode): string {
  if (written.startsWith("\\")) return lowerFqn(written);
  const region = nsRegionAtPHP(at);
  const [first, ...rest] = written.split("\\");
  const imported = region.uses.get(first.toLowerCase());
  if (imported) return [imported, ...rest.map(x => x.toLowerCase())].join("\\");
  return (region.ns ? region.ns + "\\" : "") + written.toLowerCase();
}

/** Every class-like name a file DECLARES (fully qualified) and every class it REFERENCES (imports, `new X`, `X::m()`, extends / implements / type names), for linking files by namespace. */
export function phpClassLinks(root: SyntaxNode): { declared: string[]; referenced: string[] } {
  const declared = new Set<string>(), referenced = new Set<string>();
  for (const kind of TYPE_DECL_NODES_PHP) {
    for (const d of findAllNodes(root, kind)) {
      const name = d.childForFieldName("name")?.text;
      if (name) declared.add((nsRegionAtPHP(d).ns ? nsRegionAtPHP(d).ns + "\\" : "") + name.toLowerCase());
    }
  }
  for (const r of nsRegionsPHP(root)) for (const fqn of r.uses.values()) referenced.add(fqn);
  const refTypes = ["object_creation_expression", "scoped_call_expression", "scoped_property_access_expression", "class_constant_access_expression", "base_clause", "class_interface_clause", "named_type"];
  for (const t of refTypes) {
    for (const n of findAllNodes(root, t)) {
      for (const c of n.namedChildren) {
        if (c && (c.type === "name" || c.type === "qualified_name") && !/^(?:self|static|parent)$/i.test(c.text)) referenced.add(resolveClassFqnPHP(c.text, n));
        if (c && (t === "base_clause" || t === "class_interface_clause")) for (const cc of c.namedChildren) if (cc && (cc.type === "name" || cc.type === "qualified_name")) referenced.add(resolveClassFqnPHP(cc.text, n));
      }
    }
  }
  return { declared: [...declared], referenced: [...referenced] };
}

const TYPE_DECL_NODES_PHP = new Set(["class_declaration", "trait_declaration", "interface_declaration", "enum_declaration"]);

/** The class / trait / interface / enum a node sits in, or null. */
function enclosingTypeNamePHP(n: SyntaxNode): string | null {
  for (let cur = n.parent; cur; cur = cur.parent) if (TYPE_DECL_NODES_PHP.has(cur.type)) return cur.childForFieldName("name")?.text ?? null;
  return null;
}

/**
 * Every function and method of the file under its own identity: a function by its lower-cased name (PHP function
 * names are case-insensitive; a namespace doesn't change what a same-file call resolves to), a method as
 * `class::method`. Two classes' same-named methods, or a method named like a global function, no longer share (or
 * shadow) one summary -- and every body is scanned. A name declared twice at the same identity: first wins.
 */
function collectLocalFunctions(root: SyntaxNode): Map<string, LocalFunction> {
  const functions = new Map<string, LocalFunction>();
  // add_shortcode('tag', 'callback_name'): callback_name's ($atts, $content) are post-author input
  const shortcodeCallbacks = new Set<string>();
  if (root.text.includes("add_shortcode")) for (const m of root.text.matchAll(/add_shortcode\s*\(\s*['"][^'"]*['"]\s*,\s*['"]([A-Za-z_]\w*)['"]/g)) shortcodeCallbacks.add(m[1]);
  for (const decl of [...findAllNodes(root, "function_definition"), ...findAllNodes(root, "method_declaration")]) {
    const info = extractFuncInfo(decl);
    if (!info) continue;
    if (decl.type === "function_definition" && shortcodeCallbacks.has(info.name)) info.sourceParams = [...(info.sourceParams ?? []), ...info.paramShapes.slice(0, 2).map(p => p.name)];
    const owner = decl.type === "method_declaration" ? enclosingTypeNamePHP(decl) : null;
    const ns = nsRegionAtPHP(decl).ns;
    const key = ((ns ? ns + "\\" : "") + (owner ? `${owner}::${info.name}` : info.name)).toLowerCase();
    if (functions.has(key)) continue;
    functions.set(key, info);
  }
  return functions;
}

/**
 * The same-file function(s) a call can run, as localFunctions keys: `f(...)` / `\App\f(...)` its function; a method
 * call the receiver's class (`new X`, `$x` bound to one, `X::m()`, `$this` / `self::` / `static::`) when known --
 * otherwise every same-named method of the file, since any of them may be the one (callers that need exactly one
 * check the length).
 */
function calleeKeysPHP(node: SyntaxNode, ctx: EngineCtx): string[] {
  if (node.type === "function_call_expression") {
    const fn = node.childForFieldName("function");
    if (fn?.type !== "name" && fn?.type !== "qualified_name") return [];
    // `\\A\\f()` is exactly A\f; `A\f()` is relative to the current namespace; a bare `f()` is the current namespace's f,
    // else the global f
    const written = fn.text;
    const ns = nsRegionAtPHP(node).ns;
    const candidates = written.startsWith("\\") ? [lowerFqn(written)]
      : written.includes("\\") ? [(ns ? ns + "\\" : "") + written.toLowerCase()]
      : [...(ns ? [ns + "\\" + written.toLowerCase()] : []), written.toLowerCase()];
    const hit = candidates.find(k => ctx.localFunctions.has(k));
    return hit ? [hit] : [];
  }
  if (node.type !== "member_call_expression" && node.type !== "scoped_call_expression" && node.type !== "nullsafe_member_call_expression") return [];
  const method = node.childForFieldName("name")?.text?.toLowerCase();
  if (!method) return [];
  const recv = node.type === "scoped_call_expression" ? node.childForFieldName("scope") : node.childForFieldName("object") ?? node.namedChildren[0];
  const selfRef = recv && (recv.type === "relative_scope" || /^(?:self|static)$/i.test(recv.text) || (recv.type === "variable_name" && variableBareName(recv) === "this"));
  const ownerWritten = selfRef ? enclosingTypeNamePHP(node) : classMethodKeyPHP(node, ctx)?.split("::")[0] ?? null;
  if (ownerWritten) {
    // the receiver's class as the compiler resolves it (imports, current namespace); the short name is the fallback
    const fqn = selfRef ? ((nsRegionAtPHP(node).ns ? nsRegionAtPHP(node).ns + "\\" : "") + ownerWritten.toLowerCase()) : resolveClassFqnPHP(ownerWritten, node);
    for (const key of [`${fqn}::${method}`, `${ownerWritten}::${method}`.toLowerCase()]) if (ctx.localFunctions.has(key)) return [key];
  }
  return [...ctx.localFunctions.keys()].filter(k => k.endsWith(`::${method}`));
}

/** Every method declared inside a class, with its `class::method` key (lower-cased). */
function classMethodDeclsPHP(root: SyntaxNode): Array<{ key: string; decl: SyntaxNode }> {
  const out: Array<{ key: string; decl: SyntaxNode }> = [];
  for (const cls of findAllNodes(root, "class_declaration")) {
    const className = cls.childForFieldName("name")?.text;
    if (!className) continue;
    for (const decl of findAllNodes(cls, "method_declaration")) {
      const name = decl.childForFieldName("name")?.text;
      if (name) out.push({ key: `${className}::${name}`.toLowerCase(), decl });
    }
  }
  return out;
}

/** `Class::method` for a call whose receiver class is known -- `Repo::find(...)`, `$r->find(...)` after
 * `$r = new Repo()`, `(new Repo())->find(...)` -- in the source's own casing, or null. */
function classMethodKeyPHP(node: SyntaxNode, ctx: EngineCtx): string | null {
  const method = node.childForFieldName("name")?.text;
  if (!method) return null;
  if (node.type === "scoped_call_expression") {
    const scope = node.childForFieldName("scope");
    return scope?.type === "name" || scope?.type === "qualified_name" ? `${scope.text.replace(/^.*\\/, "")}::${method}` : null;
  }
  let recv: SyntaxNode | null = node.childForFieldName("object") ?? node.namedChildren[0] ?? null;
  while (recv?.type === "parenthesized_expression") recv = recv.namedChildren[0] ?? null;
  if (recv?.type === "variable_name") {
    const t = ctx.varTypes.get(variableBareName(recv) ?? "");
    return t ? `${t.replace(/^.*\\/, "")}::${method}` : null;
  }
  if (recv?.type === "object_creation_expression") {
    const n = recv.namedChildren.find(c => c && (c.type === "name" || c.type === "qualified_name"));
    return n ? `${n.text.replace(/^.*\\/, "")}::${method}` : null;
  }
  return null;
}

const HASH_FUNCTIONS_PHP = new Set(["md5", "sha1", "hash", "hash_hmac", "crypt", "md5_file", "sha1_file", "hash_file", "hash_hmac_file", "password_hash"]);

/** Does `n` hold a hash digest -- the output of a hash function, a local last assigned one, or a call of a
 * same-file function that returns one? A few hops, so `$e = mk($pw)` with `function mk($p) { return hash(...); }`
 * counts, whatever the variables are called. */
function isHashValuePHP(n: SyntaxNode, ctx: EngineCtx, depth = 0): boolean {
  if (depth > 3) return false;
  if (n.type === "parenthesized_expression" && n.namedChildren[0]) return isHashValuePHP(n.namedChildren[0], ctx, depth + 1);
  if (n.type === "variable_name") {
    const name = variableBareName(n);
    const def = name ? lastAssignmentPHP(name, n) : null;
    return !!def && isHashValuePHP(def, ctx, depth + 1);
  }
  if (n.type === "function_call_expression") {
    const fn = n.childForFieldName("function");
    const name = fn?.type === "name" || fn?.type === "qualified_name" ? fn.text.replace(/^.*\\/, "").toLowerCase() : null;
    if (name && HASH_FUNCTIONS_PHP.has(name)) return true;
  }
  if (n.type === "function_call_expression" || n.type === "member_call_expression" || n.type === "scoped_call_expression") {
    for (const key of calleeKeysPHP(n, ctx)) {
      const body = ctx.localFunctions.get(key)?.body;
      const rets = body ? findAllNodes(body, "return_statement").map(r => r.namedChildren[0]).filter((v): v is SyntaxNode => !!v) : [];
      if (rets.length > 0 && rets.every(v => isHashValuePHP(v, ctx, depth + 1))) return true;
    }
  }
  return false;
}

/** Every variable name that appears in a `global $x;` declaration anywhere in the file. */
function collectGlobalNamesPHP(root: SyntaxNode): Set<string> {
  return new Set(findAllNodes(root, "global_declaration").flatMap(g => variableNamesIn(g)));
}

/** Record taint written into a `global`-shared variable (visible to every function). Main scan only. */
function recordGlobalStickyPHP(name: string | null, mask: number, ctx: EngineCtx): void {
  if (!name || !ctx.recordSticky || !(mask & ALL) || !ctx.globalNames.has(name)) return;
  const next = (ctx.sticky.get(name) ?? 0) | (mask & ALL);
  if (next !== (ctx.sticky.get(name) ?? 0)) { ctx.sticky.set(name, next); ctx.stickyDirty = true; }
}

// ── Sink checks ──────────────────────────────────────────────────────────

const SQL_CALL_TAILS = new Set(["query", "exec", "prepare"]);
/** Methods whose first argument is a whole SQL / DQL statement, on any receiver: Joomla, wpdb, Doctrine, Yii, CodeIgniter, Magento (Zend DB), Laminas. */
const SQL_TEXT_METHODS_PHP = new Set([
  "setQuery", "get_results", "get_var", "get_row", "get_col", "createQuery", "createNativeQuery", "createCommand", "findBySql", "executeQuery", "executeStatement",
  "executeUpdate", "executeCacheQuery", "fetchAll", "fetchAssoc", "fetchArray", "fetchColumn", "fetchOne", "fetchAllAssociative", "fetchAssociative", "fetchNumeric",
  "fetchAllNumeric", "fetchFirstColumn", "fetchAllKeyValue", "fetchPairs", "fetchRow", "fetchCol", "simpleQuery", "rawQuery", "selectRaw", "whereRaw", "orWhereRaw",
  "havingRaw", "orderByRaw", "groupByRaw", "fromRaw", "joinRaw", "createSQLQuery", "getSqlQuery",
]);
/** Query-builder methods whose argument is a SQL fragment (a condition, an ordering, a grouping) -- a keyed array binds its values, a list entry is raw SQL. */
const SQL_FRAGMENT_METHODS_PHP = new Set([
  "where", "andWhere", "orWhere", "having", "andHaving", "orHaving", "orderBy", "addOrderBy", "order", "order_by", "group", "groupBy", "group_by", "addGroupBy",
  "join", "innerJoin", "leftJoin", "rightJoin", "joinWhere", "where_in_raw", "or_where", "select", "addSelect", "from", "addExpression",
]);
/** Methods that read or serve a file by the path they are given: Yii sendFile, Symfony file(), Laravel response()->file() / download(). */
const FILE_SERVE_METHODS_PHP = new Set(["sendFile", "file", "download", "attachment", "serveFile", "readFile"]);
const STORAGE_METHODS_PHP = new Set(["get", "put", "delete", "download", "exists", "readStream", "path", "move", "copy", "putFile", "prepend", "append", "size", "lastModified",
  "mimeType", "files", "allFiles", "directories", "makeDirectory", "deleteDirectory", "response", "url", "missing"]);
const STATIC_NOT_A_MODEL_PHP = new Set(["Arr", "Str", "Collection", "Route", "Validator", "Cache", "Config", "Log", "Session", "Auth", "Gate", "Event", "Lang", "App", "Hash"]);
const HTTP_VERBS_PHP = new Set(["get", "post", "put", "patch", "delete", "head", "options", "getAsync", "postAsync", "putAsync", "deleteAsync", "sendRequest"]);
const REDIRECT_METHODS_PHP = new Set(["redirect", "_redirect", "setUrl", "toUrl", "away", "setRedirect", "redirectUrl", "setLocation"]);
// Reads that also accept a URL (allow_url_fopen): a path or a request, depending on what precedes the value.
/** Builtins that call a callable they are given, by the callable's argument position. */
const CALLABLE_ARG_PHP = new Map<string, number>([
  ["call_user_func", 0], ["call_user_func_array", 0], ["forward_static_call", 0], ["forward_static_call_array", 0],
  ["array_map", 0], ["usort", 1], ["uasort", 1], ["uksort", 1], ["array_walk", 1], ["array_walk_recursive", 1],
  ["array_filter", 1], ["array_reduce", 1], ["iterator_apply", 1], ["register_shutdown_function", 0],
  ["set_error_handler", 0], ["set_exception_handler", 0], ["spl_autoload_register", 0],
]);
const PATH_FIRST_ARG_PHP = new Set([
  "unlink", "rmdir", "mkdir", "glob", "stat", "lstat", "touch", "chmod", "chown", "chgrp", "scandir", "opendir", "dir",
  "highlight_file", "show_source", "fpassthru", "readlink", "realpath_cache_get", "tempnam", "is_writable", "disk_free_space",
]);
const PATH_TWO_ARGS_PHP = new Set(["copy", "rename", "link", "symlink", "move_uploaded_file"]);

/** The literal text a string value starts with (`'http://x/' . $p` -> "http://x/"), following one `$var = '...'` hop. */
function leadingLiteralPHP(node: SyntaxNode): string {
  const first = decomposeSqlPHP(node)[0];
  if (!first) return "";
  if (first.kind === "literal") return first.text;
  // DVWA_WEB_PAGE_TO_ROOT . "x" / __DIR__ . "/x": a constant base is a local directory, not a URL
  if (first.node.type === "name" || first.node.type === "qualified_name") return "./";
  if (first.node.type === "variable_name") {
    const name = variableBareName(first.node);
    const def = name ? lastAssignmentPHP(name, node) : null;
    const v = def ? phpStringValue(def) : null;
    if (v !== null) return v;
  }
  return "";
}
const SQL_FUNCTIONS = new Set(["mysqli_query", "mysql_query", "pg_query", "mysqli_multi_query", "mysqli_real_query", "mysqli_prepare", "mysqli_execute_query",
  "pg_send_query", "db_query", "db_query_range", "sqlite_query", "odbc_exec", "sqlsrv_query", "mssql_query"]);
/** The query text is the FIRST argument of these (the connection, when there is one, is optional / last); every other SQL function takes the link first. */
const SQL_TEXT_FIRST_PHP = new Set(["mysql_query", "db_query", "db_query_range", "sqlite_query", "mssql_query"]);
/** Fetch a URL on the server: WordPress's HTTP API (the wp_safe_* variants refuse internal addresses and are not listed). */
const SSRF_FUNCTIONS_PHP = new Set(["wp_remote_get", "wp_remote_post", "wp_remote_head", "wp_remote_request", "get_headers", "simplexml_load_file"]);
const CMD_FUNCTIONS = new Set(["shell_exec", "system", "passthru", "popen", "proc_open", "exec"]);
// MongoDB-driver-shaped array-query calls. Deliberately overlaps with
// BOLA_LOOKUP_TAILS's own "find"/"get" entries below -- the two checks run
// independently per call site, so a single call can legitimately produce
// both a bola-missing-ownership-check AND a nosql-injection finding; not a
// conflict.
const NOSQL_CALL_TAILS = new Set(["find", "findOne", "findMany", "updateOne", "deleteOne", "remove"]);

/** Which argument a PHP sanitizer actually transforms: procedural mysqli/pg escapers take the connection
 * FIRST and the value second (`mysqli_real_escape_string($link, $str)`); everything else takes the value first. */
function sanitizerDataArgPHP(fnName: string, argCount: number): number {
  if (fnName === "mysqli_real_escape_string") return argCount >= 2 ? 1 : 0;
  if (fnName === "preg_replace" || fnName === "str_replace" || fnName === "str_ireplace") return argCount >= 3 ? 2 : 0;
  if (fnName === "pg_escape_string" || fnName === "pg_escape_literal" || fnName === "pg_escape_identifier") return argCount >= 2 ? 1 : 0;
  return 0;
}

/** Most recent `$name = <expr>` before `at`, within the enclosing function (or the file, for top-level script
 * code) -- lets a query built in a variable be position-checked where it's executed. */
function lastAssignmentPHP(name: string, at: SyntaxNode): SyntaxNode | null {
  let scope: SyntaxNode | null = enclosingScopePHP(at);
  if (!scope) { scope = at; while (scope.parent) scope = scope.parent; }
  let best: SyntaxNode | null = null;
  const visit = (n: SyntaxNode) => {
    if (n.startIndex >= at.startIndex) return;
    if (n !== scope && ANY_FUNCTION_NODES_PHP.has(n.type)) return;
    if (n.type === "assignment_expression") {
      const left = n.childForFieldName("left");
      const right = n.childForFieldName("right");
      if (left?.type === "variable_name" && variableBareName(left) === name && right) best = right;
    }
    for (const c of n.namedChildren) if (c) visit(c);
  };
  visit(scope);
  return best;
}

/** A PHP string expression as literal text and opaque value parts -- "..." with interpolation, '...', and `.`. */
function decomposeSqlPHP(node: SyntaxNode): UrlPart<SyntaxNode>[] {
  while (node.type === "parenthesized_expression" && node.namedChildren[0]) node = node.namedChildren[0]!;
  if (node.type === "string" || node.type === "encapsed_string") {
    const parts: UrlPart<SyntaxNode>[] = [];
    for (const c of node.namedChildren) {
      if (!c) continue;
      if (c.type === "string_content" || c.type === "string_value" || c.type === "escape_sequence") parts.push({ kind: "literal", text: c.text });
      else parts.push({ kind: "opaque", node: c });
    }
    return parts;
  }
  if (node.type === "binary_expression" && node.childForFieldName("operator")?.text === ".") {
    const l = node.childForFieldName("left"), r = node.childForFieldName("right");
    if (l && r) return [...decomposeSqlPHP(l), ...decomposeSqlPHP(r)];
  }
  return [{ kind: "opaque", node }];
}

/** SQL position check for a query whose taint was cleared only by ESCAPING: an escaped value is a defence
 * inside a quoted literal and none outside one (`WHERE id = $id`). See taint/sinkShape.ts. */
function escapedSqlInWrongPositionPHP(
  sink: SyntaxNode, args: SyntaxNode[], argMasks: number[], taintMask: TaintMaskFnPHP, env: Env,
): SyntaxNode | null {
  const SQL = classOf("sql-injection");
  if (argMasks.some(m => m & SQL)) return null;   // plainly tainted: the normal sink check reports it
  for (let i = 0; i < args.length; i++) {
    const m = argMasks[i];
    if (!(m & KIND_POSITION_SENSITIVE) || !wasCleared(m, SQL)) continue;
    let expr = args[i];
    if (expr.type === "variable_name") {
      const nm = variableBareName(expr);
      const rhs = nm ? lastAssignmentPHP(nm, sink) : null;
      if (rhs) expr = rhs;
    }
    const verdict = assessSqlInjection(decomposeSqlPHP(expr), n => taintMask(n, env));
    if (verdict.verdict === "vulnerable") return verdict.culprit!;
  }
  return null;
}
const ESCAPED_SQL_DETAIL_PHP = (culprit: string) =>
  `Escaped value '${culprit}' is placed outside a quoted string literal (an unquoted numeric position or an identifier) — string-escaping only neutralizes characters that break out of a quoted literal`;

/** `$file['name']` / `$_FILES['f']['name']` (or a local built from it, one or two hops back): the client's file name. */
function mentionsClientFilenamePHP(n: SyntaxNode, at: SyntaxNode, depth = 0): boolean {
  if (/\[\s*['"]name['"]\s*\]/.test(n.text) && !/pathinfo\s*\(/.test(n.text)) return true;
  if (depth >= 2) return false;
  return findAllNodes(n, "variable_name").some(v => {
    const nm = variableBareName(v);
    const def = nm ? lastAssignmentPHP(nm, at) : null;
    return !!def && def !== n && mentionsClientFilenamePHP(def, at, depth + 1);
  });
}

/**
 * The PHP built-in a call names, or null. `system()` and `\\system()` both name the global built-in; a name qualified with
 * a namespace (`\\App\\system()`) does not; and when the file's own namespace (or the file) defines a function of that
 * name, the call is to THAT function, not the built-in.
 */
function builtinFunctionNamePHP(node: SyntaxNode, ctx: EngineCtx): string | null {
  const fn = node.childForFieldName("function");
  if (fn?.type !== "name" && fn?.type !== "qualified_name") return null;
  const written = fn.text;
  const global = written.startsWith("\\") ? written.slice(1) : written;
  if (global.includes("\\")) return null;
  if (!written.startsWith("\\") && calleeKeysPHP(node, ctx).length > 0) return null;   // a user function of that name wins
  return global;
}

/**
 * Is `arg` a concatenation that starts with a literal directory prefix (`'/files/' . $f`), where every request-derived
 * variable in it was refused earlier in the function when it contains ".." (an `if` whose condition tests that
 * variable for ".." and whose body leaves the function)?
 */
function dotDotRejectedUnderPrefixPHP(arg: SyntaxNode, at: SyntaxNode): boolean {
  const parts = phpConcatOperands(arg);
  if (!parts || parts.length < 2) return false;
  const lead = phpStringValue(parts[0]);
  if (lead === null || !/[\\/]$/.test(lead)) return false;
  const vars = parts.slice(1).flatMap(x => variableNamesIn(x));
  if (vars.length === 0) return false;
  const body = enclosingFunctionBodyPHP(at) ?? rootOfPHPNode(at);
  return vars.every(v => findAllNodes(body, "if_statement").some(st => {
    const cond = st.childForFieldName("condition");
    if (!cond || cond.endIndex > at.startIndex || !statementTerminatesPHP(st.childForFieldName("body"))) return false;
    return findAllNodes(cond, "function_call_expression").some(c =>
      /^(?:str_contains|strpos|stripos|strstr|substr_count)$/i.test(c.childForFieldName("function")?.text ?? "")
      && argListOfPHP(c).some(a => a.type === "variable_name" && variableBareName(a) === v)
      && argListOfPHP(c).some(a => phpStringValue(a) === ".."));
  }));
}

function checkFunctionCallSink(node: SyntaxNode, ctx: EngineCtx, taintMask: TaintMaskFnPHP, env: Env) {
  const fnNode = node.childForFieldName("function");
  const fnName = builtinFunctionNamePHP(node, ctx);
  if (!fnName) return;
  const sinkModel = sinkModelFor("php", fnName);
  const args = argListOfPHP(node);
  const argMasks = args.map(a => taintMask(a, env));
  const combined = argMasks.reduce((m, x) => m | x, 0);
  // Any bit (taint OR shadow): a value that was tainted and then sanitized
  // must still reach fire() so the suppression gets recorded.
  const firstIdx = argMasks.findIndex(m => m !== 0);
  if (firstIdx < 0) return;
  const sourceExpr = args[firstIdx].text;
  // Each sink is gated on ITS OWN class (htmlspecialchars no longer hides a
  // SQL/command/path sink); tainted-then-positively-cleared records a
  // suppression instead (regex-layer veto).
  const fire = (id: AstTaintPHPId, mask: number = combined, source: string = sourceExpr) => {
    const cls = classOf(id);
    if (mask & cls) emit(ctx, id, node, source, fnName);
    else if (wasCleared(mask, cls)) ctx.suppressed?.push({ id, line: lineOf(node) });
  };
  // Only the argument that can be exploited (the command, the path, the query text, the header line), with
  // taint confined to the others recorded as a positive proof so the regex layer's duplicate is dropped too.
  const fireArg = (id: AstTaintPHPId, idx: number) => {
    if (!args[idx]) return;
    // `'/files/' . $f` where the request value was refused if it contains "..": the fixed directory prefix leaves no
    // absolute path to escape with. (The same check on a value used AS the path proves nothing: `/etc/passwd` has no "..".)
    if (id === "path-traversal" && dotDotRejectedUnderPrefixPHP(args[idx], node)) {
      if (argMasks[idx] & classOf(id)) ctx.suppressed?.push({ id, line: lineOf(node) });
      return;
    }
    fire(id, argMasks[idx], args[idx].text);
    if (!(argMasks[idx] & classOf(id)) && argMasks.some((m, i) => i !== idx && (m & ALL))) ctx.suppressed?.push({ id, line: lineOf(node) });
  };

  // extract($input): every key becomes a local variable -- the request can overwrite $isAdmin, $sql, ...
  // (EXTR_SKIP keeps existing variables; an EXTR_PREFIX_* flag puts the request's keys in their own namespace)
  // (an array literal with fixed keys -- `['color' => $in]` -- can only set those keys)
  const extractedLiteralKeys = (n: SyntaxNode | undefined): boolean => {
    const def = n?.type === "variable_name" ? lastAssignmentPHP(variableBareName(n) ?? "", node) : n;
    return def?.type === "array_creation_expression" && findAllNodes(def, "array_element_initializer").every(el => el.namedChildren.length === 2 && phpStringValue(el.namedChildren[0]!) !== null);
  };
  if (fnName === "extract" && args[0] && (argMasks[0] & ALL) && !/EXTR_SKIP|EXTR_PREFIX_/.test(args[1]?.text ?? "") && !extractedLiteralKeys(args[0])) {
    emit(ctx, "variable-overwrite", node, args[0].text, "extract", undefined,
      `extract(${args[0].text.slice(0, 40)}) turns attacker-chosen keys into local variables — any variable in scope ($isAdmin, $query, ...) can be overwritten; read the expected keys explicitly`);
  }
  // move_uploaded_file($tmp, $dir . $file['name']): saved under the name (and extension) the client sent
  if (fnName === "move_uploaded_file" && args[1] && mentionsClientFilenamePHP(args[1], node)) {
    emit(ctx, "insecure-file-upload", node, args[1].text, "move_uploaded_file", undefined,
      "The upload is stored under the client's own file name — any extension (a .php the server then runs) and, unless cleaned, any directory; generate the name server-side and allowlist the type");
  }

  if (SSRF_FUNCTIONS_PHP.has(fnName)) {
    fireArg("ssrf", 0);
  } else if (fnName === "response" && args[0] && args[0].type !== "array_creation_expression" && !/^\\?(?:json_encode|wp_json_encode)\s*\(/.test(args[0].text)) {
    // Laravel response($content): served as text/html
    fireArg("xss", 0);
  } else if (fnName === "wp_redirect" || fnName === "redirect") {
    // wp_redirect($url) / CodeIgniter / Laravel `redirect($url)`: the Location the client is sent to (an array is a route spec)
    if (args[0]?.type !== "array_creation_expression") fireArg("open-redirect", 0);
  } else if (fnName === "printf" || fnName === "vprintf") {
    // printf("<b>%s</b>", $x): the values are written into the page
    const m = argMasks.slice(1).reduce((a, x) => a | x, 0);
    const cls = classOf("xss");
    if (m & cls) emit(ctx, "xss", node, args[argMasks.findIndex((x, i) => i > 0 && (x & cls))].text, fnName);
    else if (wasCleared(m, cls)) ctx.suppressed?.push({ id: "xss", line: lineOf(node) });
  } else if (SQL_FUNCTIONS.has(fnName)) {
    const culprit = escapedSqlInWrongPositionPHP(node, args, argMasks, taintMask, env);
    // mysqli_query($link, $sql) / pg_query([$conn,] $sql) / mysql_query($sql[, $link])
    if (culprit) emit(ctx, "sql-injection", node, culprit.text, fnName, undefined, ESCAPED_SQL_DETAIL_PHP(culprit.text));
    else fireArg("sql-injection", SQL_TEXT_FIRST_PHP.has(fnName) || args.length < 2 ? 0 : 1);
  } else if (CMD_FUNCTIONS.has(fnName)) {
    // exec($cmd, &$output, &$code) / popen($cmd, $mode) / proc_open($cmd, $spec, &$pipes): the command only. proc_open
    // with an ARRAY runs the program directly (no shell parses it): a request value is then an argument, not a command.
    const first = args[0] && (args[0].type === "variable_name" ? lastAssignmentPHP(variableBareName(args[0]) ?? "", node) ?? args[0] : args[0]);
    const argvForm = fnName === "proc_open" && first?.type === "array_creation_expression";
    if (argvForm) {
      // only the PROGRAM (element 0) is a command; the rest are argv entries
      const progEl = findAllNodes(first!, "array_element_initializer")[0];
      const prog = progEl?.namedChildren[progEl.namedChildren.length - 1];
      if (prog && (taintMask(prog, env) & classOf("command-injection"))) emit(ctx, "command-injection", node, prog.text, fnName);
    } else fireArg("command-injection", 0);
  } else if (fnName === "unserialize" || fnName === "igbinary_unserialize") {
    // ['allowed_classes' => false] / [...a list]: no object of an arbitrary class can be built -- no gadget chain. A
    // payload whose HMAC was checked with hash_equals() first came from this server.
    if (/['"]allowed_classes['"]\s*=>\s*(?:false|\[|array\s*\()/i.test(args[1]?.text ?? "") || hmacVerifiedBeforePHP(node, args[0])) {
      ctx.suppressed?.push({ id: "insecure-deserialization", line: lineOf(node) });
    } else {
      fireArg("insecure-deserialization", 0);
    }
  } else if (fnName === "include" || fnName === "require" || fnName === "include_once" || fnName === "require_once") {
    // Dead in practice -- confirmed directly that plain `include $x;` is a
    // distinct language-construct node (include_expression), never a
    // function_call_expression -- kept as a harmless defensive fallback
    // only, matching checkIncludeExpressionSink below for the real path.
    fire("file-inclusion");
  } else if (sinkModel) {
    // stream reads, sockets, curl (models/sinks.ts)
    const id = sinkModel.model.rule as AstTaintPHPId;
    for (const p of sinkModel.positions) {
      if (sinkModel.model.args.select === "url-wrapper") {
        // The path only -- not fopen's mode. PHP's URL wrappers make these fetch `http://...` too: after a URL scheme the
        // value picks the request (SSRF); after a local path prefix, the file; a value starting the argument picks either.
        const lead = args[p] ? leadingLiteralPHP(args[p]) : "";
        if (!/^[a-z][a-z0-9+.-]*:\/\//i.test(lead)) fireArg("path-traversal", p);
        if (lead === "" || /^(?:https?|ftps?):\/\//i.test(lead)) fireArg(id, p);
      } else if (sinkModel.model.args.select === "curl-option") {
        // curl_setopt($ch, OPTION, $value): only options that choose WHERE the request goes. POSTFIELDS,
        // HTTPHEADER, USERAGENT... are sent to that destination, so tainting them is not SSRF.
        const valueIdx = curlDestinationValueIdx(args, p - 1);
        if (valueIdx >= 0) fireArg(id, valueIdx);
        else if (valueIdx === -1 && argMasks.some(m => m & ALL)) ctx.suppressed?.push({ id, line: lineOf(node) });
      } else {
        fireArg(id, p);
      }
    }
  } else if (fnName === "file_put_contents" || PATH_FIRST_ARG_PHP.has(fnName)) {
    // The path only -- not the data file_put_contents writes, nor mkdir's mode.
    fireArg("path-traversal", 0);
  } else if (PATH_TWO_ARGS_PHP.has(fnName)) {
    // copy($from, $to) / rename / link / symlink: either path; move_uploaded_file($tmp, $dest): the destination
    if (fnName !== "move_uploaded_file") fireArg("path-traversal", 0);
    fireArg("path-traversal", 1);
  } else if (fnName === "header") {
    // header("Location: " . $tainted) is open-redirect; header("X-Anything:
    // " . $tainted) for any other header name is header-injection -- same
    // call, discriminated purely by the literal string prefix of the header
    // line (args[0]; $replace and $response_code choose nothing).
    fireArg(/^["']?\s*Location\s*:/i.test(args[0]?.text ?? "") ? "open-redirect" : "header-injection", 0);
  } else if (fnName === "error_log" || fnName === "syslog") {
    // error_log($msg) / syslog($priority, $msg): a CR/LF in the message forges a separate log entry
    fireArg("log-injection", fnName === "syslog" ? 1 : 0);
  } else if (fnName === "ldap_search" || fnName === "ldap_list" || fnName === "ldap_read") {
    // ldap_search / ldap_list / ldap_read ($link, $base_dn, $filter): the filter is args[2]; a request value spliced into the base DN
    // (`"ou=$ou,dc=example,dc=com"`) is DN injection and chooses which subtree is searched.
    if (args.length >= 3) fire("ldap-injection", argMasks[2], args[2].text);
    if (args.length >= 2 && (argMasks[1] & classOf("ldap-injection"))) fire("ldap-injection", argMasks[1], args[1].text);
  } else if (/^ldap_(?:bind|add|modify|mod_replace|mod_add|mod_del|modify_batch|delete|compare|rename)$/.test(fnName)) {
    // ($link, $dn, ...): the entry the operation acts on (or binds as) is named by the DN
    if (args.length >= 2 && (argMasks[1] & classOf("ldap-injection"))) fire("ldap-injection", argMasks[1], args[1].text);
  } else if (fnName === "eval" || fnName === "assert") {
    // assert("<string>") evaluates its argument as PHP (before PHP 8)
    fireArg("eval-exec", 0);
  } else if (CALLABLE_ARG_PHP.has(fnName)) {
    // the callable itself: a request value names any function (system, passthru, ...)
    fireArg("eval-exec", CALLABLE_ARG_PHP.get(fnName)!);
  } else if (fnName === "create_function") {
    fireArg("eval-exec", 1);
  } else if (fnName === "preg_replace" && /^(['"])([^\w\s\\])[\s\S]*\2[a-zA-Z]*e[a-zA-Z]*\1$/.test(args[0]?.text ?? "")) {
    // the /e modifier evaluates the replacement as PHP code
    fireArg("eval-exec", 1);
  } else if ((fnName === "preg_match" || fnName === "preg_match_all" || fnName === "preg_replace" || fnName === "preg_replace_callback" || fnName === "preg_split")
             && args[0] && (argMasks[0] & ALL)) {
    // The PATTERN itself (not the subject/data being matched) is attacker-controlled.
    fire("redos", argMasks[0], args[0].text);
  }
}

const CURL_DESTINATION_OPTIONS = /^CURLOPT_(?:URL|PROXY|PROXYPORT|CONNECT_TO|RESOLVE|UNIX_SOCKET_PATH|INTERFACE)$/;

/**
 * For a curl setopt call whose option is at `optIdx`: the value's index when the option chooses the destination
 * (or can't be read -- a variable option is treated as one, conservatively); -1 when it is a literal CURLOPT_*
 * that doesn't (POSTFIELDS, HTTPHEADER, ...); -2 when there is no value argument.
 */
function curlDestinationValueIdx(args: SyntaxNode[], optIdx: number): number {
  if (!args[optIdx + 1]) return -2;
  const opt = args[optIdx].text.replace(/^\\/, "");
  if (!/^CURLOPT_[A-Z0-9_]+$/.test(opt)) return optIdx + 1;
  return CURL_DESTINATION_OPTIONS.test(opt) ? optIdx + 1 : -1;
}

// `include`/`require` are actual language constructs in PHP's grammar
// (`include_expression`/`require_expression`), not function calls -- a
// real, confirmed structural difference from every other sink in this
// table, handled separately.
function checkIncludeExpressionSink(node: SyntaxNode, ctx: EngineCtx, taintMask: TaintMaskFnPHP, env: Env) {
  const target = node.namedChildren[0];
  if (!target) return;
  const m = taintMask(target, env);
  const cls = classOf("file-inclusion");
  if (m & cls) emit(ctx, "file-inclusion", node, target.text, node.type);
  else if (wasCleared(m, cls)) ctx.suppressed?.push({ id: "file-inclusion", line: lineOf(node) });
}

/** `$twig` / `$latte` / `$smarty`, or a variable assigned `new Twig\Environment(...)` / `new Latte\Engine` / `new Smarty`. */
function isTemplateEnginePHP(receiver: SyntaxNode | null | undefined, ctx: EngineCtx): boolean {
  if (receiver?.type !== "variable_name") return false;
  const name = variableBareName(receiver);
  if (!name) return false;
  if (/^(?:twig|latte|smarty|mustache|plates|blade)$/i.test(name)) return true;
  const cls = ctx.varTypes.get(name) ?? new RegExp(`\\$${name}\\s*=\\s*new\\s+\\\\?([\\w\\\\]+)`).exec(ctx.content)?.[1] ?? "";
  return /(?:^|\\)(?:Twig\\Environment|Twig_Environment|Latte\\Engine|Smarty|Mustache_Engine|Mustache\\Engine|League\\Plates\\Engine)$/.test(cls);
}

/** A builder fragment is injectable when it is tainted text, or an array with a tainted entry that has no key (a raw condition) or a tainted key (a column). */
function sqlFragmentTaintedPHP(arg: SyntaxNode, taintMask: TaintMaskFnPHP, env: Env): boolean {
  const cls = classOf("sql-injection");
  if (arg.type !== "array_creation_expression") return (taintMask(arg, env) & cls) !== 0;
  for (const el of arg.namedChildren) {
    if (el?.type !== "array_element_initializer") continue;
    const parts = el.namedChildren.filter((c): c is SyntaxNode => !!c);
    if (parts.length === 1 && (taintMask(parts[0], env) & cls)) return true;
    if (parts.length === 2 && (taintMask(parts[0], env) & cls)) return true;
  }
  return false;
}

function checkMemberCallSink(node: SyntaxNode, ctx: EngineCtx, taintMask: TaintMaskFnPHP, env: Env) {
  const methodName = node.childForFieldName("name")?.text;
  if (!methodName) return;
  const receiverText = node.namedChildren[0]?.text ?? "";
  const sinkModel = sinkModelFor("php", `${receiverText}.${methodName}`);
  const args = argListOfPHP(node);
  const argMasks = args.map(a => taintMask(a, env));
  const combined = argMasks.reduce((m, x) => m | x, 0);
  const firstIdx = argMasks.findIndex(m => m !== 0);
  if (firstIdx < 0) return;
  const sourceExpr = args[firstIdx].text;
  const fire = (id: AstTaintPHPId, sink: string = methodName) => {
    const cls = classOf(id);
    if (combined & cls) emit(ctx, id, node, sourceExpr, sink);
    else if (wasCleared(combined, cls)) ctx.suppressed?.push({ id, line: lineOf(node) });
  };
  // Only argument `idx` can be exploited (the query text, the template source, the filter): see
  // checkFunctionCallSink's fireArg.
  const fireArg = (id: AstTaintPHPId, idx: number, sink: string = methodName) => {
    if (!args[idx]) return;
    const cls = classOf(id);
    if (argMasks[idx] & cls) emit(ctx, id, node, args[idx].text, sink);
    else if (wasCleared(argMasks[idx], cls) || argMasks.some((m, i) => i !== idx && (m & ALL))) ctx.suppressed?.push({ id, line: lineOf(node) });
  };
  if (SQL_CALL_TAILS.has(methodName)) {
    // Receiver-type-aware discrimination (mirrors astTaintCSharp.ts's
    // ctx.varTypes-based checkCallSink) -- ->query()/->exec()/->prepare()
    // is only really SQL injection when the receiver isn't something else
    // entirely that happens to share the method name, e.g. DOMXPath::query().
    const receiver = node.namedChildren[0];
    const receiverName = receiver?.type === "variable_name" ? variableBareName(receiver) : null;
    if (methodName === "query" && receiverName && ctx.varTypes.get(receiverName) === "DOMXPath") {
      fireArg("xpath-injection", 0);
    } else {
      const culprit = escapedSqlInWrongPositionPHP(node, args, argMasks, taintMask, env);
      // ->query($sql[, $fetchMode...]) / ->exec($sql) / ->prepare($sql[, $options]): the SQL text only
      if (culprit) emit(ctx, "sql-injection", node, culprit.text, methodName, undefined, ESCAPED_SQL_DETAIL_PHP(culprit.text));
      else fireArg("sql-injection", 0);
    }
  } else if (SQL_TEXT_METHODS_PHP.has(methodName) && args[0]) {
    fireArg("sql-injection", 0);
  } else if (SQL_FRAGMENT_METHODS_PHP.has(methodName) && args[0] && sqlFragmentTaintedPHP(args[0], taintMask, env)) {
    emit(ctx, "sql-injection", node, args[0].text, methodName);
  } else if (FILE_SERVE_METHODS_PHP.has(methodName) && args[0] && /response|this|controller|result|sendfile/i.test(node.namedChildren[0]?.text ?? "")) {
    fireArg("path-traversal", 0);
  } else if (methodName === "execute" && args[0] && args[0].type !== "array_creation_expression" && /conn|db|adapter|database|pdo/i.test(node.namedChildren[0]?.text ?? "")) {
    // $connection->execute($sql) (CakePHP, Laminas): a statement; a prepared statement's ->execute() takes its bound values (an array)
    fireArg("sql-injection", 0);
  } else if (REDIRECT_METHODS_PHP.has(methodName) && args[0] && args[0].type !== "array_creation_expression"
             || methodName === "to" && args[0] && /redirect/i.test(node.namedChildren[0]?.text ?? "")) {
    fireArg("open-redirect", 0);
  } else if (methodName === "withHeader" && /^['"]location['"]$/i.test(args[0]?.text ?? "") && args[1]) {
    fireArg("open-redirect", 1);
  } else if ((methodName === "setContent" || methodName === "setContents" || methodName === "setBody") && /response|result|raw/i.test(node.namedChildren[0]?.text ?? "") && args[0]) {
    fireArg("xss", 0);
  } else if (methodName === "write" && /getBody\(\)$/.test((node.namedChildren[0]?.text ?? "").replace(/\s+/g, "")) && args[0]
             && !/^\\?(?:json_encode|wp_json_encode)\s*\(/.test(args[0].text)) {
    // Slim / PSR-7 `$response->getBody()->write($html)`
    fireArg("xss", 0);
  } else if ((HTTP_VERBS_PHP.has(methodName) || methodName === "request" || methodName === "requestAsync") && args.length > 0
             && (/(?:client|guzzle|http)\w*(?:\(\))?$/i.test((node.namedChildren[0]?.text ?? "").replace(/\s+/g, ""))
                 || /Client$/.test(ctx.varTypes.get(variableBareName(node.namedChildren[0] as SyntaxNode) ?? "") ?? ""))) {
    // Guzzle / Symfony HttpClient / Drupal::httpClient(): get($url) / request($method, $url)
    fireArg("ssrf", methodName === "request" || methodName === "requestAsync" ? 1 : 0);
  } else if (PHP_LOG_METHODS.has(methodName) && /^\$?(?:this->)?_?(?:\w*logger|log)$/i.test(node.namedChildren[0]?.text ?? "")) {
    // $logger->warning("login failed for " . $user) (PSR-3 / Monolog): the message; a context array is structured
    fireArg("log-injection", 0);
  } else if (NOSQL_CALL_TAILS.has(methodName) && (
    // findOne / updateOne / deleteOne / findMany are MongoDB-shaped names; plain find() / remove() is a cache, a
    // repository, an Eloquent model -- those need a Mongo receiver or a Mongo mention in the file
    !(methodName === "find" || methodName === "remove")
    || /coll|mongo/i.test(node.namedChildren[0]?.text ?? "")
    || /mongo/i.test(ctx.root?.text ?? "mongo")
    || /\$_(?:GET|POST|REQUEST|COOKIE)\b/.test(ctx.root?.text ?? "$_GET"))) {
    // ->find($filter[, $options]): the filter document only -- options (projection, sort, limit) query nothing.
    fireArg("nosql-injection", 0);
  } else if (methodName === "createTemplate" || methodName === "renderString" || methodName === "fetchFromString") {
    // the template SOURCE -- context variables passed alongside are rendered as data
    fireArg("ssti", 0);
  } else if (/^(?:render|renderToString|display|fetch|load|loadTemplate)$/.test(methodName) && isTemplateEnginePHP(node.namedChildren[0], ctx)) {
    // $twig->render($name) / $latte->renderToString($tpl) / $smarty->display($tpl): the request picks the template
    // itself (a string loader compiles it as source; a filesystem loader reads whatever path it names)
    fireArg("ssti", 0);
  } else if (sinkModel?.model.args.select === "curl-option") {
    // $curl->setopt(OPTION, $value): the same destination-only rule as curl_setopt($ch, OPTION, $value) (models/sinks.ts)
    const id = sinkModel.model.rule as AstTaintPHPId;
    for (const p of sinkModel.positions) {
      const valueIdx = curlDestinationValueIdx(args, p - 1);
      if (valueIdx >= 0) fireArg(id, valueIdx, sinkLabel(sinkModel.model, `${receiverText}.${methodName}`));
      else if (valueIdx === -1 && argMasks.some(m => m & ALL)) ctx.suppressed?.push({ id, line: lineOf(node) });
    }
  }
}

/**
 * `SomeResponse::html($markup)` / `SomeResponse::redirect($url)`: a response factory whose body is served as HTML or
 * whose argument becomes the Location -- the same sinks as echo and header("Location: ...").
 */
function checkResponseFactorySinkPHP(node: SyntaxNode, ctx: EngineCtx, taintMask: TaintMaskFnPHP, env: Env) {
  const cls = node.namedChildren[0]?.text ?? "";
  const method = node.childForFieldName("name")?.text ?? "";
  const sargs = argListOfPHP(node);
  const cname = cls.replace(/^.*\\/, "");
  const fire = (id: AstTaintPHPId, idx: number, label: string) => {
    const a = sargs[idx];
    if (!a) return;
    const m = taintMask(a, env);
    if (m & classOf(id)) emit(ctx, id, node, a.text, label);
    else if (wasCleared(m, classOf(id))) ctx.suppressed?.push({ id, line: lineOf(node) });
  };
  // Phalcon models: Users::find("name = '$n'") / findFirst(["conditions" => "..."]) -- the string (or its conditions entry) is the WHERE clause
  if (/Phalcon/.test(ctx.content) && /^(?:find|findFirst|count|sum|average|maximum|minimum)$/.test(method) && sargs[0]) {
    const a = sargs[0];
    if (a.type !== "array_creation_expression") fire("sql-injection", 0, `${cname}::${method}`);
    else {
      for (const el of a.namedChildren) {
        const parts = el?.namedChildren.filter((c): c is SyntaxNode => !!c) ?? [];
        const key = parts.length === 2 ? phpStringValue(parts[0]) : "0";
        const val = parts[parts.length - 1];
        if (val && (key === "conditions" || key === "0" || key === "order" || key === "group" || key === "having") && (taintMask(val, env) & classOf("sql-injection"))) {
          emit(ctx, "sql-injection", node, val.text, `${cname}::${method}`);
        }
      }
    }
  }
  // Drupal: Markup::create($html) / FormattableMarkup / SafeMarkup::format: the string is rendered as already-safe HTML
  if (/^(?:Markup|SafeMarkup)$/.test(cname) && /^(?:create|format)$/.test(method)) fire("xss", 0, `${cname}::${method}`);
  // Eloquent / Yii / Doctrine statics: User::whereRaw("..."), User::findBySql("..."), User::orderBy($col), DB::select("..."), DB::statement(...), DB::raw(...)
  if (sargs[0] && !STATIC_NOT_A_MODEL_PHP.has(cname)) {
    if (cname === "DB" || cname === "Db") {
      if (/^(?:select|selectOne|statement|unprepared|raw|insert|update|delete|affectingStatement|scalar|cursor|selectFromWriteConnection)$/.test(method)) fire("sql-injection", 0, `${cname}::${method}`);
    } else if (SQL_TEXT_METHODS_PHP.has(method)) fire("sql-injection", 0, `${cname}::${method}`);
    else if (SQL_FRAGMENT_METHODS_PHP.has(method) && sqlFragmentTaintedPHP(sargs[0], taintMask, env)) emit(ctx, "sql-injection", node, sargs[0].text, `${cname}::${method}`);
  }
  if (cname === "Storage" && STORAGE_METHODS_PHP.has(method)) fire("path-traversal", 0, `Storage::${method}`);
  // Laravel facades: Http::get($url), Redirect::to($url), DB::select("...")
  if (cname === "Http" && /^(?:get|post|put|patch|delete|head)$/.test(method)) fire("ssrf", 0, `Http::${method}`);
  if (cname === "Redirect" && /^(?:to|away|secure)$/.test(method)) fire("open-redirect", 0, `Redirect::${method}`);
  if (!/Response$/.test(cls)) return;
  const id: AstTaintPHPId | null = /^html$/i.test(method) ? "xss" : /^redirect(?:To)?$/i.test(method) ? "open-redirect" : null;
  const arg = argListOfPHP(node)[0];
  if (!id || !arg) return;
  const m = taintMask(arg, env);
  if (m & classOf(id)) emit(ctx, id, node, arg.text, `${cls}::${method}`);
  else if (wasCleared(m, classOf(id))) ctx.suppressed?.push({ id, line: lineOf(node) });
}

/** The body of the function/method lexically enclosing \`node\`, or null (top-level code). */
/** Before `at`, in its function: `$mac = hash_hmac(..., $payload, ...)` and a `hash_equals(...)` that leaves on mismatch. */
function hmacVerifiedBeforePHP(at: SyntaxNode, payload: SyntaxNode | undefined): boolean {
  const v = payload?.type === "variable_name" ? payload.text : null;
  const body = enclosingFunctionBodyPHP(at);
  if (!v || !body) return false;
  const before = body.text.slice(0, at.startIndex - body.startIndex);
  const esc = v.replace(/\$/g, "\\$");
  const mac = new RegExp(`\\bhash_hmac\\s*\\(([^;]*${esc}\\b[^;]*)\\)\\s*;`).exec(before);
  if (!mac || !/if\s*\(\s*!\s*hash_equals\s*\([^;{]*\)\s*\)\s*\{?\s*(?:return|throw|exit|die)\b/.test(before)) return false;
  // the key must be a secret: not a literal, nor built only from literals in this function (`md5('changeme')`)
  const key = mac[1].split(",").pop()!.trim();
  const fromLiterals = (expr: string, depth: number): boolean => {
    if (/getenv|\$_ENV|\$_SERVER|\benv\s*\(|config\s*\(|constant\s*\(|file_get_contents|random_bytes/i.test(expr)) return false;
    const vars = [...expr.matchAll(/\$\w+/g)].map(m => m[0]);
    if (vars.length === 0) return true;
    if (depth >= 2) return false;
    return vars.every(name => {
      const def = new RegExp(`${name.replace(/\$/g, "\\$")}\\s*=\\s*([^;]*);`).exec(before);
      return !!def && fromLiterals(def[1], depth + 1);
    });
  };
  return !fromLiterals(key, 0);
}

function enclosingFunctionBodyPHP(node: SyntaxNode): SyntaxNode | null {
  for (let cur: SyntaxNode | null = node.parent; cur; cur = cur.parent) {
    if (cur.type === "function_definition" || cur.type === "method_declaration") return cur.childForFieldName("body") ?? null;
  }
  return null;
}

/** Was \`varName\` EVER assigned directly from a superglobal (\`$fn = $_POST['x'];\`) somewhere in \`body\`,
 * and NEVER assigned a closure/callable elsewhere? Deliberately narrow (favors precision): a callback
 * parameter that is simply CALLED, never itself assigned, doesn't match this at all (no false positive on
 * \`$cb($v)\` inside a normal higher-order helper) -- only a variable that's DEMONSTRABLY been overwritten
 * with raw request data, the real "attacker chooses which function runs" shape. */
function isEverAssignedFromSourcePHP(body: SyntaxNode | null, varName: string): boolean {
  if (!body) return false;
  let fromSource = false;
  let everCallable = false;
  for (const assign of findAllNodes(body, "assignment_expression")) {
    const left = assign.childForFieldName("left");
    if (left?.type !== "variable_name" || variableBareName(left) !== varName) continue;
    const right = assign.childForFieldName("right");
    if (!right) continue;
    if (right.type === "anonymous_function_creation_expression" || right.type === "arrow_function") { everCallable = true; continue; }
    if (isTaintSourceExprPHP(right) || isTypedRequestAccessorPHP(right)) { fromSource = true; continue; }
    if (right.type === "variable_name") {
      const nm = variableBareName(right);
      if (nm && SUPERGLOBAL_NAMES.has(nm)) fromSource = true;
    }
  }
  return fromSource && !everCallable;
}

/** \`$fn(...)\` where \`$fn\` itself holds an attacker-chosen function NAME (not a stored closure/callback --
 * see isEverAssignedFromSourcePHP's own docblock for why those are excluded). */
function checkDynamicCallSink(node: SyntaxNode, fnNode: SyntaxNode, ctx: EngineCtx, taintMask: TaintMaskFnPHP, env: Env) {
  const varName = variableBareName(fnNode);
  if (!varName) return;
  const m = taintMask(fnNode, env);
  // CONTROL alone (`in_array($c, ['Pdf', 'Csv'], true)` held) only picks WHICH allowed name runs
  if (!(m & ALL & ~SinkClass.CONTROL)) return;
  if (!isEverAssignedFromSourcePHP(enclosingFunctionBodyPHP(node), varName)) return;
  emit(ctx, "eval-exec", node, fnNode.text, "dynamic function call");
}

// ── Narrow validation guards ────────────────────────────────────────────────
// Same policy as every other engine: only unambiguous proofs that a bare
// variable is safe -- literal equality, membership in a literal array
// (`in_array`, `isset($allowed[$x])`), strict numeric checks (`is_numeric`,
// `ctype_digit`, `is_int`). NOT recognized: regex matches (`preg_match`),
// prefix checks, custom validators. PHP's LOOSE comparison (`==`, non-strict
// `in_array`, `switch`) treats a non-numeric string as equal to 0 on PHP < 8,
// so only STRING literals count for loose comparisons; strict comparisons
// (`===`, `!==`, `in_array(..., true)`, `match`) accept any literal.

const NUMERIC_CHECK_FUNCTIONS_PHP = new Set(["is_numeric", "ctype_digit", "is_int", "is_integer", "is_long", "is_float", "is_double", "is_bool"]);
const TERMINATING_CALLS_PHP = new Set(["die", "exit", "abort", "wp_die"]);

// PSR-3 / Monolog logger methods
const PHP_LOG_METHODS = new Set(["emergency", "alert", "critical", "error", "warning", "notice", "info", "debug", "log", "addInfo", "addWarning", "addError"]);

// ── Constant folding: a condition / switch subject that is a constant of its function ──
const PHP_SCOPE_RE = /^(?:function_definition|method_declaration|anonymous_function|arrow_function|program)$/;
/** `$num` -> `num`, 'abc' -> "abc": the shared C-family evaluator's syntax (env keys are bare names too). */
const phpConstText = (s: string) => s.replace(/'((?:[^'\\]|\\.)*)'/g, (_m, b: string) => `"${b.replace(/"/g, '\\"')}"`).replace(/\$([A-Za-z_]\w*)/g, "$1");
const PHP_CONST_DECL_RE = /(?<=^|[;{}(])\s*([A-Za-z_]\w*)\s*=(?![=>])\s*([^;]+);/g;
const phpWriteRe = (name: string) => new RegExp(`(?<![\\w.>$])${name}\\s*(?:[-+*/%.]?=(?![=>])|\\+\\+|--)|(?:\\+\\+|--)\\s*${name}\\b`, "g");
const PHP_IDENT_RE = /\$[A-Za-z_]\w*/g;
const PHP_ASSIGN_RE = /\$([A-Za-z_]\w*)\s*=(?![=>])/g;

function constValuePHP(node: SyntaxNode | null | undefined, ctx: EngineCtx): ConstVal | undefined {
  if (!node) return undefined;
  let scope: SyntaxNode | null = node.parent;
  while (scope && !PHP_SCOPE_RE.test(scope.type)) scope = scope.parent;
  const key = scope ? scope.startIndex : -1;
  ctx.constLocals ??= new Map();
  let locals = ctx.constLocals.get(key);
  if (!locals) ctx.constLocals.set(key, locals = scope ? constLocalsFromText(phpConstText(scope.text), PHP_CONST_DECL_RE, phpWriteRe) : new Map());
  return evalConstExpr(phpConstText(node.text), n => locals!.get(n));
}

function isStringLiteralPHP(n: SyntaxNode): boolean {
  if (n.type === "string") return true;
  // a double-quoted string with no interpolation
  return n.type === "encapsed_string" && n.namedChildren.every(c => !!c && (c.type === "string_content" || c.type === "escape_sequence"));
}

function isLiteralPHP(n: SyntaxNode): boolean {
  if (n.type === "parenthesized_expression") return !!n.namedChildren[0] && isLiteralPHP(n.namedChildren[0]);
  return isStringLiteralPHP(n) || n.type === "integer" || n.type === "float" || n.type === "boolean";
}

/** Every element a literal (string-only when `stringsOnly`, for LOOSE membership); `keys` checks array keys instead of values. */
function literalArrayPHP(n: SyntaxNode, opts: { keys?: boolean; stringsOnly?: boolean }): boolean {
  if (n.type !== "array_creation_expression") return false;
  const inits = n.namedChildren.filter((c): c is SyntaxNode => !!c && c.type === "array_element_initializer");
  if (inits.length === 0 || inits.length !== n.namedChildren.length) return false;
  const okLit = (x: SyntaxNode | null | undefined) => !!x && (opts.stringsOnly ? isStringLiteralPHP(x) : isLiteralPHP(x));
  return inits.every(i => {
    const parts = i.namedChildren.filter((c): c is SyntaxNode => !!c);
    if (opts.keys) return parts.length === 2 && okLit(parts[0]);
    return parts.length === 1 && okLit(parts[0]);
  });
}

/** An array whose KEYS the code fixed, whatever its values: `['name' => $_POST['name']]`, or
 * `array_intersect_key($_POST, $rules)` / `array_intersect_key($_POST, array_flip(['name', 'email']))` --
 * directly or through the variable it was last assigned to. */
function keysFixedPHP(n: SyntaxNode, root: SyntaxNode | undefined, depth = 0): boolean {
  if (isLiteralArrayRefPHP(n, root, { keys: true })) return true;
  if (n.type === "function_call_expression" && n.childForFieldName("function")?.text === "array_intersect_key") {
    const allowKeys = (a: SyntaxNode) => isLiteralArrayRefPHP(a, root, { keys: true }) ||
      (a.type === "function_call_expression" && a.childForFieldName("function")?.text === "array_flip" &&
       !!argListOfPHP(a)[0] && isLiteralArrayRefPHP(argListOfPHP(a)[0], root, {}));
    return argListOfPHP(n).slice(1).some(allowKeys);
  }
  if (n.type === "variable_name" && depth < 2) {
    const name = variableBareName(n);
    const def = name ? lastAssignmentPHP(name, n) : null;
    return !!def && keysFixedPHP(def, root, depth + 1);
  }
  return false;
}

/** A literal array node, or a `$var` / CONSTANT EVERY binding of which, file-wide, is one. */
function isLiteralArrayRefPHP(
  n: SyntaxNode, root: SyntaxNode | undefined, opts: { keys?: boolean; stringsOnly?: boolean },
): boolean {
  if (n.type === "array_creation_expression") return literalArrayPHP(n, opts);
  if (!root) return false;
  const isVar = n.type === "variable_name";
  const wanted = isVar ? variableBareName(n) : n.type === "name" ? n.text : null;
  if (!wanted) return false;
  const bindings: SyntaxNode[] = [];
  let opaque = false;
  const visit = (x: SyntaxNode) => {
    if (isVar && x.type === "assignment_expression") {
      const left = x.childForFieldName("left");
      const right = x.childForFieldName("right");
      if (left?.type === "variable_name" && variableBareName(left) === wanted) { if (right) bindings.push(right); else opaque = true; }
      // `$allowed[] = $x` / `$allowed[k] = ...` mutates the array
      if (left?.type === "subscript_expression") {
        const base = left.namedChildren[0];
        if (base?.type === "variable_name" && variableBareName(base) === wanted) opaque = true;
      }
    } else if (isVar && x.type === "augmented_assignment_expression") {
      const left = x.childForFieldName("left");
      if (left?.type === "variable_name" && variableBareName(left) === wanted) opaque = true;
    } else if (!isVar && x.type === "const_element") {
      const nm = x.namedChildren[0];
      const val = x.namedChildren[1];
      if (nm?.text === wanted) { if (val) bindings.push(val); else opaque = true; }
    }
    for (const c of x.namedChildren) if (c) visit(c);
  };
  visit(root);
  return !opaque && bindings.length > 0 && bindings.every(b => b.type === "array_creation_expression" && literalArrayPHP(b, opts));
}

function invertPHP(g: Guard): Guard {
  return { ...g, holds: g.holds === "true" ? "false" : "true" };
}

/** The value `$url` a host/scheme check is about: `parse_url($url, PHP_URL_HOST)` itself, a variable bound to it, or
 * `$p['host']` (`?? ''`) of `$p = parse_url($url)`. Null otherwise. */
function parsedUrlSourcePHP(n: SyntaxNode, at: SyntaxNode): string | null {
  let cur = n;
  while (cur.type === "parenthesized_expression" && cur.namedChildren[0]) cur = cur.namedChildren[0]!;
  if (cur.type === "binary_expression" && cur.childForFieldName("operator")?.type === "??") cur = cur.childForFieldName("left") ?? cur;
  const fromCall = (call: SyntaxNode | null, part: string | null): string | null => {
    if (call?.type !== "function_call_expression" || call.childForFieldName("function")?.text !== "parse_url") return null;
    const [src, comp] = argListOfPHP(call);
    if (src?.type !== "variable_name") return null;
    if (part !== null ? part !== "host" : comp?.text !== "PHP_URL_HOST") return null;
    return variableBareName(src);
  };
  if (cur.type === "function_call_expression") return fromCall(cur, null);
  if (cur.type === "variable_name") { const nm = variableBareName(cur); return nm ? fromCall(lastAssignmentPHP(nm, at), null) : null; }
  if (cur.type === "subscript_expression") {
    const [base, idx] = cur.namedChildren;
    const nm = base?.type === "variable_name" ? variableBareName(base) : null;
    const key = idx ? phpStringValue(idx) : null;
    return nm && key ? fromCall(lastAssignmentPHP(nm, at), key) : null;
  }
  return null;
}

/**
 * The classes a "this sequence is not in the value" check makes safe: without `..` a path can't climb out of its
 * directory; without a quote the value can't close a quoted SQL/XPath string literal; without `<` it can't open a
 * tag. Null for any other substring -- it proves nothing.
 */
function substringGuardClearsPHP(sub: string): number | null {
  let clears = 0;
  // (no path / include clearing for "..": an absolute path `/etc/passwd` needs no ".." to leave the base directory)
  if (sub.includes("'") || sub.includes('"')) clears |= SinkClass.SQL | SinkClass.XPATH;
  if (sub.includes("<")) clears |= SinkClass.XSS;
  return clears || null;
}

/** The variable an equality check is about: `$x`, or `$x` under a case/whitespace normalizer (`strtolower($x)`). */
function guardedVariablePHP(n: SyntaxNode): string | null {
  if (n.type === "variable_name") return variableBareName(n);
  if (n.type === "function_call_expression" && /^(?:strtolower|strtoupper|mb_strtolower|mb_strtoupper|trim|ltrim|rtrim)$/i.test(n.childForFieldName("function")?.text ?? "")) {
    const a = argListOfPHP(n)[0];
    return a?.type === "variable_name" ? variableBareName(a) : null;
  }
  return null;
}

/**
 * Does the base a resolved path is prefix-checked against end at a directory boundary? `'/var/www/files/'`, or
 * `$base . '/'`, does; `'/var/www/files'` -- or another realpath() result, which never ends in a
 * slash -- also admits the sibling `/var/www/files-evil/...`. undefined when the base can't be seen (trusted, as before).
 */
function prefixEndsAtDirPHP(n: SyntaxNode | undefined, at: SyntaxNode, depth = 0): boolean | undefined {
  if (!n || depth > 2) return undefined;
  const lit = phpStringValue(n);
  if (lit !== null) return /[\\/]$/.test(lit);
  if (n.type === "binary_expression" && n.childForFieldName("operator")?.type === ".") return prefixEndsAtDirPHP(n.childForFieldName("right") ?? undefined, at, depth + 1);
  if (n.type === "function_call_expression" && n.childForFieldName("function")?.text === "realpath") return false;
  if (n.type === "variable_name") {
    const def = lastAssignmentPHP(variableBareName(n) ?? "", at);
    return def ? prefixEndsAtDirPHP(def, at, depth + 1) : undefined;
  }
  return undefined;
}

/** Was `$name` last bound to realpath(...) (so a prefix check on it confines the real file)? */
function isRealpathResultPHP(name: string, at: SyntaxNode): boolean {
  const def = lastAssignmentPHP(name, at);
  return def?.type === "function_call_expression" && def.childForFieldName("function")?.text === "realpath";
}

/** `$a[0]` / `$a['k']` -> "a[0]" / "a['k']": an environment key for one literal-indexed element. */
function elementKeyPHP(node: SyntaxNode): string | null {
  const [base, idx] = node.namedChildren;
  if (!base || !idx || base.type !== "variable_name") return null;
  if (idx.type !== "integer" && idx.type !== "string" && idx.type !== "encapsed_string") return null;
  if (idx.type === "encapsed_string" && idx.namedChildren.some(c => c && c.type !== "string_content")) return null;
  const name = variableBareName(base);
  return name ? `${name}[${idx.text}]` : null;
}

/** Before a condition's guards apply, give each literal-indexed element it mentions its own key (the array's
 * current taint), so a guard like is_numeric($octet[0]) has something to clear in the arm it protects. */
function seedElementKeysPHP(cond: SyntaxNode, env: Env, taintMask: TaintMaskFnPHP): void {
  const visit = (n: SyntaxNode) => {
    if (n.type === "subscript_expression") {
      const key = elementKeyPHP(n);
      if (key && !env.has(key)) { const m = taintMask(n, env); if (m) env.set(key, m); }
    }
    for (const c of n.namedChildren) if (c) visit(c);
  };
  visit(cond);
}

function guardsOfConditionPHP(cond: SyntaxNode, root: SyntaxNode | undefined): Guard[] {
  switch (cond.type) {
    case "parenthesized_expression": {
      const inner = cond.namedChildren[0];
      return inner ? guardsOfConditionPHP(inner, root) : [];
    }
    case "unary_op_expression": {
      if (cond.child(0)?.type !== "!") return [];
      const inner = cond.childForFieldName("argument") ?? cond.namedChildren[0];
      return inner ? guardsOfConditionPHP(inner, root).map(invertPHP) : [];
    }
    case "binary_expression": {
      const op = cond.childForFieldName("operator")?.type;
      const l = cond.childForFieldName("left");
      const r = cond.childForFieldName("right");
      if (!l || !r) return [];
      if (op === "&&" || op === "and") {
        const gs = [...guardsOfConditionPHP(l, root), ...guardsOfConditionPHP(r, root)].filter(g => g.holds === "true");
        return [...gs, ...combineUrlFacets(gs, "true")];
      }
      if (op === "||" || op === "or") {
        const lg = guardsOfConditionPHP(l, root), rg = guardsOfConditionPHP(r, root);
        // `$x == 'jpg' || $x == 'png'`: when it holds, $x is one of the literals
        const only = (gs: Guard[]) => (gs.length === 1 && gs[0].holds === "true" && gs[0].clears === undefined ? gs[0].name : null);
        if (only(lg) !== null && only(lg) === only(rg)) return [{ name: only(lg)!, holds: "true" }];
        const gs = [...lg, ...rg].filter(g => g.holds === "false");
        return [...gs, ...combineUrlFacets(gs, "false")];
      }
      const strict = op === "===" || op === "!==";
      const loose = op === "==" || op === "!=";
      // strpos($real, $base) === 0 after $real = realpath(...); strpos($x, '..') !== false
      const call = l.type === "function_call_expression" ? l : r.type === "function_call_expression" ? r : null;
      const other = call === l ? r : l;
      if ((strict || loose) && call?.childForFieldName("function")?.text === "strpos") {
        const [hay, needle] = argListOfPHP(call);
        const hayName = hay?.type === "variable_name" ? variableBareName(hay) : null;
        const whenEqual: "true" | "false" = op === "===" || op === "==" ? "true" : "false";
        if (hayName && other.text === "0" && isRealpathResultPHP(hayName, cond) && prefixEndsAtDirPHP(needle, cond) !== false) return [{ name: hayName, holds: whenEqual, clears: SinkClass.PATH | SinkClass.INCLUDE }];
        const sub = needle ? phpStringValue(needle) : null;
        // strpos($u, '/') === 0 is "starts with /"; strpos($u, '://') !== false is "contains ://" -- URL facets
        if (hayName && sub !== null && other.text === "0" && (sub === "/" || sub === "//")) {
          return urlPrefixFacets(hayName, sub, "starts").map(g => (whenEqual === "true" ? g : invertPHP(g)));
        }
        if (hayName && sub === "://" && other.text.toLowerCase() === "false") {
          // `!== false` holds when it is there (whenEqual "false" for !==)
          return urlPrefixFacets(hayName, sub, "contains").map(g => (whenEqual === "false" ? g : invertPHP(g)));
        }
        const clears = sub !== null ? substringGuardClearsPHP(sub) : null;
        // `!== false` holds when the sequence is there: safe on the other side
        if (hayName && clears && other.text.toLowerCase() === "false") return [{ name: hayName, holds: whenEqual, clears }];
      }
      // filter_var(...) === false / preg_match(...) !== false: the call's own guards, on the side it succeeded
      if ((strict || loose) && call && call.childForFieldName("function")?.text !== "strpos" && other.text.toLowerCase() === "false") {
        const succeededWhen: "true" | "false" = op === "!==" || op === "!=" ? "true" : "false";
        const gs = guardsOfConditionPHP(call, root);
        return succeededWhen === "true" ? gs : gs.map(invertPHP);
      }
      if (strict || loose) {
        const holdsWhenEqual: "true" | "false" = op === "===" || op === "==" ? "true" : "false";
        const litOk = (n: SyntaxNode) => (strict ? isLiteralPHP(n) : isStringLiteralPHP(n));
        const lName = guardedVariablePHP(l);
        const rName = guardedVariablePHP(r);
        if (lName && litOk(r)) return [{ name: lName, holds: holdsWhenEqual }];
        if (rName && litOk(l)) return [{ name: rName, holds: holdsWhenEqual }];
      }
      return [];
    }
    case "function_call_expression": {
      const fnNode = cond.childForFieldName("function");
      const fnName = fnNode?.type === "name" ? fnNode.text.toLowerCase() : null;
      const args = argListOfPHP(cond);
      if (!fnName || args.length === 0) return [];
      const a0 = args[0].type === "variable_name" ? variableBareName(args[0]) : null;
      if (NUMERIC_CHECK_FUNCTIONS_PHP.has(fnName) && a0) return [{ name: a0, holds: "true" }];
      // ctype_alnum($x): letters/digits only
      if (/^ctype_(?:alnum|alpha|xdigit|lower|upper)$/.test(fnName) && a0) return [{ name: a0, holds: "true" }];
      // preg_match('/^[a-z0-9_-]+$/', $x): an anchored alphabet
      if (fnName === "preg_match" && args.length >= 2 && args[1].type === "variable_name") {
        const body = delimitedPatternBody(args[0].text);
        const clears = body !== null ? anchoredPatternClears(body) : null;
        const nm = variableBareName(args[1]);
        if (nm && clears) return [{ name: nm, holds: "true", clears }];
      }
      // filter_var($ip, FILTER_VALIDATE_IP, FILTER_FLAG_NO_PRIV_RANGE | FILTER_FLAG_NO_RES_RANGE) after
      // $ip = gethostbyname(parse_url($url, PHP_URL_HOST)): $url names a public address (SSRF guard)
      if (fnName === "filter_var" && a0 && /FILTER_FLAG_NO_PRIV_RANGE/.test(args[2]?.text ?? "") && /FILTER_FLAG_NO_RES_RANGE/.test(args[2]?.text ?? "")) {
        const resolved = lastAssignmentPHP(a0, cond);
        const hostArg = resolved?.type === "function_call_expression" && resolved.childForFieldName("function")?.text === "gethostbyname" ? argListOfPHP(resolved)[0] : null;
        const src = hostArg ? parsedUrlSourcePHP(hostArg, cond) : null;
        if (src) return [{ name: a0, holds: "true" }, { name: src, holds: "true", clears: SinkClass.SSRF }];
      }
      // filter_var($x, FILTER_VALIDATE_IP|INT|...): what the validated value can't carry
      if (fnName === "filter_var" && a0) {
        const clears = sanitizerClears("php", "filter_var", args.map(a => a.text));
        if (clears) return [{ name: a0, holds: "true", clears }];
      }
      // str_starts_with($real, $base) after realpath(); str_contains($x, '..')
      if (fnName === "str_starts_with" && a0 && isRealpathResultPHP(a0, cond) && prefixEndsAtDirPHP(args[1], cond) !== false) return [{ name: a0, holds: "true", clears: SinkClass.PATH | SinkClass.INCLUDE }];
      // str_starts_with($u, '/') / ('//') / ('https://example.com/'), str_contains($u, '://'): URL facets
      if (fnName === "str_starts_with" && a0 && args[1] && phpStringValue(args[1]) !== null) return urlPrefixFacets(a0, phpStringValue(args[1])!, "starts");
      if (fnName === "str_contains" && a0 && args[1] && phpStringValue(args[1]) === "://") return urlPrefixFacets(a0, "://", "contains");
      if (fnName === "str_contains" && a0 && args[1]) {
        const sub = phpStringValue(args[1]);
        const clears = sub !== null ? substringGuardClearsPHP(sub) : null;
        if (clears) return [{ name: a0, holds: "false", clears }];
      }
      // hash_equals(hash_hmac($algo, $x, $key), $sig): $x is what the server signed
      if (fnName === "hash_equals" && args.length === 2) {
        for (const a of args) {
          const mac = a.type === "variable_name" ? lastAssignmentPHP(variableBareName(a) ?? "", cond) : a;
          if (mac?.type === "function_call_expression" && mac.childForFieldName("function")?.text === "hash_hmac") {
            const signed = argListOfPHP(mac)[1];
            const nm = signed?.type === "variable_name" ? variableBareName(signed) : null;
            if (nm) return [{ name: nm, holds: "true", clears: SinkClass.REDIRECT | SinkClass.SSRF | SinkClass.HEADER }];
          }
        }
      }
      // in_array(parse_url($url, PHP_URL_HOST), $allowedHosts): the URL's destination is vetted -- and a URL with one
      // of those hosts names no local file (a bare path has no host, php://filter's is "filter", file:// refuses a
      // remote host), so file_get_contents($url) can't read one either
      if (fnName === "in_array" && args.length >= 2 && isLiteralArrayRefPHP(args[1], root, { stringsOnly: true })) {
        const src = parsedUrlSourcePHP(args[0], cond);
        if (src) {
          return [...(a0 ? [{ name: a0, holds: "true" as const }] : []), { name: src, holds: "true", clears: SinkClass.SSRF | SinkClass.REDIRECT | SinkClass.PATH | SinkClass.INCLUDE }];
        }
      }
      // is_numeric($parts[0]) -- a literal-indexed element (see elementKeyPHP / seedElementKeysPHP)
      const el0 = args[0].type === "subscript_expression" ? elementKeyPHP(args[0]) : null;
      if (NUMERIC_CHECK_FUNCTIONS_PHP.has(fnName) && el0) return [{ name: el0, holds: "true" }];
      // in_array($x, ["a","b"], true) -- loose (no/false 3rd arg) needs string-only elements
      if (fnName === "in_array" && a0 && args.length >= 2) {
        const strict = args[2]?.type === "boolean" && args[2].text.toLowerCase() === "true";
        if (isLiteralArrayRefPHP(args[1], root, { stringsOnly: !strict })) return [{ name: a0, holds: "true" }];
      }
      // array_key_exists($x, $allowedMap) / isset($allowedMap[$x])
      if (fnName === "array_key_exists" && a0 && args.length === 2 && isLiteralArrayRefPHP(args[1], root, { keys: true, stringsOnly: true })) {
        return [{ name: a0, holds: "true" }];
      }
      if (fnName === "isset" && args.length === 1 && args[0].type === "subscript_expression") {
        const [base, idx] = args[0].namedChildren;
        if (base && idx?.type === "variable_name" && isLiteralArrayRefPHP(base, root, { keys: true, stringsOnly: true })) {
          const idxName = variableBareName(idx);
          if (idxName) return [{ name: idxName, holds: "true" }];
        }
      }
      return [];
    }
    default:
      return [];
  }
}

// ── Path-sensitive statement walk ───────────────────────────────────────────
// One walker serves the interprocedural summary builder (no closures,
// collects return masks) and the main scan (sink checks, closures walked in
// their own scope). Branches walk each arm on a CLONE of the env and join with
// may-taint OR (shared combinators in taint/taintCore.ts); an arm ending in
// return/throw/exit is dropped from the join, and code after a terminating
// statement is dead and not walked.

interface WalkOptsPHP {
  /** Walk closure / arrow-function bodies (main scan) or ignore them (summaries). */
  descendFunctions: boolean;
  /** Called for each `return expr`, with the env on that path. */
  onReturn?: (expr: SyntaxNode, env: Env, taintMask: TaintMaskFnPHP) => void;
}

function statementTerminatesPHP(n: SyntaxNode | null | undefined): boolean {
  if (!n) return false;
  if (n.type === "return_statement" || n.type === "exit_statement") return true;
  if (n.type === "expression_statement") {
    const e = n.namedChildren[0];
    if (e?.type === "throw_expression") return true;
    if (e?.type === "function_call_expression") {
      const fnNode = e.childForFieldName("function");
      return fnNode?.type === "name" && TERMINATING_CALLS_PHP.has(fnNode.text.toLowerCase());
    }
    return false;
  }
  if (n.type === "compound_statement" || n.type === "colon_block") return n.namedChildren.some(c => statementTerminatesPHP(c));
  if (n.type === "if_statement") {
    const body = n.childForFieldName("body");
    const alts = n.childrenForFieldName("alternative").filter((c): c is SyntaxNode => !!c);
    const hasElse = alts.some(a => a.type === "else_clause");
    return hasElse && statementTerminatesPHP(body) && alts.every(a => statementTerminatesPHP(a.childForFieldName("body")));
  }
  return false;
}

function variableNamesIn(n: SyntaxNode | null | undefined): string[] {
  if (!n) return [];
  return findAllNodes(n, "variable_name").map(v => variableBareName(v)).filter((v): v is string => !!v);
}

function paramNamesOfPHP(fn: SyntaxNode): string[] {
  const params = fn.childForFieldName("parameters");
  if (!params) return [];
  const names: string[] = [];
  for (const p of params.namedChildren) {
    const nm = p?.childForFieldName("name");
    if (nm?.type === "variable_name") { const b = variableBareName(nm); if (b) names.push(b); }
  }
  return names;
}

const NAMED_FUNCTION_NODES_PHP = new Set(["function_definition", "method_declaration"]);
const ANY_FUNCTION_NODES_PHP = new Set([...NAMED_FUNCTION_NODES_PHP, "anonymous_function_creation_expression", "arrow_function"]);

// Source -> sink trace resolver (see taintCore.ts's buildBackwardTraceGeneric docblock). No
// cross-file support here (PHP's is explicitly out of scope -- see crossFile.ts's own docblock), so
// the slice always stays inside this one file. Variable text already carries the `$` sigil (a
// variable_name node's own .text), matching buildBackwardTraceGeneric's shared identifier pattern.
function enclosingScopePHP(node: SyntaxNode): SyntaxNode | null {
  for (let cur: SyntaxNode | null = node.parent; cur; cur = cur.parent) if (ANY_FUNCTION_NODES_PHP.has(cur.type)) return cur;
  return null;
}
function assignmentsInPHP(scope: SyntaxNode): Array<{ name: string; position: number; rhsText: string; line: number }> {
  const out: Array<{ name: string; position: number; rhsText: string; line: number }> = [];
  const visit = (n: SyntaxNode) => {
    if (n !== scope && ANY_FUNCTION_NODES_PHP.has(n.type)) return; // a nested closure's own assignments aren't this scope's
    if (n.type === "assignment_expression") {
      const left = n.childForFieldName("left");
      const right = n.childForFieldName("right");
      // a variable, or a property of one (`$f->name = ...`, recorded under its whole path for a trace through `$f->name`)
      const named = left?.type === "variable_name" || (left?.type === "member_access_expression" && /^\$\w+(?:->\w+)+$/.test(left.text));
      if (named && right) out.push({ name: left!.text, position: n.startIndex, rhsText: right.text, line: lineOf(right) });
    }
    for (const c of n.namedChildren) if (c) visit(c);
  };
  visit(scope);
  return out;
}
const rootOfPHP = (n: SyntaxNode): SyntaxNode => { let c = n; while (c.parent) c = c.parent; return c; };
const PHP_FUNCTION_DECLS = new Set(["function_definition", "method_declaration"]);
const paramNamesPHP = (fn: SyntaxNode): string[] =>
  (fn.childForFieldName("parameters")?.namedChildren ?? []).filter((p): p is SyntaxNode => !!p && /parameter/.test(p.type))
    .map(p => p.childForFieldName("name")?.text ?? "");
/** Source -> sink trace resolver, with the interprocedural hooks: a parameter continues at a caller's argument (top-level
 * script code included -- its scope is the file), a call of a function of this file continues at its `return`. */
const phpTraceResolver: TraceResolver<SyntaxNode> = {
  enclosingScope: enclosingScopePHP, assignmentsIn: assignmentsInPHP,
  fileScope: rootOfPHP,
  position: n => n.startIndex, line: lineOf, text: n => n.text,
  scopeInfo: scope => {
    const name = PHP_FUNCTION_DECLS.has(scope.type) ? scope.childForFieldName("name")?.text : undefined;
    return name ? { name, params: paramNamesPHP(scope), line: lineOf(scope) } : null;
  },
  functionInfo: name => {
    // the walk only ever asks about a name it met in this file, so any node of the file finds the root -- the last
    // sink node seen is stashed for that (see phpTraceRoot)
    const root = phpTraceRoot;
    if (!root) return null;
    const fn = findAllNodes(root, "function_definition").concat(findAllNodes(root, "method_declaration")).find(d => d.childForFieldName("name")?.text === name);
    const body = fn?.childForFieldName("body");
    if (!fn || !body) return null;
    const returns: Array<{ text: string; position: number; line: number }> = [];
    const visit = (n: SyntaxNode) => {
      if (n !== body && ANY_FUNCTION_NODES_PHP.has(n.type)) return;
      if (n.type === "return_statement" && n.namedChildren[0]) { const e = n.namedChildren[0]; returns.push({ text: e.text, position: e.startIndex, line: lineOf(e) }); }
      for (const c of n.namedChildren) if (c) visit(c);
    };
    visit(body);
    return { scope: fn, params: paramNamesPHP(fn), line: lineOf(fn), returns };
  },
  callSitesOf: name => {
    const root = phpTraceRoot;
    if (!root) return [];
    return findAllNodes(root, "function_call_expression").concat(findAllNodes(root, "member_call_expression"))
      .filter(c => (c.childForFieldName("function") ?? c.childForFieldName("name"))?.text === name)
      .map(c => ({ scope: enclosingScopePHP(c) ?? root, position: c.startIndex, line: lineOf(c), text: c.text }));
  },
};
/** The file the trace being built belongs to (set by each trace build: the resolver is shared across files). */
let phpTraceRoot: SyntaxNode | null = null;

function createWalkerPHP(ctx: EngineCtx, opts: WalkOptsPHP) {
  const taintMask = makeTaintMaskPHP(ctx);
  const root = ctx.root;

  const walkStmts = (nodes: readonly (SyntaxNode | null)[], env: Env): boolean => {
    for (const c of nodes) if (c && walk(c, env)) return true; // dead code after a terminator is not walked
    return false;
  };

  const walkClosure = (fn: SyntaxNode, env: Env) => {
    const body = fn.childForFieldName("body");
    if (!body) return;
    let fenv: Env;
    if (fn.type === "arrow_function") {
      fenv = cloneEnv(env); // `fn` captures the enclosing scope by value
    } else {
      // A `function () use ($x)` closure sees ONLY its `use` variables.
      fenv = new Map();
      const use = fn.namedChildren.find(c => c?.type === "anonymous_function_use_clause");
      for (const name of variableNamesIn(use)) if (env.has(name)) fenv.set(name, env.get(name)!);
    }
    const closureParams = paramNamesOfPHP(fn);
    for (const p of closureParams) fenv.set(p, 0);
    // add_shortcode('tag', function ($atts, $content) { ... }): the attributes are whatever the post author (any contributor) typed
    const isShortcode = fn.parent?.parent?.parent?.type === "function_call_expression" && fn.parent.parent.parent.childForFieldName("function")?.text === "add_shortcode";
    if (isShortcode) for (const p of closureParams.slice(0, 2)) fenv.set(p, ALL);
    for (const p of slimArgsParamPHP(closureParams)) fenv.set(p, ALL);
    // a shortcode callback RETURNS the HTML WordPress puts in the page
    const wasShortcode = inShortcodeCallbackPHP;
    inShortcodeCallbackPHP = isShortcode;
    try { walk(body, fenv); } finally { inShortcodeCallbackPHP = wasShortcode; }
  };

  /** Bind every variable in an assignment/foreach target from `mask`. */
  const bindTargets = (target: SyntaxNode, mask: number, env: Env) => {
    for (const name of variableNamesIn(target)) env.set(name, mask);
  };

  const walk = (node: SyntaxNode, env: Env): boolean => {
    switch (node.type) {
      // Named functions/methods are walked separately, each in a fresh scope.
      case "function_definition":
      case "method_declaration":
      case "class_declaration":
        return false;

      case "anonymous_function_creation_expression":
      case "arrow_function":
        if (opts.descendFunctions) walkClosure(node, env);
        return false;

      case "program":
      case "compound_statement":
      case "colon_block":
        return walkStmts(node.namedChildren, env);

      case "if_statement": {
        const branches: Branch[] = [];
        const cond = node.childForFieldName("condition");
        const body = node.childForFieldName("body");
        // a constant condition (no elseif to weigh): only the arm that runs
        const alts = node.childrenForFieldName("alternative").filter((a): a is SyntaxNode => !!a);
        const c0 = alts.every(a => a.type === "else_clause") ? constValuePHP(cond, ctx) : undefined;
        if (typeof c0 === "boolean") {
          if (cond) walk(cond, env);
          const elseBody = alts[0]?.childForFieldName("body") ?? null;
          const taken = c0 ? body : elseBody;
          const dead = c0 ? elseBody : body;
          const term = taken ? walk(taken, env) : false;
          if (dead) recordPrunedArm(env, dead.text, PHP_IDENT_RE, PHP_ASSIGN_RE);
          return term;
        }
        branches.push({
          visitCond: (e) => { if (cond) { walk(cond, e); seedElementKeysPHP(cond, e, taintMask); } },
          guards: () => (cond ? guardsOfConditionPHP(cond, root) : []),
          body: (e) => (body ? walk(body, e) : false),
        });
        for (const alt of node.childrenForFieldName("alternative")) {
          if (!alt) continue;
          const abody = alt.childForFieldName("body");
          if (alt.type === "else_if_clause") {
            const acond = alt.childForFieldName("condition");
            branches.push({
              visitCond: (e) => { if (acond) { walk(acond, e); seedElementKeysPHP(acond, e, taintMask); } },
              guards: () => (acond ? guardsOfConditionPHP(acond, root) : []),
              body: (e) => (abody ? walk(abody, e) : false),
            });
          } else if (alt.type === "else_clause") {
            branches.push({ body: (e) => (abody ? walk(abody, e) : false) });
          }
        }
        return walkIfChain(env, branches);
      }

      case "conditional_expression": {
        // `c ? a : b` -- arms are walked on cloned envs with the condition's guards
        const cond = node.childForFieldName("condition");
        const cons = node.childForFieldName("body");
        const alt = node.childForFieldName("alternative");
        walkIfChain(env, [
          {
            visitCond: (e) => { if (cond) { walk(cond, e); seedElementKeysPHP(cond, e, taintMask); } },
            guards: () => (cond ? guardsOfConditionPHP(cond, root) : []),
            body: (e) => { if (cons) walk(cons, e); return false; },
          },
          { body: (e) => { if (alt) walk(alt, e); return false; } },
        ]);
        return false;
      }

      case "foreach_statement": {
        const named = node.namedChildren.filter((c): c is SyntaxNode => !!c);
        const subject = named[0];
        const body = node.childForFieldName("body");
        const target = named.find((c, i) => i > 0 && c.id !== body?.id) ?? null;
        if (subject) walk(subject, env);
        const rmask = subject ? taintMask(subject, env) : 0;
        if (target) bindTargets(target, rmask, env);
        // `foreach ($fixedKeys as $k => $v)`: the key is one the code chose, only the value is the request's
        const keyVar = target?.type === "pair" && target.namedChildren[0]?.type === "variable_name" ? variableBareName(target.namedChildren[0]) : null;
        if (keyVar && subject && keysFixedPHP(subject, root)) {
          env.set(keyVar, 0);
          ctx.suppressed?.push({ id: "mass-assignment", line: lineOf(node) });   // the line-pattern's `foreach ... ->$k` guess
        }
        // `foreach ($s as $k => $v) { $t[$k] = $v; }` -- every entry of a tainted array is copied
        // into another one wholesale (an attacker can set keys the API never meant to expose).
        if ((rmask & ALL) && body) {
          const isPair = target?.type === "pair";
          const keyName = isPair && target!.namedChildren[0]?.type === "variable_name" ? variableBareName(target!.namedChildren[0]) : null;
          const valName = isPair
            ? (target!.namedChildren[1]?.type === "variable_name" ? variableBareName(target!.namedChildren[1]) : null)
            : (target?.type === "variable_name" ? variableBareName(target) : null);
          if (keyName && valName) {
            for (const asg of findAllNodes(body, "assignment_expression")) {
              const l = asg.childForFieldName("left");
              const r = asg.childForFieldName("right");
              if (l?.type !== "subscript_expression" || r?.type !== "variable_name" || variableBareName(r) !== valName) continue;
              const idx = l.namedChildren[1];
              if (idx?.type === "variable_name" && variableBareName(idx) === keyName && l.namedChildren[0]?.type === "variable_name") {
                emit(ctx, "mass-assignment", asg, subject?.text ?? "", "array merge");
              }
            }
          }
        }
        return walkLoop(env, (e) => (body ? walk(body, e) : false));
      }

      case "for_statement": {
        for (const f of ["initialize", "condition"]) for (const c of node.childrenForFieldName(f)) if (c) walk(c, env);
        const body = node.childForFieldName("body");
        const updates = node.childrenForFieldName("update");
        return walkLoop(env, (e) => {
          const t = body ? walk(body, e) : false;
          if (!t) for (const u of updates) if (u) walk(u, e);
          return t;
        });
      }

      case "while_statement": {
        const cond = node.childForFieldName("condition");
        if (cond) walk(cond, env);
        const body = node.childForFieldName("body");
        return walkLoop(env, (e) => (body ? walk(body, e) : false));
      }

      case "do_statement": {
        const body = node.childForFieldName("body");
        const cond = node.childForFieldName("condition");
        const term = walkLoop(env, (e) => (body ? walk(body, e) : false));
        if (cond) walk(cond, env);
        return term;
      }

      case "try_statement": {
        const body = node.childForFieldName("body");
        const finallyC = node.namedChildren.find(c => c?.type === "finally_clause");
        const catches = node.namedChildren
          .filter(c => c?.type === "catch_clause")
          .map(c => {
            const nm = c!.childForFieldName("name");
            const bind = nm ? variableNamesIn(nm) : [];
            const cbody = c!.childForFieldName("body");
            return { bind, body: (e: Env) => (cbody ? walk(cbody, e) : false) };
          });
        return walkTry(
          env,
          (e) => (body ? walk(body, e) : false),
          catches,
          finallyC ? (e) => { const fb = finallyC.childForFieldName("body"); return fb ? walk(fb, e) : false; } : undefined,
        );
      }

      case "switch_statement": {
        const cond = node.childForFieldName("condition");
        if (cond) walk(cond, env);
        const inner = cond?.type === "parenthesized_expression" ? cond.namedChildren[0] : cond;
        const subject = inner?.type === "variable_name" ? variableBareName(inner) : null;
        const clauses = (node.childForFieldName("body") ?? node).namedChildren
          .filter(c => c?.type === "case_statement" || c?.type === "default_statement");
        // `switch ($input) { case $expectedHash: ... }` compares each case with == -- the juggling the
        // binary_expression check below reports for `$input == $expectedHash`
        if (inner && (taintMask(inner, env) & ALL)) {
          const hashCase = clauses.map(cl => cl!.childForFieldName("value")).find(v => !!v && isHashValuePHP(v, ctx));
          if (hashCase) {
            emit(ctx, "type-juggling", node, inner.text, "switch", undefined,
              `switch compares input '${inner.text.slice(0, 40)}' with the hash '${hashCase.text.slice(0, 40)}' using == — PHP coerces types first ("0e1" == "0e2"); compare with hash_equals`);
          }
        }
        // switch on a constant: from the matching case through to the next break, when every case value is constant
        const sv = constValuePHP(inner, ctx);
        if (sv !== undefined) {
          const vals = clauses.map(cl => cl!.type === "default_statement" ? "default" : constValuePHP(cl!.childForFieldName("value"), ctx));
          if (vals.every(v => v !== undefined)) {
            let idx = vals.findIndex(v => v === sv);
            if (idx < 0) idx = vals.indexOf("default");
            const ran = new Set<number>();
            let term = false;
            for (let k = idx; k >= 0 && k < clauses.length; k++) {
              ran.add(k);
              const value = clauses[k]!.childForFieldName("value");
              const stmts = clauses[k]!.namedChildren.filter(c => !!c && c.id !== value?.id) as SyntaxNode[];
              if (walkStmts(stmts, env)) { term = true; break; }
              if (stmts.some(s => s.type === "break_statement")) break;
            }
            clauses.forEach((cl, k) => { if (!ran.has(k)) recordPrunedArm(env, cl!.text, PHP_IDENT_RE, PHP_ASSIGN_RE); });
            return term;
          }
        }
        return walkSwitch(env, clauses.map(cl => {
          const value = cl!.childForFieldName("value");
          const stmts = cl!.namedChildren.filter(c => !!c && c.id !== value?.id);
          return {
            isDefault: cl!.type === "default_statement",
            // `case "a":` (loose comparison: string literals only) -- inside, the subject IS that literal.
            pre: (e: Env) => { if (subject && value && isStringLiteralPHP(value)) applyGuards(e, [subject]); },
            body: (e: Env) => walkStmts(stmts, e),
          };
        }));
      }

      case "match_expression": {
        const cond = node.childForFieldName("condition");
        if (cond) walk(cond, env);
        const inner = cond?.type === "parenthesized_expression" ? cond.namedChildren[0] : cond;
        const subject = inner?.type === "variable_name" ? variableBareName(inner) : null;
        const arms = (node.childForFieldName("body") ?? node).namedChildren
          .filter(c => c?.type === "match_conditional_expression" || c?.type === "match_default_expression");
        walkSwitch(env, arms.map(arm => {
          const conds = (arm!.childForFieldName("conditional_expressions")?.namedChildren ?? []).filter((c): c is SyntaxNode => !!c);
          const result = arm!.childForFieldName("return_expression");
          return {
            isDefault: arm!.type === "match_default_expression",
            // `match` uses strict identity: inside an arm of literals the subject IS one of them.
            pre: (e: Env) => { if (subject && conds.length > 0 && conds.every(isLiteralPHP)) applyGuards(e, [subject]); },
            body: (e: Env) => { if (result) walk(result, e); return false; },
          };
        }));
        return false;
      }

      case "return_statement": {
        for (const c of node.namedChildren) if (c) walk(c, env);
        const v = node.namedChildren[0];
        if (v && inShortcodeCallbackPHP) {
          const m = taintMask(v, env);
          if (m & classOf("xss")) emit(ctx, "xss", node, v.text, "shortcode return");
          else if (wasCleared(m, classOf("xss"))) ctx.suppressed?.push({ id: "xss", line: lineOf(node) });
        }
        if (v) opts.onReturn?.(v, env, taintMask);
        return true;
      }

      case "exit_statement":
        for (const c of node.namedChildren) if (c) walk(c, env);
        return true;

      case "yield_expression": {
        for (const c of node.namedChildren) if (c) walk(c, env);
        opts.onReturn?.(node, env, taintMask);
        return false;
      }

      case "expression_statement": {
        // `<?= $x ?>`: a short echo tag is an echo whose statement follows the tag
        if (node.parent && (() => { const sib = node.parent!.children; const i = sib.findIndex(c => c?.id === node.id); return i > 0 && sib[i - 1]?.type === "php_tag" && sib[i - 1]!.text === "<?="; })()) {
          const e = node.namedChildren[0];
          const m = e ? taintMask(e, env) : 0;
          if (e && (m & classOf("xss"))) emit(ctx, "xss", node, e.text, "<?=");
          else if (wasCleared(m, classOf("xss"))) ctx.suppressed?.push({ id: "xss", line: lineOf(node) });
        }
        for (const c of node.namedChildren) if (c) walk(c, env);
        return statementTerminatesPHP(node);
      }

      default:
        break;
    }

    // Type juggling: `$id + 0 == 1`, `$token == $hash`, `strcmp($pw, $expected) == 0` -- PHP's loose comparison of
    // input with a number, a hash / token or strcmp's result ("0e1" == "0e2", strcmp(array, ...) is NULL == 0)
    if (node.type === "binary_expression") {
      const op = node.childForFieldName("operator")?.type;
      const l = node.childForFieldName("left"), r = node.childForFieldName("right");
      if ((op === "==" || op === "!=" || op === "<>") && l && r) {
        for (const [input, other] of [[l, r], [r, l]] as const) {
          // strcmp($input, ...) returns a number: the input is one of its arguments
          const isStrcmp = input.type === "function_call_expression" && /^(?:strcmp|strcasecmp|strncmp)$/.test(input.childForFieldName("function")?.text ?? "");
          // `md5($input) == $stored`: a digest of input is not tainted (hashing clears it) but is attacker-chosen all the same --
          // an input whose digest is "0e<digits>" equals every other "0e<digits>" under ==
          const isDigestOfInput = input.type === "function_call_expression" && /^(?:md5|sha1|crc32|hash)$/.test(builtinFunctionNamePHP(input, ctx) ?? "")
            && argListOfPHP(input).some(a => (taintMask(a, env) & ALL) !== 0);
          const tainted = isStrcmp ? argListOfPHP(input).some(a => taintMask(a, env) & ALL) : isDigestOfInput || (taintMask(input, env) & ALL) !== 0;
          if (!tainted) continue;
          const numeric = other.type === "integer" || other.type === "float" || /^-?\d+(?:\.\d+)?$/.test(other.text);
          // `$storedHash`, `$expected_token`, `md5(...)` -- a hash / secret by name, camelCase included
          // ...or one by origin: `$expected = hash('sha256', $pw)`, a helper that returns md5(...)
          const secretish = /(?:hash|token|secret|password|passwd|signature|hmac|digest|api_?key)/i.test(other.text) || /^(?:md5|sha1|crypt|hash)\s*\(/.test(other.text)
            || isHashValuePHP(other, ctx);
          const strcmpLike = /^(?:strcmp|strcasecmp|strncmp)\s*\(/.test(input.text) && numeric;
          // a digest of input against a number-looking string literal ("0e462097...") or against any value that isn't a
          // plain string literal (a stored hash, a variable); a non-numeric literal compares as text and is safe
          const stringLiteral = other.type === "string" || other.type === "encapsed_string";
          const digestLoose = isDigestOfInput && (!stringLiteral || /^['"]\s*[+-]?(?:0*\d+(?:\.\d*)?(?:e[+-]?\d+)?)\s*['"]$/i.test(other.text));
          if (numeric || secretish || strcmpLike || digestLoose) {
            emit(ctx, "type-juggling", node, input.text, op, undefined,
              `Loose comparison (${op}) of input '${input.text.slice(0, 40)}' with ${numeric ? "a number" : "a hash / secret"} — PHP coerces types first ("0e1" == "0e2", "1abc" == 1, strcmp(array, ...) == 0); use === / hash_equals`);
            break;
          }
        }
      }
    }

    // in_array($input, [1, 2, 3]) / array_search without the strict flag: a loose comparison against a list that holds numbers,
    // booleans or null ("1abc" == 1, "1e1" == "10", true == "any")
    if (node.type === "function_call_expression") {
      const fn = builtinFunctionNamePHP(node, ctx);
      if (fn === "in_array" || fn === "array_search") {
        const args = argListOfPHP(node);
        const strict = args[2];
        const looseFlag = !strict || strict.text.toLowerCase() === "false";
        const hay = args[1];
        const mixed = hay?.type === "array_creation_expression" && hay.namedChildren.some(el => {
          const v = el?.namedChildren[el.namedChildren.length - 1];
          return !!v && ["integer", "float", "boolean", "null"].includes(v.type);
        });
        if (looseFlag && mixed && args[0] && (taintMask(args[0], env) & ALL) !== 0) {
          emit(ctx, "type-juggling", node, args[0].text, fn, undefined,
            `${fn}() without the strict flag compares input '${args[0].text.slice(0, 40)}' loosely with a list that holds numbers / booleans — PHP coerces types first ("1abc" == 1, "1e1" == "10"); pass true as the third argument`);
        }
      }
    }

    if (node.type === "assignment_expression") {
      const left = node.childForFieldName("left");
      const right = node.childForFieldName("right");
      const mask = right ? taintMask(right, env) : 0;
      // $$name = $value with a request-chosen name: any variable in scope can be overwritten
      if (left?.type === "dynamic_variable_name") {
        const inner = left.namedChildren[0];
        // an allowlisted / pattern-checked / numeric name keeps only the CONTROL bit: it can't name just any variable
        if (inner && (taintMask(inner, env) & ALL & ~SinkClass.CONTROL)) {
          emit(ctx, "variable-overwrite", node, inner.text, "$$", undefined,
            `$$${inner.text.replace(/^\$/, "")} = ... with a request-chosen variable name — any variable in scope (or a global) can be overwritten; use an array keyed by an allowlist`);
        }
      }
      if (left?.type === "variable_name") {
        const varName = variableBareName(left);
        if (varName) {
          env.set(varName, mask);
          recordGlobalStickyPHP(varName, mask, ctx);
          // $var = new ClassName(...) -- class-name tracking (see
          // EngineCtx.varTypes's own docblock). className extraction reuses
          // the exact same technique collectBolaFindings' own
          // object_creation_expression loop already uses below.
          if (right?.type === "object_creation_expression") {
            const classNameNode = right.namedChildren.find(c => c && (c.type === "name" || c.type === "qualified_name"));
            if (classNameNode) ctx.varTypes.set(varName, classNameNode.text.replace(/^.*\\/, ""));
          }
        }
      } else if (left?.type === "member_access_expression") {
        const key = calleeTextPHP(left);
        if (key) env.set(key, mask);
        // \`$obj->$name = $value;\` -- the property NAME itself (not just the value) is attacker-controlled,
        // letting a request pick which field to overwrite (role, isAdmin, ...).
        const nameField = left.childForFieldName("name");
        if (nameField && nameField.type !== "name") {
          const nm = taintMask(nameField, env);
          if (nm & ALL) emit(ctx, "mass-assignment", node, nameField.text, "dynamic property assignment");
          else if (wasCleared(nm, ALL)) ctx.suppressed?.push({ id: "mass-assignment", line: lineOf(node) });
        }
      } else if (left?.type === "list_literal" || left?.type === "array_creation_expression") {
        // [$a, $b] = f() / list($a, $b) = f() -- every target receives the value's taint
        bindTargets(left, mask, env);
      } else if (left?.type === "subscript_expression") {
        // $arr['k'] = tainted -- the read side (`$arr['k']`) resolves to the base variable, so OR into it
        const base = left.namedChildren[0];
        const baseName = base?.type === "variable_name" ? variableBareName(base) : null;
        if (baseName) {
          const next = (env.get(baseName) ?? 0) | mask;
          env.set(baseName, next);
          recordGlobalStickyPHP(baseName, next, ctx);
        }
      }
    }

    // `$x .= y` / `$x += y` / `$x ??= y` keep whatever taint $x already had (OR), unlike plain `=`.
    if (node.type === "augmented_assignment_expression") {
      const left = node.childForFieldName("left");
      const right = node.childForFieldName("right");
      const mask = right ? taintMask(right, env) : 0;
      if (left?.type === "variable_name") {
        const varName = variableBareName(left);
        if (varName) env.set(varName, mask | (env.get(varName) ?? 0));
      } else if (left?.type === "member_access_expression") {
        const key = calleeTextPHP(left);
        if (key) env.set(key, mask | (env.get(key) ?? 0));
      } else if (left?.type === "subscript_expression") {
        const base = left.namedChildren[0];
        const baseName = base?.type === "variable_name" ? variableBareName(base) : null;
        if (baseName) env.set(baseName, (env.get(baseName) ?? 0) | mask);
      }
    }

    if (node.type === "global_declaration") {
      // `global $c;` -- pulls in whatever another function has already written to the shared variable.
      for (const name of variableNamesIn(node)) env.set(name, (env.get(name) ?? 0) | (ctx.sticky.get(name) ?? 0));
    }

    if (node.type === "binary_expression") {
      const op = node.childForFieldName("operator")?.type;
      if (op === "." && node.parent?.type !== "binary_expression") {
        // A `.`-concatenation chain being built: an HTML-encoded value placed inside a <script> block
        // is still XSS (HTML encoding doesn't neutralize JavaScript string context).
        const operands = phpConcatOperands(node);
        if (operands) {
          let prefix = "";
          for (const o of operands) {
            const lit = phpStringValue(o);
            if (lit !== null) { prefix += lit; continue; }
            const m = taintMask(o, env);
            if (wasCleared(m, classOf("xss")) && PHP_SCRIPT_CONTEXT_RE.test(prefix)) {
              emit(ctx, "xss", node, o.text, "HTML string");
            }
            if (wasCleared(m, classOf("xss")) && PHP_UNQUOTED_ATTR_CONTEXT_RE.test(prefix)) {
              emit(ctx, "xss", node, o.text, "HTML string");
            }
            prefix += "";
          }
        }
      }
      if (op === "==" || op === "===" || op === "!=" || op === "!==") {
        const l = node.childForFieldName("left");
        const r = node.childForFieldName("right");
        const nameOf = (n: SyntaxNode | null) => (n?.type === "name" ? n.text : n?.type === "variable_name" ? variableBareName(n) : undefined);
        for (const [secret, other] of [[l, r], [r, l]] as const) {
          const nm = nameOf(secret);
          if (secret && other && nm && PHP_SECRET_NAME_RE.test(nm) && !isLiteralPHP(other)
              && (taintMask(other, env) & ALL) && !(taintMask(secret, env) & ALL)) {
            emit(ctx, "timing-attack", node, other.text, nm);
            break;
          }
        }
      }
    }

    // `ls $dir` between backticks runs a shell command
    if (node.type === "shell_command_expression") {
      for (const part of node.namedChildren) {
        if (part && (taintMask(part, env) & classOf("command-injection"))) { emit(ctx, "command-injection", node, part.text, "`...`"); break; }
      }
    }
    // Drupal render arrays: ['#markup' => $html] / '#prefix' / '#suffix' / '#value' are output unescaped (Xss::filter admin tags only)
    if (node.type === "array_element_initializer" && node.namedChildren.length === 2) {
      const key = phpStringValue(node.namedChildren[0]!);
      const val = node.namedChildren[1];
      if (val && key && /^#(?:markup|prefix|suffix|value|children)$/.test(key)) {
        const m = taintMask(val, env);
        if (m & classOf("xss")) emit(ctx, "xss", node, val.text, key);
        else if (wasCleared(m, classOf("xss"))) ctx.suppressed?.push({ id: "xss", line: lineOf(node) });
      }
    }
    if (node.type === "echo_statement" || node.type === "print_statement") {
      const cls = classOf("xss");
      let cleared = false;
      for (const child of node.namedChildren) {
        if (!child) continue;
        const m = taintMask(child, env);
        if (m & cls) {
          emit(ctx, "xss", node, child.text, node.type === "echo_statement" ? "echo" : "print");
          cleared = false;
          break;
        }
        if (wasCleared(m, cls)) cleared = true;
      }
      if (cleared) ctx.suppressed?.push({ id: "xss", line: lineOf(node) });
    }

    if (node.type === "function_call_expression") {
      checkFunctionCallSink(node, ctx, taintMask, env);
      const fnNode = node.childForFieldName("function");
      const ownFn = calleeKeysPHP(node, ctx)[0];
      if (ownFn) seedLocalFunctionParams(ownFn, argListOfPHP(node), env, ctx);
      if (fnNode?.type === "name" || fnNode?.type === "qualified_name") {
        if (!ownFn && ctx.crossFileFacts?.size) checkCrossFileCallPHP(node, fnNode.text.replace(/^.*\\/, ""), ctx, taintMask, env);
        if (fnNode.text === "extract") {
          const args = argListOfPHP(node);
          if (args[0] && (taintMask(args[0], env) & ALL)) {
            env.set(PHP_WILDCARD_VAR, ALL);
            // EXTR_OVERWRITE (the default) / EXTR_IF_EXISTS / EXTR_REFS also replace variables ALREADY set
            // (`$isAdmin = false; extract($_GET);`); EXTR_SKIP keeps them, EXTR_PREFIX_* writes other names.
            const def = args[0].type === "variable_name" ? lastAssignmentPHP(variableBareName(args[0]) ?? "", node) : args[0];
            const literalKeys = def?.type === "array_creation_expression" && findAllNodes(def, "array_element_initializer")
              .every(el => el.namedChildren.length === 2 && phpStringValue(el.namedChildren[0]!) !== null);
            if (!/EXTR_SKIP|EXTR_PREFIX_/.test(args[1]?.text ?? "") && !literalKeys) {
              for (const [k, m] of env) if (k !== PHP_WILDCARD_VAR && /^\w+$/.test(k) && !SUPERGLOBAL_NAMES.has(k)) env.set(k, m | ALL);
            }
          }
        }
      } else if (fnNode?.type === "variable_name") {
        checkDynamicCallSink(node, fnNode, ctx, taintMask, env);
      }
    }
    if (node.type === "scoped_call_expression") {
      const ownMethods = calleeKeysPHP(node, ctx);
      if (ownMethods.length === 1) seedLocalFunctionParams(ownMethods[0], argListOfPHP(node), env, ctx);
      const key = classMethodKeyPHP(node, ctx);
      if (key && !ctx.localClassMethods.has(key.toLowerCase())) checkCrossFileCallPHP(node, key, ctx, taintMask, env);
      checkResponseFactorySinkPHP(node, ctx, taintMask, env);
    }
    // `$obj->$method()` / `new $className()` / `$className::run()`: the caller picks which method or class runs
    const dynamicName = node.type === "member_call_expression" ? node.childForFieldName("name")
      : node.type === "object_creation_expression" ? node.namedChildren.find(c => c?.type !== "arguments") ?? null
      : node.type === "scoped_call_expression" ? node.childForFieldName("scope") : null;
    if (dynamicName?.type === "variable_name") checkDynamicCallSink(node, dynamicName, ctx, taintMask, env);
    // new ReflectionClass($name) / new ReflectionMethod($obj, $name) / new ReflectionFunction($name): the same choice,
    // made through the Reflection API (the object is then instantiated or invoked)
    // new SplFileObject($path) / new DirectoryIterator($path) / new FilesystemIterator / RecursiveDirectoryIterator / SplFileInfo-free
    // readers: constructing one OPENS (or lists) the path it is given
    if (node.type === "object_creation_expression") {
      const cname = node.namedChildren.find(c => c && (c.type === "name" || c.type === "qualified_name"))?.text.replace(/^.*\\/, "");
      const a0 = argListOfPHP(node)[0];
      // new SoapClient($wsdl) fetches it; new RedirectResponse($url) / TrustedRedirectResponse sends the client there; new Response($html) / HtmlResponse serves it as HTML
      const sink: AstTaintPHPId | null = !a0 ? null : cname === "SoapClient" ? "ssrf"
        : cname === "RedirectResponse" || cname === "TrustedRedirectResponse" ? "open-redirect"
        : cname === "Response" || cname === "HtmlResponse" ? "xss" : null;
      if (sink && a0) {
        const m = taintMask(a0, env);
        if (m & classOf(sink)) emit(ctx, sink, node, a0.text, `new ${cname}`);
        else if (wasCleared(m, classOf(sink))) ctx.suppressed?.push({ id: sink, line: lineOf(node) });
      }
    }
    if (node.type === "object_creation_expression") {
      const fsCls = node.namedChildren.find(c => c && (c.type === "name" || c.type === "qualified_name"))?.text.replace(/^.*\\/, "");
      if (fsCls && /^(?:SplFileObject|SplTempFileObject|DirectoryIterator|FilesystemIterator|RecursiveDirectoryIterator|GlobIterator)$/.test(fsCls) && fsCls !== "SplTempFileObject") {
        const target = argListOfPHP(node)[0];
        if (target) {
          const m = taintMask(target, env);
          if (m & classOf("path-traversal")) emit(ctx, "path-traversal", node, target.text, `new ${fsCls}`);
          else if (wasCleared(m, classOf("path-traversal"))) ctx.suppressed?.push({ id: "path-traversal", line: lineOf(node) });
        }
      }
    }
    if (node.type === "object_creation_expression") {
      const cls = node.namedChildren.find(c => c && (c.type === "name" || c.type === "qualified_name"))?.text.replace(/^.*\\/, "");
      const args = argListOfPHP(node);
      const named = cls === "ReflectionClass" || cls === "ReflectionFunction" ? args[0]
        : cls === "ReflectionMethod" ? (args.length >= 2 ? args[1] : args[0]) : undefined;   // ReflectionMethod("Class::method")
      // CONTROL alone (an allow-listed name) only picks among the names the code accepts -- as in checkDynamicCallSink
      if (named && (taintMask(named, env) & ALL & ~SinkClass.CONTROL)) {
        emit(ctx, "eval-exec", node, named.text, `new ${cls}`, undefined,
          `'${named.text.slice(0, 40)}' from the request names the ${cls === "ReflectionMethod" ? "method" : cls === "ReflectionFunction" ? "function" : "class"} ${cls} loads — the caller chooses what code runs; map an allow-listed key to it instead`);
      }
    }
    if (node.type === "member_call_expression") {
      // A method of a class this code declares (here or in an included file) is user code: its own body
      // decides what is a sink, not a library method that happens to share its name (`->find()`).
      const key = classMethodKeyPHP(node, ctx);
      const lower = key?.toLowerCase();
      const userMethod = !!lower && (ctx.localClassMethods.has(lower) || !!ctx.crossFileFacts?.has(lower));
      if (!userMethod) checkMemberCallSink(node, ctx, taintMask, env);
      else if (!ctx.localClassMethods.has(lower!)) checkCrossFileCallPHP(node, key!, ctx, taintMask, env);
      // seeded only when the call runs exactly one method of this file (an unknown receiver's same-named
      // methods would each be walked with arguments that may never reach them)
      const ownMethods = calleeKeysPHP(node, ctx);
      if (ownMethods.length === 1) seedLocalFunctionParams(ownMethods[0], argListOfPHP(node), env, ctx);
    }
    if (node.type === "include_expression" || node.type === "require_expression"
        || node.type === "include_once_expression" || node.type === "require_once_expression") {
      checkIncludeExpressionSink(node, ctx, taintMask, env);
    }

    for (const child of node.namedChildren) if (child) walk(child, env);
    return false;
  };

  return { walk, taintMask };
}

/** Main-scan entry: walks one function body / top-level statement (or a seeded re-walk) with sink checks and call-site seeding. */
function walkForDeclarationsAndSinks(node: SyntaxNode, env: Env, ctx: EngineCtx): boolean {
  return createWalkerPHP(ctx, { descendFunctions: true }).walk(node, env);
}

// ── BOLA: sink shapes, ownership-comparison detection, per-function emission ──

// "where" deliberately NOT included here -- Laravel's `->where('column',
// $value)` is a 2-arg shape whose resource-id reference is in args[1], not
// args[0] (a real, confirmed difference from `->find($id)`'s single-arg
// shape) -- handled as its own special case below instead, since folding
// it into this generic "check args[0]" set would silently miss every real
// `->where('id', $id)` call.
const BOLA_LOOKUP_TAILS = new Set(["find", "findOrFail", "first", "get"]);
// Hand-written repository/DAO methods (`$db->findRecord($id)`, `$repo->getOrderById($id)`) -- a name
// convention, since no fixed list covers custom data-access classes (same reasoning as C#'s BOLA_LOOKUP_NAME_RE).
const BOLA_LOOKUP_NAME_RE = /^(?:(?:find|fetch|load)[A-Z_]\w*|get\w*By(?:Id|Pk))$/;
// `$_GET['id']` / `$_REQUEST["order_id"]` read inline: the request picks the record directly.
const INLINE_ID_READ_RE = /^\$_(?:GET|POST|REQUEST)\s*\[\s*['"](\w+)['"]\s*\]$/;

function inlineRequestIdReadsPHP(n: SyntaxNode): string[] {
  return findAllNodes(n, "subscript_expression").map(s => s.text).filter(t => {
    const key = INLINE_ID_READ_RE.exec(t)?.[1];
    return !!key && RESOURCE_ID_PARAM_RE.test(key);
  });
}
// Matched against a node's raw .text, which for a PHP superglobal/variable
// INCLUDES the $ sigil (e.g. "$_SESSION['user_id']", not "_SESSION[...]")
// -- confirmed directly (a test using this regex without the optional `\$`
// failed against real parsed text before this was added).
const PRINCIPAL_NAME_RE = /^(?:\$_SESSION\b|Auth::|auth\(\))/;

interface BolaSinkCandidate { node: SyntaxNode; sourceExpr: string; sinkExpr: string; idNames: Set<string> }

function isPrincipalShaped(text: string): boolean {
  return PRINCIPAL_NAME_RE.test(text);
}

// Resolves the most recent assignment (source-order-last among those
// preceding `beforeNode`) right-hand side for a bare variable name -- a small,
// bounded ONE-HOP lookback (not general taint propagation), used only to
// let the SQL_CALL_TAILS BOLA branch below see through an opaque
// intermediate variable like `$sql` back to whatever built it. Consistent
// with this engine's existing "second-hop" precision philosophy elsewhere
// (extractTaintedVars' own documented one-hop propagation in scanner.ts).
function resolveRecentAssignmentRHS(bodyNodes: SyntaxNode[], varName: string, beforeNode: SyntaxNode): SyntaxNode | null {
  let found: SyntaxNode | null = null;
  let foundIndex = -1;
  for (const body of bodyNodes) {
    for (const assign of findAllNodes(body, "assignment_expression")) {
      // Only assignments that PRECEDE the call being resolved -- a variable
      // like $sql is routinely reassigned many times in one script, and the
      // last assignment in the whole file is not the one this call sees.
      if (assign.startIndex >= beforeNode.startIndex) continue;
      const left = assign.childForFieldName("left");
      if (left?.type === "variable_name" && variableBareName(left) === varName && assign.startIndex > foundIndex) {
        found = assign.childForFieldName("right") ?? found;
        foundIndex = assign.startIndex;
      }
    }
  }
  return found;
}

/** What a function's own body says about the principal and the objects it loads. */
interface BolaCtxPHP {
  idNames: Set<string>;
  principalNames: Set<string>;  // locals aliasing the authenticated principal (`$user = Auth::user();`)
  recordNames: Set<string>;     // locals holding a record LOADED by the lookup under test
  recordOnly?: boolean;         // only a comparison on the loaded record's owner counts
}

/** `(int)$x`, `intval($x)`, parens: wrappers that don't change WHICH value is compared. */
function unwrapBolaCoercionPHP(n: SyntaxNode): SyntaxNode {
  for (;;) {
    if (n.type === "parenthesized_expression" && n.namedChildren[0]) { n = n.namedChildren[0]!; continue; }
    if (n.type === "cast_expression" && n.childForFieldName("value")) { n = n.childForFieldName("value")!; continue; }
    if (n.type === "function_call_expression") {
      const fn = n.childForFieldName("function");
      const a = argListOfPHP(n);
      if (fn?.type === "name" && (fn.text === "intval" || fn.text === "strval") && a.length === 1) { n = a[0]; continue; }
    }
    return n;
  }
}

function isBolaPrincipalExprPHP(n: SyntaxNode, ctx: BolaCtxPHP): boolean {
  const u = unwrapBolaCoercionPHP(n);
  if (isPrincipalShaped(u.text)) return true;
  let root: SyntaxNode | null = u;
  while (root && root.type === "member_access_expression") root = root.namedChildren[0] ?? null;   // `$user->id` -> `$user`
  const bare = root?.type === "variable_name" ? variableBareName(root) : null;
  return !!bare && ctx.principalNames.has(bare);
}

/** `$order->user_id`, `$order->user->id`: the owner column of a record the function loaded. */
function isBolaRecordOwnerExprPHP(n: SyntaxNode, ctx: BolaCtxPHP): boolean {
  const u = unwrapBolaCoercionPHP(n);
  if (u.type !== "member_access_expression") return false;
  const base = u.namedChildren[0];
  const prop = u.childForFieldName("name");
  if (!base || !prop) return false;
  const baseName = base.type === "variable_name" ? variableBareName(base) : null;
  if (baseName && ctx.recordNames.has(baseName) && isOwnerField(prop.text)) return true;
  if (base.type === "member_access_expression" && (prop.text === "id" || prop.text === "pk")) {
    const innerBase = base.namedChildren[0];
    const innerProp = base.childForFieldName("name");
    const innerName = innerBase?.type === "variable_name" ? variableBareName(innerBase) : null;
    return !!innerName && ctx.recordNames.has(innerName) && !!innerProp && isOwnerField(innerProp.text);
  }
  return false;
}

/** An ownership comparison: the principal against EITHER a resource id (`$id == Auth::id()`) OR the owner
 * column of the record that id loaded (`$order->user_id != Auth::id()`). */
function isBolaOwnershipComparisonPHP(left: SyntaxNode, right: SyntaxNode, ctx: BolaCtxPHP): boolean {
  const isRes = (n: SyntaxNode) =>
    (!ctx.recordOnly && (variableNamesIn(unwrapBolaCoercionPHP(n)).some(id => ctx.idNames.has(id)) ||
      inlineRequestIdReadsPHP(unwrapBolaCoercionPHP(n)).some(r => ctx.idNames.has(r)))) || isBolaRecordOwnerExprPHP(n, ctx);
  return (isRes(left) && isBolaPrincipalExprPHP(right, ctx)) || (isBolaPrincipalExprPHP(left, ctx) && isRes(right));
}

/** Locals bound from the authenticated principal: `$user = Auth::user();`, `$user = auth()->user();`. */
function collectBolaPrincipalNamesPHP(bodyNodes: SyntaxNode[]): Set<string> {
  const names = new Set<string>();
  for (const body of bodyNodes) {
    for (const assign of findAllNodes(body, "assignment_expression")) {
      const left = assign.childForFieldName("left");
      const right = assign.childForFieldName("right");
      if (left?.type === "variable_name" && right && isPrincipalShaped(unwrapBolaCoercionPHP(right).text)) {
        const name = variableBareName(left);
        if (name) names.add(name);
      }
    }
  }
  return names;
}

/** Every `->where()`/`::where()` call in the SAME fluent chain as `node` (both ancestors that wrap it, and
 * receiver bases it itself wraps) -- `Order::where('id',$id)->where('user_id', Auth::id())->first()` has the
 * id clause and the owner clause as two links of one chain, neither containing the other. */
function phpFluentChainCalls(node: SyntaxNode): SyntaxNode[] {
  let root = node;
  while (root.parent && (root.parent.type === "member_call_expression" || root.parent.type === "scoped_call_expression") &&
         root.parent.namedChildren[0]?.id === root.id) root = root.parent;
  const calls: SyntaxNode[] = [];
  let cur: SyntaxNode | null = root;
  while (cur && (cur.type === "member_call_expression" || cur.type === "scoped_call_expression")) {
    calls.push(cur);
    cur = cur.namedChildren[0] ?? null;
  }
  return calls;
}

/** Is the principal part of THIS chain's own `->where()` filters -- `->where('user_id', Auth::id())`,
 * `->where('owner_id', $user->id)`? Laravel's `where()` is conjunctive by default (chained calls AND). */
function phpChainScopedToPrincipal(node: SyntaxNode, ctx: BolaCtxPHP): boolean {
  for (const call of phpFluentChainCalls(node)) {
    const method = call.childForFieldName("name")?.text;
    if (method !== "where") continue;
    const args = argListOfPHP(call);
    if (args.length < 2) continue;
    const col = args[0].type === "string" ? args[0].namedChildren.find(c => c?.type === "string_content")?.text : null;
    if (col && isOwnerField(col) && isBolaPrincipalExprPHP(args[1], ctx)) return true;
  }
  return false;
}

/** The variable a lookup's result is stored in: `$order = Order::where(...)->first();` -> `order`. */
function bolaResultVarOfPHP(node: SyntaxNode): string | null {
  let cur: SyntaxNode = node;
  for (;;) {
    const p: SyntaxNode | null = cur.parent;
    if (!p) return null;
    if ((p.type === "member_call_expression" || p.type === "scoped_call_expression") && p.namedChildren[0]?.id === cur.id) { cur = p; continue; }
    if (p.type === "assignment_expression" && p.childForFieldName("right")?.id === cur.id) {
      const left = p.childForFieldName("left");
      return left?.type === "variable_name" ? variableBareName(left) : null;
    }
    return null;
  }
}

/** The statement (direct child of the enclosing block/program) that contains `node`. */
function bolaEnclosingStatementPHP(node: SyntaxNode): SyntaxNode {
  let stmt: SyntaxNode = node;
  while (stmt.parent && stmt.parent.type !== "compound_statement" && stmt.parent.type !== "program") stmt = stmt.parent;
  return stmt;
}

/**
 * A guard clause AFTER the lookup, in the same block, that compares the loaded record's owner to the principal
 * and leaves on the failing side: `$order = Order::find($id); if ($order->user_id != Auth::id()) { abort(403); }`.
 * Only sound for a lookup that does not mutate as it fetches.
 */
function bolaPostCheckProtectsPHP(sink: SyntaxNode, ctx: BolaCtxPHP, bodyNodes: SyntaxNode[]): boolean {
  const stmt = bolaEnclosingStatementPHP(sink);
  const holder = stmt.parent;
  const siblings: readonly (SyntaxNode | null)[] = holder ? holder.namedChildren : [];
  const resultVar = bolaResultVarOfPHP(sink);
  // a statement between the lookup and the check that USES the loaded record means it was used before it was checked
  const mentionsResult = (n: SyntaxNode) => !!resultVar && variableNamesIn(n).includes(resultVar);
  let used = false;
  for (const sib of siblings) {
    if (!sib || sib.startIndex < stmt.endIndex) continue;
    // abort_unless($record->user_id === auth()->id(), 403) / abort_if(!$policy->view($user, $record), 403) / Gate::authorize('view', $record)
    if (sib.type === "expression_statement") {
      const call = sib.namedChildren[0];
      const fnNode = call?.type === "function_call_expression" ? call.childForFieldName("function") : null;
      const fnName = fnNode && (fnNode.type === "name" || fnNode.type === "qualified_name") ? fnNode.text.replace(/^\\/, "").toLowerCase() : "";
      const isIf = fnName === "abort_if" || fnName === "throw_if";
      const isUnless = fnName === "abort_unless" || fnName === "throw_unless";
      if (!used && call && (isIf || isUnless)) {
        const cond = argListOfPHP(call)[0];
        if (cond) {
          const sides = ownershipSidesPHP(cond, ctx, bodyNodes);
          if (sides.includes(isIf ? "false" : "true")) return true;
          // a policy / gate call on THIS record in the condition: abort_unless(Gate::allows('view', $order), 403)
          let policy = false;
          const scan = (c: SyntaxNode) => {
            if ((c.type === "function_call_expression" || c.type === "member_call_expression" || c.type === "scoped_call_expression") && classifyGuardName(bolaCalleeNamePHP(c) ?? "") && bolaCallMentionsObjectPHP(c, ctx)) policy = true;
            for (const ch of c.namedChildren) if (ch) scan(ch);
          };
          scan(cond);
          if (policy) return true;
        }
      }
      // Gate::authorize('view', $record) / $this->authorize('view', $record) / $request->user()->can('view', $record) as a statement:
      // a failed authorization throws, so what follows runs only for an authorized caller
      const authCall = call && (call.type === "scoped_call_expression" || call.type === "member_call_expression") ? call : null;
      const authName = authCall?.childForFieldName("name")?.text.toLowerCase() ?? "";
      if (!used && authCall && /^(?:authorize|authorizeforuser|authorizeresource)$/.test(authName)) {
        if (argListOfPHP(authCall).some(a => mentionsResult(a) || (resultVar !== null && a.text.includes(`$${resultVar}`)))) return true;
      }
    }
    if (mentionsResult(sib) && sib.type !== "if_statement") used = true;
    if (sib.type !== "if_statement") continue;
    if (used) continue;
    const cond = sib.childForFieldName("condition");
    if (!cond) continue;
    const sides = ownershipSidesPHP(cond, ctx, bodyNodes);
    const body = sib.childForFieldName("body");
    const alts = sib.childrenForFieldName("alternative").filter((c): c is SyntaxNode => !!c);
    const altsAllTerminate = alts.some(a => a.type === "else_clause") && alts.every(a => statementTerminatesPHP(a.childForFieldName("body")));
    if (sides.includes("true") && altsAllTerminate) return true;
    if (sides.includes("false") && statementTerminatesPHP(body)) return true;
  }
  return false;
}

const BOLA_PRINCIPAL_MENTION_RE_PHP = /\bAuth::|auth\(\)|\$_SESSION\b/;

function bolaCalleeNamePHP(node: SyntaxNode): string | null {
  if (node.type === "function_call_expression") {
    const fn = node.childForFieldName("function");
    return fn?.type === "name" ? fn.text : null;
  }
  if (node.type === "member_call_expression" || node.type === "scoped_call_expression") return node.childForFieldName("name")?.text ?? null;
  return null;
}

/** Does `call` hand the OBJECT being accessed (its id, or the loaded record) to a guard? `Gate::allows('view', $order)`. */
function bolaCallMentionsObjectPHP(call: SyntaxNode, ctx: BolaCtxPHP): boolean {
  return argListOfPHP(call).some(a => {
    const u = unwrapBolaCoercionPHP(a);
    if (u.type === "variable_name") {
      const name = variableBareName(u);
      if (name && (ctx.idNames.has(name) || ctx.recordNames.has(name))) return true;
    }
    return false;
  });
}

/**
 * A guard clause in the function that tests the principal's ROLE/permission (or calls a recognized guard
 * function/method), before the lookup -- or after it, for a lookup that doesn't mutate.
 */
function bolaGuardClauseKindPHP(sink: SyntaxNode, ctx: BolaCtxPHP, bodyNodes: SyntaxNode[], allowAfter: boolean): { kind: AuthzKind; note: string } | null {
  const stmt = bolaEnclosingStatementPHP(sink);
  let best: { kind: AuthzKind; note: string } | null = null;
  const consider = (kind: AuthzKind, note: string) => { if (!best || (kind === "ownership" && best.kind !== "ownership")) best = { kind, note }; };
  const visit = (n: SyntaxNode) => {
    if (n.type === "function_declaration" || n.type === "method_declaration") return;
    if (n.type === "if_statement") {
      const cond = n.childForFieldName("condition");
      const body = n.childForFieldName("body");
      const alts = n.childrenForFieldName("alternative").filter((c): c is SyntaxNode => !!c);
      const leaves = statementTerminatesPHP(body) || (alts.some(a => a.type === "else_clause") && alts.every(a => statementTerminatesPHP(a.childForFieldName("body"))));
      const before = n.endIndex <= sink.startIndex && n.parent?.id === stmt.parent?.id;
      const after = allowAfter && n.startIndex >= stmt.endIndex && n.parent?.id === stmt.parent?.id;
      if (cond && leaves && (before || after)) {
        let calls = 0;
        const scan = (c: SyntaxNode) => {
          if (c.type === "function_call_expression" || c.type === "member_call_expression" || c.type === "scoped_call_expression") {
            const name = bolaCalleeNamePHP(c);
            const kind = name ? classifyGuardName(name) : null;
            if (kind) { calls++; consider(kind === "role" && bolaCallMentionsObjectPHP(c, ctx) ? "ownership" : kind, `${name}(...) guard`); }
          }
          for (const ch of c.namedChildren) if (ch) scan(ch);
        };
        scan(cond);
        if (calls === 0 && BOLA_PRINCIPAL_MENTION_RE_PHP.test(cond.text) && mentionsRoleFeature(cond.text)) consider("role", "a role/permission check on the principal");
      }
    }
    // abort_if($request->user()->cannot('view', $order), 403); -- a guard as a bare expression statement
    if (n.type === "expression_statement" && n.endIndex <= sink.startIndex && n.parent?.id === stmt.parent?.id) {
      const call = n.namedChildren[0];
      if (call?.type === "function_call_expression") {
        const fnName = call.childForFieldName("function")?.text.toLowerCase();
        if (fnName === "abort_if" || fnName === "abort_unless" || fnName === "throw_if" || fnName === "throw_unless") {
          const cond = argListOfPHP(call)[0];
          if (cond) {
            let calls = 0;
            const scan = (c: SyntaxNode) => {
              if (c.type === "function_call_expression" || c.type === "member_call_expression" || c.type === "scoped_call_expression") {
                const name = bolaCalleeNamePHP(c);
                const kind = name ? classifyGuardName(name) : null;
                if (kind) { calls++; consider(kind === "role" && bolaCallMentionsObjectPHP(c, ctx) ? "ownership" : kind, `${name}(...) guard`); }
              }
              for (const ch of c.namedChildren) if (ch) scan(ch);
            };
            scan(cond);
            if (calls === 0 && BOLA_PRINCIPAL_MENTION_RE_PHP.test(cond.text) && mentionsRoleFeature(cond.text)) consider("role", "a role/permission check on the principal");
          }
        }
      }
    }
    for (const c of n.namedChildren) if (c) visit(c);
  };
  for (const b of bodyNodes) visit(b);
  return best;
}

type SidePHP = "true" | "false";

/** Which side(s) of `cond` establish that a resource id in `ctx` equals the
 * authenticated principal (`==`/`===` hold on the true side, `!=`/`!==` on
 * the false side; `!`/`&&`/`||` compose like validation guards do). A bare
 * `$isOwner` variable resolves ONE hop to its most recent assignment. */
function ownershipSidesPHP(cond: SyntaxNode, ctx: BolaCtxPHP, bodyNodes: SyntaxNode[], resolve = true): SidePHP[] {
  const flip = (s: SidePHP): SidePHP => (s === "true" ? "false" : "true");
  switch (cond.type) {
    case "parenthesized_expression": {
      const inner = cond.namedChildren[0];
      return inner ? ownershipSidesPHP(inner, ctx, bodyNodes, resolve) : [];
    }
    case "unary_op_expression": {
      if (cond.child(0)?.type !== "!") return [];
      const inner = cond.childForFieldName("argument") ?? cond.namedChildren[0];
      return inner ? ownershipSidesPHP(inner, ctx, bodyNodes, resolve).map(flip) : [];
    }
    case "binary_expression": {
      const op = cond.childForFieldName("operator")?.type;
      const l = cond.childForFieldName("left");
      const r = cond.childForFieldName("right");
      if (!l || !r) return [];
      if (op === "==" || op === "===") return isBolaOwnershipComparisonPHP(l, r, ctx) ? ["true"] : [];
      if (op === "!=" || op === "!==") return isBolaOwnershipComparisonPHP(l, r, ctx) ? ["false"] : [];
      if (op === "&&" || op === "and") return [...ownershipSidesPHP(l, ctx, bodyNodes, resolve), ...ownershipSidesPHP(r, ctx, bodyNodes, resolve)].filter(s => s === "true");
      if (op === "||" || op === "or") return [...ownershipSidesPHP(l, ctx, bodyNodes, resolve), ...ownershipSidesPHP(r, ctx, bodyNodes, resolve)].filter(s => s === "false");
      return [];
    }
    case "variable_name": {
      if (!resolve) return [];
      const name = variableBareName(cond);
      const rhs = name ? resolveRecentAssignmentRHS(bodyNodes, name, cond) : null;
      return rhs ? ownershipSidesPHP(rhs, ctx, bodyNodes, false) : [];
    }
    default:
      return [];
  }
}

/**
 * Does an ownership comparison DOMINATE `sink`? It must (a) sit in an if
 * condition (or ternary, or `abort_if`/`abort_unless`) that precedes the sink
 * in source order and (b) put the sink on the continuing path: the sink is in
 * the arm where the comparison establishes ownership, or the other arm always
 * terminates (return/throw/exit/die/abort) and the sink comes after the whole
 * if. A comparison that is unused, follows the lookup, or guards a different
 * branch no longer suppresses.
 */
function ownershipDominatesPHP(sink: SyntaxNode, ctx: BolaCtxPHP, bodyNodes: SyntaxNode[]): boolean {
  const contains = (outer: SyntaxNode | null, inner: SyntaxNode) =>
    !!outer && outer.startIndex <= inner.startIndex && inner.endIndex <= outer.endIndex;
  let found = false;
  const visit = (n: SyntaxNode) => {
    if (found) return;
    if (n.type === "if_statement") {
      const cond = n.childForFieldName("condition");
      const body = n.childForFieldName("body");
      const alts = n.childrenForFieldName("alternative").filter((c): c is SyntaxNode => !!c);
      const afterIf = sink.startIndex >= n.endIndex && contains(n.parent, sink);
      if (cond && cond.endIndex <= sink.startIndex) {
        const sides = ownershipSidesPHP(cond, ctx, bodyNodes);
        const inAlts = alts.some(a => contains(a, sink));
        const altsAllTerminate = alts.some(a => a.type === "else_clause") && alts.every(a => statementTerminatesPHP(a.childForFieldName("body")));
        if (sides.includes("true") && (contains(body, sink) || (afterIf && altsAllTerminate))) found = true;
        if (sides.includes("false") && (inAlts || (afterIf && statementTerminatesPHP(body)))) found = true;
      }
    } else if (n.type === "else_if_clause") {
      const cond = n.childForFieldName("condition");
      const body = n.childForFieldName("body");
      if (cond && cond.endIndex <= sink.startIndex) {
        const sides = ownershipSidesPHP(cond, ctx, bodyNodes);
        if (sides.includes("true") && contains(body, sink)) found = true;
      }
    } else if (n.type === "conditional_expression") {
      const cond = n.childForFieldName("condition");
      if (cond && cond.endIndex <= sink.startIndex) {
        const sides = ownershipSidesPHP(cond, ctx, bodyNodes);
        if (sides.includes("true") && contains(n.childForFieldName("body"), sink)) found = true;
        if (sides.includes("false") && contains(n.childForFieldName("alternative"), sink)) found = true;
      }
    } else if (n.type === "expression_statement") {
      // abort_if($id != Auth::id(), 403); abort_unless($id == Auth::id(), 403);
      const call = n.namedChildren[0];
      const fnNode = call?.type === "function_call_expression" ? call.childForFieldName("function") : null;
      const fnName = fnNode?.type === "name" ? fnNode.text.toLowerCase() : "";
      const isIf = fnName === "abort_if" || fnName === "throw_if";
      const isUnless = fnName === "abort_unless" || fnName === "throw_unless";
      if ((isIf || isUnless) && call && n.endIndex <= sink.startIndex && contains(n.parent, sink)) {
        const cond = argListOfPHP(call)[0];
        if (cond) {
          const sides = ownershipSidesPHP(cond, ctx, bodyNodes);
          // abort_if(c) aborts when c is true, so what follows runs with c false
          if (sides.includes(isIf ? "false" : "true")) found = true;
        }
      }
    }
    if (!found) for (const c of n.namedChildren) if (c) visit(c);
  };
  for (const b of bodyNodes) visit(b);
  return found;
}

// Takes an array of body-ish nodes (a single function/method body, OR the
// scattered top-level statement siblings of a framework-less PHP script --
// see this function's two call sites in scanAstTaintPHP) rather than a
// single LocalFunction, so the same logic covers both without duplicating
// it. Top-level script code has no LocalFunction wrapper to hang a body
// off of at all -- collectBolaFindings used to be structurally uncallable
// for it for that reason alone, confirmed directly, not any other gating
// logic inside this function.
//
// Candidates are collected first, then each is emitted unless an ownership
// comparison for ITS resource id dominates it (ownershipDominatesPHP) -- not
// merely "a comparison exists somewhere in the function".
function collectBolaFindings(
  bodyNodes: SyntaxNode[], resourceIdParamNames: Set<string>, authMeta: FuncAuthMeta, ctx: EngineCtx,
) {
  if (bodyNodes.length === 0) return;
  if (!authMeta.hasResourceIdParam && !bodyNodes.some(b => inlineRequestIdReadsPHP(b).length > 0)) return;

  const candidates: BolaSinkCandidate[] = [];
  const paramIdsIn = (n: SyntaxNode | null | undefined): Set<string> =>
    new Set(variableNamesIn(n).filter(id => resourceIdParamNames.has(id)));
  // an inline `$_GET['id']` counts only as the lookup's own argument, not one hop back through `$sql = ...`
  const idsIn = (n: SyntaxNode | null | undefined): Set<string> =>
    new Set([...paramIdsIn(n), ...(n ? inlineRequestIdReadsPHP(n) : [])]);

  const memberAndScopedCalls = bodyNodes.flatMap(b =>
    [...findAllNodes(b, "member_call_expression"), ...findAllNodes(b, "scoped_call_expression")]);
  for (const shape of memberAndScopedCalls) {
    const methodName = shape.childForFieldName("name")?.text;
    if (!methodName) continue;
    const args = argListOfPHP(shape);
    if (methodName === "where" && args.length >= 2) {
      // Laravel: ->where('column', $value) / ::where('column', $value) --
      // the collected candidate is the where() call itself (a scoped
      // query), regardless of whatever ->get()/->first()/->delete() the
      // chain ends with -- that final call isn't where the resource id
      // actually appears.
      const idNames = idsIn(args[1]);
      if (idNames.size > 0) {
        candidates.push({ node: shape, sourceExpr: args[1].text, sinkExpr: calleeTextPHP(shape) ?? methodName, idNames });
      }
      continue;
    }
    if (SQL_CALL_TAILS.has(methodName) && args.length > 0) {
      // Raw-SQL-string sink (->query()/->exec()/->prepare()) -- a
      // materially different real-world shape from Laravel's ORM lookup
      // verbs above (`$sql = "SELECT ... '$accountId'"; $conn->query($sql);`
      // -- the resource id never appears as the call's own argument, only
      // inside whatever built the $sql string on an earlier line).
      const directNames = variableNamesIn(args[0]);
      let sourceExprText = args[0].text;
      let idNames = idsIn(args[0]);
      if (idNames.size === 0 && directNames.length === 1) {
        const rhs = resolveRecentAssignmentRHS(bodyNodes, directNames[0], shape);
        if (rhs) {
          const rhsIds = paramIdsIn(rhs);
          if (rhsIds.size > 0) { idNames = rhsIds; sourceExprText = rhs.text; }
        }
      }
      if (idNames.size > 0) candidates.push({ node: shape, sourceExpr: sourceExprText, sinkExpr: calleeTextPHP(shape) ?? methodName, idNames });
      continue;
    }
    if (!(BOLA_LOOKUP_TAILS.has(methodName) || BOLA_LOOKUP_NAME_RE.test(methodName)) || args.length === 0) continue;
    const idNames = idsIn(args[0]);
    if (idNames.size > 0) {
      candidates.push({ node: shape, sourceExpr: args[0].text, sinkExpr: calleeTextPHP(shape) ?? methodName, idNames });
    }
  }
  for (const oc of bodyNodes.flatMap(b => findAllNodes(b, "object_creation_expression"))) {
    const classNameNode = oc.namedChildren.find(c => c && c.type === "name");
    if (!classNameNode) continue;
    const args = argListOfPHP(oc);
    if (args.length === 0) continue;
    const idNames = idsIn(args[0]);
    if (idNames.size > 0) {
      candidates.push({ node: oc, sourceExpr: args[0].text, sinkExpr: `new ${classNameNode.text}`, idNames });
    }
  }

  const baseSeverity: "medium" | "high" = authMeta.verbTier === "read" ? "medium" : "high";
  const principalNames = collectBolaPrincipalNamesPHP(bodyNodes);
  for (const c of candidates) {
    // For the `->where(...)` candidate shape the mutating verb (`->delete()`/`->update(...)`) is a
    // LATER link of the same fluent chain, not the candidate node's own method name.
    const mutates = phpFluentChainCalls(c.node).some(call => isMutatingLookup(call.childForFieldName("name")?.text ?? ""));
    const recordVar = bolaResultVarOfPHP(c.node);
    const bctx: BolaCtxPHP = { idNames: c.idNames, principalNames, recordNames: new Set(recordVar ? [recordVar] : []) };

    const evidence = new Map<AuthzKind, string>();
    const add = (kind: AuthzKind, why: string) => { if (!evidence.has(kind)) evidence.set(kind, why); };
    if (ownershipDominatesPHP(c.node, bctx, bodyNodes)) add("ownership", "the id is compared to the authenticated principal before the lookup");
    if (phpChainScopedToPrincipal(c.node, bctx)) add("ownership", "the principal is part of the lookup's own filter");
    if (!mutates && recordVar && bolaPostCheckProtectsPHP(c.node, { ...bctx, recordOnly: true }, bodyNodes)) add("ownership", "the loaded record's owner is compared to the principal before it is used");
    const guard = bolaGuardClauseKindPHP(c.node, bctx, bodyNodes, !mutates);
    if (guard) add(guard.kind, guard.note);

    const verdict = authzVerdict(new Set(evidence.keys()));
    if (verdict === "proven") { ctx.suppressed?.push({ id: "idor", line: lineOf(c.node) }); continue; }
    const roleOnly = verdict === "role-only";
    emit(ctx, "bola-missing-ownership-check", c.node, c.sourceExpr, c.sinkExpr, roleOnly ? "medium" : baseSeverity,
      roleOnly
        ? `Resource identifier '${c.sourceExpr}' reaches ${c.sinkExpr}(...) behind a role/permission check (${evidence.get("role")}), but nothing establishes that the caller owns THIS object`
        : undefined);
  }
}

// ── Structural per-function checks ──────────────────────────────────────────

/**
 * Hand-rolled JWT parsing: split a token on '.', base64-decode a part, trust the claims. Verification counts only when
 * it is about THAT token: a signature check (hash_hmac / openssl_verify / sodium verify / JWT::decode) whose arguments
 * mention the token or the parts it was split into. A hash_equals() over unrelated values, or a verifier of some
 * other token, proves nothing about this one.
 */
const JWT_VERIFY_CALLS_PHP = /^(?:hash_hmac|openssl_verify|sodium_crypto_sign_verify_detached|sodium_crypto_auth_verify|hash_hmac_algos)$/i;
function checkHandRolledJwtPHP(bodyNodes: SyntaxNode[], ctx: EngineCtx) {
  for (const body of bodyNodes) {
    const calls = [...findAllNodes(body, "function_call_expression"), ...findAllNodes(body, "scoped_call_expression"), ...findAllNodes(body, "member_call_expression")];
    const nameOf = (c: SyntaxNode) => (c.type === "function_call_expression" ? c.childForFieldName("function")?.text.replace(/^\\/, "") : c.childForFieldName("name")?.text) ?? "";
    // each token split on ".": the variables naming it (the value split, the array its parts were stored in)
    const groups: Array<Set<string>> = [];
    for (const c of calls) {
      if (c.type !== "function_call_expression" || nameOf(c).toLowerCase() !== "explode") continue;
      const [sep, subject] = argListOfPHP(c);
      if (!sep || phpStringValue(sep) !== "." || !subject) continue;
      const vars = new Set<string>(variableNamesIn(subject));
      const assign = c.parent?.type === "assignment_expression" ? c.parent : null;
      const left = assign?.childForFieldName("left");
      if (left?.type === "variable_name") { const nm = variableBareName(left); if (nm) vars.add(nm); }
      groups.push(vars);
    }
    for (const tokenVars of groups) {
      const mentionsToken = (n: SyntaxNode) => variableNamesIn(n).some(v => tokenVars.has(v));
      const decode = calls.find(c => c.type === "function_call_expression" && /^(?:base64_decode|base64url_decode)$/i.test(nameOf(c)) && mentionsToken(c));
      if (!decode) continue;
      const verified = calls.some(c => {
        const n = nameOf(c);
        const verifies = JWT_VERIFY_CALLS_PHP.test(n)
          || (c.type === "scoped_call_expression" && /(?:^|\\)JWT$/.test(c.childForFieldName("scope")?.text ?? "") && n === "decode")
          || (c.type === "member_call_expression" && /^(?:verify|validate|parse)$/.test(n) && /jwt|token|lcobucci|parser|signer/i.test(c.text));
        return verifies && mentionsToken(c);
      });
      if (verified) continue;
      emit(ctx, "jwt-none-alg", decode, "bearer token", "manual JWT decode");
    }
  }
}

// ── Entry point ──────────────────────────────────────────────────────────

export function scanAstTaintPHP(
  content: string, filePath: string, root: SyntaxNode,
  // Sinks whose argument was tainted for the sink's class but positively
  // cleared by a sanitizer -- see EngineCtx.suppressed.
  suppressedOut?: SuppressedSink[],
  crossFileFacts?: ReadonlyMap<string, readonly ParamSinkFact[]>,
): AstTaintPHPFinding[] {
  try {
    const ctx = makePhpCtx(content, filePath, root, suppressedOut, crossFileFacts);
    const localFunctions = ctx.localFunctions;

    ctx.recordSticky = true;
    const scanFunctions = (structural: boolean) => {
      for (const [, fn] of localFunctions) {
        if (!fn.body) continue;
        const env: Env = new Map();
        for (const p of fn.sourceParams ?? []) env.set(p, ALL);
        walkForDeclarationsAndSinks(fn.body, env, ctx);
        if (structural) {
          collectBolaFindings([fn.body], fn.resourceIdParamNames, fn.authMeta, ctx);
          checkHandRolledJwtPHP([fn.body], ctx);
        }
      }
    };
    scanFunctions(true);
    // `global $x;` memory one function writes is visible to another: re-walk until it stops growing.
    for (let round = 0; round < FIXED_POINT_CAP && ctx.stickyDirty; round++) {
      ctx.stickyDirty = false;
      scanFunctions(false);
    }

    // Also walk top-level (non-function) statements once, so a superglobal
    // -> sink flow in framework-less script code (outside any function) is
    // still caught by the sink checks themselves -- reachability for this
    // code stays the documented, accepted "unreachable"/default gap (see
    // this module's own docblock), but the FINDING itself isn't silently
    // dropped just because it's not inside a named function.
    const topLevelEnv: Env = new Map();
    const topLevelChildren: SyntaxNode[] = [];
    // Deliberately NOT pruning code after a top-level `exit;`/`die;`/`return;`:
    // framework-less scripts (and vulnerable-by-design samples) routinely
    // concatenate independent snippets, and treating everything after the
    // first bare `exit;` as dead silently dropped six real findings on a
    // benchmark file. Inside function bodies the pruning stays.
    for (const child of root.namedChildren) {
      if (child && child.type !== "function_definition" && child.type !== "class_declaration") {
        walkForDeclarationsAndSinks(child, topLevelEnv, ctx);
        topLevelChildren.push(child);
      }
    }

    // BOLA for top-level script code -- same rationale as the sink-check
    // walk above (framework-less script code shouldn't be silently
    // excluded just because it has no enclosing function). resourceIdParamNames
    // here comes from a top-level variable assigned DIRECTLY from a
    // superglobal whose name matches RESOURCE_ID_PARAM_RE, the closest
    // top-level analog to a function's own resource-id-shaped parameter.
    // verbTier defaults to "read" (medium severity) -- there's no function
    // name here to signal read/write intent from, and a conservative
    // default avoids over-alarming on top-level code. suppressedByAuthCheck
    // reuses the exact same AUTH_SUPPRESS_CALL_RE scan extractFuncInfo
    // already does for a real function body.
    const topLevelResourceIdParamNames = new Set<string>();
    for (const child of topLevelChildren) {
      for (const assign of findAllNodes(child, "assignment_expression")) {
        const left = assign.childForFieldName("left");
        const right = assign.childForFieldName("right");
        if (left?.type !== "variable_name" || !right) continue;
        const varName = variableBareName(left);
        if (varName && RESOURCE_ID_PARAM_RE.test(varName) && isTaintSourceExprPHP(right)) {
          topLevelResourceIdParamNames.add(varName);
        }
      }
    }
    collectBolaFindings(topLevelChildren, topLevelResourceIdParamNames, {
      hasResourceIdParam: topLevelResourceIdParamNames.size > 0,
      verbTier: "read",
    }, ctx);

    // Second pass, bounded worklist -- see astTaintCSharp.ts's/astTaintJava.ts's
    // own identical worklist for the full reasoning.
    drainSeededParamsPHP(ctx);

    return ctx.findings;
  } catch (err) {
    console.error(`[astTaintPHP] threw scanning ${filePath}:`, err);
    recordEngineFailure(filePath, "analysis-failed");
    return [];
  }
}

function makePhpCtx(
  content: string, filePath: string, root: SyntaxNode, suppressed?: SuppressedSink[],
  crossFileFacts?: ReadonlyMap<string, readonly ParamSinkFact[]>,
): EngineCtx {
  const localFunctions = collectLocalFunctions(root);
  const ctx: EngineCtx = {
    filePath, content, lines: content.split("\n"), localFunctions, propagatingParams: new Map(), seededParams: new Map(),
    findings: [], seen: new Set(), varTypes: new Map(), root, suppressed,
    globalNames: collectGlobalNamesPHP(root), sticky: new Map(), stickyDirty: false, recordSticky: false,
    crossFileFacts, localClassMethods: new Set(classMethodDeclsPHP(root).map(m => m.key)),
  };
  const propagating = buildPropagatingMapPHP(localFunctions, ctx);
  for (const [name, idx] of propagating) ctx.propagatingParams.set(name, idx);
  return ctx;
}

/** Re-walk same-file functions whose parameters a walk seeded (a function handing its argument to a helper
 * that sinks it), bounded -- so multi-hop chains are found without relying on Map iteration order. */
function drainSeededParamsPHP(ctx: EngineCtx): void {
  const walkedSignatures = new Set<string>();
  for (let round = 0; round < MAX_PROPAGATION_ROUNDS; round++) {
    const toWalk = Array.from(ctx.seededParams.entries());
    let changed = false;
    for (const [fnName, idxSet] of toWalk) {
      const fn = ctx.localFunctions.get(fnName);
      if (!fn?.body) continue;
      const signature = `${fnName}:${[...idxSet].sort((a, b) => a[0] - b[0]).map(([i, m]) => `${i}=${m}`).join(",")}`;
      if (walkedSignatures.has(signature)) continue;
      walkedSignatures.add(signature);
      changed = true;
      const env: Env = new Map();
      for (const [idx, m] of idxSet) {
        const shape = fn.paramShapes[idx];
        if (shape) env.set(shape.name, m);
      }
      walkForDeclarationsAndSinks(fn.body, env, ctx);
    }
    if (!changed) break;
  }
}

/** Findings that are not "this argument reaches that sink" -- a caller doesn't re-raise them. */
const NON_FLOW_IDS_PHP: ReadonlySet<string> = new Set(["bola-missing-ownership-check", "timing-attack", "jwt-none-alg"]);

/**
 * Parameter -> sink facts for every named function in one file, keyed by lower-cased name (PHP function names
 * are case-insensitive), and for every class method, keyed `class::method`, computed with the scan's own sink logic: each parameter is walked
 * alone, plus same-file helpers it reaches and `incoming` facts for functions from files THIS one includes.
 * Diffed against an unseeded baseline walk, so a function reading `$_GET` itself isn't blamed on a parameter.
 */
export function computePhpFunctionSinkFacts(
  content: string, filePath: string, root: SyntaxNode, incoming: ReadonlyMap<string, readonly ParamSinkFact[]>,
): Map<string, ParamSinkFact[]> {
  const out = new Map<string, ParamSinkFact[]>();
  try {
    const ctx = makePhpCtx(content, filePath, root, undefined, incoming);
    const run = (body: SyntaxNode, env: Env): AstTaintPHPFinding[] => {
      ctx.findings = [];
      ctx.seen = new Set();
      ctx.seededParams = new Map();
      walkForDeclarationsAndSinks(body, env, ctx);
      drainSeededParamsPHP(ctx);
      return ctx.findings;
    };
    const localFunctionRanges = [...findAllNodes(root, "function_definition"), ...findAllNodes(root, "method_declaration")]
      .map(d => ({ name: d.childForFieldName("name")?.text ?? "", start: d.startPosition.row + 1, end: d.endPosition.row + 1 }))
      .filter(f => f.name);
    const decls: Array<{ key: string; decl: SyntaxNode; method: boolean }> = [
      ...findAllNodes(root, "function_definition").map(decl => ({ key: (decl.childForFieldName("name")?.text ?? "").toLowerCase(), decl, method: false })),
      ...classMethodDeclsPHP(root).map(m => ({ ...m, method: true })),
    ];
    for (const { key, decl, method } of decls) {
      // A method is listed even with no facts: callers then know `$x->m()` is user code, not a library call.
      if (method && !out.has(key)) out.set(key, []);
      const fn = extractFuncInfo(decl);
      // What a function returns whatever it is passed (it reads $_GET / the request itself): published under its own
      // `src:` key so an includer's call of it is a taint source (the fact map is the one cross-file channel).
      const returns = key ? ctx.propagatingParams.get(key) : undefined;
      if (returns && fn) {
        // index -1: what it returns whatever it is passed; index i: the classes of argument i that survive to the return
        out.set(`src:${key}`, [...returns].map(([index, surviving]) => ({
          index, isRest: false, id: "source", sinkClass: surviving, sinkExpr: `src:${index}:${surviving}`,
          file: filePath, line: decl.startPosition.row + 1, via: [fn.name],
        })));
      }
      if (!key || !fn?.body || fn.paramShapes.length === 0) continue;
      const baseline = new Set(run(fn.body, new Map()).map(f => `${f.id}:${f.line}`));
      const facts: ParamSinkFact[] = [];
      for (const shape of fn.paramShapes) {
        // One fact per real sink, with the path inside this function (see astTaintJava.ts's twin).
        for (const f of dropOnPathDuplicates(run(fn.body, new Map([[shape.name, ALL]])))) {
          if (baseline.has(`${f.id}:${f.line}`) || NON_FLOW_IDS_PHP.has(f.id)) continue;
          const where = f.calleeSink;
          mergeSinkFacts(facts, [{
            index: shape.index, isRest: decl.childForFieldName("parameters")?.namedChildren
              .filter(p => p?.type === "simple_parameter" || p?.type === "variadic_parameter")[shape.index]?.type === "variadic_parameter",
            id: f.id, sinkClass: classOf(f.id),
            sinkExpr: where?.sinkExpr ?? f.sinkExpr, file: where?.file ?? filePath, line: where?.line ?? f.line,
            via: [fn.name, ...(where?.via ?? [])],
            steps: f.trace?.length ? factStepsFromTrace(f.trace, fn.name, filePath, decl.startPosition.row + 1, `$${shape.name}`,
              { fnEnd: decl.endPosition.row + 1, functions: localFunctionRanges, lines: ctx.lines }) : undefined,
          }]);
        }
      }
      if (facts.length === 0) continue;
      const list = out.get(key) ?? [];
      mergeSinkFacts(list, facts);
      out.set(key, list);
    }
  } catch (err) {
    console.error(`[astTaintPHP] threw computing function sink facts for ${filePath}:`, err);
    recordEngineFailure(filePath, "analysis-failed");
  }
  return out;
}

/**
 * Statically resolvable `require`/`include` targets of one file. `anchored` = relative to the including file's
 * own directory (`__DIR__ . '/x.php'`, `dirname(__FILE__) . '/x.php'`, or a bare relative literal); otherwise the
 * literal tail after an unknown prefix (`APP_ROOT . 'lib/db.php'`), which the caller may suffix-match.
 */
export function staticIncludesPHP(root: SyntaxNode): Array<{ path: string; anchored: boolean }> {
  const out: Array<{ path: string; anchored: boolean }> = [];
  const types = ["include_expression", "include_once_expression", "require_expression", "require_once_expression"];
  for (const node of types.flatMap(t => findAllNodes(root, t))) {
    let expr = node.namedChildren[0];
    while (expr?.type === "parenthesized_expression") expr = expr.namedChildren[0];
    if (!expr) continue;
    const whole = phpStringValue(expr);
    if (whole !== null) { if (whole) out.push({ path: whole, anchored: true }); continue; }
    if (expr.type !== "binary_expression" || expr.childForFieldName("operator")?.text !== ".") continue;
    const left = expr.childForFieldName("left");
    const tail = phpStringValue(expr.childForFieldName("right") ?? expr);
    if (!left || !tail) continue;
    const anchored = left.text === "__DIR__" || /^dirname\s*\(\s*__FILE__\s*\)$/.test(left.text);
    out.push({ path: tail, anchored });
  }
  return out;
}

export function astTaintPHPSeverity(id: AstTaintPHPId): "critical" | "high" | "medium" {
  return SEVERITY[id];
}
export function astTaintPHPLabel(id: AstTaintPHPId): string {
  return LABEL[id];
}
