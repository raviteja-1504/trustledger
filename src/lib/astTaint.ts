/**
 * Real AST-based taint engine for JavaScript/TypeScript — Phase 1 of the
 * multi-language OWASP Top 10 hardening effort.
 *
 * Every other detector in scanner.ts operates on regex over individual
 * lines. That works well for single-line code but has a structural blind
 * spot: any statement wrapped across multiple lines (common in Java, not
 * rare in JS/TS either) defeats a same-line pattern outright, since no
 * single line ever contains both the taint source/concatenation and the
 * dangerous sink call. A real parser has no concept of a line break at all,
 * so this problem disappears by construction rather than needing another
 * regex special-case per formatting style.
 *
 * Deliberately uses only `ts.createSourceFile` (a pure syntactic parse) --
 * never `ts.createProgram`/a TypeChecker, which requires binding/resolving
 * a whole project's module graph and is where real TypeScript-compiler cost
 * explodes. A syntax-only parse is fast: comparable to, or cheaper than,
 * the cumulative cost of the ~40 existing per-line regex passes already run
 * against every file.
 *
 * Runs ADDITIVELY alongside the existing JS/TS named-taint regex functions
 * in scanner.ts, not as a replacement -- see the integration point in
 * analyzeFile() for the reasoning. Reuses every existing finding id
 * (sql-injection, command-injection, xss, ssrf, path-traversal,
 * open-redirect, eval-exec), so no new UI wiring is needed anywhere.
 */

import { recordEngineFailure } from "./taint/engineFailures";
import * as ts from "typescript";
import {
  ALL, FIXED_POINT_CAP, applyClears, applyGuards, applyGuardSet, urlPrefixFacets, combineUrlFacets, applySanitizer, assignEnv, classOf, cloneEnv, isTaintedMask, joinArms, joinEnvs, SinkClass,
  SHADOW, mergeSinkFacts, wasCleared, buildBackwardTraceGeneric, crossFileTrace, displayFnName, factStepsFromTrace, forwardedFactSteps,
  type Arm, type Guard, type ParamSinkFact, type StoredProvenanceIO,
  type SuppressedSink, type TaintEnv, type TraceResolver, type TraceStep,
} from "./taint/taintCore";
import { sanitizerClears, NUMERIC_CLEARS, zodSchemaClears } from "./taint/sanitizers";
import { propagatorNames } from "./taint/models/propagators";
import { sinkModelFor } from "./taint/models/sinks";
import { anchoredPatternClears, charClassClears, removesLineBreaks } from "./taint/charClass";
import { hasNestedQuantifier } from "./taint/regexShape";
import { authzVerdict, classifyGuardName, isMutatingLookup, isOwnerField, mentionsRoleFeature, type AuthzKind } from "./taint/principal";
import { assessArgumentInjection, assessSqlInjection, assessSsrfUrl, type SsrfAssessment, type UrlPart } from "./taint/sinkShape";

export type AstTaintId =
  | "sql-injection" | "command-injection" | "xss" | "ssrf" | "path-traversal" | "open-redirect" | "eval-exec"
  | "header-injection" | "nosql-injection" | "mass-assignment" | "redos" | "timing-attack"
  | "prototype-pollution" | "jwt-none-alg" | "bola-missing-ownership-check" | "argument-injection" | "log-injection" | "ssti"
  | "type-confusion";

export interface AstTaintFinding {
  id:         AstTaintId;
  line:       number;
  detail:     string;
  sourceExpr: string;
  sinkExpr:   string;
  // Source -> sink trace (best-effort, see taintCore.ts's TraceStep docblock). Absent when the
  // backward slice couldn't be built at all (never blocks the finding itself from firing).
  trace?: TraceStep[];
  // Only set for bola-missing-ownership-check (read vs write endpoint severity) -- every other id
  // keeps using the constant SEVERITY table, same convention as every other engine's BOLA detector.
  severityOverride?: "critical" | "high" | "medium";
}

function scriptKindFor(filePath: string): ts.ScriptKind {
  const ext = filePath.split(".").pop()?.toLowerCase();
  if (ext === "tsx") return ts.ScriptKind.TSX;
  if (ext === "ts" || ext === "vue")  return ts.ScriptKind.TS;
  if (ext === "jsx") return ts.ScriptKind.JSX;
  return ts.ScriptKind.JS;
}

/**
 * A Vue single-file component as a script the engine can analyse, line for line: the `<script>` blocks' lines are
 * kept, every other line blanked, and a template `v-html="expr"` (or `:innerHTML="expr"`) becomes
 * `document.body.innerHTML = (expr);` on its own line -- Vue writes that expression into the DOM as markup.
 */
const VUE_DOM_WRITE_TARGET = ["document", "body", "innerHTML"].join(".");
export function vueSfcToScript(content: string): string {
  // (CRLF files: a trailing `\r` would stop `.*$` short of the end of a `</script>` line and leave the tag in the code)
  const lines = content.split(/\r?\n/);
  const out = lines.map(() => "");
  let inScript = false;
  lines.forEach((l, i) => {
    if (!inScript && /<script\b[^>]*>/.test(l)) {
      inScript = !/<\/script>/.test(l);
      const after = l.replace(/^.*?<script\b[^>]*>/, "").replace(/<\/script>.*$/, "");
      out[i] = after;
      return;
    }
    if (inScript) {
      if (/<\/script>/.test(l)) { inScript = false; out[i] = l.replace(/<\/script>.*$/, ""); return; }
      out[i] = l;
      return;
    }
    const sinks = [...l.matchAll(/(?:v-html|:innerHTML|v-bind:innerHTML)\s*=\s*"([^"]+)"/g)].map(m => m[1]);
    // (the DOM write the engine understands, spelled out as parser input -- not a write to a real element)
    if (sinks.length) out[i] = sinks.map(e => `${VUE_DOM_WRITE_TARGET} = (${e.replace(/&quot;/g, '"')});`).join(" ");
  });
  return out.join("\n");
}

export function parseSourceFile(content: string, filePath: string): ts.SourceFile {
  if (/\.vue$/i.test(filePath)) content = vueSfcToScript(content);
  return ts.createSourceFile(
    filePath, content, ts.ScriptTarget.Latest,
    /* setParentNodes */ true, // required: enclosing-function lookup walks node.parent
    scriptKindFor(filePath),
  );
}

/** Every block comment in a parsed JS/TS file as [start, end), from the tokens' own comment trivia -- a `/*`
 * inside a string, template or regex literal is never mistaken for one (scanner.ts blanks these for its
 * line-pattern detectors). */
export function blockCommentSpans(sf: ts.SourceFile): Array<[number, number]> {
  const text = sf.text;
  const spans = new Map<number, number>();
  const add = (rs: ts.CommentRange[] | undefined) => {
    for (const r of rs ?? []) if (r.kind === ts.SyntaxKind.MultiLineCommentTrivia) spans.set(r.pos, r.end);
  };
  const visit = (n: ts.Node) => {
    if (n.kind === ts.SyntaxKind.JsxText || (n.kind >= ts.SyntaxKind.FirstJSDocNode && n.kind <= ts.SyntaxKind.LastJSDocNode)) return;
    const kids = n.getChildren(sf);
    if (kids.length === 0) { add(ts.getLeadingCommentRanges(text, n.pos)); add(ts.getTrailingCommentRanges(text, n.end)); return; }
    for (const k of kids) visit(k);
  };
  visit(sf);
  return [...spans];
}

// ── Node-at-position / enclosing-function lookup (shared with reachability.ts) ──

/** Deepest AST node whose source range contains `pos`. */
export function findNodeAtPosition(root: ts.Node, pos: number): ts.Node {
  let found = root;
  const visit = (node: ts.Node) => {
    if (pos >= node.getFullStart() && pos < node.getEnd()) {
      found = node;
      ts.forEachChild(node, visit);
    }
  };
  ts.forEachChild(root, visit);
  return found;
}

/**
 * Walks up to the nearest named function/method/const-arrow declaration.
 * Must produce the SAME naming convention as callGraph.ts's regex-based
 * tryMatchFunc() (bare function/const-arrow name, no class qualification) --
 * reachability.ts looks names up against a CallGraphResult built by that
 * extractor, so any divergence here silently breaks the lookup again in a
 * different way than the bug it's meant to fix. See astTaint.test.ts for the
 * explicit cross-check.
 */
export function findEnclosingFunctionName(node: ts.Node): string {
  let cur: ts.Node | undefined = node;
  while (cur) {
    if (ts.isFunctionDeclaration(cur) && cur.name) return cur.name.text;
    if (ts.isMethodDeclaration(cur) && ts.isIdentifier(cur.name)) return cur.name.text;
    if (
      (ts.isArrowFunction(cur) || ts.isFunctionExpression(cur)) &&
      cur.parent && ts.isVariableDeclaration(cur.parent) && ts.isIdentifier(cur.parent.name)
    ) return cur.parent.name.text;
    cur = cur.parent;
  }
  return "unknown";
}

const ROUTE_METHODS = new Set(["get", "post", "put", "patch", "delete", "del", "all", "use", "head", "options"]);
/** Is `node` inside a callback passed straight to a route registration (`app.get("/x", (req, res) => ...)`,
 * `router.post("/y", auth, async function (req, res) { ... })`)? Such a callback has no name of its own, so
 * findEnclosingFunctionName can't tell the call graph it is an entry point. */
export function isInsideRouteCallback(node: ts.Node): boolean {
  for (let cur: ts.Node | undefined = node; cur; cur = cur.parent) {
    if (!(ts.isArrowFunction(cur) || ts.isFunctionExpression(cur) || ts.isFunctionDeclaration(cur) || ts.isMethodDeclaration(cur))) continue;
    const call = cur.parent;
    if (!call || !ts.isCallExpression(call) || !call.arguments.includes(cur as ts.Expression)) return false;
    const callee = call.expression;
    return ts.isPropertyAccessExpression(callee) && ROUTE_METHODS.has(callee.name.text) && ts.isIdentifier(callee.expression) &&
      /^(?:app|server|api|router|\w+Router|routes?)$/.test(callee.expression.text) &&
      call.arguments.length >= 2 && ts.isStringLiteralLike(call.arguments[0]);
  }
  return false;
}

// ── Taint sources ────────────────────────────────────────────────────────────

// (`_req`: the underscore convention for a parameter a linter thought unused -- still the request when it is read)
const SOURCE_ROOTS = new Set(["req", "request", "_req", "_request"]);
// `url` / `nextUrl` / `searchParams`: the Fetch-API / Next.js route-handler request (`req.url`, `req.nextUrl.searchParams.get("q")`).
// `payload`: the Hapi request body (`request.payload`)
const SOURCE_PROPS = new Set(["query", "body", "params", "headers", "cookies", "url", "originalUrl", "nextUrl", "searchParams", "payload"]);
// A sub-set of SOURCE_PROPS used to seed a request-object parameter when computing source-field shapes (see
// computeSourceFieldShapes): "url"/"originalUrl"/"nextUrl" are intentionally excluded so that bare `r.url` does not
// propagate — only structured containers (query/body/params/headers/cookies) are seeded.
const SOURCE_FIELD_SEED_PROPS = ["query", "body", "params", "headers", "cookies"] as const;
// Koa: the context holds the request (`ctx.query`, `ctx.params`, `ctx.request.body`, `ctx.req.headers`); `ctx.body` is the RESPONSE, so it is not here
const CTX_ROOTS = new Set(["ctx", "_ctx"]);
const ANGULAR_ROUTE_PROPS = new Set(["queryParams", "params", "queryParamMap", "paramMap", "fragment"]);
const ANGULAR_ROUTE_RE = /(?:^|\.)(?:\w*[rR]oute|activatedRoute)(?:\.snapshot)?$/;
// Hono: `c.req.query('x')`, `await c.req.json()`, `c.req.param('id')`, `c.req.header('x')`, `c.req.parseBody()`
const HONO_REQ_METHODS = new Set(["query", "queries", "param", "header", "json", "text", "parseBody", "formData", "valid", "arrayBuffer"]);
const HONO_CTX_RE = /^(?:c|ctx|context)$/;
const CTX_REQUEST_PROPS = new Set(["query", "querystring", "params", "headers", "search"]);
// Methods that read the request: Express/Sails `req.param('id')`, `req.allParams()`; Adonis `request.input('x')`, `request.qs()`, `request.all()`, `request.body()`
const REQUEST_READ_METHODS = new Set(["param", "allParams", "input", "qs", "all", "only", "header", "cookie", "body", "params", "query"]);
// h3 / Nuxt server routes: `getQuery(event)`, `await readBody(event)`, `getRouterParam(event, 'id')`, `getHeader(event, 'x')`, `getCookie(event, 'x')`
const H3_SOURCE_FNS = new Set(["getQuery", "getValidatedQuery", "readBody", "readValidatedBody", "readRawBody", "readFormData", "readMultipartFormData", "getRouterParam", "getRouterParams", "getHeader", "getHeaders", "getRequestHeader", "getRequestHeaders", "getCookie", "parseCookies"]);
const H3_EVENT_NAME_RE = /^(?:event|e|ev|evt|h3Event|reqEvent)$/;
const SOCKET_RECEIVER_RE = /^(?:socket|sock|client|conn|connection|ws|webSocket|ioSocket)$/i;
const SOCKET_LIFECYCLE_EVENTS = new Set(["connect", "connection", "disconnect", "disconnecting", "error", "connect_error", "close", "open", "newListener", "removeListener"]);
const ACK_PARAM_RE = /^(?:ack|callback|cb|done|fn|reply|respond|next)$/i;

/**
 * Parameters of a handler that receive what a CLIENT sent, in frameworks with no request object to name:
 *  - Meteor: the arguments of a method (`Meteor.methods({ run(dir) { ... } })`) and of a publication (`Meteor.publish('x', function (q) { ... })`)
 *  - Socket.IO / ws: the event data (`socket.on('run', (data, ack) => ...)`; not `connect` / `disconnect` / `error`, not the acknowledgement callback)
 */
function frameworkClientParams(f: ts.FunctionLikeDeclaration): string[] {
  const names = f.parameters.filter(p => ts.isIdentifier(p.name)).map(p => (p.name as ts.Identifier).text);
  if (names.length === 0) return [];
  const methodsObject = (n: ts.Node | undefined): boolean => {
    const call = n && ts.isObjectLiteralExpression(n) ? n.parent : undefined;
    return !!call && ts.isCallExpression(call) && call.expression.getText() === "Meteor.methods";
  };
  const holder = ts.isMethodDeclaration(f) ? f.parent : f.parent && ts.isPropertyAssignment(f.parent) ? f.parent.parent : undefined;
  if (methodsObject(holder)) return names;
  const call = f.parent;
  if (!call || !ts.isCallExpression(call)) return [];
  const callee = call.expression;
  if (ts.isPropertyAccessExpression(callee) && callee.getText() === "Meteor.publish" && call.arguments[call.arguments.length - 1] === f) return names;
  // this.route.queryParams.subscribe(p => ...) / this.route.paramMap.subscribe(...)
  if (ts.isPropertyAccessExpression(callee) && callee.name.text === "subscribe" && call.arguments[0] === f && ts.isPropertyAccessExpression(callee.expression) &&
      ANGULAR_ROUTE_PROPS.has(callee.expression.name.text) && ANGULAR_ROUTE_RE.test(callee.expression.expression.getText())) return names;
  if (ts.isPropertyAccessExpression(callee) && (callee.name.text === "on" || callee.name.text === "once") && SOCKET_RECEIVER_RE.test(callee.expression.getText())) {
    const evt = call.arguments[0];
    if (!evt || !ts.isStringLiteralLike(evt) || SOCKET_LIFECYCLE_EVENTS.has(evt.text) || call.arguments[call.arguments.length - 1] !== f) return [];
    return names.filter((n, i) => !(i === names.length - 1 && i > 0 && ACK_PARAM_RE.test(n)));
  }
  return [];
}
/** The request's OWN address (`req.url`, `req.nextUrl`): input for most sink classes, but never the destination of a redirect or a
 * server-side request: `NextResponse.redirect(new URL("/login", req.url))` stays on this site. Only what the client puts INSIDE the
 * URL (`searchParams`, `search`) can name another site. */
const REQUEST_OWN_URL_PROPS = new Set(["url", "originalUrl", "nextUrl"]);
const NOT_A_DESTINATION = SinkClass.REDIRECT | SinkClass.SSRF;
/** `req.url`, `req.nextUrl`, `req.nextUrl.pathname`, `req.nextUrl.origin`: the request's own address, with no `searchParams` / `search` in the chain. */
function isRequestOwnUrl(e: ts.PropertyAccessExpression): boolean {
  let cur: ts.Expression = e;
  while (ts.isPropertyAccessExpression(cur)) {
    if (cur.name.text === "searchParams" || cur.name.text === "search") return false;
    if (ts.isIdentifier(cur.expression) && (SOURCE_ROOTS.has(cur.expression.text) || cur.expression.text === "Astro") && REQUEST_OWN_URL_PROPS.has(cur.name.text)) return true;
    cur = cur.expression;
  }
  return false;
}
/** Fetch-API Request body readers: `await req.json()`, `req.formData()`, `req.text()`: what the client sent. */
const REQUEST_BODY_READERS = new Set(["json", "formData", "text", "arrayBuffer"]);

// Browser input: the page URL (anyone can craft a link), the referrer, window.name (set by the opener)
const DOM_URL_PROPS = new Set(["hash", "search", "href", "pathname"]);
const DOM_DOCUMENT_PROPS = new Set(["URL", "documentURI", "baseURI", "referrer"]);

/** `e.data` where `e` is the event parameter of a "message" listener: what another window posted. */
function isMessageEventData(node: ts.PropertyAccessExpression): boolean {
  if (node.name.text !== "data" || !ts.isIdentifier(node.expression)) return false;
  const evName = node.expression.text;
  for (let cur: ts.Node | undefined = node.parent; cur; cur = cur.parent) {
    if (!(ts.isArrowFunction(cur) || ts.isFunctionExpression(cur) || ts.isFunctionDeclaration(cur))) continue;
    const p0 = cur.parameters[0];
    if (!p0 || !ts.isIdentifier(p0.name) || p0.name.text !== evName) continue;
    const parent = cur.parent;
    // addEventListener("message", (e) => ...) / window.onmessage = (e) => ...
    if (parent && ts.isCallExpression(parent) && /(?:^|\.)addEventListener$/.test(parent.expression.getText())) {
      const a0 = parent.arguments[0];
      return !!a0 && ts.isStringLiteralLike(a0) && a0.text === "message";
    }
    return !!parent && ts.isBinaryExpression(parent) && /(?:^|\.)onmessage$/.test(parent.left.getText());
  }
  return false;
}

function isTaintSourceExpr(node: ts.Expression): boolean {
  if (ts.isPropertyAccessExpression(node)) {
    if (ts.isIdentifier(node.expression) && SOURCE_ROOTS.has(node.expression.text) && SOURCE_PROPS.has(node.name.text)) {
      return true;
    }
    // Astro pages and endpoints: `Astro.params`, `Astro.request.headers`
    if (ts.isIdentifier(node.expression) && node.expression.text === "Astro" && node.name.text === "params") return true;
    if (ts.isPropertyAccessExpression(node.expression) && node.expression.getText() === "Astro.request" && SOURCE_PROPS.has(node.name.text)) return true;
    // Angular: what ActivatedRoute holds is the address the visitor typed (`this.route.snapshot.queryParams['x']`, `route.paramMap`, `route.fragment`)
    if (ANGULAR_ROUTE_PROPS.has(node.name.text) && ANGULAR_ROUTE_RE.test(node.expression.getText())) return true;
    // Koa: `ctx.query`, `ctx.params`, `ctx.headers`; `ctx.request.body`, `ctx.req.headers`
    if (ts.isIdentifier(node.expression) && CTX_ROOTS.has(node.expression.text) && CTX_REQUEST_PROPS.has(node.name.text)) return true;
    if (ts.isPropertyAccessExpression(node.expression) && ts.isIdentifier(node.expression.expression) && CTX_ROOTS.has(node.expression.expression.text) &&
        /^(?:request|req)$/.test(node.expression.name.text) && SOURCE_PROPS.has(node.name.text)) return true;
    // the request kept on an object: `this.req.query` / `this.request.body` (a class built around the request)
    if (ts.isPropertyAccessExpression(node.expression) && node.expression.expression.kind === ts.SyntaxKind.ThisKeyword &&
        SOURCE_ROOTS.has(node.expression.name.text) && SOURCE_PROPS.has(node.name.text)) {
      return true;
    }
    // location.hash / window.location.search / document.location.href, document.URL / referrer, window.name
    const owner = node.expression.getText();
    if (DOM_URL_PROPS.has(node.name.text) && /^(?:(?:window|document|self|top)\.)?location$/.test(owner)) return true;
    if (DOM_DOCUMENT_PROPS.has(node.name.text) && owner === "document") return true;
    if (node.name.text === "name" && owner === "window") return true;
    if (isMessageEventData(node)) return true;
    return isTaintSourceExpr(node.expression);
  }
  if (ts.isElementAccessExpression(node)) return isTaintSourceExpr(node.expression);
  return false;
}

/** Decorator names of a node (`@Get('x')` -> "Get"). */
function decoratorNames(n: ts.Node): string[] {
  const ds = ts.canHaveDecorators(n) ? ts.getDecorators(n) ?? [] : [];
  return ds.map(d => (ts.isCallExpression(d.expression) ? d.expression.expression : d.expression).getText());
}
const NEST_PARAM_DECORATORS = new Set(["Query", "Body", "Param", "Headers", "Req", "Request", "Cookies", "RawBody"]);
const NEST_ROUTE_DECORATORS = new Set(["Get", "Post", "Put", "Patch", "Delete", "All", "Options", "Head"]);
/** NestJS: a controller method's parameters bound from the request (`@Query('name') name: string`, `@Body() dto`). */
function nestRequestParams(f: ts.FunctionLikeDeclaration): string[] {
  if (!ts.isMethodDeclaration(f)) return [];
  return f.parameters.filter(p => ts.isIdentifier(p.name) && decoratorNames(p).some(d => NEST_PARAM_DECORATORS.has(d))).map(p => (p.name as ts.Identifier).text);
}
/** A NestJS route handler: a `@Get`/`@Post`/... method of a `@Controller` class. Its returned string is the response body. */
function isNestRouteMethod(f: ts.Node | undefined): f is ts.MethodDeclaration {
  return !!f && ts.isMethodDeclaration(f) && decoratorNames(f).some(d => NEST_ROUTE_DECORATORS.has(d))
    && !!f.parent && ts.isClassDeclaration(f.parent) && decoratorNames(f.parent).includes("Controller")
    && !decoratorNames(f).some(d => d === "Header" || d === "Render" || d === "Redirect");
}

const RESPONSE_PARAM_NAMES = new Set(["res", "response", "reply"]);
// RequestEvent: SvelteKit; APIContext / APIRoute: Astro; LoaderFunctionArgs / ActionFunctionArgs (LoaderArgs / ActionArgs): Remix and React Router
const REQUEST_TYPE_RE = /^(?:express\.)?(?:Request|FastifyRequest|IncomingMessage|NextApiRequest|RequestEvent|APIContext|LoaderFunctionArgs|ActionFunctionArgs|LoaderArgs|ActionArgs)\b/;

/**
 * A handler whose request parameter is destructured -- `({ query }: Request, res) => ...`,
 * `({ params, body }, res) => ...`: the names bound from query/body/params/headers/cookies are request input.
 * The first parameter counts as the request only on positive evidence: a request type annotation, or a
 * following parameter named like a response. Returns local name -> taint mask.
 */
function destructuredRequestSources(f: ts.FunctionLikeDeclaration): Map<string, number> {
  const out = new Map<string, number>();
  const [first, second] = f.parameters;
  if (!first || !ts.isObjectBindingPattern(first.name)) return out;
  const typed = !!first.type && REQUEST_TYPE_RE.test(first.type.getText());
  const resNamed = !!second && ts.isIdentifier(second.name) && RESPONSE_PARAM_NAMES.has(second.name.text);
  if (!typed && !resNamed) return out;
  for (const el of first.name.elements) {
    const prop = el.propertyName && ts.isIdentifier(el.propertyName) ? el.propertyName.text
      : ts.isIdentifier(el.name) ? el.name.text : null;
    if (!prop || !SOURCE_PROPS.has(prop)) continue;
    // `{ query }` binds the whole container; `{ query: { cmd } }` / `{ query: { cmd: c, ...rest } }` bind members of it
    for (const leaf of bindingLeafNames(el.name)) out.set(leaf, REQUEST_OWN_URL_PROPS.has(prop) ? ALL & ~NOT_A_DESTINATION : ALL);
  }
  return out;
}

/** Every identifier a binding name introduces, however deeply it is destructured. */
function bindingLeafNames(name: ts.BindingName, depth = 0): string[] {
  if (ts.isIdentifier(name)) return [name.text];
  if (depth > 6) return [];
  const out: string[] = [];
  for (const el of name.elements) if (!ts.isOmittedExpression(el)) out.push(...bindingLeafNames(el.name, depth + 1));
  return out;
}

// ── Sink dispatch table ──────────────────────────────────────────────────────

// Sanitizers live in taint/sanitizers.ts, keyed by the sink classes each one
// actually neutralizes (an HTML escaper clears XSS, not SQL/command/path).
// The common `const clean = sanitize(dirty); sink(clean)` pattern works
// because assignment re-evaluates the initializer's mask fresh; a sticky
// in-place mutation site (the tainted-receiver passthrough in
// makeTaintMask) is still not retroactively cleaned -- a documented,
// accepted narrower gap.

const CMD_SINK_NAMES = new Set(["exec", "execSync", "spawn", "spawnSync", "execFile", "execFileSync", "fork"]);

/**
 * `regex.exec(s)` runs a regular expression, not a command (it was reported as command injection: `while ((m = re.exec(search)))`).
 * A receiver is a RegExp when it is a regex literal, `new RegExp(...)`, a name declared as one in this file
 * (`const attributeRegex = /.../g`), or named like one (`re`, `regex`, `searchPattern`, `idRe`).
 */
function isRegExpReceiver(callee: ts.Expression): boolean {
  if (!ts.isPropertyAccessExpression(callee)) return false;
  const recv = unwrapExpr(callee.expression);
  if (ts.isRegularExpressionLiteral(recv)) return true;
  if (ts.isNewExpression(recv) && ts.isIdentifier(recv.expression) && recv.expression.text === "RegExp") return true;
  // `compiled.re.exec(path)`, `this.pattern.exec(s)`, `route.regex.exec(s)`: judged by the property's name, like a bare name below
  if (ts.isPropertyAccessExpression(recv)) return looksLikeRegExpName(recv.name.text);
  if (!ts.isIdentifier(recv)) return false;
  const name = recv.text;
  try {
    const declared = new RegExp(`\\b(?:const|let|var)\\s+${name.replace(/\$/g, "\\$")}\\b\\s*(?::[^=]+)?=\\s*(?:/(?![*/])|new\\s+RegExp\\b)`);
    if (declared.test(callee.getSourceFile().text)) return true;
  } catch { /* no source file: judge by the name */ }
  return looksLikeRegExpName(name);
}
function looksLikeRegExpName(name: string): boolean {
  return /^(?:re|rx|regex|regexp|pattern|matcher)$/i.test(name) || /[a-z0-9](?:Re|Rx|Regex|RegExp|Pattern|Matcher)$/.test(name) || /_(?:re|rx|regex|regexp|pattern)$/i.test(name);
}
const FS_SINK_NAMES = new Set([
  "readFile", "readFileSync", "writeFile", "writeFileSync",
  "createReadStream", "createWriteStream", "unlink", "unlinkSync", "stat", "statSync",
]);
// Prisma's raw-string entry points ($queryRaw`...` as a tagged template is parameterized and is not a call, so it never reaches here)
// sendNativeQuery: Sails; rawQuery: Adonis Lucid `Database.rawQuery`
const DB_SINK_METHODS = new Set(["query", "execute", "run", "prepare", "$queryRawUnsafe", "$executeRawUnsafe", "sendNativeQuery", "rawQuery"]);
const SQLITE_SINK_METHODS = new Set(["exec", "all", "get", "each"]);
const DB_ACCESSOR_RE = /^(?:get)?(?:db|database|sqlite|pool|conn|connection|knex)$/i;

interface SinkMatch { id: AstTaintId; sinkExpr: string; args: readonly ts.Expression[] }

// Express/Fastify fluent response helpers that return `res` itself, so
// `res.status(200).type("html").send(x)` is still the `res.send` sink.
const FLUENT_RESPONSE_METHODS = new Set([
  "status", "type", "set", "header", "contentType", "append", "links", "vary", "attachment", "code", "cookie",
]);
const RESPONSE_ROOTS = new Set(["res", "response", "reply", "resp"]);
const NOSQL_TAILS = new Set([
  "find", "findOne", "findOneAndUpdate", "findOneAndDelete", "findOneAndReplace", "updateOne", "updateMany",
  "deleteOne", "deleteMany", "replaceOne", "aggregate", "countDocuments",
]);
const NOSQL_RECEIVER_RE = /mongo|collection|coll\b|nosql|couch|dynamo|cosmos|\bdb\b|model|users?\b|orders?\b|accounts?\b/i;
// Legacy Mongo-API verbs (MongoDB driver <4, MarsDB/NeDB, Mongoose Model.update/remove/count). They share names
// with ORM instance methods -- Sequelize's `user.update({...})` is a normal write -- so they need a receiver
// that is unmistakably a document collection.
const NOSQL_LEGACY_TAILS = new Set(["update", "remove", "count", "findAndModify"]);
const NOSQL_COLLECTION_RE = /mongo|collection|coll\b|nosql|\bdb\.[A-Za-z_$]/i;

/**
 * `AddressModel.findOne({ where: { id: req.params.id }, include: [...] })` passes an ORM's query OPTIONS
 * (Sequelize, TypeORM, Prisma), not a MongoDB filter: the ORM binds the `where` values as SQL parameters, so a
 * receiver named like a model or a table is no sign of a document database. The same for `include: [{ model,
 * where }]` (a join, its filter bound the same way). A Mongo filter names fields, and its JavaScript clause is
 * `$where`, which is a different key.
 */
const ORM_OPTION_KEYS = new Set(["where", "include"]);
function isOrmQueryOptions(arg: ts.Expression): boolean {
  const u = unwrapExpr(arg);
  return ts.isObjectLiteralExpression(u) && u.properties.some(p =>
    (ts.isPropertyAssignment(p) || ts.isShorthandPropertyAssignment(p)) && ORM_OPTION_KEYS.has(p.name.getText().replace(/^["']|["']$/g, "")));
}
const GLOBAL_OBJECTS = new Set(["globalThis", "window", "global", "self"]);

const isFunctionExpr = (e: ts.Node): e is ts.ArrowFunction | ts.FunctionExpression =>
  ts.isArrowFunction(e) || ts.isFunctionExpression(e);

function unwrapExpr(e: ts.Expression): ts.Expression {
  while (ts.isParenthesizedExpression(e) || ts.isAsExpression(e) || ts.isNonNullExpression(e) ||
         ts.isTypeAssertionExpression(e) || ts.isSatisfiesExpression(e)) e = e.expression;
  return e;
}

/** A string-building expression as ordered literal / opaque parts: template literals and `+` chains are split,
 * anything else is one opaque operand. Shared by every sink-shape position model (URL, SQL, ...) that needs to
 * ask "where in the built text does this operand land", not just "is it tainted". */
function decomposeConcatExpr(e: ts.Expression): UrlPart<ts.Expression>[] {
  e = unwrapExpr(e);
  if (ts.isStringLiteralLike(e)) return [{ kind: "literal", text: e.text }];
  if (ts.isTemplateExpression(e)) {
    const parts: UrlPart<ts.Expression>[] = [{ kind: "literal", text: e.head.text }];
    for (const span of e.templateSpans) {
      parts.push(...decomposeConcatExpr(span.expression), { kind: "literal", text: span.literal.text });
    }
    return parts;
  }
  if (ts.isBinaryExpression(e) && e.operatorToken.kind === ts.SyntaxKind.PlusToken) {
    return [...decomposeConcatExpr(e.left), ...decomposeConcatExpr(e.right)];
  }
  return [{ kind: "opaque", node: e }];
}

/**
 * assessSsrfUrl for a URL held in a variable or chosen by a ternary: `const u = ok ? `https://api.example.com/a/${id}` : `https://api.example.com/b`;
 * fetch(u)`. A `const` identifier is replaced by its initializer; a ternary is judged by BOTH arms (vulnerable if either is).
 */
function assessSsrfUrlResolved(arg: ts.Expression, maskOf: (n: ts.Expression) => number): SsrfAssessment<ts.Expression> {
  const r = resolveSsrfUrl(arg, maskOf, 0);
  // Resolution only decides safe / vulnerable; the finding still names the argument as written (existing output is unchanged)
  const u = unwrapExpr(arg);
  return r.verdict === "vulnerable" && (ts.isIdentifier(u) || ts.isConditionalExpression(u)) ? { ...r, culprit: u } : r;
}
function resolveSsrfUrl(e: ts.Expression, maskOf: (n: ts.Expression) => number, depth: number): SsrfAssessment<ts.Expression> {
  e = unwrapExpr(e);
  if (depth < 4 && ts.isIdentifier(e)) {
    const init = nearestConstInitializer(e);
    if (init) return resolveSsrfUrl(init, maskOf, depth + 1);
  }
  if (depth < 4 && ts.isConditionalExpression(e)) {
    const a = resolveSsrfUrl(e.whenTrue, maskOf, depth + 1), b = resolveSsrfUrl(e.whenFalse, maskOf, depth + 1);
    if (a.verdict === "vulnerable") return a;
    if (b.verdict === "vulnerable") return b;
    return a.verdict === "safe" || b.verdict === "safe" ? (a.verdict === "no-taint" || b.verdict === "no-taint" || a.verdict === b.verdict ? { ...a, verdict: "safe" } : a) : a;
  }
  return assessSsrfUrl(decomposeConcatExpr(e), maskOf);
}

// spawn(cmd, [...args])/execFile(cmd, [...args])/fork(modulePath, [...args]): each ARGV ELEMENT is its own
// argument (no shell in between, even without shell:true), so a shell-quoting sanitizer does nothing for it --
// only the argument-injection position model (a literal `--` element, or a literal prefix within the element
// itself) can rule out the attacker choosing a leading `-`. See taint/sinkShape.ts.
const ARGV_ARRAY_SINK_NAMES = new Set(["spawn", "spawnSync", "execFile", "execFileSync", "fork"]);

/** The first argv-array element (if any) an attacker could make start with `-`, for a spawn/execFile/fork call
 * -- shared by the main scan's checkArgumentInjection and the cross-file summary walk's directSinkHit, so the
 * two can't drift on what counts (mirrors matchSink's own single-source-of-truth role for its sink table). */
function findArgumentInjectionCulprit(
  call: ts.CallExpression, importMap: Map<string, string>, maskOf: (n: ts.Expression) => number,
): { culprit: ts.Expression; calleeName: string } | null {
  const calleeName = calleeText(call.expression);
  if (!calleeName) return null;
  const parts = calleeName.split(".");
  const tail = parts[parts.length - 1];
  const resolvedModule = importMap.get(parts[0]);
  // Same recognition breadth as command-injection's own matchSink (a qualified call, an import resolved
  // to child_process, or a bare call whose name is itself one of the known sink names).
  if (!ARGV_ARRAY_SINK_NAMES.has(tail) || !(resolvedModule === "child_process" || parts.length > 1 || ARGV_ARRAY_SINK_NAMES.has(calleeName))) return null;
  const argsArray = call.arguments[1];
  if (!argsArray || !ts.isArrayLiteralExpression(argsArray)) return null;
  let pastDashDash = false;
  for (const el of argsArray.elements) {
    if (ts.isStringLiteralLike(el) && el.text === "--") { pastDashDash = true; continue; }
    if (pastDashDash || isFunctionExpr(el)) continue;
    const assessment = assessArgumentInjection(decomposeConcatExpr(el), maskOf);
    if (assessment.verdict === "vulnerable") return { culprit: assessment.culprit!, calleeName };
  }
  return null;
}

/** `res.type("html").send` -> "res.send" (root must be a response-shaped identifier, every hop a fluent helper). */
function fluentResponseText(callee: ts.Expression): string | null {
  if (!ts.isPropertyAccessExpression(callee)) return null;
  let base: ts.Expression = callee.expression;
  let hops = 0;
  while (ts.isCallExpression(base) && ts.isPropertyAccessExpression(base.expression) &&
         FLUENT_RESPONSE_METHODS.has(base.expression.name.text)) {
    base = base.expression.expression;
    hops++;
  }
  return hops > 0 && ts.isIdentifier(base) && RESPONSE_ROOTS.has(base.text) ? `res.${callee.name.text}` : null;
}

/** Resolves bare identifiers imported via `import { exec } from "child_process"` etc. */
function buildImportMap(sourceFile: ts.SourceFile): Map<string, string> {
  const map = new Map<string, string>();
  ts.forEachChild(sourceFile, node => {
    // CommonJS: `const needle = require("needle")` / `const { exec } = require("child_process")`
    if (ts.isVariableStatement(node)) {
      for (const d of node.declarationList.declarations) {
        const init = d.initializer && unwrapExpr(d.initializer);
        if (!init || !ts.isCallExpression(init) || !ts.isIdentifier(init.expression) || init.expression.text !== "require") continue;
        const spec = init.arguments[0];
        if (!spec || !ts.isStringLiteral(spec)) continue;
        if (ts.isIdentifier(d.name)) map.set(d.name.text, spec.text);
        else if (ts.isObjectBindingPattern(d.name)) {
          for (const el of d.name.elements) if (ts.isIdentifier(el.name)) map.set(el.name.text, spec.text);
        }
      }
      return;
    }
    if (!ts.isImportDeclaration(node) || !ts.isStringLiteral(node.moduleSpecifier)) return;
    const moduleName = node.moduleSpecifier.text;
    const clause = node.importClause;
    if (!clause) return;
    if (clause.namedBindings && ts.isNamedImports(clause.namedBindings)) {
      for (const spec of clause.namedBindings.elements) map.set(spec.name.text, moduleName);
    }
    if (clause.namedBindings && ts.isNamespaceImport(clause.namedBindings)) map.set(clause.namedBindings.name.text, moduleName);
    if (clause.name) map.set(clause.name.text, moduleName); // default import
  });
  return map;
}

export interface ImportBinding {
  localName: string; importedName: string; moduleSpecifier: string;
  // `import * as ns from "./mod"` / `const ns = require("./mod")` -- localName is bound to the WHOLE
  // module; call sites address a specific export as `ns.<name>`, so `importedName` here is the
  // sentinel "*" rather than one real export.
  namespace?: boolean;
}

/**
 * Like buildImportMap, but keeps the (local name, original exported name)
 * pair instead of collapsing straight to just the module specifier --
 * needed for cross-file resolution to correctly handle
 * `import { buildQuery as bq } from "./db"`: the callee file's export-taint
 * summary is keyed by the ORIGINAL exported name ("buildQuery"), but this
 * file's own code calls it as `bq(...)` -- the local binding. buildImportMap
 * alone can't answer both "what module is this from" and "what was its
 * original exported name" at once, which is why this is a separate
 * function rather than a change to that one (which stays as-is for its own
 * existing sink-module-recognition purpose).
 *
 * Deliberately does not resolve `import * as ns from "./mod"` (a namespace
 * import) -- calls through it (`ns.foo(...)`) are property-access
 * expressions, which makeIsTainted's call-resolution branch (bare
 * identifiers only) doesn't match anyway; scoped out consistently with
 * that existing limitation, not a new one.
 */
export function buildImportBindings(sourceFile: ts.SourceFile): ImportBinding[] {
  const out: ImportBinding[] = [];
  ts.forEachChild(sourceFile, node => {
    if (!ts.isImportDeclaration(node) || !ts.isStringLiteral(node.moduleSpecifier)) return;
    const moduleSpecifier = node.moduleSpecifier.text;
    const clause = node.importClause;
    if (!clause) return;
    if (clause.namedBindings && ts.isNamedImports(clause.namedBindings)) {
      for (const spec of clause.namedBindings.elements) {
        out.push({ localName: spec.name.text, importedName: (spec.propertyName ?? spec.name).text, moduleSpecifier });
      }
    }
    if (clause.namedBindings && ts.isNamespaceImport(clause.namedBindings)) {
      out.push({ localName: clause.namedBindings.name.text, importedName: "*", moduleSpecifier, namespace: true });
    }
    if (clause.name) out.push({ localName: clause.name.text, importedName: "default", moduleSpecifier });
  });

  // CommonJS `require(...)`: `const x = require("./y")` (whole-module, namespace-like) and
  // `const { a, b } = require("./y")` (named-like) / `const { a: c } = require("./y")`.
  const isRequireCall = (n: ts.Node): n is ts.CallExpression =>
    ts.isCallExpression(n) && ts.isIdentifier(n.expression) && n.expression.text === "require"
    && n.arguments.length === 1 && ts.isStringLiteral(n.arguments[0]);
  const visitRequire = (node: ts.Node) => {
    if (ts.isVariableDeclaration(node) && node.initializer && isRequireCall(node.initializer)) {
      const moduleSpecifier = (node.initializer.arguments[0] as ts.StringLiteral).text;
      if (ts.isIdentifier(node.name)) {
        out.push({ localName: node.name.text, importedName: "*", moduleSpecifier, namespace: true });
      } else if (ts.isObjectBindingPattern(node.name)) {
        for (const el of node.name.elements) {
          if (el.dotDotDotToken || !ts.isIdentifier(el.name)) continue;
          const importedName = el.propertyName && ts.isIdentifier(el.propertyName) ? el.propertyName.text : el.name.text;
          out.push({ localName: el.name.text, importedName, moduleSpecifier });
        }
      }
    }
    ts.forEachChild(node, visitRequire);
  };
  ts.forEachChild(sourceFile, visitRequire);

  return out;
}

function calleeText(expr: ts.Expression): string | null {
  if (ts.isIdentifier(expr)) return expr.text;
  if (ts.isPropertyAccessExpression(expr)) {
    const base = calleeText(expr.expression);
    return base ? `${base}.${expr.name.text}` : null;
  }
  return null;
}

/** MongoDB driver shape `<x>.collection("name").<verb>(filter, ...)` (also `client.db("app").collection(...)`):
 * the receiver contains a call, so calleeText can't name it. Returns the query verb when it is one. */
function mongoCollectionVerb(callee: ts.Expression): string | null {
  if (!ts.isPropertyAccessExpression(callee)) return null;
  const recv = callee.expression;
  if (!ts.isCallExpression(recv) || !ts.isPropertyAccessExpression(recv.expression)) return null;
  if (recv.expression.name.text !== "collection" && recv.expression.name.text !== "getCollection") return null;
  const verb = callee.name.text;
  return NOSQL_TAILS.has(verb) || NOSQL_LEGACY_TAILS.has(verb) ? verb : null;
}

/** Body of a constant regex: a literal, `new RegExp("lit")` / `RegExp("lit")`, or a `const` in an enclosing scope bound to one. */
function constRegexBody(e: ts.Expression, depth = 0): string | null {
  e = unwrapExpr(e);
  if (ts.isRegularExpressionLiteral(e)) return /^\/([\s\S]*)\/[a-z]*$/.exec(e.text)?.[1] ?? null;
  if ((ts.isNewExpression(e) || ts.isCallExpression(e)) && ts.isIdentifier(e.expression) && e.expression.text === "RegExp") {
    const a = e.arguments?.[0];
    return a && ts.isStringLiteralLike(a) ? a.text : null;
  }
  if (!ts.isIdentifier(e) || depth > 2) return null;
  for (let scope: ts.Node | undefined = e.parent; scope; scope = scope.parent) {
    if (!ts.isBlock(scope) && !ts.isSourceFile(scope)) continue;
    for (const st of scope.statements) {
      if (!ts.isVariableStatement(st) || !(st.declarationList.flags & ts.NodeFlags.Const)) continue;
      for (const d of st.declarationList.declarations) {
        if (ts.isIdentifier(d.name) && d.name.text === e.text) return d.initializer ? constRegexBody(d.initializer, depth + 1) : null;
      }
    }
  }
  return null;
}

/** `RE.test(s)` / `s.match(RE)` with a constant RE that backtracks exponentially (see taint/regexShape.ts): `s` is the sink argument. */
function staticReDoSSink(call: ts.CallExpression): SinkMatch | null {
  const callee = unwrapExpr(call.expression);
  if (!ts.isPropertyAccessExpression(callee)) return null;
  const method = callee.name.text;
  let pattern: string | null = null, subject: ts.Expression | undefined;
  if (method === "test" || method === "exec") {
    pattern = constRegexBody(callee.expression);
    subject = call.arguments[0];
  } else if (REGEX_ARG_METHODS.has(method) && call.arguments[0]) {
    pattern = constRegexBody(call.arguments[0]);
    subject = callee.expression;
  }
  if (pattern === null || !subject || !hasNestedQuantifier(pattern)) return null;
  return { id: "redos", sinkExpr: `${method}(/${pattern.slice(0, 40)}/)`, args: [subject] };
}
const REGEX_ARG_METHODS = new Set(["match", "matchAll", "search", "replace", "replaceAll", "split"]);

const CONSOLE_LOG_METHODS = new Set(["log", "info", "warn", "error", "debug", "trace"]);
const LOGGER_METHODS = new Set(["log", "info", "warn", "warning", "error", "debug", "trace", "fatal", "verbose", "silly", "notice", "critical"]);
const LOGGER_RECEIVER_RE = /^(?:\w*logger|log|winston|pino|bunyan)$/i;
const REQUEST_CONTAINERS = new Set(["body", "query", "params", "headers", "cookies"]);

/** console.log / logger.info: a CR/LF in a logged string forges a separate log entry. A whole request object
 * (`req.body`) is printed by util.inspect, which quotes strings and escapes their line breaks. */
function logSink(call: ts.CallExpression): SinkMatch | null {
  // `this.logger.info(...)` (an injected logger) is named too
  const callee = unwrapExpr(call.expression);
  const text = ts.isPropertyAccessExpression(callee) && callee.expression.kind === ts.SyntaxKind.ThisKeyword
    ? `this.${callee.name.text}`
    : ts.isPropertyAccessExpression(callee) && ts.isPropertyAccessExpression(callee.expression) && callee.expression.expression.kind === ts.SyntaxKind.ThisKeyword
      ? `this.${callee.expression.name.text}.${callee.name.text}`
      : calleeText(callee);
  if (!text) return null;
  const parts = text.split(".");
  const tail = parts[parts.length - 1];
  const isLog = parts.length === 2 && parts[0] === "console" ? CONSOLE_LOG_METHODS.has(tail)
    : parts.length >= 2 && LOGGER_METHODS.has(tail) && LOGGER_RECEIVER_RE.test(parts[parts.length - 2]);
  if (!isLog) return null;
  const args = call.arguments.filter(a => {
    const u = unwrapExpr(a);
    // logger.error("msg", { org_id, detail }): structured context is serialized (JSON / util.inspect), its strings quoted
    if (ts.isObjectLiteralExpression(u)) return false;
    if (ts.isIdentifier(u)) return !SOURCE_ROOTS.has(u.text);
    return !(ts.isPropertyAccessExpression(u) && ts.isIdentifier(u.expression) && SOURCE_ROOTS.has(u.expression.text) && REQUEST_CONTAINERS.has(u.name.text));
  });
  return args.length ? { id: "log-injection", sinkExpr: text, args } : null;
}

/** What `s.replace(/PATTERN/g, "lit")` removes for good, the literal adding nothing back: CR/LF (one header line,
 * one log entry), or everything outside a safe alphabet (`/[^a-z0-9]/g, ""`). */
function replaceClears(call: ts.CallExpression): number {
  const [pat, rep] = call.arguments;
  if (!pat || !rep || !ts.isRegularExpressionLiteral(pat) || !ts.isStringLiteralLike(rep)) return 0;
  const m = /^\/([\s\S]*)\/([a-z]*)$/.exec(pat.text);
  if (!m || !m[2].includes("g") || /[\r\n]/.test(rep.text)) return 0;
  if (removesLineBreaks(m[1])) return SinkClass.HEADER;
  const negated = /^\[\^((?:\\.|[^\]\\])+)\][+*]?$/.exec(m[1]);
  return negated && rep.text === "" ? charClassClears(negated[1]) ?? 0 : 0;
}

/**
 * Is every non-literal part of a pattern passed through the standard regex-escape, so it can only match literally?
 * Recognised: `x.replace(/[.*+?^${}()|[\]\\]/g, "\\$&")` (any replacement that puts a backslash before `$&`), and calls named
 * escapeRegExp / escapeRegex / escapeStringRegexp / RegExp.escape. A template or `+` concatenation is escaped when each substitution is.
 */
function isRegexEscaped(e: ts.Expression): boolean {
  const u = unwrapExpr(e);
  if (ts.isStringLiteralLike(u) || ts.isNumericLiteral(u)) return true;
  if (ts.isTemplateExpression(u)) return u.templateSpans.every(s => isRegexEscaped(s.expression));
  if (ts.isBinaryExpression(u) && u.operatorToken.kind === ts.SyntaxKind.PlusToken) return isRegexEscaped(u.left) && isRegexEscaped(u.right);
  if (!ts.isCallExpression(u)) return false;
  const callee = u.expression;
  const name = ts.isPropertyAccessExpression(callee) ? callee.name.text : ts.isIdentifier(callee) ? callee.text : "";
  if (/^(?:escapeRegExp|escapeRegex|escapeStringRegexp|escapeRegexp)$/i.test(name)) return true;
  if (ts.isPropertyAccessExpression(callee) && name === "escape" && callee.expression.getText() === "RegExp") return true;
  if (name !== "replace" && name !== "replaceAll") return false;
  const [pat, rep] = u.arguments;
  if (!pat || !rep || !ts.isRegularExpressionLiteral(pat) || !ts.isStringLiteralLike(rep)) return false;
  const body = /^\/([\s\S]*)\/([a-z]*)$/.exec(pat.text);
  // the class must cover every character that makes a pattern (* + ? ( ) [ ] { } | . ^ $ \) and the replacement must keep the match behind a backslash
  return !!body && body[2].includes("g") && ["*", "+", "?", "(", ")", "[", "]", "{", "}", "|", ".", "^", "$", "\\\\"].every(c => body[1].includes(c)) &&
    rep.text === "\\$&";
}

/**
 * A redirect target that begins with literal `/x` (a slash, then not another slash or a backslash) is a path on this site: whatever is appended
 * after it (a query string, more path) cannot change the host. `//host`, `/\host` and `/${v}` (v could start with a slash) are not.
 */
function isSameSitePath(e: ts.Expression): boolean {
  const first = decomposeConcatExpr(e)[0];
  return !!first && first.kind === "literal" && /^\/[^/\\]/.test(first.text);
}

/** `require("child_process").exec`: the module a callee is read straight off, without a binding. */
function inlineRequireModule(callee: ts.Expression): string | null {
  if (!ts.isPropertyAccessExpression(callee)) return null;
  const recv = unwrapExpr(callee.expression);
  if (!ts.isCallExpression(recv) || !ts.isIdentifier(recv.expression) || recv.expression.text !== "require") return null;
  const spec = recv.arguments[0];
  return spec && ts.isStringLiteral(spec) ? spec.text : null;
}

/** A whole object (a variable or `req.body`, not an object literal naming its fields) written as a row's columns:
 * Drizzle `db.update(t).set(obj)`, Prisma `prisma.user.update({ data: obj })`. Request data there is mass assignment. */
function ormWholeObjectWrite(call: ts.CallExpression): SinkMatch | null {
  const callee = call.expression;
  if (!ts.isPropertyAccessExpression(callee)) return null;
  const whole = (e: ts.Expression | undefined): e is ts.Expression => {
    const u = e && unwrapExpr(e);
    return !!u && (ts.isIdentifier(u) || ts.isPropertyAccessExpression(u) || ts.isElementAccessExpression(u));
  };
  const recv = unwrapExpr(callee.expression);
  if (callee.name.text === "set" && ts.isCallExpression(recv) && ts.isPropertyAccessExpression(recv.expression)
      && recv.expression.name.text === "update" && whole(call.arguments[0])) {
    return { id: "mass-assignment", sinkExpr: "update().set", args: [call.arguments[0]] };
  }
  if (/^(?:create|update|upsert|updateMany|createMany)$/.test(callee.name.text) && ts.isPropertyAccessExpression(recv)) {
    const opts = call.arguments[0] && unwrapExpr(call.arguments[0]);
    const data = opts && ts.isObjectLiteralExpression(opts) ? opts.properties.find((p): p is ts.PropertyAssignment =>
      ts.isPropertyAssignment(p) && p.name.getText() === "data") : undefined;
    if (data && whole(data.initializer)) return { id: "mass-assignment", sinkExpr: `${callee.name.text}({ data })`, args: [data.initializer] };
  }
  return null;
}

/**
 * A blocklist check by substring membership -- `BAD.some(b => name.includes(b))`, `name.indexOf("<")` -- run on a
 * value never proved to be a string. Express's query/body parsers turn `?name[]=<script>` into an ARRAY, whose
 * `.includes` / `.indexOf` compare whole elements, so the check passes while the payload goes through (HTTP
 * parameter type confusion). The receiver is the sink argument; a `typeof` / `Array.isArray` check of it in the
 * same function is the type validation that makes it safe.
 */
const MEMBERSHIP_METHODS = new Set(["includes", "indexOf", "lastIndexOf"]);
const BLOCKLIST_CHAR_RE = /[<>"'&/\\;`]|\.\.|script|javascript:/i;
function blocklistMembershipCheck(call: ts.CallExpression): SinkMatch | null {
  const callee = call.expression;
  if (!ts.isPropertyAccessExpression(callee)) return null;
  const receiverOf = (c: ts.Expression): ts.Identifier | undefined => {
    const u = unwrapExpr(c);
    if (!ts.isCallExpression(u) || !ts.isPropertyAccessExpression(u.expression) || !MEMBERSHIP_METHODS.has(u.expression.name.text)) return undefined;
    const r = unwrapExpr(u.expression.expression);
    return ts.isIdentifier(r) ? r : undefined;
  };
  let recv: ts.Identifier | undefined;
  // `LIST.some(bad => name.includes(bad))`: the membership test of each blocklist entry
  if (/^(?:some|every|find|findIndex|filter)$/.test(callee.name.text) && call.arguments[0] && ts.isArrowFunction(call.arguments[0])) {
    const cb = call.arguments[0];
    const body = ts.isBlock(cb.body) ? undefined : cb.body;
    const r = body ? receiverOf(ts.isPrefixUnaryExpression(body) ? body.operand : body) : undefined;
    const params = cb.parameters.map(p => p.name.getText());
    if (r && !params.includes(r.text)) recv = r;
  } else if (MEMBERSHIP_METHODS.has(callee.name.text) && call.arguments[0] && ts.isStringLiteralLike(call.arguments[0])
      && BLOCKLIST_CHAR_RE.test(call.arguments[0].text)) {
    const r = unwrapExpr(callee.expression);
    if (ts.isIdentifier(r)) recv = r;
  }
  if (!recv) return null;
  const fn = enclosingFunction(call);
  const scope = fn?.body ?? call.getSourceFile();
  const name = recv.text;
  let typed = false;
  const visit = (n: ts.Node) => {
    if (typed) return;
    if (ts.isTypeOfExpression(n) && ts.isIdentifier(unwrapExpr(n.expression)) && (unwrapExpr(n.expression) as ts.Identifier).text === name) typed = true;
    if (ts.isCallExpression(n) && /^(?:Array\.isArray|String)$/.test(n.expression.getText()) && n.arguments[0] && n.arguments[0].getText() === name) typed = true;
    ts.forEachChild(n, visit);
  };
  visit(scope);
  return typed ? null : { id: "type-confusion", sinkExpr: "blocklist membership check", args: [recv] };
}

function matchSink(call: ts.CallExpression, importMap: Map<string, string>): SinkMatch | null {
  const callee = call.expression;
  const redos = staticReDoSSink(call);
  if (redos) return redos;
  const log = logSink(call);
  if (log) return log;
  const mongoVerb = mongoCollectionVerb(callee);
  if (mongoVerb && call.arguments[0] && !isFunctionExpr(call.arguments[0]) && !ts.isStringLiteral(call.arguments[0])) {
    const recvText = (callee as ts.PropertyAccessExpression).expression.getText().replace(/\s+/g, "");
    return { id: "nosql-injection", sinkExpr: `${recvText}.${mongoVerb}`, args: [call.arguments[0]] };
  }
  // el.insertAdjacentHTML(position, html) -- on any receiver, including a chained `document.querySelector(s)`
  if (ts.isPropertyAccessExpression(callee) && callee.name.text === "insertAdjacentHTML" && call.arguments[1]) {
    return { id: "xss", sinkExpr: "insertAdjacentHTML", args: [call.arguments[1]] };
  }
  const orm = ormWholeObjectWrite(call);
  if (orm) return orm;
  const confused = blocklistMembershipCheck(call);
  if (confused) return confused;
  // Angular: the DomSanitizer calls that switch sanitising OFF for a value (`this.sanitizer.bypassSecurityTrustHtml(x)`). A constant, or a value run
  // through the sanitizer first, is fine. Matched on the method name: the receiver is `this.sanitizer`, which has no plain callee text.
  if (ts.isPropertyAccessExpression(callee) && /^bypassSecurityTrust(?:Html|Script|Url|ResourceUrl)$/.test(callee.name.text) && call.arguments[0]) {
    return { id: "xss", sinkExpr: callee.getText(), args: [call.arguments[0]] };
  }
  // TypeORM: QueryBuilder where / andWhere / orWhere / having take SQL text (their `:name` parameters go in the second argument). The receiver is
  // a call chain (`repo.createQueryBuilder('t').where(...)`), which has no plain callee text either.
  if (ts.isPropertyAccessExpression(callee) && /^(?:where|andWhere|orWhere|having|andHaving|orHaving)$/.test(callee.name.text) && call.arguments[0] &&
      /createQueryBuilder|QueryBuilder|\bqb\b/.test(callee.expression.getText())) {
    return { id: "sql-injection", sinkExpr: callee.getText().replace(/^[\s\S]*\.(?=\w+$)/, ""), args: [call.arguments[0]] };
  }
  const domText = calleeText(callee);
  // DOM-based redirect, ahead of the name-based rules below (`window.open` is no file open)
  if (domText && (/^(?:(?:window|document|self|top)\.)?location\.(?:assign|replace)$/.test(domText) || domText === "window.open")) {
    return call.arguments[0] ? { id: "open-redirect", sinkExpr: domText, args: [call.arguments[0]] } : null;
  }
  const inlineModule = inlineRequireModule(callee);
  const text = calleeText(callee) ?? fluentResponseText(callee) ??
    (inlineModule && ts.isPropertyAccessExpression(callee) ? `${inlineModule}.${callee.name.text}` : null);
  if (!text) return classHeldClientSink(call);
  const parts = text.split(".");
  const head = parts[0];
  const tail = parts[parts.length - 1];
  const resolvedModule = importMap.get(head) ?? inlineModule ?? undefined;

  // eval / new Function is handled separately (NewExpression), this only
  // covers the bare eval(...) call form.
  if (text === "eval") return { id: "eval-exec", sinkExpr: text, args: call.arguments };
  // node:vm running a code string built from input (a constant string with a sandbox is checkVmSandboxEval's)
  if (VM_SANDBOX_TAILS.has(tail) && (head === "vm" || resolvedModule === "vm") && call.arguments[0]) {
    return { id: "eval-exec", sinkExpr: text, args: [call.arguments[0]] };
  }

  // a template engine compiling request data as the template SOURCE (`dot.template(t)`, `ejs.render(t, data)`):
  // the engine turns it into code -- the data argument is rendered, escaped, and is not the sink
  const engine = (resolvedModule ?? head).toLowerCase();
  if (parts.length === 2 && call.arguments[0] && (Object.prototype.hasOwnProperty.call(TEMPLATE_COMPILE, engine) && TEMPLATE_COMPILE[engine].has(tail) || (engine === "_" || engine === "lodash") && tail === "template")) {
    return { id: "ssti", sinkExpr: text, args: [call.arguments[0]] };
  }
  if (CMD_SINK_NAMES.has(tail) && !(tail === "exec" && resolvedModule !== "child_process" && isRegExpReceiver(callee))
      && (resolvedModule === "child_process" || parts.length > 1 || CMD_SINK_NAMES.has(text))) {
    return { id: "command-injection", sinkExpr: text, args: commandArgs(call, tail) };
  }
  if (text === "res.send" || text === "res.write" || text === "res.end") {
    // send({ data: id }) / send([a, b]): an object or array literal is serialised as JSON (application/json), which a
    // browser does not run as markup -- reflecting a value inside it is not cross-site scripting
    const first0 = call.arguments[0] ? unwrapExpr(call.arguments[0]) : undefined;
    if (text === "res.send" && first0 && (ts.isObjectLiteralExpression(first0) || ts.isArrayLiteralExpression(first0))) return null;
    return call.arguments[0] ? { id: "xss", sinkExpr: text, args: [call.arguments[0]] } : null;
  }
  if (text === "document.write" || text === "document.writeln") {
    return { id: "xss", sinkExpr: text, args: call.arguments };
  }
  // HTTP clients -- fetch, Node's http/https, axios, got/needle/request/superagent/... (taint/models/sinks.ts): the URL,
  // or an options object's url/host/path/proxy
  const modelled = sinkModelFor("js", text, resolvedModule);
  if (modelled) {
    let from = modelled.positions[0];
    if (modelled.model.args.select === "request-target-method-first") {
      // needle("get", url) / needle.request("get", url) / superagent("GET", url): the method comes first
      const m0 = call.arguments.length >= 2 ? unwrapExpr(call.arguments[0]) : undefined;
      if (m0 && ts.isStringLiteralLike(m0) && /^(?:get|post|put|delete|patch|head|options)$/i.test(m0.text)) from = 1;
    }
    const target = requestTargetArgs(call, from);
    return target.length ? { id: modelled.model.rule as AstTaintId, sinkExpr: text, args: target } : null;
  }
  if (parts[0] === "fs" && FS_SINK_NAMES.has(tail)) {
    // The path only: what writeFile writes, or the options/callback, can't choose which file is touched.
    return call.arguments[0] ? { id: "path-traversal", sinkExpr: text, args: [call.arguments[0]] } : null;
  }
  // path.join / path.resolve only BUILD a path string: they are transformations (still propagating taint, see
  // PASSTHROUGH_CALLS), and the filesystem call that finally uses the result is the sink. Reporting the builder
  // flagged every join of a request value even when the result never touched the filesystem.
  if (text === "NextResponse.redirect" || text === "Response.redirect") {
    // NextResponse.redirect(url[, status]): the destination is the first argument
    return call.arguments[0] ? { id: "open-redirect", sinkExpr: text, args: [call.arguments[0]] } : null;
  }
  // Remix / React Router / SvelteKit / Next / Astro: redirect(url[, init]) and SvelteKit's redirect(status, location). A numeric status is never tainted.
  if (text === "redirect" || text === "permanentRedirect") return call.arguments.length ? { id: "open-redirect", sinkExpr: text, args: [...call.arguments] } : null;
  // Hono: c.redirect(location[, status]); c.html(markup)
  if (text === "c.redirect") return call.arguments[0] ? { id: "open-redirect", sinkExpr: text, args: [call.arguments[0]] } : null;
  if (text === "c.html") return call.arguments[0] ? { id: "xss", sinkExpr: text, args: [call.arguments[0]] } : null;
  // Drizzle: sql.raw(text) splices text into the query (the sql`...` tag binds its values)
  if (text === "sql.raw" && call.arguments[0]) return { id: "sql-injection", sinkExpr: text, args: [call.arguments[0]] };
  // h3 / Nuxt: sendRedirect(event, location[, code])
  if (text === "sendRedirect") return call.arguments[1] ? { id: "open-redirect", sinkExpr: text, args: [call.arguments[1]] } : null;
  // Meteor's HTTP package: HTTP.get(url, ...) / HTTP.call(method, url, ...)
  if (/^(?:Meteor\.)?HTTP\.(?:get|post|put|patch|del|delete)$/.test(text) && call.arguments[0]) return { id: "ssrf", sinkExpr: text, args: [call.arguments[0]] };
  if (/^(?:Meteor\.)?HTTP\.call$/.test(text) && call.arguments[1]) return { id: "ssrf", sinkExpr: text, args: [call.arguments[1]] };
  // res.redirect / Koa ctx.redirect / Fastify reply.redirect / Hapi h.redirect / Adonis response.redirect
  if (/^(?:response|reply|ctx|h|resp)\.redirect$/.test(text)) return call.arguments.length ? { id: "open-redirect", sinkExpr: text, args: [...call.arguments] } : null;
  if (text === "res.redirect" || text === "res.location") {
    // res.redirect([status,] url): the location is the LAST argument; a status code picks no destination.
    const loc = call.arguments[call.arguments.length - 1];
    return loc ? { id: "open-redirect", sinkExpr: text, args: [loc] } : null;
  }
  if (text === "res.setHeader" || text === "res.set" || text === "res.header" || text === "res.append") {
    return { id: "header-injection", sinkExpr: text, args: call.arguments };
  }
  if (text === "res.sendFile" || text === "res.sendfile" || text === "res.download") {
    // sendFile(name, { root }) confines the path -- only the un-rooted form is a traversal sink
    const opts = call.arguments[1];
    if (opts && ts.isObjectLiteralExpression(opts) &&
        opts.properties.some(p => (ts.isPropertyAssignment(p) || ts.isShorthandPropertyAssignment(p)) && p.name.getText() === "root")) return null;
    return call.arguments[0] ? { id: "path-traversal", sinkExpr: text, args: [call.arguments[0]] } : null;
  }
  if (text === "RegExp" && call.arguments[0]) {
    if (isRegexEscaped(call.arguments[0])) return null;   // escaped first: it can only match literally
    return { id: "redos", sinkExpr: text, args: [call.arguments[0]] };
  }
  if (parts.length > 1 && NOSQL_TAILS.has(tail) && call.arguments[0] && !isFunctionExpr(call.arguments[0]) &&
      !ts.isStringLiteral(call.arguments[0]) && !isOrmQueryOptions(call.arguments[0]) && NOSQL_RECEIVER_RE.test(parts.slice(0, -1).join("."))) {
    return { id: "nosql-injection", sinkExpr: text, args: [call.arguments[0]] };
  }
  if (parts.length > 1 && NOSQL_LEGACY_TAILS.has(tail) && call.arguments[0] && ts.isObjectLiteralExpression(unwrapExpr(call.arguments[0])) &&
      NOSQL_COLLECTION_RE.test(parts.slice(0, -1).join("."))) {
    return { id: "nosql-injection", sinkExpr: text, args: [call.arguments[0]] };
  }
  if (parts.length > 1 && DB_SINK_METHODS.has(tail)) {
    const sqlArg = sqlTextArg(call);
    return sqlArg ? { id: "sql-injection", sinkExpr: text, args: [sqlArg] } : null;
  }
  return null;
}

/** Initializer of a literal object's `name` property (`{ url: x }` / `{ url }`), if present. */
function objectPropInit(obj: ts.Expression, names: readonly string[]): ts.Expression | undefined {
  obj = unwrapExpr(obj);
  if (!ts.isObjectLiteralExpression(obj)) return undefined;
  for (const p of obj.properties) {
    if (ts.isPropertyAssignment(p) && names.includes(p.name.getText().replace(/^["']|["']$/g, ""))) return p.initializer;
    if (ts.isShorthandPropertyAssignment(p) && names.includes(p.name.text)) return p.name;
  }
  return undefined;
}

/**
 * The argument(s) of an HTTP client call that choose WHERE the request goes: the URL (first argument), or --
 * for a config-object call (`axios({ url })`, `http.request({ host, path })`) -- its destination properties.
 * The body, headers and other config are sent to that destination, so tainting them is not SSRF.
 */
function requestTargetArgs(call: ts.CallExpression, from = 0): ts.Expression[] {
  const args = call.arguments.slice(from);
  const first = args[0];
  if (!first) return [];
  if (ts.isObjectLiteralExpression(unwrapExpr(first))) {
    return ["url", "uri", "baseURL", "host", "hostname", "path", "socketPath", "proxy"]
      .map(n => objectPropInit(first, [n])).filter((e): e is ts.Expression => !!e);
  }
  // A config object after the URL can still route the request through a chosen proxy.
  const proxies = args.slice(1).map(a => objectPropInit(a, ["proxy"])).filter((e): e is ts.Expression => !!e);
  return [first, ...proxies];
}

/**
 * The argument(s) of a child_process call that reach a shell or choose the program: the command string for
 * exec/execSync, the program for spawn/execFile/fork -- plus the argv array only when the options ask for a
 * shell (`shell: true`), which joins argv into one command line. Without a shell each argv element is passed
 * verbatim (argument injection is modelled separately, see findArgumentInjectionCulprit).
 */
function commandArgs(call: ts.CallExpression, tail: string): ts.Expression[] {
  const [program, second, third] = call.arguments;
  if (!program) return [];
  if (!ARGV_ARRAY_SINK_NAMES.has(tail)) return [program];
  const argv = second && ts.isArrayLiteralExpression(unwrapExpr(second)) ? second : undefined;
  const opts = argv ? third : second;
  const shell = opts ? objectPropInit(opts, ["shell"]) : undefined;
  const usesShell = !!shell && shell.kind !== ts.SyntaxKind.FalseKeyword;
  return argv && usesShell ? [program, argv] : [program];
}

/**
 * The argument of a DB call that is SQL TEXT: the first argument, or the `sql`/`text`/`query` property of an
 * options object (`query({ text, values })`). Bound values -- `query(sql, [id])`, `{ values: [...] }`,
 * `{ replacements }` -- are parameters the driver sends separately, never SQL, so they are not checked.
 */
function sqlTextArg(call: ts.CallExpression): ts.Expression | undefined {
  const first = call.arguments[0];
  if (!first) return undefined;
  const u = unwrapExpr(first);
  if (ts.isObjectLiteralExpression(u)) {
    for (const p of u.properties) {
      if (ts.isPropertyAssignment(p) && ts.isIdentifier(p.name) && ["sql", "text", "query"].includes(p.name.text)) return p.initializer;
      if (ts.isShorthandPropertyAssignment(p) && ["sql", "text", "query"].includes(p.name.text)) return p.name;
    }
    // An object with no sql/text/query field carries no SQL text: drivers take a string or a { sql | text } config.
    // `als.run({ traceId }, fn)` (AsyncLocalStorage), `job.run({ ... })`, `tx.execute({ id })` are not queries.
    return undefined;
  }
  return first;
}

/**
 * `this.db.query(sql)` / `this.pool.query(...)` / `this.repo.query(...)` / `this.users.find(filter)`: a
 * database client held on the class. calleeText can't name a `this`-rooted chain; this checks ONLY the
 * SQL/NoSQL client rules for it (never command/HTTP/etc., where `this.pattern.exec(s)` would be a false
 * match), and needs a field in between -- a class's own `this.query()` is its own method, not a client.
 */
function classHeldClientSink(call: ts.CallExpression): SinkMatch | null {
  const callee = call.expression;
  if (!ts.isPropertyAccessExpression(callee)) return null;
  const tail = callee.name.text;
  const names: string[] = [];
  let cur: ts.Expression = callee.expression;
  while (ts.isPropertyAccessExpression(cur)) { names.unshift(cur.name.text); cur = cur.expression; }
  // a connection handed out by an accessor -- `db().exec(sql)`, `getDb().all(sql)` (sqlite's exec/all/get/each too)
  if (names.length === 0 && ts.isCallExpression(cur) && ts.isIdentifier(cur.expression) && DB_ACCESSOR_RE.test(cur.expression.text)
      && (DB_SINK_METHODS.has(tail) || SQLITE_SINK_METHODS.has(tail))) {
    const sqlArg = sqlTextArg(call);
    return sqlArg ? { id: "sql-injection", sinkExpr: `${cur.expression.text}().${tail}`, args: [sqlArg] } : null;
  }
  if (cur.kind !== ts.SyntaxKind.ThisKeyword || names.length === 0) return null;
  const receiver = `this.${names.join(".")}`;
  const sinkExpr = `${receiver}.${tail}`;
  if (NOSQL_TAILS.has(tail) && call.arguments[0] && !isFunctionExpr(call.arguments[0]) && !ts.isStringLiteral(call.arguments[0]) &&
      !isOrmQueryOptions(call.arguments[0]) && NOSQL_RECEIVER_RE.test(names.join("."))) {
    return { id: "nosql-injection", sinkExpr, args: [call.arguments[0]] };
  }
  if (DB_SINK_METHODS.has(tail)) {
    const sqlArg = sqlTextArg(call);
    return sqlArg ? { id: "sql-injection", sinkExpr, args: [sqlArg] } : null;
  }
  return null;
}

// ── Taint environment / propagation ──────────────────────────────────────────

type Env = TaintEnv;

// Builtins whose RESULT carries the taint of their arguments (string/JSON/URL/path plumbing that
// neither validates nor neutralizes anything). Opaque calls stay untainted -- these are the curated
// exceptions, not a default flip. Decoders additionally RESTORE classes an earlier encoder cleared.
const PASSTHROUGH_CALLS = propagatorNames("js", "call-args");
// JSON.parse undoes JSON.stringify's escaping: a CR/LF escaped as \r\n is a real line break again
const DECODERS = propagatorNames("js", "decoder");
const PASSTHROUGH_NEW = propagatorNames("js", "constructor-args");
// Methods whose result also includes their ARGUMENTS (replacement text, appended strings).
const ARG_CARRYING_METHODS = propagatorNames("js", "method-args");
const CALLBACK_RESULT_METHODS = new Set(["then", "map", "flatMap"]);
/** node:vm entry points that run a code string (the sandbox, when any, is the second argument). */
/** Template engine (module or conventional binding, lower-cased) -> the calls whose first argument is template source. */
const TEMPLATE_COMPILE: Record<string, Set<string>> = {
  dot: new Set(["template", "compile"]),
  ejs: new Set(["render", "compile"]),
  pug: new Set(["render", "compile"]), jade: new Set(["render", "compile"]),
  handlebars: new Set(["compile", "precompile"]),
  nunjucks: new Set(["renderString", "compile"]),
  mustache: new Set(["render"]),
  swig: new Set(["render", "compile"]),
};
const VM_SANDBOX_TAILS =new Set(["runInContext", "runInNewContext", "runInThisContext", "compileFunction"]);
/** JS-in-JS evaluators: whatever they're handed is evaluated as code, sandboxed or not. */
const EVALUATOR_MODULES = new Set(["notevil", "safe-eval", "static-eval", "eval"]);
/** Methods whose callback's first parameter is the receiver's value (a promise's result, an element); `reduce`'s
 * is its second (after the accumulator). `catch` is not here: it receives the error, not the value. */
const CALLBACK_ELEMENT_METHODS = new Set([
  "then", "map", "flatMap", "forEach", "filter", "find", "findIndex", "findLast", "findLastIndex", "some", "every", "reduce", "reduceRight",
]);
// A local class method sharing one of these names is indistinguishable from the builtin -- not resolved by name.
const BUILTIN_METHOD_NAMES = new Set([
  "get", "set", "has", "delete", "add", "push", "pop", "shift", "unshift", "map", "filter", "reduce", "forEach", "join",
  "split", "slice", "splice", "concat", "replace", "then", "catch", "find", "includes", "indexOf", "trim", "toString",
  "send", "json", "end", "write", "next", "call", "apply", "bind",
]);
const MUTATING_METHODS = new Set(["push", "unshift", "add", "set", "append", "splice"]);

// ── Stored/second-order provenance (Sequelize/Mongoose) -- see taintCore.ts's own docblock ─────────

/** Sequelize (`class X extends Model` / `class X extends Sequelize.Model`, or `sequelize.define(name, attrs)`)
 * or Mongoose (`mongoose.model(name, schema)`) model declaration ANYWHERE in the file -- gates write/read
 * recognition so an arbitrary imported class/service that happens to share a method name (create/find/save)
 * never qualifies just by name. Narrow on purpose: a class genuinely named "Model" for something else, or a
 * `sequelize`-named variable that isn't really Sequelize, is the accepted false-negative/positive edge, the
 * same "a wrong match only ever taints a value, never crashes" posture the rest of this file already takes. */
export function isModelFile(sourceFile: ts.SourceFile): boolean {
  let found = false;
  const visit = (n: ts.Node) => {
    if (found) return;
    if (ts.isClassDeclaration(n) && n.heritageClauses) {
      for (const h of n.heritageClauses) for (const t of h.types) {
        const expr = t.expression;
        const name = ts.isIdentifier(expr) ? expr.text : ts.isPropertyAccessExpression(expr) ? expr.name.text : null;
        if (name === "Model") { found = true; return; }
      }
    } else if (ts.isCallExpression(n) && ts.isPropertyAccessExpression(n.expression)) {
      const method = n.expression.name.text;
      const recv = n.expression.expression;
      const recvText = ts.isIdentifier(recv) ? recv.text.toLowerCase() : null;
      if (method === "model" && recvText === "mongoose") { found = true; return; }
      if (method === "define" && recvText?.includes("sequelize")) { found = true; return; }
    }
    if (!found) ts.forEachChild(n, visit);
  };
  visit(sourceFile);
  return found;
}

/** Every locally-declared model's own bound name (the class name, or the variable a
 * `mongoose.model(...)`/`sequelize.define(...)` call is assigned to) -- lets a caller (scanner.ts) wire
 * up `StoredProvenanceIO.modelReceivers` for a file that declares AND uses its own model, not just one
 * that imports another file's. */
export function modelLocalNamesInFile(sourceFile: ts.SourceFile): string[] {
  const names = new Set<string>();
  const visit = (n: ts.Node) => {
    if (ts.isClassDeclaration(n) && n.name && n.heritageClauses) {
      for (const h of n.heritageClauses) for (const t of h.types) {
        const expr = t.expression;
        const name = ts.isIdentifier(expr) ? expr.text : ts.isPropertyAccessExpression(expr) ? expr.name.text : null;
        if (name === "Model") names.add(n.name.text);
      }
    } else if (
      ts.isVariableDeclaration(n) && ts.isIdentifier(n.name) && n.initializer &&
      ts.isCallExpression(n.initializer) && ts.isPropertyAccessExpression(n.initializer.expression)
    ) {
      const method = n.initializer.expression.name.text;
      const recv = n.initializer.expression.expression;
      const recvText = ts.isIdentifier(recv) ? recv.text.toLowerCase() : null;
      if ((method === "model" && recvText === "mongoose") || (method === "define" && recvText?.includes("sequelize"))) {
        names.add(n.name.text);
      }
    }
    ts.forEachChild(n, visit);
  };
  visit(sourceFile);
  return [...names];
}

/** Persists (or stages for `.save()`) an argument's own data. */
const MODEL_WRITE_METHODS = new Set(["create", "bulkCreate", "insertMany", "build", "findOneAndUpdate", "findByIdAndUpdate", "updateOne", "updateMany"]);
/** Returns a stored record (or records) -- the read side of stored provenance. */
const MODEL_READ_METHODS = new Set(["find", "findOne", "findAll", "findByPk", "findById", "aggregate", "findAndCountAll"]);
/** Persists whatever has been staged on the instance (a `.build()`/`.create()`/prior-read result plus any
 * field assignments made to it since) -- see `taintMask`'s existing field-sensitive `recv.field` tracking,
 * reused as-is via a plain identifier read of the receiver at the point of `.save()`. */
const MODEL_SAVE_METHODS = new Set(["save"]);
/** Sequelize's instance-level `.update(values)` -- persists like `.save()` (same "known model-instance
 * variable" gate) but ALSO carries its own data argument, unlike bare `.save()`. Confirmed as the
 * dominant real-world write shape (OWASP Juice Shop's routes/updateUserProfile.ts: `await
 * user.update({ username: req.body.username })` on a `findByPk`-obtained instance) during corpus
 * verification of this feature -- `.save()` alone would have missed it entirely. */
const MODEL_UPDATE_INSTANCE_METHODS = new Set(["update"]);

const declaredNamesCache = new WeakMap<ts.Node, Set<string>>();
/** Parameter and local-declaration names of a function-like (nested functions excluded). */
function declaredNames(fn: ts.Node): Set<string> {
  const cached = declaredNamesCache.get(fn);
  if (cached) return cached;
  const names = new Set<string>();
  const addBinding = (n: ts.BindingName) => {
    if (ts.isIdentifier(n)) names.add(n.text);
    else for (const el of n.elements) if (!ts.isOmittedExpression(el)) addBinding(el.name);
  };
  const f = fn as ts.FunctionLikeDeclaration;
  for (const p of f.parameters ?? []) addBinding(p.name);
  const visit = (n: ts.Node) => {
    if (n !== f.body && isFunctionLike(n)) { if ((ts.isFunctionDeclaration(n)) && n.name) names.add(n.name.text); return; }
    if (ts.isVariableDeclaration(n)) addBinding(n.name);
    ts.forEachChild(n, visit);
  };
  if (f.body) ts.forEachChild(f.body, visit);
  declaredNamesCache.set(fn, names);
  return names;
}

/** Is identifier `id` bound by an enclosing function's parameter/local (i.e. NOT the module-scope binding)? */
function isShadowed(id: ts.Identifier): boolean {
  for (let cur: ts.Node | undefined = id.parent; cur; cur = cur.parent) {
    if (isFunctionLike(cur) && declaredNames(cur).has(id.text)) return true;
  }
  return false;
}

/** Is `id` a PARAMETER of an enclosing function (a callback the caller supplied)? */
function isParamOfEnclosingFn(id: ts.Identifier): boolean {
  for (let cur: ts.Node | undefined = id.parent; cur; cur = cur.parent) {
    if (isFunctionLike(cur) && (cur as ts.FunctionLikeDeclaration).parameters.some(p => ts.isIdentifier(p.name) && p.name.text === id.text)) return true;
  }
  return false;
}

/** The nearest lexical declaration of `id` that is a `const` with an initializer, or null when the nearest binding is anything else. */
function nearestConstInitializer(id: ts.Identifier): ts.Expression | null {
  for (let cur: ts.Node | undefined = id.parent; cur; cur = cur.parent) {
    if (isFunctionLike(cur)) {
      if ((cur as ts.FunctionLikeDeclaration).parameters.some(p => bindingLeafNames(p.name).includes(id.text))) return null;
    }
    const stmts = ts.isBlock(cur) || ts.isSourceFile(cur) || ts.isModuleBlock(cur) ? cur.statements
      : ts.isCaseClause(cur) || ts.isDefaultClause(cur) ? cur.statements : undefined;
    if (!stmts) continue;
    for (const st of stmts) {
      if (ts.isVariableStatement(st)) {
        for (const d of st.declarationList.declarations) {
          if (!bindingLeafNames(d.name).includes(id.text)) continue;
          return ts.isIdentifier(d.name) && d.initializer && (st.declarationList.flags & ts.NodeFlags.Const) ? d.initializer : null;
        }
      } else if ((ts.isFunctionDeclaration(st) || ts.isClassDeclaration(st)) && st.name?.text === id.text) return null;
    }
  }
  return null;
}

const isScalarLiteral = (e: ts.Expression): boolean =>
  ts.isStringLiteral(e) || ts.isNoSubstitutionTemplateLiteral(e) || ts.isNumericLiteral(e) ||
  e.kind === ts.SyntaxKind.TrueKeyword || e.kind === ts.SyntaxKind.FalseKeyword || e.kind === ts.SyntaxKind.NullKeyword;

/**
 * Is `access` (`cfg.mode`, `o.a.b`) a member of a `const` object literal that was initialised with a plain scalar
 * literal? Then the member is that literal: the object's OTHER members being tainted says nothing about it, and
 * only an explicit write to this very path (tracked in env under the same key) can change it. Any spread, computed
 * key, duplicate key or non-literal link on the way makes the answer "unknown" (false), so the object-wide mask applies.
 */
function isScalarLiteralMember(access: ts.PropertyAccessExpression): boolean {
  const names: string[] = [];
  let cur: ts.Expression = access;
  while (ts.isPropertyAccessExpression(cur)) { names.unshift(cur.name.text); cur = cur.expression; }
  if (!ts.isIdentifier(cur) || names.length === 0 || names.length > 4) return false;
  let node = nearestConstInitializer(cur);
  for (let i = 0; i < names.length; i++) {
    if (!node) return false;
    node = unwrapExpr(node);
    if (!ts.isObjectLiteralExpression(node)) return false;
    let hit: ts.Expression | null = null;
    for (const p of node.properties) {
      if (ts.isSpreadAssignment(p)) return false;
      if (ts.isPropertyAssignment(p) && (ts.isIdentifier(p.name) || ts.isStringLiteral(p.name))) {
        if (p.name.text === names[i]) { if (hit) return false; hit = p.initializer; }
      } else if (!ts.isShorthandPropertyAssignment(p)) return false;
      else if (p.name.text === names[i]) return false;
    }
    node = hit;
  }
  return !!node && isScalarLiteral(unwrapExpr(node));
}

function rootIdentifier(e: ts.Expression): ts.Identifier | null {
  let cur: ts.Expression = e;
  while (ts.isPropertyAccessExpression(cur) || ts.isElementAccessExpression(cur) || ts.isParenthesizedExpression(cur) ||
         ts.isNonNullExpression(cur) || ts.isAsExpression(cur)) cur = cur.expression;
  return ts.isIdentifier(cur) ? cur : null;
}

/**
 * Builds the core taint evaluator as a closure over `propagating` so every
 * call site (there are several, scattered through the statement walk below)
 * doesn't need to thread an extra parameter through by hand. `propagating`
 * maps a function's CALL-SITE NAME (a local function's bare name, OR --
 * since this same map also carries cross-file entries, see
 * computeExportTaintSummary/scanAstTaint's crossFilePropagating merge --
 * the local name a cross-file import is bound to) directly to its
 * propagating ParamShape[] (not just indices -- storing the shapes
 * themselves, rather than indices that would need a second `localFns`
 * LocalFn entry to look shapes up from at all). This is what makes
 * `exec(buildCommand(host))` resolve correctly whether buildCommand is
 * declared in this same file or imported from another one in the same scan
 * batch: buildCommand never calls a sink itself, it just returns a tainted
 * template literal, so without this the call expression
 * `buildCommand(host)` would look untainted from the outside. Per-parameter
 * (not per-function) so a call like `buildLog(safeId, taintedMessage)` where
 * only `userId` -- not `message` -- flows into buildLog's return does NOT
 * fire, even though buildLog is "propagating" for its userId parameter.
 *
 * `sticky` (main scan only) is module-scope container memory: taint written
 * into a module-level array/Map/object from one handler is visible when any
 * handler reads it back (stored XSS, second-order SQL).
 */
/**
 * The bare function name a call resolves to when looking up a RETURN-propagation summary: an identifier, or
 * the property name of `this.x()` / `obj.x()` unless x is a builtin method (`.map`, `.push`, ...). Loose on
 * purpose (recall-biased): a wrong match only ever taints a value. Sink facts REPORT findings, so they use the
 * stricter makeSinkCalleeResolver below instead.
 */
/** `C` from a type annotation `: C` / `: C<...>` (identifier type names only). */
function typeRefName(t: ts.TypeNode | undefined): string | null {
  return t && ts.isTypeReferenceNode(t) && ts.isIdentifier(t.typeName) ? t.typeName.text : null;
}
/** `C` from an initializer `new C(...)` (optionally awaited/parenthesized). */
function newExprClass(e: ts.Expression | undefined): string | null {
  const u = e ? unwrapExpr(e) : undefined;
  return u && ts.isNewExpression(u) && ts.isIdentifier(u.expression) ? u.expression.text : null;
}

/** The class a local identifier holds, from its declaration: a typed parameter or variable, or `new C()`. */
function declaredTypeOfIdentifier(id: ts.Identifier): string | null {
  for (let cur: ts.Node | undefined = id.parent; cur; cur = cur.parent) {
    if (isFunctionLike(cur)) {
      for (const p of (cur as ts.FunctionLikeDeclaration).parameters) {
        if (ts.isIdentifier(p.name) && p.name.text === id.text) return typeRefName(p.type);
      }
    }
    if (ts.isBlock(cur) || ts.isSourceFile(cur)) {
      for (const st of cur.statements) {
        if (!ts.isVariableStatement(st) || st.getStart() > id.getStart()) continue;
        for (const d of st.declarationList.declarations) {
          if (ts.isIdentifier(d.name) && d.name.text === id.text) return typeRefName(d.type) ?? newExprClass(d.initializer);
        }
      }
    }
  }
  return null;
}

/** The class `this.<field>` holds: a declared property type / `= new C()`, or a TypeScript constructor
 * parameter property (`constructor(private readonly users: UserService)` -- how NestJS/Angular inject). */
function declaredTypeOfThisField(field: ts.PropertyAccessExpression): string | null {
  let cls: ts.Node | undefined = field.parent;
  while (cls && !ts.isClassLike(cls)) cls = cls.parent;
  if (!cls || !ts.isClassLike(cls)) return null;
  const name = field.name.text;
  for (const m of cls.members) {
    if (ts.isPropertyDeclaration(m) && ts.isIdentifier(m.name) && m.name.text === name) return typeRefName(m.type) ?? newExprClass(m.initializer);
    if (ts.isConstructorDeclaration(m)) {
      for (const p of m.parameters) {
        if (ts.isIdentifier(p.name) && p.name.text === name && ts.isParameterPropertyDeclaration(p, m)) return typeRefName(p.type);
      }
    }
  }
  return null;
}

/**
 * Qualified summary keys a method call can target, most specific first: `R.m` for an imported instance,
 * object or class used directly (`userService.find`, `Repo.find`), then `T.m` for the class R / `this.f`
 * holds. Only ever matched against summaries of EXPORTED class/object methods, so an array's `.find()` or a
 * DB client's `.query()` can't be mistaken for an imported service method.
 */
function qualifiedCallKeys(callee: ts.Expression): string[] {
  if (!ts.isPropertyAccessExpression(callee)) return [];
  const m = callee.name.text;
  const recv = unwrapExpr(callee.expression);
  const keys: string[] = [];
  // a dotted receiver chain (`ns.Service.find`, `store.runQuery`) is its own key
  const full = calleeText(callee);
  if (full && full.includes(".")) keys.push(full);
  if (ts.isIdentifier(recv)) {
    keys.push(`${recv.text}.${m}`);
    const t = declaredTypeOfIdentifier(recv);
    if (t) keys.push(`${t}.${m}`);
  } else if (ts.isPropertyAccessExpression(recv) && recv.expression.kind === ts.SyntaxKind.ThisKeyword) {
    const t = declaredTypeOfThisField(recv);
    if (t) keys.push(`${t}.${m}`);
  } else {
    const t = newExprClass(recv);
    if (t) keys.push(`${t}.${m}`);
  }
  return keys;
}

/** The summary key a call resolves to in `known`: the name-based resolution first, then a qualified key. */
function resolveKnownCallee(
  callee: ts.Expression, known: { has(k: string): boolean }, resolveByName: (c: ts.Expression) => string | null,
): string | null {
  // `store.run(x)` where `store` is an import: `run` is a member of THAT module, never a same-named local function
  // or another module's export, so only the qualified key (`store.run`) may answer.
  if (!isImportedReceiverCall(callee)) {
    const byName = resolveByName(callee);
    if (byName && known.has(byName)) return byName;
  }
  for (const k of qualifiedCallKeys(callee)) if (known.has(k)) return k;
  return null;
}

const importedLocalsCache = new WeakMap<ts.SourceFile, Set<string>>();
/** Local names bound by an import / require in this file (namespace, named, default). */
function importedLocals(sf: ts.SourceFile): Set<string> {
  let s = importedLocalsCache.get(sf);
  if (!s) { s = new Set(buildImportBindings(sf).map(b => b.localName)); importedLocalsCache.set(sf, s); }
  return s;
}

/** Is `callee` a member call on a name bound by an import (and not shadowed by a local of the same name)? */
function isImportedReceiverCall(callee: ts.Expression): boolean {
  if (!ts.isPropertyAccessExpression(callee)) return false;
  const root = rootIdentifier(callee);
  return !!root && importedLocals(callee.getSourceFile()).has(root.text) && !isShadowed(root);
}

function calleeFnName(callee: ts.Expression): string | null {
  if (ts.isIdentifier(callee)) return callee.text;
  if (ts.isPropertyAccessExpression(callee) &&
      (callee.expression.kind === ts.SyntaxKind.ThisKeyword || !BUILTIN_METHOD_NAMES.has(callee.name.text))) {
    return callee.name.text;
  }
  return null;
}

const EMIT_METHODS = new Set(["emit"]);
const LISTEN_METHODS = new Set(["on", "once", "addListener", "prependListener", "prependOnceListener"]);
/** `bus.emit("job", ...)` / `bus.on("job", ...)`: the emitter's name and the literal event name (one hop of receiver
 * text only -- an emitter and its listener are paired by receiver name and event name). */
function emitterEvent(n: ts.Node, methods: ReadonlySet<string>): { emitter: string; event: string } | null {
  if (!ts.isCallExpression(n) || !ts.isPropertyAccessExpression(n.expression) || !methods.has(n.expression.name.text)) return null;
  const recv = n.expression.expression, ev = n.arguments[0];
  if (!ts.isIdentifier(recv) || !ev || !ts.isStringLiteralLike(ev)) return null;
  return { emitter: recv.text, event: ev.text };
}

/** Express's per-request store: `res.locals.term` (any of the usual response names, sub-fields included) -> the one
 * key middleware writes and a later handler reads (`capture` sets `res.locals.term = req.query.term`). */
function resLocalsKey(path: string | null | undefined): string | null {
  const m = path ? /^(?:res|response|reply|resp)\.locals\.(\w+)/.exec(path) : null;
  if (m) return `res.locals.${m[1]}`;
  // the other per-request store: a property a middleware hangs on the request (`req.cmd = req.query.cmd`) and a handler reads (`req.cmd`)
  const r = path ? /^(?:req|request)\.(\w+)$/.exec(path) : null;
  return r ? `req.prop.${r[1]}` : null;
}

const LLM_COMPLETION_RE = /\.(?:chat\.completions\.create|completions\.create|responses\.create|messages\.create|generateContent)$/;
const HTTP_RESPONSE_CALL_RE =/^(?:axios(?:\.(?:get|post|put|patch|delete|request|head))?|fetch|window\.fetch|\$\.(?:get|getJSON|ajax|post)|\w+\.\$http\.(?:get|post))$/;
/** React state: `const [x, setX] = useState(...)` -- the sticky key a setter call writes and a read of x consults. */
const STATE_KEY = (name: string) => `state:${name}`;

function makeTaintMask(propagating: Map<string, ParamShape[]>, sticky?: Map<string, number>, storedProvenance?: StoredProvenanceIO, clientSide = false, sourceFieldPropagating?: Map<string, Map<number, number>>) {
  let fnValueDepth = 0;
  const taintMask = (expr: ts.Expression, env: Env): number => {
    if (ts.isParenthesizedExpression(expr)) return taintMask(expr.expression, env);
    // what the client puts inside the URL can name another site; the request's own address cannot
    if (ts.isPropertyAccessExpression(expr) && (expr.name.text === "searchParams" || expr.name.text === "search") && taintMask(expr.expression, env) !== 0) return ALL;
    if (ts.isPropertyAccessExpression(expr) && isRequestOwnUrl(expr)) return ALL & ~NOT_A_DESTINATION;
    if (isTaintSourceExpr(expr)) return ALL;
    if (ts.isIdentifier(expr)) {
      let m = env.get(expr.text) ?? 0;
      const st = sticky?.get(expr.text);
      if (st && !isShadowed(expr)) m |= st;
      // a React state variable holds what any of its setter calls was given (in an effect, a handler, a callback)
      m |= sticky?.get(STATE_KEY(expr.text)) ?? 0;
      // a bare object also carries the fields written onto it (`u.hostname = h; u`)
      const prefix = expr.text + ".";
      for (const [k, v] of env) if (v && k.startsWith(prefix)) m |= v;
      return m;
    }
    if (ts.isPropertyAccessExpression(expr)) {
      // Field-sensitive read: OR the composite "root.field" key (set by
      // applyDeclAndAssign's field-write branch below) with the root-object
      // mask -- pure recall gain, this can only ever ADD classes the old
      // root-collapse behavior would have missed, never remove one already
      // found that way. The ROOT identifier contributes only its own mask,
      // not its other fields (that would defeat field sensitivity).
      const path = calleeText(expr);
      // `cfg.mode` where `const cfg = { mode: "fast", name: req.query.n }`: the member is the literal it was given
      if (path && isScalarLiteralMember(expr)) return env.get(path) ?? 0;
      const base = expr.expression;
      const baseMask = ts.isIdentifier(base)
        ? (env.get(base.text) ?? 0) | (sticky && !isShadowed(base) ? (sticky.get(base.text) ?? 0) : 0)
        : taintMask(base, env);
      // what a middleware stored in res.locals for this request
      const locals = sticky && resLocalsKey(path);
      return (path ? (env.get(path) ?? 0) : 0) | baseMask | (locals ? (sticky.get(locals) ?? 0) : 0);
    }
    // arr[i] / obj[key]: an element of a tainted container is tainted; a lookup on a global object
    // with an attacker-chosen key selects an attacker-chosen member.
    if (ts.isElementAccessExpression(expr)) {
      const obj = unwrapExpr(expr.expression);
      const viaGlobal = ts.isIdentifier(obj) && GLOBAL_OBJECTS.has(obj.text);
      return taintMask(expr.expression, env) | (viaGlobal ? taintMask(expr.argumentExpression, env) : 0);
    }
    if (ts.isAwaitExpression(expr)) return taintMask(expr.expression, env);
    if (ts.isBinaryExpression(expr)) {
      const k = expr.operatorToken.kind;
      // +, and the value-producing logical operators: `a || b` / `a ?? b` /
      // `a && b` evaluate to one of their operands, so either can carry taint.
      if (k === ts.SyntaxKind.PlusToken || k === ts.SyntaxKind.BarBarToken ||
          k === ts.SyntaxKind.QuestionQuestionToken || k === ts.SyntaxKind.AmpersandAmpersandToken) {
        return taintMask(expr.left, env) | taintMask(expr.right, env);
      }
    }
    // `c ? a : b` -- the value is one of the two arms; the CONDITION is
    // deliberately excluded (a tainted condition does not make the chosen
    // constant tainted).
    if (ts.isConditionalExpression(expr)) {
      // `ALLOWED.includes(E) ? E : "default"`: the arm the condition proves is a literal member is clean.
      const proven = literalProvenArms(expr);
      // an arm that is a variable the condition validates (a same-site path check) loses the classes the check clears
      const armMask = (arm: ts.Expression, side: "true" | "false"): number => {
        const m = taintMask(arm, env);
        const u = unwrapExpr(arm);
        if (!m || !ts.isIdentifier(u)) return m;
        let out = m;
        for (const g of guardsOfCondition(expr.condition, expr.getSourceFile())) {
          if (g.name === u.text && g.holds === side && g.clears && !g.facet) out = applyClears(out, g.clears);
        }
        return out;
      };
      return (proven.whenTrue ? 0 : armMask(expr.whenTrue, "true")) | (proven.whenFalse ? 0 : armMask(expr.whenFalse, "false"));
    }
    if (ts.isTemplateExpression(expr)) return expr.templateSpans.reduce((m, s) => m | taintMask(s.expression, env), 0);
    if (ts.isSpreadElement(expr)) return taintMask(expr.expression, env);
    if (ts.isArrayLiteralExpression(expr)) return expr.elements.reduce((m, e) => m | taintMask(e, env), 0);
    if (ts.isObjectLiteralExpression(expr)) {
      return expr.properties.reduce((m, p) => {
        if (ts.isPropertyAssignment(p)) return m | taintMask(p.initializer, env);
        if (ts.isShorthandPropertyAssignment(p)) return m | (env.get(p.name.text) ?? 0);
        if (ts.isSpreadAssignment(p)) return m | taintMask(p.expression, env);
        return m;
      }, 0);
    }
    // A function VALUE carries whatever it captured: `() => x` returns x when called, so `delayed(x)()`
    // and `makeRenderer(v)()` resolve. Bounded (small bodies, shallow) so route-handler arrows stay cheap.
    if (isFunctionExpr(expr)) {
      if (fnValueDepth >= 2) return 0;
      if (ts.isBlock(expr.body) && expr.body.statements.length > 8) return 0;
      fnValueDepth++;
      try { return functionResultMask(expr, [], env); } finally { fnValueDepth--; }
    }
    if (ts.isNewExpression(expr)) {
      // `new URL(req.url)`: parsing keeps the attacker's text (`.searchParams.get("q")`, `.pathname`)
      if (ts.isIdentifier(expr.expression) && expr.expression.text === "URL" && expr.arguments?.length) return taintMask(expr.arguments[0], env);
      if (ts.isIdentifier(expr.expression) && PASSTHROUGH_NEW.has(expr.expression.text) && expr.arguments) {
        return expr.arguments.reduce((m, a) => (isFunctionExpr(a) ? m : m | taintMask(a, env)), 0);
      }
      // `new Promise((resolve) => resolve(x))`: what it resolves with is whatever the executor passes to its first parameter
      if (ts.isIdentifier(expr.expression) && expr.expression.text === "Promise" && expr.arguments?.[0]) {
        const exec = unwrapExpr(expr.arguments[0]);
        if (!ts.isArrowFunction(exec) && !ts.isFunctionExpression(exec)) return 0;
        const resolver = exec.parameters[0] && ts.isIdentifier(exec.parameters[0].name) ? exec.parameters[0].name.text : null;
        if (!resolver) return 0;
        let m = 0;
        const find = (n: ts.Node) => {
          if (ts.isCallExpression(n) && ts.isIdentifier(n.expression) && n.expression.text === resolver && n.arguments[0]) m |= taintMask(n.arguments[0], env);
          ts.forEachChild(n, find);
        };
        find(exec.body);
        return m;
      }
      return 0;
    }
    if (ts.isCallExpression(expr)) {
      const c = expr.expression;
      if (ts.isPropertyAccessExpression(c) && REQUEST_BODY_READERS.has(c.name.text) && expr.arguments.length === 0 &&
          ts.isIdentifier(c.expression) && SOURCE_ROOTS.has(c.expression.text)) return ALL;
      if (ts.isPropertyAccessExpression(c) && REQUEST_READ_METHODS.has(c.name.text) && ts.isIdentifier(c.expression) && SOURCE_ROOTS.has(c.expression.text)) return ALL;
      if (ts.isPropertyAccessExpression(c) && HONO_REQ_METHODS.has(c.name.text) && ts.isPropertyAccessExpression(c.expression) && c.expression.name.text === "req" &&
          ts.isIdentifier(c.expression.expression) && HONO_CTX_RE.test(c.expression.expression.text)) return ALL;
      if (ts.isPropertyAccessExpression(c) && REQUEST_BODY_READERS.has(c.name.text) && expr.arguments.length === 0 && c.expression.getText() === "Astro.request") return ALL;
      if (ts.isIdentifier(c) && H3_SOURCE_FNS.has(c.text) && expr.arguments[0] && ts.isIdentifier(expr.arguments[0]) && H3_EVENT_NAME_RE.test(expr.arguments[0].text)) return ALL;
      return callMask(expr, env);
    }
    if (ts.isAsExpression(expr) || ts.isNonNullExpression(expr) || ts.isTypeAssertionExpression(expr) || ts.isSatisfiesExpression(expr)) {
      return taintMask(expr.expression, env);
    }
    return 0;
  };

  /** Result of calling function-like `fn` when its leading parameters hold `argMasks` (captured variables come from `env`). */
  const functionResultMask = (fn: ts.ArrowFunction | ts.FunctionExpression, argMasks: readonly number[], env: Env): number => {
    const fenv = cloneEnv(env);
    fn.parameters.forEach((p, i) => { if (ts.isIdentifier(p.name)) fenv.set(p.name.text, argMasks[i] ?? 0); });
    if (!ts.isBlock(fn.body)) return taintMask(fn.body, fenv);
    let m = 0;
    createWalker({
      taintMask, sf: fn.getSourceFile(), descendFunctions: false,
      onReturn: (e, en) => { m |= taintMask(e, en); },
    }).walkNode(fn.body, fenv);
    return m;
  };

  const argsMask = (args: readonly ts.Expression[], env: Env): number =>
    args.reduce((m, a) => (isFunctionExpr(a) ? m : m | taintMask(a, env)), 0);

  const callMask = (expr: ts.CallExpression, env: Env): number => {
    // In browser code, what another server answered (`axios.get(url)`, `fetch(url)`) is outside the page's control:
    // rendered as markup it is stored / reflected XSS. XSS only -- it is not a query, path or command input.
    if (clientSide && HTTP_RESPONSE_CALL_RE.test(calleeText(expr.expression) ?? "")) return classOf("xss");
    // Vue reactivity wrappers hold their argument's value: `computed(() => x)` is x, `ref(x)` / `reactive(o)` are x / o
    if (clientSide && /^(?:computed|ref|shallowRef|reactive|shallowReactive|readonly|toRef|unref|toValue)$/.test(calleeText(expr.expression) ?? "") && expr.arguments[0]) {
      return taintMask(expr.arguments[0], env);
    }
    // An LLM completion over request-supplied messages answers with whatever those messages steer it to (prompt
    // injection): `openai.chat.completions.create({ messages })` is as tainted as its arguments
    if (LLM_COMPLETION_RE.test(calleeText(expr.expression) ?? "")) return argsMask(expr.arguments, env);
    // Stored provenance read: `UserModel.findAll()` etc -- the result is as tainted as anything this
    // batch ever wrote to that model (see taintCore.ts's StoredProvenanceIO docblock).
    if (storedProvenance && ts.isPropertyAccessExpression(expr.expression)) {
      const recv = expr.expression.expression;
      if (ts.isIdentifier(recv) && MODEL_READ_METHODS.has(expr.expression.name.text)) {
        const modelKey = storedProvenance.modelReceivers.get(recv.text);
        if (modelKey !== undefined) return storedProvenance.incoming.get(modelKey) ?? 0;
      }
    }
    // Known sanitizer: the argument's taint passes THROUGH minus only the
    // classes this sanitizer actually neutralizes (an HTML escaper leaves
    // SQL/command/path taint intact). Opaque calls stay untainted below.
    // A call chain has no calleeText. A zod schema (`z.string().uuid().parse(x)`) is judged by its chain text, which must start from `z.`;
    // only its own `.parse` / `.parseAsync` -- never a `.parse` in general (JSON.parse decodes, url.parse splits).
    if (ts.isPropertyAccessExpression(expr.expression) && ts.isCallExpression(expr.expression.expression) &&
        (expr.expression.name.text === "parse" || expr.expression.name.text === "parseAsync") && expr.arguments[0]) {
      const chain = expr.expression.getText().replace(/\s+/g, "");
      if (/^z\./.test(chain)) return applySanitizer(taintMask(expr.arguments[0], env), zodSchemaClears(chain));
    }
    const calleeName = calleeText(expr.expression);
    if (calleeName) {
      const clears = sanitizerClears("js", calleeName);
      if (clears !== null) return expr.arguments[0] ? applySanitizer(taintMask(expr.arguments[0], env), clears) : 0;
    }
    // Curated passthrough builtins (String, JSON.*, Buffer.from, path.*, Object.assign, ...): the result
    // is as tainted as the arguments. A decoder re-taints what an earlier encoder cleared.
    if (calleeName && PASSTHROUGH_CALLS.has(calleeName)) {
      const m = argsMask(expr.arguments, env);
      return DECODERS.has(calleeName) ? (m & ALL) | ((m >>> SHADOW) & ALL) : m;
    }
    // `<modelReceiver>.build(data)`: a not-yet-persisted instance is as tainted as its constructor data --
    // both so a later `.save()` picks it up via the ordinary env lookup below, and so using the instance
    // before saving it is not silently untainted either.
    if (storedProvenance && ts.isPropertyAccessExpression(expr.expression) && expr.expression.name.text === "build" &&
        ts.isIdentifier(expr.expression.expression) && storedProvenance.modelReceivers.has(expr.expression.expression.text)) {
      return expr.arguments[0] ? taintMask(expr.arguments[0], env) : 0;
    }
    // A call to a local (or cross-file-imported) function known to
    // propagate taint from SPECIFIC params to its return value -- e.g.
    // buildCommand(host) where buildCommand(h) { return `ping -c1 ${h}`; }.
    // Only the arguments at the propagating indices are checked, and only
    // the classes that survive the callee's own body (shape.mask) count.
    // Also resolves `obj.method(x)` / `this.method(x)` to a local class method by name.
    const callee = expr.expression;
    const fnName = resolveKnownCallee(callee, propagating, calleeFnName);
    if (fnName) {
      const shapes = propagating.get(fnName);
      if (shapes) {
        let m = 0;
        for (const shape of shapes) {
          // a function that returns request input it reads itself: tainted whatever the arguments are
          if (shape.index < 0) { m |= shape.mask ?? ALL; continue; }
          for (const a of argsForShape(expr.arguments, shape)) {
            m |= taintMask(a, env) & (shape.mask ?? ALL);
            // the request passed whole to a helper (in another file) that reads input off its parameter
            if (shape.sourceFieldMask && ts.isIdentifier(a) && SOURCE_ROOTS.has(a.text)) m |= shape.sourceFieldMask;
          }
        }
        if (m) return m;
      }
      // Source-field propagation: fires when a bare SOURCE_ROOT identifier (req/request/…) is passed to
      // a helper that accesses its SOURCE_PROPS sub-fields (query/body/params/headers/cookies).
      // `taintMask(req, env)` is 0 because source taint on req.query.d is lazy (via isTaintSourceExpr),
      // never stored in the env, so the standard shape loop above misses it. This path catches it.
      if (sourceFieldPropagating) {
        const sfShapes = sourceFieldPropagating.get(fnName);
        if (sfShapes) {
          let m = 0;
          for (const [paramIdx, sfMask] of sfShapes) {
            const a = expr.arguments[paramIdx];
            if (a && ts.isIdentifier(a) && SOURCE_ROOTS.has(a.text)) m |= sfMask;
          }
          if (m) return m;
        }
      }
    }
    // Calling a value: an IIFE / `f()()` / a closure held in a variable returns what it captured.
    const inner = unwrapExpr(callee);
    if (ts.isCallExpression(inner) || isFunctionExpr(inner)) return taintMask(inner, env);
    if (ts.isIdentifier(inner)) {
      // calling a callback PARAMETER: the result is (recall-biased) as tainted as what it is called with
      if (isParamOfEnclosingFn(inner) && !propagating.has(inner.text)) return argsMask(expr.arguments, env);
      const held = env.get(inner.text) ?? 0;
      if (held) return held;
    }
    if (ts.isPropertyAccessExpression(callee)) {
      const recv = taintMask(callee.expression, env);
      const name = callee.name.text;
      // promise / array plumbing with a callback: the result is what the callback makes of the element
      const cb = expr.arguments[0];
      if (CALLBACK_RESULT_METHODS.has(name) && cb && isFunctionExpr(cb)) {
        return functionResultMask(cb, [recv], env);
      }
      // Passthrough for a method call on an already-tainted receiver
      // (.trim()/.toLowerCase()/.toString()/etc.) -- same "propagate through
      // anything referencing a tainted value" recall bias already
      // established in extractTaintedVars' second-hop rule (scanner.ts),
      // not a claim that every such method is unsafe on its own.
      // `s.replace(/[\r\n]/g, "_")` / `s.replace(/[^a-z0-9]/g, "")`: every match replaced by a literal that adds nothing back
      const replaced = name === "replace" || name === "replaceAll" ? replaceClears(expr) : 0;
      if (replaced) return applySanitizer(recv, replaced);
      const withArgs = ARG_CARRYING_METHODS.has(name) ? argsMask(expr.arguments, env) : 0;
      // `Promise.resolve(x)`-style receivers are namespaces, not values: their args are handled above.
      return recv | withArgs;
    }
    return 0;
  };
  return taintMask;
}

type TaintMaskFn = (e: ts.Expression, env: Env) => number;

interface LocalFn {
  // Declared as a class/object METHOD (resolved by bare name at `obj.method(...)` call sites).
  isMethod?: boolean;
  params: ts.NodeArray<ts.ParameterDeclaration>;
  body: ts.Node;
  // Public names this function is exposed under (export function/const, or
  // an `export { local as public }` list entry) -- may be more than one
  // name, may be empty for a non-exported function. Used to build the
  // cross-file export-taint summary (computeExportTaintSummary below);
  // has no effect on same-file analysis.
  exportedNames: string[];
}

// `mask` (only set on entries of a `propagating` map, never on a bare
// parameter list) is the sink classes that still survive from this
// parameter to the function's return value; absent means ALL.
/** `sourceFieldMask` (cross-file summaries only): the classes of request input the function RETURNS after reading it off this parameter
 * (`function pick(r) { return r.query.cmd }`), which a caller triggers by passing a bare `req` -- see the source-field rule in makeTaintMask. */
export interface ParamShape { name: string; index: number; isRest: boolean; mask?: number; sourceFieldMask?: number }

/** Which of `args` correspond to `shape`: exactly one arg for a fixed
 * param, every arg from `shape.index` onward for a rest param. */
function argsForShape<A>(args: readonly A[], shape: ParamShape): A[] {
  return shape.isRest ? args.slice(shape.index) : (args[shape.index] !== undefined ? [args[shape.index]] : []);
}

function paramShapesOf(fn: LocalFn): ParamShape[] {
  return fn.params
    .map((p, index) => ts.isIdentifier(p.name) ? { name: p.name.text, index, isRest: !!p.dotDotDotToken } : null)
    .filter((s): s is ParamShape => s !== null);
}

/**
 * Per-scope object alias map keyed by the scope's env instance: `aliases.get(env)?.get("b") = "a"` means
 * `const b = a` was seen in this scope, so writes to `b.field` also apply to `a.field`.
 * Only populated by the main-scan walker (walkFunction) -- the propagation-summary builders don't track it.
 */
const OBJECT_ALIASES = new WeakMap<Env, Map<string, string>>();

/**
 * Mutates `env` for the taint effect of ONE statement node's own local
 * variable declarations / simple reassignments (`x = expr`) -- does not do
 * sink checks, does not recurse into children (callers own that). Shared by
 * the main file walk (scanAstTaint's walkStatements, unchanged observable
 * behavior -- this is a pure extraction) and by envAfterBody below, which
 * needed the SAME logic to fix a real gap: computeReturnTaintPropagating
 * used to seed `env` with only the tested parameter, so a function that
 * assigns to a local before returning it (`const q = ...; return q;`, an
 * extremely common pattern -- query builders, sanitizer wrappers) was never
 * detected as propagating at all, since the return expression is a bare
 * identifier the old env never had a value for. Confirmed by direct trace
 * of the pre-fix code, not a hypothetical.
 */
/**
 * Out-parameter effects of a same-file function: `function fill(o, v) { o.cmd = v; }` leaves the caller's `o` holding `v`.
 * Each effect says "the argument at `target` now also holds whatever the argument at `source` holds". Found by reading the body for a
 * write into a parameter (`p.x = e`, `p[k] = e`, `p.push(e)`) whose value mentions another parameter; cached per file.
 */
interface OutParamEffect { target: number; source: number }
const OUT_PARAM_EFFECTS = new WeakMap<ts.SourceFile, Map<string, OutParamEffect[]>>();
function outParamEffectsOf(sf: ts.SourceFile): Map<string, OutParamEffect[]> {
  const cached = OUT_PARAM_EFFECTS.get(sf);
  if (cached) return cached;
  const out = new Map<string, OutParamEffect[]>();
  for (const [name, fn] of collectLocalFunctions(sf)) {
    if (fn.isMethod) continue;
    const names = fn.params.map(p => (ts.isIdentifier(p.name) ? p.name.text : null));
    if (names.length < 2) continue;
    const effects: OutParamEffect[] = [];
    const mentions = (e: ts.Node): number[] => {
      const hit = new Set<number>();
      const walk = (n: ts.Node) => { if (ts.isIdentifier(n)) { const i = names.indexOf(n.text); if (i >= 0) hit.add(i); } ts.forEachChild(n, walk); };
      walk(e);
      return [...hit];
    };
    const record = (target: ts.Expression, value: ts.Node) => {
      const root = rootIdentifier(target);
      const t = root ? names.indexOf(root.text) : -1;
      if (t < 0) return;
      for (const src of mentions(value)) if (src !== t && !effects.some(x => x.target === t && x.source === src)) effects.push({ target: t, source: src });
    };
    const visit = (n: ts.Node) => {
      if (ts.isBinaryExpression(n) && n.operatorToken.kind === ts.SyntaxKind.EqualsToken && (ts.isPropertyAccessExpression(n.left) || ts.isElementAccessExpression(n.left))) {
        record(n.left, n.right);
      } else if (ts.isCallExpression(n) && ts.isPropertyAccessExpression(n.expression) && MUTATING_METHODS.has(n.expression.name.text)) {
        for (const a of n.arguments) if (!isFunctionExpr(a)) record(n.expression.expression, a);
      }
      ts.forEachChild(n, visit);
    };
    visit(fn.body);
    if (effects.length) out.set(name, effects);
  }
  OUT_PARAM_EFFECTS.set(sf, out);
  return out;
}

function applyDeclAndAssign(node: ts.Node, env: Env, maskFn: TaintMaskFn): void {
  const aliases = OBJECT_ALIASES.get(env);
  // `fill(o, req.query.cmd);` where fill writes its second parameter into its first: the caller's `o` now holds it
  if (ts.isExpressionStatement(node)) {
    const e = ts.isAwaitExpression(node.expression) ? node.expression.expression : node.expression;
    if (ts.isCallExpression(e) && ts.isIdentifier(e.expression)) {
      const effects = outParamEffectsOf(node.getSourceFile()).get(e.expression.text);
      for (const fx of effects ?? []) {
        const target = e.arguments[fx.target] && rootIdentifier(e.arguments[fx.target]);
        const value = e.arguments[fx.source];
        if (target && value && !isFunctionExpr(value)) env.set(target.text, (env.get(target.text) ?? 0) | maskFn(value, env));
      }
    }
  }
  if (ts.isVariableStatement(node)) {
    for (const decl of node.declarationList.declarations) {
      if (!decl.initializer) continue;
      const mask = maskFn(decl.initializer, env);
      if (ts.isIdentifier(decl.name)) {
        env.set(decl.name.text, mask);
        // Object alias: `const b = a` where `a` is a bare (untainted) identifier — b and a share the same object.
        // Track so that `b.field = x` also writes `a.field = x`.
        if (aliases && mask === 0 && ts.isIdentifier(decl.initializer) && !maskFn(decl.initializer, env)) {
          const target = decl.initializer.text;
          if (target !== decl.name.text) aliases.set(decl.name.text, target);
        }
      } else if ((ts.isObjectBindingPattern(decl.name) || ts.isArrayBindingPattern(decl.name)) && isTaintedMask(mask)) {
        for (const leaf of bindingLeafNames(decl.name)) env.set(leaf, mask);
      }
    }
  } else if (
    ts.isExpressionStatement(node) && ts.isBinaryExpression(node.expression) &&
    (node.expression.operatorToken.kind === ts.SyntaxKind.EqualsToken || isCompoundAssign(node.expression.operatorToken.kind))
  ) {
    const { left, right } = node.expression;
    // `x += y` / `x ||= y` / `x ??= y` keep whatever taint x already had
    // (OR), unlike plain `=`, which overwrites it.
    const compound = node.expression.operatorToken.kind !== ts.SyntaxKind.EqualsToken;
    if (ts.isIdentifier(left)) {
      env.set(left.text, maskFn(right, env) | (compound ? (env.get(left.text) ?? 0) : 0));
    } else if (ts.isPropertyAccessExpression(left)) {
      // Field-sensitive write: `obj.field = expr` -- stores under the same
      // composite "root.field" key the read side (makeTaintMask, above)
      // checks. Additive only: obj's own bare-identifier env entry (if any)
      // is left untouched, so a consumer that only ever checked obj before
      // this change sees exactly what it saw before.
      const path = calleeText(left);
      if (path) {
        const m = maskFn(right, env) | (compound ? (env.get(path) ?? 0) : 0);
        env.set(path, m);
        // Mirror to alias root: `b.field = x` where `const b = a` → also `a.field = x`.
        if (aliases && m) {
          const root = path.slice(0, path.indexOf("."));
          const aliasRoot = aliases.get(root);
          if (aliasRoot) env.set(aliasRoot + path.slice(root.length), (env.get(aliasRoot + path.slice(root.length)) ?? 0) | m);
        }
      }
    } else if (ts.isElementAccessExpression(left)) {
      // `target[key] = value` -- the container now holds the value (additive: a write never de-taints)
      const root = rootIdentifier(left.expression);
      if (root) {
        const m = (env.get(root.text) ?? 0) | maskFn(right, env);
        env.set(root.text, m);
        // Mirror to alias root: `b["key"] = x` where `const b = a` → also `a` holds the taint.
        if (aliases && m) {
          const aliasRoot = aliases.get(root.text);
          if (aliasRoot) env.set(aliasRoot, (env.get(aliasRoot) ?? 0) | m);
        }
      }
    }
  } else if (ts.isExpressionStatement(node) && ts.isCallExpression(node.expression) &&
             ts.isPropertyAccessExpression(node.expression.expression) &&
             MUTATING_METHODS.has(node.expression.expression.name.text)) {
    // `list.push(x)` / `map.set(k, v)` / `set.add(x)`: the receiver container now holds the arguments
    const root = rootIdentifier(node.expression.expression.expression);
    if (root) {
      const m = node.expression.arguments.reduce((acc, a) => (isFunctionExpr(a) ? acc : acc | maskFn(a, env)), 0);
      env.set(root.text, (env.get(root.text) ?? 0) | m);
    }
  }
}

function isCompoundAssign(k: ts.SyntaxKind): boolean {
  return k === ts.SyntaxKind.PlusEqualsToken || k === ts.SyntaxKind.BarBarEqualsToken ||
    k === ts.SyntaxKind.QuestionQuestionEqualsToken || k === ts.SyntaxKind.AmpersandAmpersandEqualsToken;
}

// ── Validation guards (narrow, unambiguous only) ────────────────────────────

function isLiteralNode(e: ts.Expression): boolean {
  if (ts.isParenthesizedExpression(e)) return isLiteralNode(e.expression);
  return ts.isStringLiteral(e) || ts.isNoSubstitutionTemplateLiteral(e) || ts.isNumericLiteral(e) ||
    (ts.isPrefixUnaryExpression(e) && e.operator === ts.SyntaxKind.MinusToken && ts.isNumericLiteral(e.operand)) ||
    e.kind === ts.SyntaxKind.TrueKeyword || e.kind === ts.SyntaxKind.FalseKeyword;
}

/** Is `e` a collection made ONLY of literals -- an array/Set literal, or a top-level `const` bound to one? */
function isLiteralCollection(e: ts.Expression, sf: ts.SourceFile, depth = 0): boolean {
  if (depth > 3) return false;
  if (ts.isParenthesizedExpression(e)) return isLiteralCollection(e.expression, sf, depth + 1);
  if (ts.isArrayLiteralExpression(e)) return e.elements.length > 0 && e.elements.every(el => isLiteralNode(el));
  if (ts.isNewExpression(e) && ts.isIdentifier(e.expression) && e.expression.text === "Set" && e.arguments?.length === 1) {
    return isLiteralCollection(e.arguments[0], sf, depth + 1);
  }
  if (ts.isIdentifier(e)) {
    for (const st of sf.statements) {
      if (!ts.isVariableStatement(st) || !(st.declarationList.flags & ts.NodeFlags.Const)) continue;
      for (const d of st.declarationList.declarations) {
        if (ts.isIdentifier(d.name) && d.name.text === e.text && d.initializer) return isLiteralCollection(d.initializer, sf, depth + 1);
      }
    }
  }
  return false;
}

const invert = (g: Guard): Guard => ({ ...g, holds: g.holds === "true" ? "false" : "true" });

/** Expression text of `cond` proven to be a literal when `cond` is true (holds "true") or false ("false"):
 * `LIST.includes(E)` / `SET.has(E)` against a literal-only collection, or `E === literal`. Same closed guard set
 * as guardsOfCondition, but for any expression E, compared by exact text. */
function literalMembership(cond: ts.Expression, sf: ts.SourceFile): Array<{ text: string; holds: "true" | "false" }> {
  if (ts.isParenthesizedExpression(cond)) return literalMembership(cond.expression, sf);
  if (ts.isPrefixUnaryExpression(cond) && cond.operator === ts.SyntaxKind.ExclamationToken) {
    return literalMembership(cond.operand, sf).map(g => ({ text: g.text, holds: g.holds === "true" ? "false" : "true" }));
  }
  const norm = (e: ts.Expression) => e.getText(sf).replace(/\s+/g, "");
  if (ts.isCallExpression(cond) && ts.isPropertyAccessExpression(cond.expression) &&
      (cond.expression.name.text === "includes" || cond.expression.name.text === "has") &&
      cond.arguments.length === 1 && isLiteralCollection(cond.expression.expression, sf)) {
    return [{ text: norm(cond.arguments[0]), holds: "true" }];
  }
  if (ts.isBinaryExpression(cond)) {
    const k = cond.operatorToken.kind;
    const eq = k === ts.SyntaxKind.EqualsEqualsEqualsToken || k === ts.SyntaxKind.EqualsEqualsToken;
    const neq = k === ts.SyntaxKind.ExclamationEqualsEqualsToken || k === ts.SyntaxKind.ExclamationEqualsToken;
    if (eq || neq) {
      const holds = eq ? "true" : "false";
      if (isLiteralNode(cond.right) && !isLiteralNode(cond.left)) return [{ text: norm(cond.left), holds }];
      if (isLiteralNode(cond.left) && !isLiteralNode(cond.right)) return [{ text: norm(cond.right), holds }];
    }
  }
  return [];
}

function literalProvenArms(c: ts.ConditionalExpression): { whenTrue: boolean; whenFalse: boolean } {
  const sf = c.getSourceFile();
  const facts = literalMembership(c.condition, sf);
  const t = c.whenTrue.getText(sf).replace(/\s+/g, "");
  const f = c.whenFalse.getText(sf).replace(/\s+/g, "");
  return {
    whenTrue: facts.some(g => g.holds === "true" && g.text === t),
    whenFalse: facts.some(g => g.holds === "false" && g.text === f),
  };
}

const PATH_NORMALISERS = new Set(["path.resolve", "path.normalize", "path.join", "fs.realpathSync", "fs.promises.realpath", "realpathSync"]);

function containsTaintSource(e: ts.Node): boolean {
  let hit = false;
  const go = (n: ts.Node) => { if (hit) return; if (ts.isExpression(n) && isTaintSourceExpr(n)) { hit = true; return; } ts.forEachChild(n, go); };
  go(e);
  return hit;
}

/** Is `id` a `const` whose value is a normalised path (so `..` segments are already collapsed)? */
function isNormalisedPathConst(id: ts.Expression): id is ts.Identifier {
  if (!ts.isIdentifier(id)) return false;
  const init = nearestConstInitializer(id);
  const call = init && unwrapExpr(init);
  const inner = call && ts.isAwaitExpression(call) ? unwrapExpr(call.expression) : call;
  return !!inner && ts.isCallExpression(inner) && PATH_NORMALISERS.has(calleeText(inner.expression) ?? "");
}

/**
 * A containment test on a path that is already normalised. `p.startsWith(base)` proves `p` stays under `base` when it
 * holds; `path.relative(base, p).startsWith("..")` proves it when it does NOT. A prefix test on an UN-normalised path
 * (`"/srv/files/../../etc".startsWith("/srv/files")` is true) proves nothing, so the subject must be a normalised const,
 * and the base must not itself come from the request.
 */
function pathContainmentGuard(call: ts.CallExpression): Guard | null {
  if (!ts.isPropertyAccessExpression(call.expression) || call.expression.name.text !== "startsWith" || call.arguments.length < 1) return null;
  const subject = unwrapExpr(call.expression.expression);
  const prefix = call.arguments[0];
  if (containsTaintSource(prefix)) return null;
  if (isNormalisedPathConst(subject)) return { name: subject.text, holds: "true", clears: SinkClass.PATH };
  // `const rel = path.relative(BASE, p)`; `rel.startsWith("..")` is false when p stays inside BASE
  if (ts.isIdentifier(subject) && ts.isStringLiteralLike(prefix) && prefix.text === "..") {
    const init = nearestConstInitializer(subject);
    const rel = init && unwrapExpr(init);
    if (rel && ts.isCallExpression(rel) && calleeText(rel.expression) === "path.relative" && rel.arguments.length === 2) {
      const target = unwrapExpr(rel.arguments[1]);
      if (isNormalisedPathConst(target) && !containsTaintSource(rel.arguments[0])) return { name: target.text, holds: "false", clears: SinkClass.PATH };
    }
  }
  return null;
}

/**
 * The variables a condition PROVES safe, and on which side. Deliberately a
 * closed, unambiguous set -- literal-collection membership, strict
 * numeric/type checks, equality with a literal. Regex matches, prefix checks
 * and custom validator functions are NOT recognized: a wrongly recognized
 * guard silently hides a real finding, so anything ambiguous stays reported.
 */
function guardsOfCondition(cond: ts.Expression, sf: ts.SourceFile): Guard[] {
  if (ts.isParenthesizedExpression(cond)) return guardsOfCondition(cond.expression, sf);
  if (ts.isPrefixUnaryExpression(cond) && cond.operator === ts.SyntaxKind.ExclamationToken) {
    return guardsOfCondition(cond.operand, sf).map(invert);
  }
  if (ts.isBinaryExpression(cond)) {
    const k = cond.operatorToken.kind;
    const { left, right } = cond;
    if (k === ts.SyntaxKind.AmpersandAmpersandToken) {
      // `p.startsWith("/") && !p.startsWith("//")`: the prefix facets combine into "a path on this site"
      const all = [...guardsOfCondition(left, sf), ...guardsOfCondition(right, sf)];
      return [...all.filter(g => g.holds === "true" && !g.facet), ...combineUrlFacets(all, "true")];
    }
    if (k === ts.SyntaxKind.BarBarToken) {
      const all = [...guardsOfCondition(left, sf), ...guardsOfCondition(right, sf)];
      return [...all.filter(g => g.holds === "false" && !g.facet), ...combineUrlFacets(all, "false")];
    }
    const eq = k === ts.SyntaxKind.EqualsEqualsToken || k === ts.SyntaxKind.EqualsEqualsEqualsToken;
    const neq = k === ts.SyntaxKind.ExclamationEqualsToken || k === ts.SyntaxKind.ExclamationEqualsEqualsToken;
    if (eq || neq) {
      const holds: "true" | "false" = eq ? "true" : "false";
      // x === "admin" / "admin" === x
      if (ts.isIdentifier(left) && isLiteralNode(right)) return [{ name: left.text, holds }];
      if (ts.isIdentifier(right) && isLiteralNode(left)) return [{ name: right.text, holds }];
      // typeof x === "number" / "boolean"
      const typeofSide = ts.isTypeOfExpression(left) ? left : ts.isTypeOfExpression(right) ? right : null;
      const lit = typeofSide === left ? right : left;
      if (typeofSide && ts.isIdentifier(typeofSide.expression) && ts.isStringLiteral(lit) && (lit.text === "number" || lit.text === "boolean")) {
        return [{ name: typeofSide.expression.text, holds }];
      }
      // typeof x === "string": not an operator object ({ $ne: "" }), so no NoSQL injection -- still SQL/XSS/...
      if (typeofSide && ts.isIdentifier(typeofSide.expression) && ts.isStringLiteral(lit) && lit.text === "string") {
        return [{ name: typeofSide.expression.text, holds, clears: SinkClass.NOSQL }];
      }
    }
    // COLL.indexOf(x) !== -1 / >= 0 / > -1   (and the negations)
    if (ts.isCallExpression(left) && ts.isPropertyAccessExpression(left.expression) && left.expression.name.text === "indexOf" &&
        left.arguments.length === 1 && ts.isIdentifier(left.arguments[0]) && isLiteralCollection(left.expression.expression, sf) &&
        isLiteralNode(right)) {
      const n = right.getText(sf);
      const found = (neq && n === "-1") || (k === ts.SyntaxKind.GreaterThanToken && n === "-1") ||
        (k === ts.SyntaxKind.GreaterThanEqualsToken && n === "0");
      const missing = (eq && n === "-1") || (k === ts.SyntaxKind.LessThanToken && n === "0");
      if (found) return [{ name: (left.arguments[0] as ts.Identifier).text, holds: "true" }];
      if (missing) return [{ name: (left.arguments[0] as ts.Identifier).text, holds: "false" }];
    }
    return [];
  }
  if (ts.isCallExpression(cond)) {
    const callee = cond.expression;
    const arg = cond.arguments.length >= 1 ? cond.arguments[0] : undefined;
    // COLL.includes(x) / COLL.has(x) against a literal-only collection
    if (ts.isPropertyAccessExpression(callee) && (callee.name.text === "includes" || callee.name.text === "has") &&
        cond.arguments.length === 1 && arg && ts.isIdentifier(arg) && isLiteralCollection(callee.expression, sf)) {
      return [{ name: arg.text, holds: "true" }];
    }
    // ALLOWED_HOSTS.includes(u.hostname) / .has(u.host) / .includes(u.origin) against a literal-only collection: the URL's host is one we named
    if (ts.isPropertyAccessExpression(callee) && (callee.name.text === "includes" || callee.name.text === "has") &&
        cond.arguments.length === 1 && arg && ts.isPropertyAccessExpression(arg) && ts.isIdentifier(arg.expression) &&
        /^(?:hostname|host|origin)$/.test(arg.name.text) && isLiteralCollection(callee.expression, sf)) {
      return [{ name: arg.expression.text, holds: "true", clears: SinkClass.SSRF | SinkClass.REDIRECT }];
    }
    // `next.startsWith("/")` / `next.startsWith("//")`: facets that, together, prove a same-site path (redirect class only)
    if (ts.isPropertyAccessExpression(callee) && callee.name.text === "startsWith" && ts.isIdentifier(callee.expression) &&
        arg && ts.isStringLiteralLike(arg) && cond.arguments.length === 1) {
      const facets = urlPrefixFacets(callee.expression.text, arg.text, "starts");
      if (facets.length) return facets;
    }
    // Path containment: `resolved.startsWith(BASE + sep)` where `resolved` is a normalised path, or the
    // `path.relative(BASE, resolved).startsWith("..")` escape test. Proves the PATH class only.
    const containment = pathContainmentGuard(cond);
    if (containment) return [containment];
    // Number.isInteger / isFinite / isSafeInteger (x)
    if (ts.isPropertyAccessExpression(callee) && ts.isIdentifier(callee.expression) && callee.expression.text === "Number" &&
        ["isInteger", "isFinite", "isSafeInteger"].includes(callee.name.text) && arg && ts.isIdentifier(arg)) {
      return [{ name: arg.text, holds: "true" }];
    }
    // /^[a-z0-9_]+$/i.test(x): a full match of an anchored pattern confines x to that alphabet (what it clears is judged by the pattern)
    if (ts.isPropertyAccessExpression(callee) && callee.name.text === "test" && ts.isRegularExpressionLiteral(unwrapExpr(callee.expression)) &&
        arg && ts.isIdentifier(arg) && cond.arguments.length === 1) {
      const parts = /^\/([\s\S]*)\/([a-z]*)$/.exec(unwrapExpr(callee.expression).getText(sf));
      // the `m` flag lets ^ and $ match at every line break: "ok\n' OR 1=1" would pass a check that looks anchored
      const clears = !parts || parts[2].includes("m") ? null : anchoredPatternClears(parts[1]);
      if (clears) return [{ name: arg.text, holds: "true", clears }];
    }
    // validator.js: isUUID / isInt / isNumeric / isAlphanumeric ... (x) -- the value is a number, a UUID or letters and digits only
    if (arg && ts.isIdentifier(arg) && /^(?:isUUID|isInt|isNumeric|isFloat|isAlphanumeric|isAlpha|isHexadecimal|isMongoId|isBoolean)$/.test(
        ts.isPropertyAccessExpression(callee) ? callee.name.text : ts.isIdentifier(callee) ? callee.text : "") &&
        (ts.isIdentifier(callee) || (ts.isPropertyAccessExpression(callee) && /^(?:validator|v)$/.test(callee.expression.getText(sf))))) {
      return [{ name: arg.text, holds: "true", clears: NUMERIC_CLEARS }];
    }
    // isNaN(x) is FALSE for numeric-looking input
    if (ts.isIdentifier(callee) && callee.text === "isNaN" && arg && ts.isIdentifier(arg)) {
      return [{ name: arg.text, holds: "false" }];
    }
  }
  return [];
}

// ── Path-sensitive statement walk ───────────────────────────────────────────
// One walker serves both the interprocedural summary builder (no sink checks,
// no nested functions, collects return masks) and the main scan (sink checks,
// nested functions walked with a cloned env). Branches walk each arm on a
// CLONE of the env and join with may-taint OR; an arm ending in return/throw
// is dropped from the join, and code after a terminating statement is dead
// and not walked at all.

function isFunctionLike(n: ts.Node): boolean {
  return ts.isFunctionDeclaration(n) || ts.isFunctionExpression(n) || ts.isArrowFunction(n) ||
    ts.isMethodDeclaration(n) || ts.isConstructorDeclaration(n) ||
    ts.isGetAccessorDeclaration(n) || ts.isSetAccessorDeclaration(n);
}

/** Visit `root` and its descendants WITHOUT entering nested function bodies (those are collected into `fns`). */
function scanExprSkippingFunctions(root: ts.Node, visit: (n: ts.Node) => void, fns: ts.Node[]): void {
  const go = (n: ts.Node) => {
    if (n !== root && isFunctionLike(n)) { fns.push(n); return; }
    visit(n);
    ts.forEachChild(n, go);
  };
  go(root);
}

interface WalkerHooks {
  taintMask: TaintMaskFn;
  sf: ts.SourceFile;
  /** Called for every expression-level node of a statement, with the env at that point (sink checks live here). */
  onVisit?: (n: ts.Node, env: Env) => void;
  /** Called for each `return expr;` with the env at that point. */
  onReturn?: (expr: ts.Expression, env: Env) => void;
  /** Called before a statement's own assignments are applied (bookkeeping only). */
  onStatement?: (n: ts.Node) => void;
  /** Walk nested function bodies (main scan) or ignore them (summaries: their returns aren't this function's). */
  descendFunctions: boolean;
  /** For a function passed as argument `argIndex` of `call`: the taint its parameters receive when it is called
   * back (a `.then` callback gets the promise's value, a helper may call it with request input). */
  callbackParamMasks?: (call: ts.CallExpression, argIndex: number, env: Env) => readonly number[] | undefined;
}

function createWalker(h: WalkerHooks) {
  const { taintMask, sf } = h;

  const handleExpr = (node: ts.Node, env: Env) => {
    // The expression may itself BE a function -- `return (req, res) => {...}` (a handler factory) or a curried
    // arrow's expression body. Walk it as a function; scanning it as a flat expression would skip its
    // statements, so its locals never enter the environment and taint through them is lost.
    if (isFunctionLike(node)) {
      if (h.descendFunctions) walkFunction(node, env);
      return;
    }
    const fns: ts.Node[] = [];
    scanExprSkippingFunctions(node, n => h.onVisit?.(n, env), fns);
    if (h.descendFunctions) for (const f of fns) walkFunction(f, env);
  };

  const walkFunction = (fn: ts.Node, env: Env) => {
    const f = fn as ts.FunctionLikeDeclaration;
    if (!f.body) return;
    // A closure sees captured outer variables (cloned env), but its own
    // parameters shadow same-named outer ones and start untainted.
    const fenv = cloneEnv(env);
    if (h.descendFunctions) OBJECT_ALIASES.set(fenv, new Map());
    const parent = f.parent;
    const seeds = h.callbackParamMasks && parent && ts.isCallExpression(parent)
      ? h.callbackParamMasks(parent, parent.arguments.indexOf(f as ts.Expression), env) : undefined;
    f.parameters.forEach((prm, i) => { if (ts.isIdentifier(prm.name)) fenv.set(prm.name.text, seeds?.[i] ?? 0); });
    for (const [name, mask] of destructuredRequestSources(f)) fenv.set(name, mask);
    for (const name of nestRequestParams(f)) fenv.set(name, ALL);
    for (const name of frameworkClientParams(f)) fenv.set(name, ALL);   // (also an Angular route subscription)
    if (ts.isBlock(f.body)) walkNode(f.body, fenv);
    else handleExpr(f.body, fenv);
  };

  const bindLoopVar = (init: ts.ForInitializer | undefined, mask: number, env: Env) => {
    if (init && ts.isVariableDeclarationList(init)) {
      for (const d of init.declarations) if (ts.isIdentifier(d.name)) env.set(d.name.text, mask);
    }
  };

  const walkBlock = (stmts: readonly ts.Node[], env: Env): boolean => {
    for (const st of stmts) if (walkNode(st, env)) return true; // dead code after a terminator is not walked
    return false;
  };

  const walkNode = (node: ts.Node, env: Env): boolean => {
    if (ts.isBlock(node) || ts.isSourceFile(node) || ts.isModuleBlock(node)) return walkBlock(node.statements, env);
    if (ts.isLabeledStatement(node)) return walkNode(node.statement, env);

    if (ts.isIfStatement(node)) {
      handleExpr(node.expression, env);
      const guards = guardsOfCondition(node.expression, sf);
      const thenEnv = cloneEnv(env); applyGuardSet(thenEnv, guards, "true");
      const elseEnv = cloneEnv(env); applyGuardSet(elseEnv, guards, "false");
      const thenTerm = walkNode(node.thenStatement, thenEnv);
      const elseTerm = node.elseStatement ? walkNode(node.elseStatement, elseEnv) : false;
      const joined = joinArms([{ env: thenEnv, terminated: thenTerm }, { env: elseEnv, terminated: elseTerm }]);
      assignEnv(env, joined.env);
      return joined.terminated;
    }

    if (ts.isForStatement(node) || ts.isForInStatement(node) || ts.isForOfStatement(node) ||
        ts.isWhileStatement(node) || ts.isDoStatement(node)) {
      if (ts.isForStatement(node)) {
        if (node.initializer) {
          if (ts.isVariableDeclarationList(node.initializer)) {
            for (const d of node.initializer.declarations) {
              if (ts.isIdentifier(d.name) && d.initializer) env.set(d.name.text, taintMask(d.initializer, env));
            }
          }
          handleExpr(node.initializer, env);
        }
        if (node.condition) handleExpr(node.condition, env);
        if (node.incrementor) handleExpr(node.incrementor, env);
      } else if (ts.isForInStatement(node) || ts.isForOfStatement(node)) {
        handleExpr(node.expression, env);
        // the loop variable iterates the (possibly tainted) collection
        bindLoopVar(node.initializer, taintMask(node.expression, env), env);
      } else {
        handleExpr(node.expression, env);
      }
      const pre = cloneEnv(env);
      const bodyEnv = cloneEnv(env);
      // Two passes over the body so a value assigned late in iteration N
      // reaches a sink early in iteration N+1 (loop-carried flow); findings
      // dedupe by id+line, so the repeat is free of duplicates.
      let term = walkNode(node.statement, bodyEnv);
      if (!term) term = walkNode(node.statement, bodyEnv);
      assignEnv(env, joinArms([{ env: pre, terminated: false }, { env: bodyEnv, terminated: term }]).env);
      return false; // a loop may run zero times
    }

    if (ts.isSwitchStatement(node)) {
      handleExpr(node.expression, env);
      const subject = ts.isIdentifier(node.expression) ? node.expression.text : null;
      const arms: Arm[] = [];
      let hasDefault = false;
      for (const clause of node.caseBlock.clauses) {
        const cenv = cloneEnv(env);
        if (ts.isCaseClause(clause)) {
          handleExpr(clause.expression, cenv);
          // inside `case "a":` the subject IS that literal
          if (subject && isLiteralNode(clause.expression)) applyGuards(cenv, [subject]);
        } else {
          hasDefault = true;
        }
        arms.push({ env: cenv, terminated: walkBlock(clause.statements, cenv) });
      }
      if (!hasDefault) arms.push({ env: cloneEnv(env), terminated: false });
      const joined = joinArms(arms);
      assignEnv(env, joined.env);
      return joined.terminated;
    }

    if (ts.isTryStatement(node)) {
      const pre = cloneEnv(env);
      const tryEnv = cloneEnv(env);
      const arms: Arm[] = [{ env: tryEnv, terminated: walkNode(node.tryBlock, tryEnv) }];
      if (node.catchClause) {
        // an exception can be thrown from anywhere in the try body
        const catchEnv = joinEnvs([pre, tryEnv]);
        const v = node.catchClause.variableDeclaration;
        if (v && ts.isIdentifier(v.name)) catchEnv.set(v.name.text, 0);
        arms.push({ env: catchEnv, terminated: walkNode(node.catchClause.block, catchEnv) });
      }
      const joined = joinArms(arms);
      assignEnv(env, joined.env);
      let term = joined.terminated;
      if (node.finallyBlock) term = walkNode(node.finallyBlock, env) || term;
      return term;
    }

    if (ts.isReturnStatement(node) || ts.isThrowStatement(node)) {
      if (node.expression) {
        handleExpr(node.expression, env);
        if (ts.isReturnStatement(node)) h.onReturn?.(node.expression, env);
      }
      return true;
    }

    if (isFunctionLike(node)) {
      // a function DECLARATION / method as a statement: walk its body on a clone
      if (h.descendFunctions) walkFunction(node, env);
      return false;
    }

    if (ts.isClassDeclaration(node) || ts.isClassExpression(node)) {
      if (h.descendFunctions) {
        for (const m of node.members) {
          if (isFunctionLike(m)) walkFunction(m, env);
          // a handler held in a field: `public getUsers: RequestHandler = async (req, res) => { ... }`
          else if (ts.isPropertyDeclaration(m) && m.initializer && isFunctionLike(m.initializer)) walkFunction(m.initializer, env);
        }
      }
      return false;
    }

    // Everything else (expression statements, variable statements, ...):
    // apply its own declarations/assignments, then check its expressions.
    h.onStatement?.(node);
    applyDeclAndAssign(node, env, taintMask);
    handleExpr(node, env);
    return false;
  };

  return { walkNode, handleExpr };
}

/**
 * For each of `fn`'s parameters INDEPENDENTLY (seed only that one param
 * tainted, all others left untainted), does `fn`'s return value become
 * tainted? Returns the set of parameter INDICES whose taint actually
 * reaches the return -- not a single per-function boolean. This replaces an
 * earlier design that seeded ALL params tainted at once and recorded only
 * "this function propagates taint somehow," which meant a call site with
 * ANY tainted argument was treated as tainted regardless of which parameter
 * it bound to -- a real false-positive source (e.g. buildLog(userId,
 * message) only using userId in its return still fired on
 * buildLog(safeId, taintedMessage)).
 *
 * Testing each parameter independently is sound because the taint evaluator
 * (makeTaintMask) is purely OR-shaped per sink class -- every combinator is a
 * bitwise OR, and a sanitizer clears a FIXED set of classes regardless of
 * what else is tainted (`m & ~clears` distributes over OR) -- so seeding a
 * superset of params can only ever taint a superset of what seeding a subset
 * taints, class by class. No parameter whose own taint is independently
 * sufficient is missed, and no parameter is falsely required to co-occur
 * with another. The returned mask records which classes SURVIVE, so a
 * wrapper around an HTML escaper still propagates SQL/command taint.
 *
 * Nested calls inside `fn`'s own body are resolved using whatever
 * `maskFn` the caller passes in -- see buildPropagatingMap below,
 * which threads a bounded, round-capped view of the file's OWN in-progress
 * propagating map (never fully opaque, but never unbounded/recursive
 * either) rather than the always-empty map this function used to build
 * internally. Kept as an explicit parameter (not hardcoded here) so the
 * same function serves both the cheap cross-file Pass-1 summary (still
 * genuinely shallow, one file at a time) and the bounded same-file
 * fixed-point below.
 */
function computeReturnTaintPropagating(fn: LocalFn, maskFn: TaintMaskFn): Map<number, number> {
  // param index -> sink classes that still survive to the return value
  const propagatingIdx = new Map<number, number>();
  const sf = fn.body.getSourceFile();
  for (const shape of paramShapesOf(fn)) {
    const seed: Env = new Map();
    seed.set(shape.name, ALL);
    // Path-sensitive: the mask at EACH return, evaluated with the env on that
    // path (so a value sanitized on one branch and raw on another propagates
    // only what survives), and returns inside nested functions don't count.
    let surviving = 0;
    if (ts.isBlock(fn.body)) {
      const walker = createWalker({
        taintMask: maskFn, sf, descendFunctions: false,
        onReturn: (expr, env) => { surviving |= maskFn(expr, env); },
      });
      walker.walkNode(fn.body, seed);
    } else {
      surviving = maskFn(fn.body as ts.Expression, seed); // arrow expression body
    }
    // Only the low (still-dangerous) bits are a summary; the shadow half is
    // per-scan bookkeeping and must not leak into a stored/cross-file shape.
    surviving &= ALL;
    if (surviving) propagatingIdx.set(shape.index, surviving);
  }
  // With NO parameter tainted, does the function still return request input? (`getId(req) { return
  // req.query.id; }` -- `req` isn't tainted at the call site, but reading its query is a source by itself.)
  // Recorded under RETURNS_INPUT_INDEX, which no argument ever binds to.
  const own = returnMask(fn, maskFn, new Map()) & ALL;
  if (own) propagatingIdx.set(RETURNS_INPUT_INDEX, own);
  return propagatingIdx;
}

/** A propagating-shape index meaning "the return value carries request input read inside the function itself,
 * whatever the arguments are" (see computeReturnTaintPropagating). */
const RETURNS_INPUT_INDEX = -1;
const RETURNS_INPUT_SHAPE: ParamShape = { name: "<returns request input>", index: RETURNS_INPUT_INDEX, isRest: false };

/** The mask at every return of `fn` (path-sensitive, nested functions' returns excluded), under `seed`. */
function returnMask(fn: LocalFn, maskFn: TaintMaskFn, seed: Env): number {
  if (!ts.isBlock(fn.body)) return maskFn(fn.body as ts.Expression, seed);
  let m = 0;
  createWalker({
    taintMask: maskFn, sf: fn.body.getSourceFile(), descendFunctions: false,
    onReturn: (expr, env) => { m |= maskFn(expr, env); },
  }).walkNode(fn.body, seed);
  return m;
}

/**
 * For each local function, compute which params access SOURCE_PROPS sub-fields (query/body/params/headers/cookies)
 * and what taint class bits survive to the return value under that seed. These "source-field shapes" fire at a
 * call site ONLY when the argument is a bare SOURCE_ROOT identifier (req/request/etc.), whose sub-fields are
 * lazily-evaluated sources never stored in the env. This catches `get(req)` where `get(r) { return r.query.d; }`
 * without affecting precision for `get(req.user.id)` or non-SOURCE_ROOT arguments.
 */
function computeSourceFieldShapes(localFns: Map<string, LocalFn>, maskFn: TaintMaskFn): Map<string, Map<number, number>> {
  const out = new Map<string, Map<number, number>>();
  for (const [name, fn] of localFns) {
    const fnShapes = new Map<number, number>();
    for (const shape of paramShapesOf(fn)) {
      if (shape.isRest) continue;
      const seed: Env = new Map();
      for (const prop of SOURCE_FIELD_SEED_PROPS) seed.set(`${shape.name}.${prop}`, ALL);
      const surviving = returnMask(fn, maskFn, seed) & ALL;
      if (surviving) fnShapes.set(shape.index, surviving);
    }
    if (fnShapes.size > 0) out.set(name, fnShapes);
  }
  return out;
}

// Caps every bounded fixed-point loop below (same-file propagating-map
// convergence and the call-site-seeding worklist) -- named and shared for
// the same reason AST_TAINT_LINE_CAP is a named constant in scanner.ts:
// one clear knob, not a magic number repeated at each call site.
const MAX_PROPAGATION_ROUNDS = FIXED_POINT_CAP;

/**
 * Builds a same-file `propagating` map via a bounded fixed-point iteration
 * instead of one pass with every nested call opaque -- generalizes Java's
 * own already-accidental multi-hop convergence (via live Map iteration in
 * its call-site-seeding second pass) into an explicit, documented, capped
 * algorithm here too. Sound without extra cycle-breaking machinery because
 * propagation is monotonic: each round only ever ADDS propagating indices
 * (isTainted is purely OR-shaped, per computeReturnTaintPropagating's own
 * docblock), never removes one, and every function's index set is bounded
 * by its own parameter count -- so this always converges. The round cap
 * exists purely to bound worst-case cost on a large file's call graph, not
 * because convergence itself is ever in doubt.
 */
function buildPropagatingMap(localFns: Map<string, LocalFn>, seed?: Map<string, ParamShape[]>): Map<string, ParamShape[]> {
  // `seed` (cross-file Pass 1 only): shapes already known for names THIS file imports, so a wrapper
  // around a cross-file call (`export function f(x){ return importedFn(x); }`) is seen as
  // propagating too -- the multi-hop case buildCrossFileContext's own round loop exists for.
  const propagating = new Map<string, ParamShape[]>(seed ? [...seed].map(([k, v]) => [k, [...v]]) : []);
  for (let round = 0; round < MAX_PROPAGATION_ROUNDS; round++) {
    let changed = false;
    const maskRound = makeTaintMask(propagating);
    for (const [name, fn] of localFns) {
      const found = computeReturnTaintPropagating(fn, maskRound);
      // Monotonic merge: a round can only ADD parameters or ADD surviving
      // classes to an existing one, never remove -- the same convergence
      // guarantee the boolean version had (each per-class bit is monotone
      // under OR just as the single bit was).
      const merged = new Map<number, ParamShape>((propagating.get(name) ?? []).map(s => [s.index, s]));
      let grew = false;
      for (const shape of [...paramShapesOf(fn), RETURNS_INPUT_SHAPE]) {
        const m = found.get(shape.index);
        if (!m) continue;
        const prev = merged.get(shape.index);
        const next = (prev?.mask ?? 0) | m;
        if (!prev || next !== (prev.mask ?? 0)) { merged.set(shape.index, { ...shape, mask: next }); grew = true; }
      }
      if (grew) {
        propagating.set(name, [...merged.values()].sort((a, b) => a.index - b.index));
        changed = true;
      }
    }
    if (!changed) break;
  }
  return propagating;
}

// ── Parameter -> sink summaries (see ParamSinkFact in taint/taintCore.ts for the why) ──────────────────

/** Which of `args` a sink fact's parameter binds: one arg for a fixed param, every arg from the index for a rest param. */
function argsForFact<A>(args: readonly A[], f: Pick<ParamSinkFact, "index" | "isRest">): A[] {
  return f.isRest ? args.slice(f.index) : (args[f.index] !== undefined ? [args[f.index]] : []);
}

/**
 * Which function a call targets, for looking up SINK facts. Stricter than calleeFnName: matching by bare
 * property name (`client.query(x)` -> an imported `query`) is harmless for taint propagation but would turn
 * into a false-positive FINDING here. A call resolves only when the target is unambiguous:
 *   - a bare identifier `f(x)`;
 *   - `this.f(x)` (a class's own method);
 *   - `ns.f(x)` where `ns` is a namespace import / `require()` binding of another module;
 *   - `obj.f(x)` only if `f` is a class method declared in THIS file (and not a builtin method name).
 */
function makeSinkCalleeResolver(localFns: ReadonlyMap<string, LocalFn>, namespaceLocals: ReadonlySet<string>) {
  return (callee: ts.Expression): string | null => {
    if (ts.isIdentifier(callee)) return callee.text;
    if (!ts.isPropertyAccessExpression(callee)) return null;
    const name = callee.name.text;
    const recv = callee.expression;
    if (recv.kind === ts.SyntaxKind.ThisKeyword) return name;
    // a namespace member is addressed by its qualified key, matching how the cross-file bridge registers it
    const root = rootIdentifier(callee);
    if (root && namespaceLocals.has(root.text)) return calleeText(callee);
    return localFns.get(name)?.isMethod && !BUILTIN_METHOD_NAMES.has(name) ? name : null;
  };
}

/**
 * Does `n`, evaluated under `env`, hand a value still dangerous for the sink's class to a sink? This is the
 * summary walk's counterpart of scanAstTaint's checkCallForSink / checkAssignmentForXSS tainted-argument
 * decision: the same matchSink table, the same per-class mask test, the same skip of callback arguments.
 * It deliberately omits what a SUMMARY has no use for -- the HTML-context special cases (script/unquoted
 * attribute escapes), the emit/dedup/trace bookkeeping and the suppressed-sink record -- so it stays a
 * single small seam that crossFileSinkSummary.test.ts checks against the main scan's behaviour for every
 * sink shape (a parity test, because two copies of a sink decision WILL drift without one).
 */
function directSinkHit(
  n: ts.Node, env: Env, maskFn: TaintMaskFn, importMap: Map<string, string>,
): { id: AstTaintId; sinkExpr: string; arg?: ts.Expression } | null {
  if (ts.isCallExpression(n)) {
    const match = matchSink(n, importMap);
    if (!match) return null;
    const cls = classOf(match.id);
    let positionCleared: ts.Expression | undefined;
    if (match.id === "ssrf" && match.args[0]) {
      const url = assessSsrfUrlResolved(match.args[0], x => maskFn(x, env));
      if (url.verdict === "vulnerable") return { id: match.id, sinkExpr: match.sinkExpr, arg: match.args[0] };
      if (url.verdict === "safe") positionCleared = match.args[0];
    }
    if (match.id === "sql-injection" && match.args[0]) {
      const sql = assessSqlInjection(decomposeConcatExpr(match.args[0]), x => maskFn(x, env));
      if (sql.verdict === "vulnerable") return { id: match.id, sinkExpr: match.sinkExpr, arg: match.args[0] };
      if (sql.verdict === "safe") positionCleared = match.args[0];
    }
    if (match.id === "open-redirect" && match.args.length === 1 && isSameSitePath(match.args[0])) positionCleared = match.args[0];
    if (match.id === "command-injection") {
      const argInj = findArgumentInjectionCulprit(n, importMap, x => maskFn(x, env));
      if (argInj) return { id: "argument-injection", sinkExpr: argInj.calleeName, arg: argInj.culprit };
    }
    for (const a of match.args) {
      if (a === positionCleared) continue;   // host pinned by a literal, or the SQL query text already proved safe (mirrors checkCallForSink)
      if (isFunctionExpr(a)) continue; // a callback is not the data reaching the sink
      if (maskFn(a, env) & cls) return { id: match.id, sinkExpr: match.sinkExpr, arg: a };
    }
    return null;
  }
  if (ts.isBinaryExpression(n) && n.operatorToken.kind === ts.SyntaxKind.EqualsToken && ts.isPropertyAccessExpression(n.left)) {
    const prop = n.left.name.text;
    if ((prop === "innerHTML" || prop === "outerHTML") && (maskFn(n.right, env) & classOf("xss"))) {
      return { id: "xss", sinkExpr: `.${prop}`, arg: n.right };
    }
  }
  return null;
}

/** A TraceResolver scoped to one function, for the summary walk's callee-side paths (the main scan's buildTrace
 * is richer but closure-bound to the file under review). Assignments are the function's own declarations and
 * `x = ...` statements, nested closures excluded. */
function jsSummaryTraceResolver(fnNode: ts.Node): TraceResolver<ts.Node> {
  const sf = fnNode.getSourceFile();
  const lineOf = (n: ts.Node) => sf.getLineAndCharacterOfPosition(n.getStart(sf)).line + 1;
  return {
    enclosingScope: () => fnNode,
    assignmentsIn: (scope) => {
      const out: Array<{ name: string; position: number; rhsText: string; line: number }> = [];
      const visit = (n: ts.Node) => {
        if (n !== scope && ts.isFunctionLike(n)) return;
        if (ts.isVariableDeclaration(n) && ts.isIdentifier(n.name) && n.initializer) {
          out.push({ name: n.name.text, position: n.getStart(sf), rhsText: n.initializer.getText(sf), line: lineOf(n) });
        } else if (ts.isBinaryExpression(n) && n.operatorToken.kind === ts.SyntaxKind.EqualsToken && ts.isIdentifier(n.left)) {
          out.push({ name: n.left.text, position: n.getStart(sf), rhsText: n.right.getText(sf), line: lineOf(n) });
        }
        ts.forEachChild(n, visit);
      };
      visit(scope);
      return out;
    },
    position: n => n.getStart(sf),
    line: lineOf,
    text: n => n.getText(sf),
  };
}

/**
 * For each parameter of `fn` INDEPENDENTLY (seed only that one, taint class ALL), which sinks does a walk of
 * the body reach -- directly, or by forwarding the parameter to another function whose own facts are already
 * known (`knownFacts`: this file's other functions from an earlier round, plus every imported name)?
 * Independent seeding is sound for the same reason computeReturnTaintPropagating's is: the mask machinery is
 * OR-shaped per class, so no parameter whose taint alone suffices is missed.
 *
 * Nested closures are not descended into (`descendFunctions: false`): a sink inside a callback runs later, on
 * data the callback receives, not on this function's parameter -- the same scoping the return summary uses.
 */
function computeFnSinkFacts(
  name: string, fn: LocalFn, maskFn: TaintMaskFn, importMap: Map<string, string>, filePath: string,
  knownFacts: ReadonlyMap<string, readonly ParamSinkFact[]>, resolveCallee: (callee: ts.Expression) => string | null,
): ParamSinkFact[] {
  const sf = fn.body.getSourceFile();
  const lineOf = (node: ts.Node) => sf.getLineAndCharacterOfPosition(node.getStart(sf)).line + 1;
  const out: ParamSinkFact[] = [];
  const fnNode = fn.body.parent ?? fn.body;
  const resolver = jsSummaryTraceResolver(fnNode);
  for (const shape of paramShapesOf(fn)) {
    const seed: Env = new Map([[shape.name, ALL]]);
    const base = { index: shape.index, isRest: shape.isRest };
    // The path inside this function from the parameter to `n` (the sink, or a call forwarding it on).
    const pathTo = (n: ts.Node, arg: ts.Expression | undefined, label: string) => factStepsFromTrace(
      buildBackwardTraceGeneric(filePath, n, arg ? arg.getText(sf) : shape.name, label, resolver), name, filePath, lineOf(fnNode), shape.name);
    const onVisit = (n: ts.Node, env: Env) => {
      const direct = directSinkHit(n, env, maskFn, importMap);
      if (direct) {
        mergeSinkFacts(out, [{ ...base, id: direct.id, sinkClass: classOf(direct.id), sinkExpr: direct.sinkExpr, file: filePath, line: lineOf(n), via: [name],
          steps: pathTo(n, direct.arg, direct.sinkExpr) }]);
      }
      if (!ts.isCallExpression(n)) return;
      const calleeName = resolveKnownCallee(n.expression, knownFacts, resolveCallee);
      const facts = calleeName ? knownFacts.get(calleeName) : undefined;
      if (!facts) return;
      for (const f of facts) {
        for (const a of argsForFact(n.arguments, f)) {
          if (isFunctionExpr(a)) continue;
          if (maskFn(a, env) & f.sinkClass) {
            // Forwarding: this parameter reaches the SAME original sink (file/line/expr unchanged) one call
            // further out. `via` records the path for attribution only; it is not part of the fact's identity.
            mergeSinkFacts(out, [{ ...base, id: f.id, sinkClass: f.sinkClass, sinkExpr: f.sinkExpr, file: f.file, line: f.line, via: [name, ...f.via],
              steps: forwardedFactSteps(pathTo(n, a, calleeName!), calleeName!, f) }]);
          }
        }
      }
    };
    const walker = createWalker({ taintMask: maskFn, sf, descendFunctions: false, onVisit });
    if (ts.isBlock(fn.body)) walker.walkNode(fn.body, seed);
    else walker.handleExpr(fn.body, seed); // arrow expression body
  }
  return out;
}

/**
 * Bounded fixed point over a file's functions (bottom-up, like buildPropagatingMap): round N lets a function
 * see the facts its callees gained in round N-1, so A -> B -> C converges without an unbounded solve.
 * Monotonic (facts are only ever added; the merge is a capped set-union), so it always settles; the round
 * cap bounds worst-case cost only. `incomingSinks` seeds the imported names' facts (multi-file hops arrive
 * through here, one cross-file round at a time -- see taint/crossFile.ts).
 */
function buildSinkFactsMap(
  localFns: Map<string, LocalFn>, maskFn: TaintMaskFn, importMap: Map<string, string>, filePath: string,
  incomingSinks: ReadonlyMap<string, readonly ParamSinkFact[]>, resolveCallee: (callee: ts.Expression) => string | null,
): Map<string, ParamSinkFact[]> {
  const facts = new Map<string, ParamSinkFact[]>();
  const known = new Map<string, readonly ParamSinkFact[]>(incomingSinks);
  for (let round = 0; round < MAX_PROPAGATION_ROUNDS; round++) {
    let changed = false;
    for (const [name, fn] of localFns) {
      const found = computeFnSinkFacts(name, fn, maskFn, importMap, filePath, known, resolveCallee);
      if (found.length === 0) continue;
      const list = facts.get(name) ?? [];
      if (mergeSinkFacts(list, found)) { facts.set(name, list); known.set(name, list); changed = true; }
    }
    if (!changed) break;
  }
  return facts;
}

// Context-aware sanitizer checks: HTML-escaping neutralizes the HTML-BODY context specifically -- it
// does NOT make a value safe inside a `<script>` block (still a JS string) or an UNQUOTED attribute
// value (still breaks on whitespace/`=`/backticks, none of which `&lt;`/`&gt;`/`&amp;`/`&quot;`
// escaping touches). See escapedInScriptContext/escapedInUnquotedAttrContext below for how each walks
// the template's own accumulated literal prefix against these shapes.
const SCRIPT_CONTEXT_RE = /<script\b[^>]*>(?:(?!<\/script>)[\s\S])*$/i;
// Inside a still-open tag (`[^>]*` -- no `>` reached yet) with a bare `attr=` right at the end and no
// quote character before the hole -- `<div title="${x}">` and `<div>text=${x}` both correctly don't
// match (the first ends in `"`, the second's `[^>]*` can't cross the earlier `>`).
const UNQUOTED_ATTR_CONTEXT_RE = /<[a-zA-Z][-\w]*(?:\s+[-\w]+(?:=(?:"[^"]*"|'[^']*'|[^\s>]*))?)*\s+[-\w]+=\s*$/;

function sourceLabel(expr: ts.Expression): string {
  return expr.getText().replace(/\s+/g, " ").slice(0, 60);
}

/**
 * Real `export` detection, needed for the cross-file export-taint summary
 * (computeExportTaintSummary) -- has no bearing on same-file analysis.
 * `export default` gets exportedNames = ["default"] (a default export has no OTHER stable name a
 * cross-file import binds to; "default" is exactly the key `import x from "./y"` resolves through --
 * see collectDefaultExport below for the (unnamed-declaration / bare-identifier) forms this alone
 * can't reach.
 */
function hasExportModifier(node: ts.Node): boolean {
  if (!ts.canHaveModifiers(node)) return false;
  const mods = ts.getModifiers(node);
  return !!mods?.some(m => m.kind === ts.SyntaxKind.ExportKeyword);
}
function isDefaultModifier(node: ts.Node): boolean {
  if (!ts.canHaveModifiers(node)) return false;
  const mods = ts.getModifiers(node);
  return !!mods?.some(m => m.kind === ts.SyntaxKind.DefaultKeyword);
}
function exportedNamesOf(node: ts.Node, localName: string): string[] {
  if (!hasExportModifier(node)) return [];
  return isDefaultModifier(node) ? ["default"] : [localName];
}

// synthetic key for `export default function(){}` / `export default (x) => {...}` -- an unnamed
// declaration with no local name a same-file call site could ever reference by, but which still
// needs a LocalFn entry so its propagating shapes reach the "default" export summary slot.
const ANONYMOUS_DEFAULT_KEY = " default";

function collectLocalFunctions(sourceFile: ts.SourceFile): Map<string, LocalFn> {
  const fns = new Map<string, LocalFn>();
  const visit = (node: ts.Node) => {
    if (ts.isFunctionDeclaration(node) && node.body) {
      const key = node.name?.text ?? ANONYMOUS_DEFAULT_KEY;
      fns.set(key, { params: node.parameters, body: node.body, exportedNames: exportedNamesOf(node, key) });
    }
    if (ts.isMethodDeclaration(node) && node.body && (ts.isIdentifier(node.name) || ts.isStringLiteral(node.name)) && !fns.has(node.name.text)) {
      fns.set(node.name.text, { params: node.parameters, body: node.body, exportedNames: [], isMethod: true });
    }
    if (ts.isVariableDeclaration(node) && ts.isIdentifier(node.name) && node.initializer) {
      const init = node.initializer;
      if ((ts.isArrowFunction(init) || ts.isFunctionExpression(init)) && init.body) {
        // The export modifier for `const x = () => {}` lives on the
        // enclosing VariableStatement (node.parent = VariableDeclarationList,
        // node.parent.parent = VariableStatement), NOT on this
        // VariableDeclaration node itself -- confirmed directly, not assumed.
        const stmt = node.parent?.parent;
        const exportedNames = stmt && ts.isVariableStatement(stmt) ? exportedNamesOf(stmt, node.name.text) : [];
        fns.set(node.name.text, { params: init.parameters, body: init.body, exportedNames });
      }
    }
    // `module.exports.foo = function/arrow` / `exports.foo = function/arrow` (CommonJS named export).
    if (ts.isBinaryExpression(node) && node.operatorToken.kind === ts.SyntaxKind.EqualsToken
        && ts.isPropertyAccessExpression(node.left)) {
      const obj = node.left.expression;
      const isModuleExports = ts.isPropertyAccessExpression(obj) && ts.isIdentifier(obj.expression) && obj.expression.text === "module" && obj.name.text === "exports";
      const isExports = ts.isIdentifier(obj) && obj.text === "exports";
      if ((isModuleExports || isExports) && (ts.isFunctionExpression(node.right) || ts.isArrowFunction(node.right)) && node.right.body) {
        const publicName = node.left.name.text;
        fns.set(` cjs:${publicName}`, { params: node.right.parameters, body: node.right.body, exportedNames: [publicName] });
      }
    }
    ts.forEachChild(node, visit);
  };
  ts.forEachChild(sourceFile, visit);

  // Methods of top-level classes, object literals and `new C()` instances, under QUALIFIED export names
  // (`UserService.find`, `repo.find`, `userService.find`) -- the call-site half is qualifiedCallKeys. A service
  // layer (controller -> service -> repository) is otherwise invisible across files: only plain functions
  // had summaries. Each gets its own entry (the bare-name method entries above keep only the FIRST method of
  // a given name, file-wide), keyed so no call-site name can ever collide with it.
  const membersByLocal = new Map<string, Array<{ member: string; fn: LocalFn }>>();
  const addMember = (local: string, member: string, params: ts.NodeArray<ts.ParameterDeclaration>, body: ts.ConciseBody, publicNames: string[]) => {
    const fn: LocalFn = { params, body, exportedNames: publicNames.map(p => `${p}.${member}`), isMethod: true };
    fns.set(` q:${local}.${member}`, fn);
    const list = membersByLocal.get(local) ?? [];
    list.push({ member, fn });
    membersByLocal.set(local, list);
  };
  const instances: Array<{ local: string; cls: string; publicNames: string[] }> = [];
  for (const st of sourceFile.statements) {
    if (ts.isClassDeclaration(st) && st.name) {
      const pub = exportedNamesOf(st, st.name.text);
      for (const mem of st.members) {
        if (ts.isMethodDeclaration(mem) && mem.body && ts.isIdentifier(mem.name)) addMember(st.name.text, mem.name.text, mem.parameters, mem.body, pub);
      }
    }
    if (!ts.isVariableStatement(st)) continue;
    for (const d of st.declarationList.declarations) {
      if (!ts.isIdentifier(d.name) || !d.initializer) continue;
      const pub = exportedNamesOf(st, d.name.text);
      const init = unwrapExpr(d.initializer);
      if (ts.isObjectLiteralExpression(init)) {
        for (const p of init.properties) {
          if (ts.isMethodDeclaration(p) && p.body && ts.isIdentifier(p.name)) addMember(d.name.text, p.name.text, p.parameters, p.body, pub);
          else if (ts.isPropertyAssignment(p) && ts.isIdentifier(p.name) &&
                   (ts.isArrowFunction(p.initializer) || ts.isFunctionExpression(p.initializer)) && p.initializer.body) {
            addMember(d.name.text, p.name.text, p.initializer.parameters, p.initializer.body, pub);
          }
        }
      }
      const cls = newExprClass(init);
      if (cls) instances.push({ local: d.name.text, cls, publicNames: pub });
    }
  }
  // `export const userService = new UserService()`: the instance exposes the class's methods under its own name.
  for (const inst of instances) {
    for (const { member, fn } of membersByLocal.get(inst.cls) ?? []) {
      for (const p of inst.publicNames) fn.exportedNames.push(`${p}.${member}`);
      const list = membersByLocal.get(inst.local) ?? [];
      list.push({ member, fn });
      membersByLocal.set(inst.local, list);
    }
  }
  const exportMembersAs = (local: string, publicName: string) => {
    for (const { member, fn } of membersByLocal.get(local) ?? []) {
      const q = `${publicName}.${member}`;
      if (!fn.exportedNames.includes(q)) fn.exportedNames.push(q);
    }
  };

  // `export { localName as publicName }` -- a named-export list for an
  // already-declared local function (common barrel-file style). Explicitly
  // scoped OUT here: `export { x } from "./y"` (has a moduleSpecifier -- a
  // re-export, not a local declaration) is handled by collectReexports
  // instead, and `export *` similarly.
  ts.forEachChild(sourceFile, node => {
    if (!ts.isExportDeclaration(node) || node.moduleSpecifier || !node.exportClause) return;
    if (!ts.isNamedExports(node.exportClause)) return;
    for (const spec of node.exportClause.elements) {
      const localName = (spec.propertyName ?? spec.name).text;
      const publicName = spec.name.text;
      const fn = fns.get(localName);
      if (fn && !fn.exportedNames.includes(publicName)) fn.exportedNames.push(publicName);
      exportMembersAs(localName, publicName);
      // `export { foo as default }`
    }
  });

  // CommonJS, the form most Node code uses: functions declared normally, then exported by an object
  // literal (`module.exports = { runQuery, find: findUser, list(x) {...} }`) or by name
  // (`exports.runQuery = runQuery`). `exports.x = function () {}` is handled in the main visit above.
  const exportLocalAs = (localName: string, publicName: string) => {
    const fn = fns.get(localName);
    if (fn && !fn.exportedNames.includes(publicName)) fn.exportedNames.push(publicName);
    exportMembersAs(localName, publicName);
  };
  for (const st of sourceFile.statements) {
    if (!ts.isExpressionStatement(st) || !ts.isBinaryExpression(st.expression) || st.expression.operatorToken.kind !== ts.SyntaxKind.EqualsToken) continue;
    const { left, right } = st.expression;
    const isModuleExports = (e: ts.Expression) => ts.isPropertyAccessExpression(e) && ts.isIdentifier(e.expression) && e.expression.text === "module" && e.name.text === "exports";
    const value = unwrapExpr(right);
    if (isModuleExports(left) && ts.isObjectLiteralExpression(value)) {
      for (const p of value.properties) {
        if (ts.isShorthandPropertyAssignment(p)) exportLocalAs(p.name.text, p.name.text);
        else if (ts.isPropertyAssignment(p) && ts.isIdentifier(p.name) && ts.isIdentifier(unwrapExpr(p.initializer))) exportLocalAs((unwrapExpr(p.initializer) as ts.Identifier).text, p.name.text);
        else if (ts.isPropertyAssignment(p) && ts.isIdentifier(p.name) && (ts.isArrowFunction(p.initializer) || ts.isFunctionExpression(p.initializer)) && p.initializer.body) {
          fns.set(`cjs:${p.name.text}`, { params: p.initializer.parameters, body: p.initializer.body, exportedNames: [p.name.text] });
        } else if (ts.isMethodDeclaration(p) && p.body && ts.isIdentifier(p.name)) {
          fns.set(`cjs:${p.name.text}`, { params: p.parameters, body: p.body, exportedNames: [p.name.text] });
        }
      }
    } else if (ts.isPropertyAccessExpression(left) && (isModuleExports(left.expression) || (ts.isIdentifier(left.expression) && left.expression.text === "exports"))
               && ts.isIdentifier(value)) {
      exportLocalAs(value.text, left.name.text);
    }
  }

  // `export default function(){}` / `export default (x) => {...}` / `export default identifier;` --
  // an ExportAssignment node (`node.expression` is the default-exported value directly), distinct
  // from the modifier-based forms collectLocalFunctions' main visit loop already handles. `export =`
  // (CommonJS-style, node.isExportEquals) is a different, unrelated construct and is skipped.
  ts.forEachChild(sourceFile, node => {
    if (!ts.isExportAssignment(node) || node.isExportEquals) return;
    const expr = node.expression;
    if ((ts.isFunctionExpression(expr) || ts.isArrowFunction(expr)) && expr.body && !fns.has(ANONYMOUS_DEFAULT_KEY)) {
      fns.set(ANONYMOUS_DEFAULT_KEY, { params: expr.parameters, body: expr.body, exportedNames: ["default"] });
    } else if (ts.isIdentifier(expr)) {
      const fn = fns.get(expr.text);
      if (fn && !fn.exportedNames.includes("default")) fn.exportedNames.push("default");
      exportMembersAs(expr.text, "default");
    } else if (newExprClass(expr)) {
      exportMembersAs(newExprClass(expr)!, "default");   // export default new UserService()
    }
  });

  return fns;
}

export interface ReexportEdge {
  // null+null = `export * from "./mod"` -- every name the module exports, under the same name.
  publicName: string | null;
  importedName: string | null;
  moduleSpecifier: string;
}

/** `export { x } from "./y"`, `export { x as y } from "./z"`, `export * from "./w"`. */
export function collectReexports(sourceFile: ts.SourceFile): ReexportEdge[] {
  const out: ReexportEdge[] = [];
  ts.forEachChild(sourceFile, node => {
    if (!ts.isExportDeclaration(node) || !node.moduleSpecifier || !ts.isStringLiteral(node.moduleSpecifier)) return;
    const moduleSpecifier = node.moduleSpecifier.text;
    if (!node.exportClause) {
      out.push({ publicName: null, importedName: null, moduleSpecifier }); // export * from "./y"
      return;
    }
    if (ts.isNamedExports(node.exportClause)) {
      for (const spec of node.exportClause.elements) {
        out.push({ publicName: spec.name.text, importedName: (spec.propertyName ?? spec.name).text, moduleSpecifier });
      }
    } else if (ts.isNamespaceExport(node.exportClause)) {
      // `export * as store from "./db"`: the module's exports under one name, addressed `store.<name>`
      out.push({ publicName: node.exportClause.name.text, importedName: "*", moduleSpecifier });
    }
  });
  return out;
}

/**
 * Cross-file taint analysis, Pass 1: a cheap sibling of scanAstTaint's full
 * walk, computed once per file in the scan batch BEFORE any file's real
 * (Pass 2) scan runs. Parses (or reuses a presparsed SourceFile), collects
 * local functions, and for each EXPORTED one computes its propagating
 * ParamShape[] via computeReturnTaintPropagating -- then stops. Skips
 * buildImportMap/matchSink/the full sink-walk/the seeded-param re-walk
 * entirely, since none of that is needed for a per-file summary; this is
 * intentionally much cheaper than a full scanAstTaint call.
 *
 * `incoming` (optional, multi-hop): shapes already known, from an EARLIER round of
 * buildCrossFileContext's own fixed point, for names this file itself imports -- lets a wrapper
 * around a cross-file call (`export function f(x){ return importedFn(x); }`, importedFn from
 * elsewhere in the batch) be recognized as propagating too, not just wrappers around same-file calls.
 */
export function computeExportTaintSummary(
  content: string, filePath: string, presparsed?: ts.SourceFile, incoming?: Map<string, ParamShape[]>,
): Map<string, ParamShape[]> {
  const summary = new Map<string, ParamShape[]>();
  try {
    const sourceFile = presparsed ?? parseSourceFile(content, filePath);
    const localFns = collectLocalFunctions(sourceFile);
    const propagating = buildPropagatingMap(localFns, incoming);
    // A helper that reads request input off its parameter (`pick(r) { return r.query.cmd }`) returns tainted data when a caller passes the
    // request whole. That taint is lazy (never in the caller's env), so it is carried as its own mask on the parameter's shape.
    const sourceFields = computeSourceFieldShapes(localFns, makeTaintMask(propagating));
    for (const [fnName, fn] of localFns) {
      if (fn.exportedNames.length === 0) continue;
      let shapes = propagating.get(fnName) ?? [];
      const sf = sourceFields.get(fnName);
      if (sf) {
        const merged = new Map<number, ParamShape>(shapes.map(s => [s.index, { ...s }]));
        for (const [idx, mask] of sf) {
          const own = merged.get(idx) ?? { ...(paramShapesOf(fn).find(s => s.index === idx) as ParamShape), mask: 0 };
          merged.set(idx, { ...own, sourceFieldMask: mask });
        }
        shapes = [...merged.values()].sort((a, b) => a.index - b.index);
      }
      if (shapes.length === 0) continue;
      for (const name of fn.exportedNames) summary.set(name, shapes);
    }
  } catch (err) {
    console.error(`[astTaint] threw computing export summary for ${filePath}:`, err);
    recordEngineFailure(filePath, "analysis-failed");
  }
  return summary;
}

/**
 * The sink-fact counterpart of computeExportTaintSummary: for each EXPORTED name, which of its parameters
 * reach a sink inside its body or, transitively, inside anything it calls (same-file, or another file via
 * `incomingSinks`). `incomingShapes` is the return-propagation info for imported names, so a wrapper that
 * pipes an imported helper's RETURN value into a sink (`db.execute(buildQuery(x))`) is seen too.
 */
export function computeExportSinkSummary(
  content: string, filePath: string, presparsed?: ts.SourceFile,
  incomingShapes?: Map<string, ParamShape[]>, incomingSinks?: Map<string, ParamSinkFact[]>,
): Map<string, ParamSinkFact[]> {
  const summary = new Map<string, ParamSinkFact[]>();
  try {
    const sourceFile = presparsed ?? parseSourceFile(content, filePath);
    const localFns = collectLocalFunctions(sourceFile);
    const maskFn = makeTaintMask(buildPropagatingMap(localFns, incomingShapes));
    const namespaceLocals = new Set(buildImportBindings(sourceFile).filter(b => b.namespace).map(b => b.localName));
    const resolveCallee = makeSinkCalleeResolver(localFns, namespaceLocals);
    const facts = buildSinkFactsMap(localFns, maskFn, buildImportMap(sourceFile), filePath, incomingSinks ?? new Map(), resolveCallee);
    for (const [fnName, fn] of localFns) {
      const f = facts.get(fnName);
      if (!f || f.length === 0 || fn.exportedNames.length === 0) continue;
      for (const name of fn.exportedNames) summary.set(name, f);
    }
  } catch (err) {
    console.error(`[astTaint] threw computing export sink summary for ${filePath}:`, err);
    recordEngineFailure(filePath, "analysis-failed");
  }
  return summary;
}

const SEVERITY: Record<AstTaintId, "critical" | "high" | "medium"> = {
  "sql-injection": "critical", "command-injection": "critical", "xss": "critical",
  "ssrf": "critical", "path-traversal": "critical", "eval-exec": "critical", "open-redirect": "medium",
  "header-injection": "high", "nosql-injection": "critical", "mass-assignment": "high", "redos": "high",
  "timing-attack": "medium", "prototype-pollution": "high", "jwt-none-alg": "critical",
  // Fallback only -- collectBolaFindings always passes a severityOverride (medium for a read
  // verb, high for write/unknown), same convention as every other engine's BOLA detector.
  "bola-missing-ownership-check": "high",
  "argument-injection": "high",
  "log-injection": "medium",
  "ssti": "critical",
  "type-confusion": "medium",
};
const LABEL: Record<AstTaintId, string> = {
  "sql-injection": "SQL Injection", "command-injection": "Command Injection", "xss": "Reflected XSS",
  "ssrf": "Server-Side Request Forgery", "path-traversal": "Path Traversal",
  "eval-exec": "Arbitrary Code Execution", "open-redirect": "Open Redirect",
  "header-injection": "HTTP Header Injection", "nosql-injection": "NoSQL Injection",
  "mass-assignment": "Mass Assignment", "redos": "ReDoS — Regex DoS", "timing-attack": "Timing Attack",
  "prototype-pollution": "Prototype Pollution", "jwt-none-alg": "JWT Signature Not Verified",
  "bola-missing-ownership-check": "Broken Object Level Authorization (AST-verified)",
  "argument-injection": "Argument Injection",
  "log-injection": "Log Injection",
  "ssti": "Server-Side Template Injection",
  "type-confusion": "HTTP Parameter Type Confusion",
};

/** The function (declaration, expression, arrow, method) a node is in, or undefined at module level. */
function enclosingFunction(node: ts.Node): ts.FunctionLikeDeclaration | undefined {
  for (let p = node.parent; p; p = p.parent) if (isFunctionLike(p) && (p as ts.FunctionLikeDeclaration).body) return p as ts.FunctionLikeDeclaration;
  return undefined;
}

/** The function's own name: a declaration's, or the variable a function expression / arrow is assigned to. */
function functionSelfName(fn: ts.FunctionLikeDeclaration): string | undefined {
  return (fn as ts.FunctionDeclaration).name?.text ?? (ts.isVariableDeclaration(fn.parent) && ts.isIdentifier(fn.parent.name) ? fn.parent.name.text : undefined);
}

/**
 * A recursive deep merge with no prototype guard: `for (k in src)` / `Object.keys(src)` that recurses on
 * `merge(dst[k], src[k])` and assigns `dst[k] = ...`. Returns that assignment, or null.
 */
function recursiveMergeAssign(fn: ts.FunctionLikeDeclaration, sf: ts.SourceFile): ts.BinaryExpression | null {
  const selfName = functionSelfName(fn);
  if (!selfName || !fn.body || /__proto__|constructor|prototype|hasOwn|Object\.create\(null\)/.test(fn.body.getText(sf))) return null;
  const keyVars = new Set<string>();
  let recursive = false;
  let assign: ts.BinaryExpression | null = null;
  const scan = (m: ts.Node) => {
    if (m !== fn.body && isFunctionLike(m) && !ts.isArrowFunction(m)) return;
    if (ts.isForInStatement(m) || ts.isForOfStatement(m)) {
      const d = m.initializer;
      const name = ts.isVariableDeclarationList(d) && ts.isIdentifier(d.declarations[0]?.name) ? d.declarations[0].name.text : undefined;
      if (name && (ts.isForInStatement(m) || /Object\.(?:keys|entries)\s*\(/.test(m.expression.getText(sf)))) keyVars.add(name);
    }
    // Object.keys(src).forEach((k) => ...)
    if (ts.isCallExpression(m) && ts.isPropertyAccessExpression(m.expression) && m.expression.name.text === "forEach" &&
        /Object\.keys\s*\(/.test(m.expression.expression.getText(sf))) {
      const cb = m.arguments[0];
      const p = cb && (ts.isArrowFunction(cb) || ts.isFunctionExpression(cb)) ? cb.parameters[0]?.name : undefined;
      if (p && ts.isIdentifier(p)) keyVars.add(p.text);
    }
    if (ts.isCallExpression(m) && ts.isIdentifier(m.expression) && m.expression.text === selfName &&
        m.arguments.some(a => ts.isElementAccessExpression(a))) recursive = true;
    if (!assign && ts.isBinaryExpression(m) && m.operatorToken.kind === ts.SyntaxKind.EqualsToken && ts.isElementAccessExpression(m.left) &&
        ts.isIdentifier(m.left.argumentExpression)) assign = m;
    ts.forEachChild(m, scan);
  };
  scan(fn.body);
  const a = assign as ts.BinaryExpression | null;
  return recursive && a && keyVars.has(((a.left as ts.ElementAccessExpression).argumentExpression as ts.Identifier).text) ? a : null;
}

/**
 * Function-level weaknesses that are properties of the code shape, not of a tainted flow:
 * a hand-rolled JWT payload decode that never verifies the signature, and a dotted-path
 * setter (`cursor[parts[i]] = ...`) with no __proto__/constructor guard.
 */
function structuralChecks(
  sf: ts.SourceFile, content: string,
  report: (id: AstTaintId, node: ts.Node, detail: string, sink: string) => void,
): void {
  // A constant-time compare of a MAC (`createHmac(...)` + `timingSafeEqual`), `createVerify` and `verifyToken/verifySignature(...)` are verification too:
  // a signed token a file decodes by hand is not "unverified" when the same file checks that signature.
  const fileHasVerify = /\.verify\s*\(|jwtVerify|jsonwebtoken|jose\b|passport|timingSafeEqual|createVerify\s*\(|\bverify(?:Token|Jwt|Signature|Hmac|Mac|Sig)\w*\s*\(/i.test(content);
  const visit = (n: ts.Node) => {
    if (isFunctionLike(n) && (n as ts.FunctionLikeDeclaration).body) {
      const fn = n as ts.FunctionLikeDeclaration;
      const text = fn.body!.getText(sf);
      // JWT: split(".") + base64 decode + JSON.parse in one function, with no verification anywhere in the file
      if (!fileHasVerify && /\.split\(\s*["']\.["']\s*\)/.test(text) && /base64/i.test(text) && /JSON\.parse/.test(text)) {
        const nameNode = (fn as ts.FunctionDeclaration).name ?? (ts.isVariableDeclaration(fn.parent) ? fn.parent.name : undefined);
        report("jwt-none-alg", nameNode ?? fn,
          "JWT payload is base64-decoded and JSON-parsed by hand and the file never verifies a signature — claims (role, sub, ...) are attacker-controlled; use jwt.verify()/jose",
          "manual JWT decode");
      }
      // dotted-path setter without a prototype guard
      if (!/__proto__|constructor|prototype|hasOwn|Object\.create\(null\)/.test(text)) {
        const splitVars = new Set<string>();
        const collect = (m: ts.Node) => {
          if (m !== fn.body && isFunctionLike(m)) return;
          if (ts.isVariableDeclaration(m) && ts.isIdentifier(m.name) && m.initializer && ts.isCallExpression(m.initializer) &&
              ts.isPropertyAccessExpression(m.initializer.expression) && m.initializer.expression.name.text === "split" &&
              m.initializer.arguments[0] && ts.isStringLiteral(m.initializer.arguments[0]) && m.initializer.arguments[0].text === ".") {
            splitVars.add(m.name.text);
          }
          ts.forEachChild(m, collect);
        };
        collect(fn.body!);
        if (splitVars.size > 0) {
          let hit: ts.Node | null = null;
          const find = (m: ts.Node) => {
            if (hit || (m !== fn.body && isFunctionLike(m))) return;
            if (ts.isBinaryExpression(m) && ts.isElementAccessExpression(m.left) &&
                (m.operatorToken.kind === ts.SyntaxKind.EqualsToken || isCompoundAssign(m.operatorToken.kind))) {
              const ids: string[] = [];
              const grab = (x: ts.Node) => { if (ts.isIdentifier(x)) ids.push(x.text); ts.forEachChild(x, grab); };
              grab(m.left.argumentExpression);
              if (ids.some(id => splitVars.has(id))) hit = m;
            }
            ts.forEachChild(m, find);
          };
          find(fn.body!);
          if (hit) {
            report("prototype-pollution", hit,
              "Dotted-path setter walks user-supplied path segments ('a.b.c') into an object with no __proto__/constructor/prototype guard — a path like '__proto__.isAdmin' pollutes Object.prototype",
              "dotted-path assignment");
          }
        }
        // recursive deep merge: `for (k in src)` / `Object.keys(src)` that recurses on `merge(dst[k], src[k])` and
        // assigns `dst[k] = ...` -- a JSON body `{"__proto__": {"isAdmin": true}}` walks into Object.prototype
        {
          const a = recursiveMergeAssign(fn, sf);
          if (a) {
            report("prototype-pollution", a,
              "Recursive merge copies every key of the source object, '__proto__' and 'constructor' included — merging a request body like {\"__proto__\": {\"isAdmin\": true}} pollutes Object.prototype; skip those keys or merge into Object.create(null)",
              "recursive merge");
          }
        }
      }
    }
    ts.forEachChild(n, visit);
  };
  visit(sf);
}

// ── BOLA: missing ownership check (structural, not a taint flow) ───────────────
//
// Mirrors astTaintJava.ts's/astTaintCSharp.ts's/astTaintPHP.ts's own collectBolaFindings exactly
// (same algorithm: candidate sinks collected first, each emitted unless a real ownership
// comparison for ITS resource id DOMINATES it -- not merely "a comparison exists somewhere in the
// function"), adapted to JS/TS's request-handler shape: a resource id here is read from
// `req.params.<name>`/`req.query.<name>` (Express/Next.js-style, the same SOURCE_ROOTS/SOURCE_PROPS
// convention isTaintSourceExpr already uses above), not a typed method parameter/route-template
// binding the way Java's @PathVariable or C#'s [FromRoute] give the other engines. Purely
// structural (no env/taint) -- a "was this compared to the principal" question, not "is this
// injectable".

const BOLA_RESOURCE_ID_RE = /^(?:id|ID|.*_id|.*Id)$/;
// Express/Next.js/Passport-style authenticated-principal shapes. Not exhaustive (a custom
// `getCurrentUser()`/`ctx.state.user` helper isn't recognized) -- same "narrow, high-precision
// only" policy as every other engine's own principal-shape regex.
const BOLA_PRINCIPAL_RE = /^(?:req|request)\.(?:user\b|auth\b|session\.user(?:Id|_id)?\b)|^res\.locals\.user\b/;
const BOLA_LOOKUP_METHODS = new Set([
  "findById", "findByIdAndUpdate", "findByIdAndDelete", "findByIdAndRemove", "findOne", "findOneAndUpdate",
  "findOneAndDelete", "findOneAndRemove", "findUnique", "deleteOne", "updateOne", "remove", "destroy", "get",
]);

function bolaLineOf(sf: ts.SourceFile, node: ts.Node): number {
  return sf.getLineAndCharacterOfPosition(node.getStart(sf)).line + 1;
}

/** `req.params.id` / `req.query.userId` -- a resource-id-shaped request read, by TEXT (this runs
 * before/independent of the real taint walk, so it can't consult `env`). */
function isBolaResourceIdSourceExpr(node: ts.Expression): boolean {
  if (!ts.isPropertyAccessExpression(node)) return false;
  const obj = node.expression;
  return ts.isPropertyAccessExpression(obj) && ts.isIdentifier(obj.expression) && SOURCE_ROOTS.has(obj.expression.text) &&
    (obj.name.text === "params" || obj.name.text === "query") && BOLA_RESOURCE_ID_RE.test(node.name.text);
}

/** Every local variable name assigned (directly, one hop) from a resource-id-shaped request read,
 * within `fn`'s own body -- mirrors every other engine's identical one-hop "$id = request read"
 * resolution for its own resource-id parameter equivalent. */
function collectBolaResourceIdNames(fnBody: ts.Node): Set<string> {
  const names = new Set<string>();
  const visit = (n: ts.Node) => {
    if (n !== fnBody && isFunctionLike(n)) return; // a nested closure's own locals aren't this function's
    if (ts.isVariableDeclaration(n) && ts.isIdentifier(n.name) && n.initializer && isBolaResourceIdSourceExpr(n.initializer)) {
      names.add(n.name.text);
    }
    ts.forEachChild(n, visit);
  };
  visit(fnBody);
  return names;
}

/** Is `node` a resource-id-shaped expression: a bare identifier bound in `idNames`, or an inline
 * `req.params.X`/`req.query.X` read? */
function isBolaResourceIdExpr(node: ts.Expression, idNames: Set<string>): boolean {
  if (ts.isIdentifier(node)) return idNames.has(node.text);
  return isBolaResourceIdSourceExpr(node);
}

interface BolaCandidateJS { node: ts.Node; sourceExpr: string; sinkExpr: string }

/** An object literal argument shaped like an ORM "where" clause (`{ where: { id } }`,
 * `{ id }`, `{ _id: id }`) referencing a resource id anywhere in its (one level deep) properties. */
function objectLiteralReferencesResourceId(obj: ts.ObjectLiteralExpression, idNames: Set<string>): ts.Expression | null {
  for (const prop of obj.properties) {
    if (ts.isPropertyAssignment(prop)) {
      if (isBolaResourceIdExpr(prop.initializer, idNames)) return prop.initializer;
      if (ts.isObjectLiteralExpression(prop.initializer)) {
        const nested = objectLiteralReferencesResourceId(prop.initializer, idNames);
        if (nested) return nested;
      }
      // `$and: [{ _id: id }, ...]` / `OR: [...]`: a filter combinator's branches are filters too
      if (ts.isArrayLiteralExpression(prop.initializer)) {
        for (const el of prop.initializer.elements) {
          if (!ts.isObjectLiteralExpression(el)) continue;
          const nested = objectLiteralReferencesResourceId(el, idNames);
          if (nested) return nested;
        }
      }
    } else if (ts.isShorthandPropertyAssignment(prop) && idNames.has(prop.name.text)) {
      return prop.name;
    }
  }
  return null;
}

function collectBolaCandidates(fnBody: ts.Node, idNames: Set<string>): BolaCandidateJS[] {
  // NOT gated on idNames.size (unlike a bare "no local resource-id var" skip would suggest):
  // isBolaResourceIdExpr also matches an INLINE req.params.X/req.query.X argument directly, with no
  // local variable and no help from idNames at all.
  const candidates: BolaCandidateJS[] = [];
  const visit = (n: ts.Node) => {
    if (ts.isCallExpression(n) && ts.isPropertyAccessExpression(n.expression)) {
      const methodName = n.expression.name.text;
      if (BOLA_LOOKUP_METHODS.has(methodName)) {
        for (const arg of n.arguments) {
          if (isBolaResourceIdExpr(arg, idNames)) {
            candidates.push({ node: n, sourceExpr: arg.getText(), sinkExpr: n.expression.getText() });
            break;
          }
          if (ts.isObjectLiteralExpression(arg)) {
            const hit = objectLiteralReferencesResourceId(arg, idNames);
            if (hit) { candidates.push({ node: n, sourceExpr: hit.getText(), sinkExpr: n.expression.getText() }); break; }
          }
        }
      }
    }
    ts.forEachChild(n, visit);
  };
  visit(fnBody);
  return candidates;
}

/** What a handler's own body says about the principal and the objects it loads. */
interface BolaCtx {
  idNames: Set<string>;         // locals holding a resource id read from the request
  principalNames: Set<string>;  // locals aliasing the authenticated principal (`const uid = req.user.id`)
  recordNames: Set<string>;     // locals holding a record LOADED by the lookup under test (`const doc = await Doc.findById(id)`)
  /** Only a comparison on the loaded record's owner counts (a check that runs AFTER the lookup can't be about the request id). */
  recordOnly?: boolean;
}

/** `String(x)`, `x.toString()`, `Number(x)`, parens, `as`: wrappers that don't change WHICH value is compared. */
function unwrapBolaCoercion(e: ts.Expression): ts.Expression {
  for (;;) {
    e = unwrapExpr(e);
    if (ts.isCallExpression(e)) {
      if (ts.isIdentifier(e.expression) && (e.expression.text === "String" || e.expression.text === "Number") && e.arguments.length === 1) {
        e = e.arguments[0]; continue;
      }
      if (ts.isPropertyAccessExpression(e.expression) && (e.expression.name.text === "toString" || e.expression.name.text === "toHexString") && e.arguments.length === 0) {
        e = e.expression.expression; continue;
      }
    }
    return e;
  }
}

function isBolaPrincipalExpr(e: ts.Expression, ctx: BolaCtx): boolean {
  const u = unwrapBolaCoercion(e);
  return (ts.isIdentifier(u) && ctx.principalNames.has(u.text)) || BOLA_PRINCIPAL_RE.test(u.getText());
}

/** `doc.owner`, `doc.ownerId`, `doc.user.id`: the owner column of a record the handler loaded. */
function isBolaRecordOwnerExpr(e: ts.Expression, ctx: BolaCtx): boolean {
  const u = unwrapBolaCoercion(e);
  if (!ts.isPropertyAccessExpression(u)) return false;
  const base = unwrapExpr(u.expression);
  if (ts.isIdentifier(base) && ctx.recordNames.has(base.text) && isOwnerField(u.name.text)) return true;
  return ts.isPropertyAccessExpression(base) && ts.isIdentifier(unwrapExpr(base.expression)) &&
    ctx.recordNames.has((unwrapExpr(base.expression) as ts.Identifier).text) && isOwnerField(base.name.text) &&
    (u.name.text === "id" || u.name.text === "_id");
}

/** An ownership comparison: the principal against EITHER the request's resource id (`id === req.user.id`) OR the
 * owner column of the record that id loaded (`doc.owner !== req.user.id`). */
function isBolaOwnershipComparison(left: ts.Expression, right: ts.Expression, ctx: BolaCtx): boolean {
  const isRes = (e: ts.Expression) => (!ctx.recordOnly && isBolaResourceIdExpr(unwrapBolaCoercion(e), ctx.idNames)) || isBolaRecordOwnerExpr(e, ctx);
  return (isRes(left) && isBolaPrincipalExpr(right, ctx)) || (isBolaPrincipalExpr(left, ctx) && isRes(right));
}

/** Locals bound from the authenticated principal: `const uid = req.user.id`, `const { id: uid } = req.user`. */
function collectBolaPrincipalNames(fnBody: ts.Node): Set<string> {
  const names = new Set<string>();
  const visit = (n: ts.Node) => {
    if (n !== fnBody && isFunctionLike(n)) return;
    if (ts.isVariableDeclaration(n) && n.initializer && BOLA_PRINCIPAL_RE.test(unwrapBolaCoercion(n.initializer).getText())) {
      if (ts.isIdentifier(n.name)) names.add(n.name.text);
      else if (ts.isObjectBindingPattern(n.name)) {
        for (const el of n.name.elements) if (ts.isIdentifier(el.name)) names.add(el.name.text);
      }
    }
    ts.forEachChild(n, visit);
  };
  visit(fnBody);
  return names;
}

/** Keys whose nested filters do NOT all have to hold (`$or`, `OR`, `NOT`): a principal condition under them scopes nothing. */
const BOLA_NON_CONJUNCTIVE_KEY_RE = /^\$?(?:or|nor|not)$/i;

/**
 * Is the principal part of this query filter, ANDed with everything else? `{ _id: id, owner: req.user.id }`,
 * `{ where: { id, userId: uid } }`, `{ user: { id: req.user.id } }`. An `$or`/`OR`/`NOT` branch does not count:
 * `{ $or: [{ _id: id }, { owner: uid }] }` still returns other people's objects.
 */
function objectScopesToPrincipal(obj: ts.ObjectLiteralExpression, ctx: BolaCtx, underOwnerKey = false): boolean {
  for (const prop of obj.properties) {
    if (ts.isShorthandPropertyAssignment(prop)) {
      if (isOwnerField(prop.name.text) && ctx.principalNames.has(prop.name.text)) return true;
      continue;
    }
    if (!ts.isPropertyAssignment(prop)) continue;
    const key = ts.isIdentifier(prop.name) || ts.isStringLiteral(prop.name) ? prop.name.text : null;
    if (key !== null && BOLA_NON_CONJUNCTIVE_KEY_RE.test(key)) continue;
    const val = unwrapExpr(prop.initializer);
    const ownerKey = underOwnerKey || (key !== null && isOwnerField(key));
    if (ownerKey && isBolaPrincipalExpr(val, ctx)) return true;
    if (ts.isObjectLiteralExpression(val) && objectScopesToPrincipal(val, ctx, ownerKey)) return true;
    if (ts.isArrayLiteralExpression(val) && key !== null && /^\$?and$/i.test(key)) {
      for (const el of val.elements) if (ts.isObjectLiteralExpression(el) && objectScopesToPrincipal(el, ctx, underOwnerKey)) return true;
    }
  }
  return false;
}

/** The local a lookup's result is stored in: `const doc = await Doc.findById(id).lean().exec()` -> `doc`. */
function bolaResultVarOf(call: ts.Node): string | null {
  let cur: ts.Node = call;
  for (;;) {
    const p: ts.Node | undefined = cur.parent;
    if (!p) return null;
    if (ts.isAwaitExpression(p) || ts.isParenthesizedExpression(p) || ts.isNonNullExpression(p) || ts.isAsExpression(p)) { cur = p; continue; }
    if (ts.isPropertyAccessExpression(p) && p.expression === cur && p.parent && ts.isCallExpression(p.parent) &&
        ["exec", "lean", "populate", "select", "orFail"].includes(p.name.text)) { cur = p.parent; continue; }
    if (ts.isVariableDeclaration(p) && p.initializer === cur && ts.isIdentifier(p.name)) return p.name.text;
    return null;
  }
}

/** The statement (child of a block / source file / case clause) that contains `node`. */
function bolaEnclosingStatement(node: ts.Node): ts.Node {
  let stmt: ts.Node = node;
  while (stmt.parent && !ts.isBlock(stmt.parent) && !ts.isSourceFile(stmt.parent) && !ts.isCaseClause(stmt.parent) && !ts.isDefaultClause(stmt.parent)) stmt = stmt.parent;
  return stmt;
}

/**
 * A guard clause AFTER the lookup, in the same block, that compares the loaded record's owner to the principal and
 * leaves on the failing side: `const d = await Doc.findById(id); if (String(d.ownerId) !== uid) return 403;`.
 * Only sound for a lookup that does not mutate as it fetches (the caller checks) -- by the time such a check runs,
 * an update/delete has already happened.
 */
function bolaPostCheckProtects(sink: ts.Node, ctx: BolaCtx, fnBody: ts.Node): boolean {
  const stmt = bolaEnclosingStatement(sink);
  const holder = stmt.parent;
  if (!holder) return false;
  const siblings: readonly ts.Node[] = ts.isBlock(holder) || ts.isSourceFile(holder) ? holder.statements : ts.isCaseClause(holder) || ts.isDefaultClause(holder) ? holder.statements : [];
  for (const sib of siblings) {
    if (sib.getStart() < stmt.getEnd() || !ts.isIfStatement(sib)) continue;
    const sides = bolaOwnershipSides(sib.expression, ctx, fnBody);
    if (sides.includes("true") && bolaStatementTerminates(sib.elseStatement)) return true;
    if (sides.includes("false") && bolaStatementTerminates(sib.thenStatement)) return true;
  }
  return false;
}

const BOLA_PRINCIPAL_MENTION_RE = /\b(?:req|request)\.(?:user|auth|session)\b|\bres\.locals\.user\b|\bcurrentUser\b|\bprincipal\b/;

function bolaCalleeName(call: ts.CallExpression): string | null {
  const c = unwrapExpr(call.expression);
  if (ts.isIdentifier(c)) return c.text;
  if (ts.isPropertyAccessExpression(c)) return c.name.text;
  return null;
}

/** Does `call` hand the OBJECT being accessed (its id, or the loaded record) to a guard? `can(user, "read", doc)`. */
function bolaCallMentionsObject(call: ts.CallExpression, ctx: BolaCtx): boolean {
  return call.arguments.some(a => {
    const u = unwrapBolaCoercion(a);
    if (isBolaResourceIdExpr(u, ctx.idNames)) return true;
    let root: ts.Expression = u;
    while (ts.isPropertyAccessExpression(root)) root = unwrapExpr(root.expression);
    return ts.isIdentifier(root) && ctx.recordNames.has(root.text);
  });
}

/**
 * A guard clause in the handler that tests the principal's ROLE/permission (or calls a recognized guard function),
 * before the lookup -- or after it, for a lookup that doesn't mutate. What it establishes depends on what it is
 * handed: `isOwner(doc, user)` or `can(user, "read", doc)` name the object, so they are ownership-level;
 * `user.role !== "admin"` does not, so it is role-level (a real control, but not proof about THIS object).
 */
/** Names of guards that throw / respond on refusal when called as a plain statement (assertCanRead, ensureOwner, authorize, requirePermission...). */
const THROWING_GUARD_VERB_RE = /^(?:assert|ensure|require|authori[sz]e|check|verify|enforce|must|guard)/i;

function bolaGuardClauseKind(sink: ts.Node, ctx: BolaCtx, fnBody: ts.Node, allowAfter: boolean): { kind: AuthzKind; note: string } | null {
  const contains = (outer: ts.Node | undefined, inner: ts.Node) => !!outer && inner.getStart() >= outer.getStart() && inner.getEnd() <= outer.getEnd();
  let best: { kind: AuthzKind; note: string } | null = null;
  const consider = (kind: AuthzKind, note: string) => { if (!best || (kind === "ownership" && best.kind !== "ownership")) best = { kind, note }; };
  const visit = (n: ts.Node) => {
    // A throwing guard called as a statement: `await assertCanRead(user, doc);` / `authorize(user, "read", doc)` -- no `if`, the call itself refuses.
    if (ts.isExpressionStatement(n)) {
      const call = unwrapExpr(n.expression);
      const c = ts.isAwaitExpression(call) ? unwrapExpr(call.expression) : call;
      if (ts.isCallExpression(c)) {
        const before = n.getEnd() <= sink.getStart() && contains(n.parent, sink);
        const after = allowAfter && n.getStart() >= bolaEnclosingStatement(sink).getEnd() && n.parent === bolaEnclosingStatement(sink).parent;
        const name = bolaCalleeName(c);
        const kind = name && (before || after) && THROWING_GUARD_VERB_RE.test(name) ? classifyGuardName(name) : null;
        if (kind) consider(kind === "role" && bolaCallMentionsObject(c, ctx) ? "ownership" : kind, `${name}(...) guard`);
      }
    }
    if (ts.isIfStatement(n) && (bolaStatementTerminates(n.thenStatement) || bolaStatementTerminates(n.elseStatement))) {
      const before = n.getEnd() <= sink.getStart() && contains(n.parent, sink);
      const after = allowAfter && n.getStart() >= bolaEnclosingStatement(sink).getEnd() && n.parent === bolaEnclosingStatement(sink).parent;
      if (before || after) {
        let calls = 0;
        const scan = (c: ts.Node) => {
          if (ts.isCallExpression(c)) {
            const name = bolaCalleeName(c);
            const kind = name ? classifyGuardName(name) : null;
            if (kind) { calls++; consider(kind === "role" && bolaCallMentionsObject(c, ctx) ? "ownership" : kind, `${name}(...) guard`); }
          }
          ts.forEachChild(c, scan);
        };
        scan(n.expression);
        const text = n.expression.getText();
        if (calls === 0 && BOLA_PRINCIPAL_MENTION_RE.test(text) && mentionsRoleFeature(text)) consider("role", "a role/permission check on the principal");
      }
    }
    ts.forEachChild(n, visit);
  };
  visit(fnBody);
  return best;
}

/** Route-level middleware: `app.get("/d/:id", requireOwner, handler)` / `authorize("admin")`, judged by name. */
function bolaRouteGuardKinds(fn: ts.Node): Map<AuthzKind, string> {
  const out = new Map<AuthzKind, string>();
  const call = fn.parent;
  if (!call || !ts.isCallExpression(call)) return out;
  for (const arg of call.arguments) {
    if (arg === fn) break;
    const e = unwrapExpr(arg);
    let name: string | null = null;
    if (ts.isIdentifier(e)) name = e.text;
    else if (ts.isPropertyAccessExpression(e)) name = e.name.text;
    else if (ts.isCallExpression(e)) name = bolaCalleeName(e);
    const kind = name ? classifyGuardName(name) : null;
    if (kind && !out.has(kind)) out.set(kind, `route middleware '${name}'`);
  }
  return out;
}

type BolaSide = "true" | "false";

/** Which side(s) of `cond` establish ownership -- `===`/`==` holds on the true side, `!==`/`!=` on
 * the false side; `!`/`&&`/`||` compose like a validation guard does. A bare identifier resolves
 * ONE hop to its most recent preceding assignment in the same function body. */
function bolaOwnershipSides(cond: ts.Expression, ctx: BolaCtx, fnBody: ts.Node, resolve = true): BolaSide[] {
  const flip = (s: BolaSide): BolaSide => (s === "true" ? "false" : "true");
  if (ts.isParenthesizedExpression(cond)) return bolaOwnershipSides(cond.expression, ctx, fnBody, resolve);
  if (ts.isPrefixUnaryExpression(cond) && cond.operator === ts.SyntaxKind.ExclamationToken) {
    return bolaOwnershipSides(cond.operand, ctx, fnBody, resolve).map(flip);
  }
  if (ts.isBinaryExpression(cond)) {
    const op = cond.operatorToken.kind;
    if (op === ts.SyntaxKind.EqualsEqualsEqualsToken || op === ts.SyntaxKind.EqualsEqualsToken) {
      return isBolaOwnershipComparison(cond.left, cond.right, ctx) ? ["true"] : [];
    }
    if (op === ts.SyntaxKind.ExclamationEqualsEqualsToken || op === ts.SyntaxKind.ExclamationEqualsToken) {
      return isBolaOwnershipComparison(cond.left, cond.right, ctx) ? ["false"] : [];
    }
    if (op === ts.SyntaxKind.AmpersandAmpersandToken) {
      return [...bolaOwnershipSides(cond.left, ctx, fnBody, resolve), ...bolaOwnershipSides(cond.right, ctx, fnBody, resolve)].filter(s => s === "true");
    }
    if (op === ts.SyntaxKind.BarBarToken) {
      return [...bolaOwnershipSides(cond.left, ctx, fnBody, resolve), ...bolaOwnershipSides(cond.right, ctx, fnBody, resolve)].filter(s => s === "false");
    }
    return [];
  }
  if (ts.isCallExpression(cond) && ts.isPropertyAccessExpression(cond.expression) && cond.expression.name.text === "equals" && cond.arguments.length === 1) {
    return isBolaOwnershipComparison(cond.expression.expression, cond.arguments[0], ctx) ? ["true"] : [];
  }
  if (ts.isIdentifier(cond) && resolve) {
    // one-hop resolution to the nearest preceding `const isOwner = ...;` in the same function body
    let best: { end: number; expr: ts.Expression } | null = null;
    const visit = (n: ts.Node) => {
      if (ts.isVariableDeclaration(n) && ts.isIdentifier(n.name) && n.name.text === cond.text && n.initializer) {
        const end = n.getEnd();
        if (end <= cond.getStart() && (!best || end > best.end)) best = { end, expr: n.initializer };
      }
      ts.forEachChild(n, visit);
    };
    visit(fnBody);
    return best ? bolaOwnershipSides((best as { end: number; expr: ts.Expression }).expr, ctx, fnBody, false) : [];
  }
  return [];
}

function bolaStatementTerminates(n: ts.Statement | undefined): boolean {
  if (!n) return false;
  if (ts.isReturnStatement(n) || ts.isThrowStatement(n)) return true;
  if (ts.isBlock(n)) return n.statements.some(bolaStatementTerminates);
  if (ts.isIfStatement(n)) return !!n.elseStatement && bolaStatementTerminates(n.thenStatement) && bolaStatementTerminates(n.elseStatement);
  return false;
}

/**
 * Does an ownership comparison DOMINATE `sink`? It must (a) sit in an if condition (or ternary
 * condition) that precedes the sink in source order and (b) put the sink on the continuing path:
 * the sink is in the arm where the comparison establishes ownership, or the OTHER arm always
 * terminates (return/throw) and the sink comes after the whole if. A comparison that's unused,
 * follows the lookup, or guards a different branch no longer suppresses.
 */
function bolaOwnershipDominates(sink: ts.Node, ctx: BolaCtx, fnBody: ts.Node): boolean {
  const contains = (outer: ts.Node | undefined, inner: ts.Node) => !!outer && inner.getStart() >= outer.getStart() && inner.getEnd() <= outer.getEnd();
  let found = false;
  const visit = (n: ts.Node) => {
    if (found) return;
    if (ts.isIfStatement(n) && n.expression.getEnd() <= sink.getStart()) {
      const sides = bolaOwnershipSides(n.expression, ctx, fnBody);
      const afterIf = sink.getStart() >= n.getEnd() && contains(n.parent, sink);
      if (sides.includes("true") && (contains(n.thenStatement, sink) || (afterIf && bolaStatementTerminates(n.elseStatement)))) found = true;
      if (sides.includes("false") && (contains(n.elseStatement, sink) || (afterIf && bolaStatementTerminates(n.thenStatement)))) found = true;
    } else if (ts.isConditionalExpression(n) && n.condition.getEnd() <= sink.getStart()) {
      const sides = bolaOwnershipSides(n.condition, ctx, fnBody);
      if (sides.includes("true") && contains(n.whenTrue, sink)) found = true;
      if (sides.includes("false") && contains(n.whenFalse, sink)) found = true;
    }
    if (!found) ts.forEachChild(n, visit);
  };
  visit(fnBody);
  return found;
}

/** Every function-like node with a parameter literally named `req`/`request` (Express/Next.js-style
 * handler convention -- the same SOURCE_ROOTS shape isTaintSourceExpr already gates on). Not every
 * function in the file: BOLA only makes sense for something that actually receives a request. */
function collectBolaRequestHandlers(sf: ts.SourceFile): ts.Node[] {
  const handlers: ts.Node[] = [];
  const visit = (n: ts.Node) => {
    if (isFunctionLike(n) && (n as ts.FunctionLikeDeclaration).body &&
        (n as ts.FunctionLikeDeclaration).parameters.some(p => ts.isIdentifier(p.name) && SOURCE_ROOTS.has(p.name.text))) {
      handlers.push(n);
    }
    ts.forEachChild(n, visit);
  };
  visit(sf);
  return handlers;
}

/** The enclosing `app.<verb>(...)`/`router.<verb>(...)` call's HTTP verb, if `fn` is passed
 * directly as (one of) its arguments -- Express/Router convention; a bare `function handler(req,
 * res)` (Next.js API routes, which branch on `req.method` at runtime) has no such wrapper and
 * falls through to the unknown/"write" default, the same conservative-when-unsure policy every
 * other engine's own verb-tier detection uses. */
function bolaVerbTier(fn: ts.Node): "read" | "write" | "unknown" {
  const call = fn.parent;
  if (!call || !ts.isCallExpression(call) || !ts.isPropertyAccessExpression(call.expression)) return "unknown";
  const verb = call.expression.name.text.toLowerCase();
  if (verb === "get") return "read";
  if (["post", "put", "patch", "delete"].includes(verb)) return "write";
  return "unknown";
}

function collectBolaFindings(sf: ts.SourceFile, findings: AstTaintFinding[], seen: Set<string>, suppressedOut?: SuppressedSink[]): void {
  for (const fn of collectBolaRequestHandlers(sf)) {
    const body = (fn as ts.FunctionLikeDeclaration).body;
    if (!body) continue;
    const idNames = collectBolaResourceIdNames(body);
    const principalNames = collectBolaPrincipalNames(body);
    const candidates = collectBolaCandidates(body, idNames);
    if (candidates.length === 0) continue;
    const verbTier = bolaVerbTier(fn);
    const baseSeverity: "medium" | "high" = verbTier === "read" ? "medium" : "high";
    const routeGuards = bolaRouteGuardKinds(fn);
    for (const c of candidates) {
      const call = c.node as ts.CallExpression;
      const method = ts.isPropertyAccessExpression(call.expression) ? call.expression.name.text : "";
      const mutates = isMutatingLookup(method);
      const recordVar = bolaResultVarOf(call);
      const ctx: BolaCtx = { idNames, principalNames, recordNames: new Set(recordVar ? [recordVar] : []) };

      // What, if anything, establishes that THIS principal may touch THIS object?
      const evidence = new Map<AuthzKind, string>();
      const add = (kind: AuthzKind, why: string) => { if (!evidence.has(kind)) evidence.set(kind, why); };
      for (const [kind, why] of routeGuards) add(kind, why);
      if (bolaOwnershipDominates(call, ctx, body)) add("ownership", "the id is compared to the authenticated principal before the lookup");
      if (call.arguments.some(a => ts.isObjectLiteralExpression(a) && objectScopesToPrincipal(a, ctx))) add("ownership", "the principal is part of the lookup's own filter");
      if (!mutates && recordVar && bolaPostCheckProtects(call, { ...ctx, recordOnly: true }, body)) add("ownership", "the loaded record's owner is compared to the principal before it is used");
      const guard = bolaGuardClauseKind(call, ctx, body, !mutates);
      if (guard) add(guard.kind, guard.note);

      const line = bolaLineOf(sf, c.node);
      const verdict = authzVerdict(new Set(evidence.keys()));
      if (verdict === "proven") {
        // The keyword-proximity regex `idor` finding is a duplicate of a lookup this engine proved protected.
        suppressedOut?.push({ id: "idor", line });
        continue;
      }
      const key = `bola-missing-ownership-check:${line}`;
      if (seen.has(key)) continue;
      seen.add(key);
      const roleOnly = verdict === "role-only";
      findings.push({
        id: "bola-missing-ownership-check", line, sourceExpr: c.sourceExpr, sinkExpr: c.sinkExpr,
        severityOverride: roleOnly ? "medium" : baseSeverity,
        detail: roleOnly
          ? `Resource identifier '${c.sourceExpr}' reaches ${c.sinkExpr}(...) behind a role/permission check (${evidence.get("role")}), but nothing establishes that the caller owns THIS object — a role limits who can reach the endpoint, not which objects they may read or change`
          : `Resource identifier '${c.sourceExpr}' reaches ${c.sinkExpr}(...) with no comparison against the authenticated principal (req.user/req.session/req.auth) anywhere on the path that reaches it — real per-request-handler AST evidence, not a keyword-proximity guess`,
      });
    }
  }
}

/**
 * Walks the whole file once: tracks taint through `env`, seeds tainted
 * parameters into same-file callees on tainted call sites (capped at one
 * hop -- not a full fixed-point interprocedural solver), and matches sink
 * call expressions / innerHTML-style assignments against a tainted argument.
 *
 * `crossFilePropagating` (optional, cross-file taint analysis Pass 2): for
 * each of THIS file's own locally-imported names that resolve to an
 * exported function elsewhere in the same scan batch with known-propagating
 * parameters, the shapes to treat it as tainted through -- merged into the
 * same local `propagating` map so an imported call is handled by the exact
 * same machinery as a local propagating-function call, no separate code
 * path. `fromModule` is carried only for finding-message attribution, never
 * consulted by the taint predicate itself. See scanner.ts's runScan() for
 * how this map is built (resolves relative imports via
 * semanticGraph.ts's resolveImportPath against the batch's own file list).
 */
export function scanAstTaint(
  content: string, filePath: string, presparsed?: ts.SourceFile,
  // `sinks`: parameter -> sink facts for the imported name (see ParamSinkFact) -- consulted at call sites to
  // report a tainted argument that reaches a sink INSIDE the imported function's body.
  crossFilePropagating?: Map<string, { shapes: ParamShape[]; fromModule: string; resolvedPath?: string; sinks?: ParamSinkFact[] }>,
  // Sinks whose argument was tainted for the sink's class but positively
  // cleared by a sanitizer -- lets scanner.ts drop the regex layer's
  // duplicate finding for a flow this engine proved safe. Optional out-param
  // so the return type (and every existing caller) stays unchanged.
  suppressedOut?: SuppressedSink[],
  // Source -> sink trace generation (explainability layer, see taintCore.ts's TraceStep docblock):
  // the OTHER files in this batch's own already-parsed ts.SourceFile, keyed by path -- lets a trace
  // that crosses a cross-file call continue ONE hop into the callee's own body (a real file+line
  // there, not just an attribution note) instead of stopping at the import. Read-only, best-effort;
  // absent entries simply stop the trace at that hop rather than throwing.
  crossFileSources?: Map<string, ts.SourceFile>,
  // Stored/second-order provenance (Sequelize/Mongoose) -- see taintCore.ts's own docblock. Optional, same
  // "existing callers unaffected" shape as suppressedOut: absent = every model read stays untainted,
  // exactly today's behavior.
  storedProvenance?: StoredProvenanceIO,
): AstTaintFinding[] {
  try {
    const sourceFile = presparsed ?? parseSourceFile(content, filePath);
    const importMap = buildImportMap(sourceFile);
    const localFns = collectLocalFunctions(sourceFile);
    const propagating = buildPropagatingMap(localFns);
    if (crossFilePropagating) {
      // A same-named non-method local function keeps its own summary: the import is a different symbol.
      for (const [name, info] of crossFilePropagating) {
        const local = localFns.get(name);
        if (!local || local.isMethod) propagating.set(name, info.shapes);
      }
    }
    // Module-scope container memory (stored XSS / second-order SQL): taint pushed into a module-level
    // array/Map/object by one handler is visible to every handler that reads it back.
    const sticky = new Map<string, number>();
    let stickyDirty = false;
    const moduleScopeNames = new Set<string>();
    for (const st of sourceFile.statements) {
      if (!ts.isVariableStatement(st)) continue;
      for (const d of st.declarationList.declarations) {
        if (ts.isIdentifier(d.name)) moduleScopeNames.add(d.name.text);
      }
    }
    // `const run = eval;` / `const fn = globalThis[name];` -- aliases of dangerous callees
    const evalAliases = new Set<string>();
    const dynCallAliases = new Map<string, ts.Expression>();
    const collectAliases = (n: ts.Node) => {
      if (ts.isVariableDeclaration(n) && ts.isIdentifier(n.name) && n.initializer) {
        const init = unwrapExpr(n.initializer);
        if (ts.isIdentifier(init) && init.text === "eval") evalAliases.add(n.name.text);
        else if (ts.isPropertyAccessExpression(init) && init.name.text === "eval" && ts.isIdentifier(init.expression) && GLOBAL_OBJECTS.has(init.expression.text)) evalAliases.add(n.name.text);
        else if (ts.isElementAccessExpression(init)) {
          const obj = unwrapExpr(init.expression);
          if (ts.isIdentifier(obj) && GLOBAL_OBJECTS.has(obj.text)) dynCallAliases.set(n.name.text, init.argumentExpression);
        }
      }
      ts.forEachChild(n, collectAliases);
    };
    collectAliases(sourceFile);
    // browser code: JSX, or a front-end framework imported (see HTTP_RESPONSE_CALL_RE)
    const clientSide = /\.[jt]sx$/.test(filePath) || /from\s+['"](?:react|react-dom|vue|@angular\/core|svelte|preact)['"]|require\(\s*['"]react['"]\s*\)/.test(content)
      || (() => { let jsx = false; const v = (n: ts.Node) => { if (jsx) return; if (ts.isJsxElement(n) || ts.isJsxSelfClosingElement(n)) { jsx = true; return; } ts.forEachChild(n, v); }; v(sourceFile); return jsx; })();
    const sourceFieldPropagating = computeSourceFieldShapes(localFns, makeTaintMask(propagating));
    const taintMask = makeTaintMask(propagating, sticky, storedProvenance, clientSide, sourceFieldPropagating);
    // React: setter name -> state variable (`const [desc, setDesc] = useState('')`)
    const stateSetters = new Map<string, string>();
    {
      const v = (n: ts.Node) => {
        if (ts.isVariableDeclaration(n) && ts.isArrayBindingPattern(n.name) && n.initializer && ts.isCallExpression(n.initializer)
            && /^(?:React\.)?use(?:State|Reducer)$/.test(n.initializer.expression.getText(sourceFile))) {
          const [s, set] = n.name.elements;
          if (s && set && ts.isBindingElement(s) && ts.isBindingElement(set) && ts.isIdentifier(s.name) && ts.isIdentifier(set.name)) stateSetters.set(set.name.text, s.name.text);
        }
        ts.forEachChild(n, v);
      };
      v(sourceFile);
    }
    // fn name -> (tainted param index -> classes tainted at the call site)
    const seededParams = new Map<string, Map<number, number>>();
    // Message-attribution only (Tier 2, "assign then use downstream"): the
    // initializer expression a bare identifier was last assigned from, kept
    // in lockstep with `env` wherever a VariableStatement sets it. NOT
    // consulted by isTainted/the taint predicate at all -- purely so a
    // finding whose tainted arg is `q` (from `const q = buildQuery(x);`)
    // can note that the taint crosses a file boundary via `buildQuery`,
    // without needing a general expression-provenance system. One hop only:
    // deeper chains (`const a = crossFn(x); const b = a; sink(b)`) still
    // fire correctly (env-driven) but won't get an attribution note.
    const initializerOf = new Map<string, ts.Expression>();
    const findings: AstTaintFinding[] = [];
    const seen = new Set<string>();

    const lineOf = (node: ts.Node): number =>
      sourceFile.getLineAndCharacterOfPosition(node.getStart(sourceFile)).line + 1;

    /** If `text` mentions a cross-file-propagating call, the (name, info) pair, else null. */
    const crossFileCallIn = (text: string): [string, { shapes: ParamShape[]; fromModule: string; resolvedPath?: string }] | null => {
      if (!crossFilePropagating) return null;
      for (const entry of crossFilePropagating) {
        if (new RegExp(`(?<![\\w$.])${entry[0].replace(/[.*+?^${}()|[\]\\]/g, "\\$&")}\\s*\\(`).test(text)) return entry;
      }
      return null;
    };
    /** If `text` mentions a cross-file-propagating call, a note for `detail` identifying the import; else "". */
    const crossFileNote = (text: string): string => {
      const hit = crossFileCallIn(text);
      return hit ? ` [crosses file boundary via "${hit[0]}" imported from ${hit[1].fromModule}]` : "";
    };

    /** Best-effort: the text of `fnName`'s first return statement in an ALREADY-PARSED other file --
     * one real extra hop for a cross-file trace, not a full re-walk of the callee (see TraceStep's own
     * docblock for why this stays a bounded, best-effort layer rather than a full nested taint walk). */
    const traceCalleeReturn = (calleeSf: ts.SourceFile, calleeFilePath: string, fnName: string): TraceStep | null => {
      const fn = collectLocalFunctions(calleeSf).get(fnName);
      if (!fn?.body) return null;
      let found: ts.Node | undefined;
      if (ts.isBlock(fn.body)) {
        const visit = (n: ts.Node) => {
          if (found) return;
          if (ts.isReturnStatement(n) && n.expression) { found = n.expression; return; }
          if (n !== fn.body && isFunctionLike(n)) return; // don't descend into a nested closure's own return
          ts.forEachChild(n, visit);
        };
        visit(fn.body);
      } else {
        found = fn.body; // arrow expression body
      }
      if (!found) return null;
      const line = calleeSf.getLineAndCharacterOfPosition(found.getStart(calleeSf)).line + 1;
      const text = found.getText(calleeSf).replace(/\s+/g, " ").slice(0, 100);
      return { file: calleeFilePath, line, kind: "source", label: text, snippet: text };
    };

    /**
     * Backward slice from the tainted argument node to its origin, presented source-first (see
     * taintCore.ts's TraceStep docblock for why this is a separate, finding-time-only layer from the
     * mask that actually drives propagation). Bounded (MAX_TRACE_HOPS) and best-effort throughout --
     * never throws, and an incomplete slice still returns whatever steps it found rather than none.
     */
    const MAX_TRACE_HOPS = 6;
    const isLiteralExpr = (e: ts.Expression): boolean =>
      ts.isStringLiteralLike(e) || ts.isNumericLiteral(e) || e.kind === ts.SyntaxKind.TrueKeyword ||
      e.kind === ts.SyntaxKind.FalseKeyword || e.kind === ts.SyntaxKind.NullKeyword;
    /** The sub-expressions a composite value is built from -- where a trace looks next for its taint. */
    const operandsOf = (e: ts.Expression): ts.Expression[] => {
      if (ts.isBinaryExpression(e)) return [e.left, e.right];
      if (ts.isTemplateExpression(e)) return e.templateSpans.map(s => s.expression);
      if (ts.isConditionalExpression(e)) return [e.whenTrue, e.whenFalse];
      if (ts.isPropertyAccessExpression(e) || ts.isElementAccessExpression(e)) return [e.expression];
      if (ts.isAwaitExpression(e) || ts.isTypeOfExpression(e) || ts.isSpreadElement(e)) return [e.expression];
      if (ts.isArrayLiteralExpression(e)) return [...e.elements];
      if (ts.isObjectLiteralExpression(e)) {
        return e.properties.flatMap(p => ts.isPropertyAssignment(p) ? [p.initializer] : ts.isShorthandPropertyAssignment(p) ? [p.name] : []);
      }
      if (ts.isCallExpression(e)) {
        const recv = ts.isPropertyAccessExpression(e.expression) ? [e.expression.expression] : [];
        return [...e.arguments, ...recv];
      }
      // `new URLSearchParams(location.search)`, `new URL(input)`: the constructor's arguments
      if (ts.isNewExpression(e)) return [...(e.arguments ?? [])];
      return [];
    };
    /** Whether `e` provably leads back to a request source through initializers/operands (bounded). */
    const reachesSource = (e: ts.Expression, depth = 0): boolean => {
      if (depth > 16) return false;
      const u = unwrapExpr(e);
      if (isTaintSourceExpr(u)) return true;
      // read back from memory that holds request data (`res.locals.term`, a module-scope Map)
      if (stickyContainerRead(u)) return true;
      if (ts.isIdentifier(u)) {
        // a React state variable some setter call was given request/response data
        if ([...stateSetters.values()].includes(u.text) && ((sticky.get(STATE_KEY(u.text)) ?? 0) & ALL)) return true;
        const init = initializerOf.get(u.text);
        return !!init && init !== e && reachesSource(init, depth + 1);
      }
      return operandsOf(u).some(o => reachesSource(o, depth + 1));
    };
    /** Which operand of a composite carries the taint: the one that reaches a request source, else the
     * only non-literal identifier (typically a tainted parameter); undefined when it can't be told apart. */
    const taintedOperand = (e: ts.Expression): ts.Expression | undefined => {
      // `"a" + v + "b"` nests one concatenation in another: judge the leaves
      const flat = (x: ts.Expression): ts.Expression[] =>
        ts.isBinaryExpression(x) && x.operatorToken.kind === ts.SyntaxKind.PlusToken ? [...flat(x.left), ...flat(x.right)] : [x];
      const ops = (ts.isBinaryExpression(e) && e.operatorToken.kind === ts.SyntaxKind.PlusToken ? flat(e) : operandsOf(e)).filter(o => !isLiteralExpr(unwrapExpr(o)));
      const bySource = ops.find(o => reachesSource(o));
      if (bySource) return bySource;
      const ids = ops.filter(o => ts.isIdentifier(unwrapExpr(o)));
      // a parameter of the enclosing function: the value came in from the caller (followed by buildTrace)
      const param = ids.find(o => { const f = enclosingFn(o); return !!f && paramNamesOf(f).includes((unwrapExpr(o) as ts.Identifier).text); });
      if (param) return param;
      // the only non-literal part: the taint can only have come from it (`<div>${super.render()}</div>`)
      return ops.length === 1 ? ops[0] : undefined;
    };
    // ── interprocedural trace support: the functions of this file by name, their call sites and their returns ──
    type FnNode = ts.FunctionDeclaration | ts.FunctionExpression | ts.ArrowFunction | ts.MethodDeclaration;
    const isFnNode = (n: ts.Node): n is FnNode => ts.isFunctionDeclaration(n) || ts.isFunctionExpression(n) || ts.isArrowFunction(n) || ts.isMethodDeclaration(n);
    const fnNameOf = (f: FnNode): string | undefined => {
      if ((ts.isFunctionDeclaration(f) || ts.isMethodDeclaration(f) || ts.isFunctionExpression(f)) && f.name && ts.isIdentifier(f.name)) return f.name.text;
      const p = f.parent;
      return p && ts.isVariableDeclaration(p) && ts.isIdentifier(p.name) ? p.name.text : undefined;
    };
    let fnsByName: Map<string, FnNode> | null = null;
    const localFn = (name: string): FnNode | undefined => {
      if (!fnsByName) {
        fnsByName = new Map();
        const visit = (n: ts.Node) => { if (isFnNode(n)) { const nm = fnNameOf(n); if (nm && !fnsByName!.has(nm)) fnsByName!.set(nm, n); } ts.forEachChild(n, visit); };
        visit(sourceFile);
      }
      return fnsByName.get(name);
    };
    const enclosingFn = (n: ts.Node): FnNode | undefined => { for (let p = n.parent; p; p = p.parent) if (isFnNode(p)) return p; return undefined; };
    // ── classes, for method calls: `renderer.render()` on a `new HtmlRenderer()`, `super.render()`, `this.value` ──
    let classesByName: Map<string, ts.ClassDeclaration> | null = null;
    const classDecl = (name: string): ts.ClassDeclaration | undefined => {
      if (!classesByName) {
        classesByName = new Map();
        const visit = (n: ts.Node) => { if (ts.isClassDeclaration(n) && n.name && !classesByName!.has(n.name.text)) classesByName!.set(n.name.text, n); ts.forEachChild(n, visit); };
        visit(sourceFile);
      }
      return classesByName.get(name);
    };
    const parentClass = (c: ts.ClassDeclaration): ts.ClassDeclaration | undefined => {
      const ext = c.heritageClauses?.find(h => h.token === ts.SyntaxKind.ExtendsKeyword)?.types[0]?.expression;
      return ext && ts.isIdentifier(ext) ? classDecl(ext.text) : undefined;
    };
    /** Method `m` of class `c` or the nearest class it extends. */
    const methodOf = (c: ts.ClassDeclaration | undefined, m: string): ts.MethodDeclaration | undefined => {
      for (let cur = c, depth = 0; cur && depth < 8; cur = parentClass(cur), depth++) {
        const md = cur.members.find((x): x is ts.MethodDeclaration => ts.isMethodDeclaration(x) && !!x.name && ts.isIdentifier(x.name) && x.name.text === m && !!x.body);
        if (md) return md;
      }
      return undefined;
    };
    const enclosingClass = (n: ts.Node): ts.ClassDeclaration | undefined => { for (let p = n.parent; p; p = p.parent) if (ts.isClassDeclaration(p)) return p; return undefined; };
    /** The class a value was constructed from: `x` initialised as `new C(...)`. */
    const instanceClass = (e: ts.Expression): ts.ClassDeclaration | undefined => {
      const u = unwrapExpr(e);
      const init = ts.isIdentifier(u) ? initializerOf.get(u.text) : u;
      const cls = newExprClass(init);
      return cls ? classDecl(cls) : undefined;
    };
    /** Whether class `c` is `ancestor` or extends it. */
    const isSubclass = (c: ts.ClassDeclaration | undefined, ancestor: ts.ClassDeclaration): boolean => {
      for (let cur = c, depth = 0; cur && depth < 8; cur = parentClass(cur), depth++) if (cur === ancestor) return true;
      return false;
    };
    /** The method a call runs, when its receiver tells: `super.m()` -> the parent's, `x.m()` on a `new C()` -> C's (or inherited). */
    const methodCalled = (c: ts.CallExpression): ts.MethodDeclaration | undefined => {
      if (!ts.isPropertyAccessExpression(c.expression)) return undefined;
      const name = c.expression.name.text, recv = c.expression.expression;
      if (recv.kind === ts.SyntaxKind.SuperKeyword) { const own = enclosingClass(c); return methodOf(own && parentClass(own), name); }
      if (recv.kind === ts.SyntaxKind.ThisKeyword) return methodOf(enclosingClass(c), name);
      return methodOf(instanceClass(recv), name);
    };
    /** Where `this.f` (read in a method of class `c`) was set: `this.f = v` in the class, or `x.f = v` on an instance. */
    const fieldWriteOf = (c: ts.ClassDeclaration, f: string): ts.BinaryExpression | undefined => {
      let found: ts.BinaryExpression | undefined;
      const visit = (n: ts.Node) => {
        if (found) return;
        if (ts.isBinaryExpression(n) && n.operatorToken.kind === ts.SyntaxKind.EqualsToken && ts.isPropertyAccessExpression(n.left)
            && n.left.name.text === f && !isLiteralExpr(unwrapExpr(n.right))) {
          const obj = n.left.expression;
          const onThis = obj.kind === ts.SyntaxKind.ThisKeyword && isSubclass(enclosingClass(n), c);
          const onInstance = ts.isIdentifier(obj) && isSubclass(instanceClass(obj), c);
          if (onThis || onInstance) found = n;
        }
        ts.forEachChild(n, visit);
      };
      visit(sourceFile);
      return found;
    };
    const paramNamesOf = (f: FnNode) => f.parameters.map(p => (ts.isIdentifier(p.name) ? p.name.text : ""));
    const calleeName = (c: ts.CallExpression): string | undefined =>
      ts.isIdentifier(c.expression) ? c.expression.text : ts.isPropertyAccessExpression(c.expression) ? c.expression.name.text : undefined;
    const returnsOf = (f: FnNode): ts.Expression[] => {
      if (ts.isArrowFunction(f) && !ts.isBlock(f.body)) return [f.body];
      const out: ts.Expression[] = [];
      const visit = (n: ts.Node) => { if (n !== f && isFnNode(n)) return; if (ts.isReturnStatement(n) && n.expression) out.push(n.expression); ts.forEachChild(n, visit); };
      if (f.body) visit(f.body);
      return out;
    };
    const callSitesOf = (name: string): ts.CallExpression[] => {
      const out: ts.CallExpression[] = [];
      const visit = (n: ts.Node) => { if (ts.isCallExpression(n) && calleeName(n) === name) out.push(n); ts.forEachChild(n, visit); };
      visit(sourceFile);
      return out;
    };

    /** Where a function wrote request data into module-scope container `name` (`targets.set(k, v)`, `cache[k] = v`,
     * `list.push(x)`): the write and the value stored -- what a read of the container hands back. */
    const containerWriteOf = (name: string): { at: ts.Node; value: ts.Expression; fn?: string } | undefined => {
      let found: { at: ts.Node; value: ts.Expression; fn?: string } | undefined;
      const visit = (n: ts.Node) => {
        if (found) return;
        const fn = enclosingFn(n);
        if (fn && ts.isCallExpression(n) && ts.isPropertyAccessExpression(n.expression) && MUTATING_METHODS.has(n.expression.name.text)
            && rootIdentifier(n.expression.expression)?.text === name) {
          const value = [...n.arguments].reverse().find(a => !isFunctionExpr(a) && !isLiteralExpr(unwrapExpr(a)));
          if (value) found = { at: n, value, fn: fnNameOf(fn) };
        } else if (fn && ts.isBinaryExpression(n) && n.operatorToken.kind === ts.SyntaxKind.EqualsToken && !isLiteralExpr(unwrapExpr(n.right))
            && (rootIdentifier(n.left)?.text === name || (ts.isPropertyAccessExpression(n.left) && resLocalsKey(calleeText(n.left)) === name))) {
          found = { at: n, value: n.right, fn: fnNameOf(fn) };
        }
        ts.forEachChild(n, visit);
      };
      visit(sourceFile);
      return found;
    };
    /** A read of a module-scope container that holds request data (sticky): the container it reads, else undefined. */
    const stickyContainerRead = (e: ts.Expression): string | undefined => {
      const locals = ts.isPropertyAccessExpression(e) ? resLocalsKey(calleeText(e)) : null;
      if (locals) return (sticky.get(locals) ?? 0) & ALL ? locals : undefined;
      const base = ts.isCallExpression(e) && ts.isPropertyAccessExpression(e.expression) ? e.expression.expression
        : ts.isElementAccessExpression(e) || ts.isPropertyAccessExpression(e) ? e.expression : ts.isIdentifier(e) ? e : undefined;
      const root = base && rootIdentifier(base);
      return root && moduleScopeNames.has(root.text) && !isShadowed(root) && ((sticky.get(root.text) ?? 0) & ALL) ? root.text : undefined;
    };

    const buildTrace = (sinkNode: ts.Node, taintedArgExpr: ts.Expression | undefined, sinkExpr: string): TraceStep[] => {
      const backward: TraceStep[] = [];
      const containersVisited = new Set<string>();
      const visitedIds = new Set<string>();
      // the callees the walk went down into, innermost last: a parameter met inside one returns to THAT call's argument
      const frames: Array<{ fn: string; params: string[]; args: readonly ts.Expression[]; line: number }> = [];
      const entered = new Set<string>();
      let cur: ts.Expression | undefined = taintedArgExpr;
      for (let hop = 0; cur && hop < MAX_TRACE_HOPS * 4; hop++) {
        if (ts.isParenthesizedExpression(cur) || ts.isAsExpression(cur) || ts.isNonNullExpression(cur)) {
          cur = ts.isAsExpression(cur) ? cur.expression : (cur as ts.ParenthesizedExpression | ts.NonNullExpression).expression;
          continue;
        }
        const text = cur.getText(sourceFile).replace(/\s+/g, " ").slice(0, 100);
        // read back from a module-scope container (`targets.get(k)`): to the write that stored the value there
        // (a module-scope variable whose own declaration already holds request data -- Vue's
        // `const msg = ref(query.get('m'))` later reassigned in a handler -- starts at that declaration)
        const declInit = ts.isIdentifier(cur) ? initializerOf.get(cur.text) : undefined;
        const container = declInit && reachesSource(declInit) ? undefined : stickyContainerRead(cur);
        const write = container && !containersVisited.has(container) ? containerWriteOf(container) : undefined;
        if (container && write) {
          containersVisited.add(container);
          backward.push({ file: filePath, line: lineOf(cur), kind: "call", label: `${text} — read back from ${container}`, snippet: text });
          backward.push({ file: filePath, line: lineOf(write.at), kind: "assignment",
            label: `${write.at.getText(sourceFile).replace(/\s+/g, " ").slice(0, 70)} — stored in ${container}${write.fn ? ` by ${write.fn}` : ""}`,
            snippet: write.at.getText(sourceFile).replace(/\s+/g, " ").slice(0, 100) });
          frames.length = 0;   // the write ran in another call: its parameters come from that function's callers
          cur = write.value;
          continue;
        }
        if (ts.isIdentifier(cur)) {
          let fnHere = enclosingFn(cur);
          // a callback's captured variable (`bad => name.includes(bad)`): the parameter of the function around it
          for (let up = fnHere, k = 0; up && k < 4 && !paramNamesOf(up).includes(cur.text)
              && up.parent && ts.isCallExpression(up.parent) && (ts.isArrowFunction(up) || ts.isFunctionExpression(up)); k++) {
            const outer = enclosingFn(up);
            if (outer && paramNamesOf(outer).includes(cur.text)) { fnHere = outer; break; }
            up = outer;
          }
          const visitKey = `${fnHere?.pos ?? -1}:${cur.text}`;
          if (visitedIds.has(visitKey)) break; // a re-assignment cycle -- stop rather than loop
          visitedIds.add(visitKey);
          const init = initializerOf.get(cur.text);
          const paramIdx = fnHere ? paramNamesOf(fnHere).indexOf(cur.text) : -1;
          // a parameter of a function passed to a helper of this file (`scheduleWrite(p, path => fs.writeFileSync(path))`):
          // to where the helper calls it back (`callback(captured)`), then on through the helper with that call's arguments
          const cbSite = fnHere && paramIdx >= 0 && fnHere.parent && ts.isCallExpression(fnHere.parent) && ts.isIdentifier(fnHere.parent.expression)
            ? fnHere.parent : undefined;
          const helper = cbSite ? localFn((cbSite.expression as ts.Identifier).text) : undefined;
          const cbParam = helper && cbSite ? paramNamesOf(helper)[cbSite.arguments.indexOf(fnHere as ts.Expression)] : undefined;
          let callBack: ts.CallExpression | undefined;
          if (helper && cbParam) {
            const findCall = (n: ts.Node) => {
              if (callBack) return;
              if (ts.isCallExpression(n) && ts.isIdentifier(n.expression) && n.expression.text === cbParam && n.arguments[paramIdx]) callBack = n;
              ts.forEachChild(n, findCall);
            };
            if (helper.body) findCall(helper.body);
          }
          // a parameter of an event listener (`bus.on("job", job => ...)`): to the `bus.emit("job", job)` that sent it
          const listen = fnHere && paramIdx >= 0 && fnHere.parent ? emitterEvent(fnHere.parent, LISTEN_METHODS) : null;
          let emitCall: ts.CallExpression | undefined;
          if (listen && (fnHere!.parent as ts.CallExpression).arguments.at(-1) === fnHere) {
            const findEmit = (n: ts.Node) => {
              if (emitCall) return;
              const ev = emitterEvent(n, EMIT_METHODS);
              if (ev && ev.emitter === listen.emitter && ev.event === listen.event && (n as ts.CallExpression).arguments[paramIdx + 1]) emitCall = n as ts.CallExpression;
              ts.forEachChild(n, findEmit);
            };
            findEmit(sourceFile);
          }
          if (listen && emitCall && !entered.has(`emit:${emitCall.pos}`)) {
            entered.add(`emit:${emitCall.pos}`);
            backward.push({ file: filePath, line: lineOf(fnHere!), kind: "parameter", label: `${cur.text} — parameter of the "${listen.event}" listener on ${listen.emitter}`, snippet: cur.text });
            backward.push({ file: filePath, line: lineOf(emitCall), kind: "call", label: `${emitCall.getText(sourceFile).replace(/\s+/g, " ").slice(0, 60)} — emits it`, snippet: emitCall.getText(sourceFile).replace(/\s+/g, " ").slice(0, 100) });
            frames.length = 0;
            cur = emitCall.arguments[paramIdx + 1];
            continue;
          }
          if (cbSite && helper && callBack) {
            const helperName = (cbSite.expression as ts.Identifier).text;
            backward.push({ file: filePath, line: lineOf(fnHere!), kind: "parameter", label: `${cur.text} — parameter of the function passed to ${helperName}`, snippet: cur.text });
            backward.push({ file: filePath, line: lineOf(callBack), kind: "call", label: `${helperName} calls it back: ${callBack.getText(sourceFile).replace(/\s+/g, " ").slice(0, 60)}`, snippet: callBack.getText(sourceFile).replace(/\s+/g, " ").slice(0, 100) });
            frames.push({ fn: helperName, params: paramNamesOf(helper), args: cbSite.arguments, line: lineOf(cbSite) });
            cur = callBack.arguments[paramIdx];
            continue;
          }
          // a React state variable: back to the setter call that stored the value (`setDesc(response.data.desc)`)
          const setterName = [...stateSetters].find(([, st]) => st === text)?.[0];
          const setCall = setterName && !entered.has(`state:${text}`) ? (() => {
            let hit: ts.CallExpression | undefined;
            const v = (n: ts.Node) => {
              if (ts.isCallExpression(n) && ts.isIdentifier(n.expression) && n.expression.text === setterName && n.arguments[0]
                  && !isLiteralExpr(unwrapExpr(n.arguments[0])) && !isFunctionExpr(n.arguments[0])) hit = n;
              ts.forEachChild(n, v);
            };
            v(sourceFile);
            return hit;
          })() : undefined;
          if (setCall) {
            entered.add(`state:${text}`);
            backward.push({ file: filePath, line: lineOf(setCall), kind: "assignment", label: `${text} = (state) ${setCall.getText(sourceFile).replace(/\s+/g, " ").slice(0, 60)}`, snippet: setCall.getText(sourceFile).replace(/\s+/g, " ").slice(0, 100) });
            cur = setCall.arguments[0];
            continue;
          }
          if (!init || paramIdx >= 0) {
            const fnName = fnHere ? fnNameOf(fnHere) : undefined;
            // a parameter of the callee we came down into: back to the argument that call passed
            const top = frames[frames.length - 1];
            if (top && paramIdx >= 0 && top.fn === fnName && top.args[paramIdx]) {
              backward.push({ file: filePath, line: lineOf(fnHere!), kind: "parameter", label: `${cur.text} — parameter of ${fnName}`, snippet: cur.text });
              frames.pop();
              cur = top.args[paramIdx];
              continue;
            }
            // a parameter of the function the walk is in: up to a caller that passes something other than a literal
            const site = paramIdx >= 0 && fnName && frames.length === 0
              ? callSitesOf(fnName).find(c => c.arguments[paramIdx] && !isLiteralExpr(unwrapExpr(c.arguments[paramIdx]))) : undefined;
            if (site) {
              backward.push({ file: filePath, line: lineOf(fnHere!), kind: "parameter", label: `${cur.text} — parameter of ${fnName}`, snippet: cur.text });
              backward.push({ file: filePath, line: lineOf(site), kind: "call", label: `passes it to ${fnName}(…)`, snippet: site.getText(sourceFile).replace(/\s+/g, " ").slice(0, 100) });
              cur = site.arguments[paramIdx];
              continue;
            }
            if (!init) { backward.push({ file: filePath, line: lineOf(cur), kind: "source", label: text, snippet: text }); break; }
          }
          const initText = init.getText(sourceFile).replace(/\s+/g, " ").slice(0, 100);
          const crossHit = crossFileCallIn(init.getText(sourceFile));
          if (crossHit) {
            // The cross-file step's own label already says "x = <call>(...)" worth of context --
            // a separate generic "assignment" step right before it would just repeat the same line.
            const [name, info] = crossHit;
            backward.push({
              file: filePath, line: lineOf(init), kind: "cross-file",
              label: `${text} = ${name}(...), crossing into ${info.fromModule}`, snippet: initText,
            });
            const calleeSf = info.resolvedPath ? crossFileSources?.get(info.resolvedPath) : undefined;
            const calleeStep = calleeSf ? traceCalleeReturn(calleeSf, info.resolvedPath!, name) : null;
            if (calleeStep) backward.push(calleeStep);
            break; // the callee's OWN sub-slice is a documented one-hop boundary, not recursed further
          }
          backward.push({ file: filePath, line: lineOf(init), kind: "assignment", label: `${text} = ${sourceLabel(init)}`, snippet: initText });
          cur = init;
          // `computed(() => { ...; return expr })`: the value is what the callback returns -- continue from there
          const u = unwrapExpr(init);
          if (ts.isCallExpression(u) && /^(?:computed|useMemo)$/.test(calleeText(u.expression) ?? "") && u.arguments[0] && isFunctionExpr(u.arguments[0])) {
            const cb = u.arguments[0] as ts.ArrowFunction | ts.FunctionExpression;
            const rets: ts.Expression[] = [];
            if (ts.isBlock(cb.body)) { const v = (n: ts.Node) => { if (n !== cb.body && isFunctionLike(n)) return; if (ts.isReturnStatement(n) && n.expression) rets.push(n.expression); ts.forEachChild(n, v); }; v(cb.body); }
            else rets.push(cb.body);
            const ret = rets.reverse().find(r => !isLiteralExpr(unwrapExpr(r)));
            if (ret) cur = ret;
          }
          continue;
        }
        if (isTaintSourceExpr(cur)) {
          backward.push({ file: filePath, line: lineOf(cur), kind: "source", label: text, snippet: text });
          break;
        }
        // `this.value` read in a method: to where the field was set (`renderer.value = req.query.message`)
        if (ts.isPropertyAccessExpression(cur) && cur.expression.kind === ts.SyntaxKind.ThisKeyword) {
          const cls = enclosingClass(cur);
          const fw = cls ? fieldWriteOf(cls, cur.name.text) : undefined;
          if (fw && !entered.has(`field:${fw.pos}`)) {
            entered.add(`field:${fw.pos}`);
            const fwText = fw.getText(sourceFile).replace(/\s+/g, " ");
            backward.push({ file: filePath, line: lineOf(cur), kind: "call", label: `${text} — a field of the object`, snippet: text });
            backward.push({ file: filePath, line: lineOf(fw), kind: "assignment", label: `${fwText.slice(0, 70)} — sets ${text}`, snippet: fwText.slice(0, 100) });
            frames.length = 0;
            cur = fw.right;
            continue;
          }
        }
        // a call of a function of this file: down into what it returns (once per function); a method resolved by
        // its receiver (`super.render()`, `renderer.render()` on a `new HtmlRenderer()`) before a bare name lookup
        const called = ts.isCallExpression(cur) ? calleeName(cur) : undefined;
        const resolved = ts.isCallExpression(cur) ? methodCalled(cur) ?? (called ? localFn(called) : undefined) : undefined;
        const callee = resolved && !entered.has(`fn:${resolved.pos}`) ? resolved : undefined;
        const rets = callee ? returnsOf(callee) : [];
        if (ts.isCallExpression(cur) && callee && rets.length > 0) {
          entered.add(`fn:${callee.pos}`);
          const ret = rets.find(r => reachesSource(r)) ?? rets.find(r => !isLiteralExpr(unwrapExpr(r))) ?? rets[0];
          const prev = backward[backward.length - 1];
          if (!(prev && prev.line === lineOf(cur) && prev.kind === "assignment")) backward.push({ file: filePath, line: lineOf(cur), kind: "call", label: text, snippet: text });
          frames.push({ fn: called!, params: paramNamesOf(callee), args: cur.arguments, line: lineOf(cur) });
          const retText = ret.getText(sourceFile).replace(/\s+/g, " ");
          backward.push({ file: filePath, line: lineOf(ret), kind: "assignment", label: `${called} returns ${retText.slice(0, 70)}`, snippet: retText.slice(0, 100) });
          cur = ret;
          continue;
        }
        if (ts.isCallExpression(cur)) {
          const firstArg = cur.arguments[0];
          // Continue through whichever operand carries the taint (an argument, or the receiver of a
          // method call like `name.trim()`); the first argument remains the best-effort default. With
          // nothing to continue into, the call's own result is where the taint first appears.
          const next = taintedOperand(cur) ?? (firstArg && !isLiteralExpr(firstArg) ? firstArg : undefined);
          backward.push({ file: filePath, line: lineOf(cur), kind: next ? "call" : "source", label: text, snippet: text });
          cur = next;
          continue;
        }
        // A concatenation, template literal, ternary, `obj.field`...: the composite itself is already
        // shown by the step that led here (its assignment, or the sink), so continue into the operand
        // that carries the taint rather than presenting the whole expression as the origin.
        const next = taintedOperand(cur);
        if (next) { cur = next; continue; }
        backward.push({ file: filePath, line: lineOf(cur), kind: "source", label: text, snippet: text });
        break;
      }
      backward.reverse();
      // A source step and the assignment step right after it are routinely the exact same line/text
      // (`const id = req.query.id;` -- the source IS the whole initializer) -- collapse that
      // redundancy rather than showing the same snippet twice.
      const deduped = backward.filter((s, i) => i === 0 || s.file !== backward[i - 1].file || s.line !== backward[i - 1].line || s.snippet !== backward[i - 1].snippet);
      deduped.push({ file: filePath, line: lineOf(sinkNode), kind: "sink", label: sinkExpr, snippet: sinkNode.getText(sourceFile).replace(/\s+/g, " ").slice(0, 100) });
      return deduped;
    };

    const emit = (id: AstTaintId, node: ts.Node, sourceExpr: string, sinkExpr: string, taintedArgExpr?: ts.Expression, detailOverride?: string) => {
      const line = lineOf(node);
      const key = `${id}:${line}`;
      if (seen.has(key)) return;
      seen.add(key);
      // Tier 1: the tainted arg's own text mentions a cross-file call
      // directly (e.g. exec(buildCommand(host))). Tier 2: the tainted arg
      // is a bare identifier whose last-seen initializer mentions one
      // (e.g. const q = buildQuery(host); exec(q)).
      const note = crossFileNote(sourceExpr) ||
        (taintedArgExpr && ts.isIdentifier(taintedArgExpr)
          ? crossFileNote(initializerOf.get(taintedArgExpr.text)?.getText() ?? "")
          : "");
      findings.push({
        id, line, sinkExpr, sourceExpr,
        detail: detailOverride ?? `Tainted expression '${sourceExpr}' flows into ${sinkExpr}(...) — real data-flow match, not a line-pattern guess${note}`,
        trace: buildTrace(node, taintedArgExpr, sinkExpr),
      });
    };

    /** `\`<script>const x = '${escaped}'\``: an HTML-escaped value inside a <script> block is still injectable. */
    const escapedInScriptContext = (arg: ts.Expression, env: Env): boolean => {
      if (!ts.isTemplateExpression(arg)) return false;
      let text = arg.head.text;
      for (const span of arg.templateSpans) {
        const m = taintMask(span.expression, env);
        if (wasCleared(m, classOf("xss")) && SCRIPT_CONTEXT_RE.test(text)) return true;
        text += "\u0000" + span.literal.text;
      }
      return false;
    };

    /** `\`<div title=${escaped}>\`` (no surrounding quotes): HTML-escaping alone doesn't add the
     * quotes an unquoted attribute value needs to stop a space-separated `onmouseover=...` breaking out. */
    const escapedInUnquotedAttrContext = (arg: ts.Expression, env: Env): boolean => {
      if (!ts.isTemplateExpression(arg)) return false;
      let text = arg.head.text;
      for (const span of arg.templateSpans) {
        const m = taintMask(span.expression, env);
        if (wasCleared(m, classOf("xss")) && UNQUOTED_ATTR_CONTEXT_RE.test(text)) return true;
        text += " " + span.literal.text;
      }
      return false;
    };

    // ── Cross-file parameter -> sink facts (consumer side; see ParamSinkFact in taint/taintCore.ts) ──
    // A call `runQuery(x)` to an IMPORTED function whose body -- or, through its own calls, another file's
    // body -- sinks that parameter. Reported at THIS call site (the file under review), with the callee's
    // real sink location in the trace. Resolution is the strict one: identifier or `ns.f()` of a namespace
    // import only, so `client.query(x)` is never mistaken for an imported `query`.
    const crossFileSinkFacts = new Map<string, { sinks: ParamSinkFact[]; fromModule: string }>();
    if (crossFilePropagating) {
      for (const [name, info] of crossFilePropagating) {
        if (info.sinks && info.sinks.length > 0) crossFileSinkFacts.set(name, { sinks: info.sinks, fromModule: info.fromModule });
      }
    }
    const namespaceLocals = crossFileSinkFacts.size > 0
      ? new Set(buildImportBindings(sourceFile).filter(b => b.namespace).map(b => b.localName))
      : new Set<string>();
    const resolveSinkCallee = makeSinkCalleeResolver(new Map(), namespaceLocals);
    const emitCrossFileSink = (call: ts.CallExpression, arg: ts.Expression, name: string, fromModule: string, fact: ParamSinkFact) => {
      const line = lineOf(call);
      const key = `${fact.id}:${line}`;
      if (seen.has(key)) return;
      seen.add(key);
      const sinkLabel = `${name}() -> ${fact.sinkExpr}`;
      const via = fact.via.length > 1 ? ` (${fact.via.map(displayFnName).join(" -> ")})` : "";
      // The caller's path to this call (buildTrace closes on the call itself), then the callee's own.
      const trace = crossFileTrace(buildTrace(call, arg, sinkLabel), name, fact);
      findings.push({
        id: fact.id as AstTaintId, line, sinkExpr: sinkLabel, sourceExpr: sourceLabel(arg),
        detail: `Tainted expression '${sourceLabel(arg)}' is passed to ${name}(...), which reaches ${fact.sinkExpr}(...) at ${fact.file}:${fact.line} [crosses file boundary via "${name}" imported from ${fromModule}${via}] — real data-flow match across files, not a line-pattern guess`,
        trace,
      });
    };
    const checkCrossFileSinks = (call: ts.CallExpression, env: Env) => {
      if (crossFileSinkFacts.size === 0) return;
      const name = resolveKnownCallee(call.expression, crossFileSinkFacts, resolveSinkCallee);
      const info = name ? crossFileSinkFacts.get(name) : undefined;
      if (!name || !info) return;
      for (const fact of info.sinks) {
        if (fact.id === "type-confusion" && clientSide) continue;
        if (fact.id === "ssrf" && clientSide) continue;
        for (const a of argsForFact(call.arguments, fact)) {
          if (isFunctionExpr(a)) continue;
          if (fact.id === "open-redirect" && isSameSitePath(a)) continue;   // a literal same-site path: the host cannot change
          const m = taintMask(a, env);
          if (m & fact.sinkClass) { emitCrossFileSink(call, a, name, info.fromModule, fact); break; }
          if (wasCleared(m, fact.sinkClass)) suppressedOut?.push({ id: fact.id, line: lineOf(call) });
        }
      }
    };

    // ── Same-file call-site analysis (context-sensitive per call site) ──
    // Reports at the CALL SITE with the actual tainted argument visible — matching the cross-file behavior
    // and providing precise attribution per call site. The seededParams body walk still runs and reports
    // the sink location inside the callee, so both viewpoints are available to the user.
    const localIncomingSinks = new Map<string, readonly ParamSinkFact[]>();
    if (crossFilePropagating) {
      for (const [name, info] of crossFilePropagating) {
        if (info.sinks && info.sinks.length > 0) localIncomingSinks.set(name, info.sinks);
      }
    }
    const localSinkResolver = makeSinkCalleeResolver(localFns, namespaceLocals);
    const localSinkFacts = buildSinkFactsMap(
      localFns, makeTaintMask(propagating), importMap, filePath, localIncomingSinks, localSinkResolver,
    );
    const emitSameFileSink = (call: ts.CallExpression, arg: ts.Expression, name: string, fact: ParamSinkFact) => {
      const line = lineOf(call);
      const key = `${fact.id}:${line}`;
      if (seen.has(key)) return;
      seen.add(key);
      const sinkLabel = `${name}() -> ${fact.sinkExpr}`;
      const via = fact.via.length > 1 ? ` (${fact.via.map(displayFnName).join(" -> ")})` : "";
      const trace = crossFileTrace(buildTrace(call, arg, sinkLabel), name, fact);
      findings.push({
        id: fact.id as AstTaintId, line, sinkExpr: sinkLabel, sourceExpr: sourceLabel(arg),
        detail: `Tainted expression '${sourceLabel(arg)}' is passed to ${name}(...), which reaches ${fact.sinkExpr}(...) at ${fact.file}:${fact.line}${via} — same-file data-flow match`,
        trace,
      });
    };
    const checkSameFileSinks = (call: ts.CallExpression, env: Env) => {
      if (localSinkFacts.size === 0) return;
      const name = resolveKnownCallee(call.expression, localSinkFacts, localSinkResolver);
      const facts = name ? localSinkFacts.get(name) : undefined;
      if (!name || !facts) return;
      // localSinkFacts is built exclusively from localFns, so the callee's body is always present in
      // this file. The seededParams body walk (below in onVisit) will trace into it and report the
      // actual sink location — which is more informative and fires for the same conditions. Emitting a
      // call-site finding here would produce a duplicate at a different line, breaking parity between
      // same-file and cross-file scans (the cross-file path only ever reports one finding per flow).
      if (localFns.has(name)) return;
      for (const fact of facts) {
        if (fact.id === "type-confusion" && clientSide) continue;
        if (fact.id === "ssrf" && clientSide) continue;
        for (const a of argsForFact(call.arguments, fact)) {
          if (isFunctionExpr(a)) continue;
          if (fact.id === "open-redirect" && isSameSitePath(a)) continue;
          const m = taintMask(a, env);
          if (m & fact.sinkClass) { emitSameFileSink(call, a, name, fact); break; }
          if (wasCleared(m, fact.sinkClass)) suppressedOut?.push({ id: fact.id, line: lineOf(call) });
        }
      }
    };

    const checkArgumentInjection = (call: ts.CallExpression, env: Env) => {
      const found = findArgumentInjectionCulprit(call, importMap, n => taintMask(n, env));
      if (!found) return;
      emit("argument-injection", call, sourceLabel(found.culprit), found.calleeName, found.culprit,
        `Attacker-controlled value '${sourceLabel(found.culprit)}' is passed as its own argv element to ${found.calleeName}(...) with no preceding '--' -- if it starts with '-', the target program reads it as a FLAG, not data (e.g. rsync's --rsh, tar's --checkpoint-action), regardless of shell-quoting`);
    };

    const checkCallForSink = (call: ts.CallExpression, env: Env) => {
      if (ts.isIdentifier(call.expression) && (call.expression.text === "eval" || evalAliases.has(call.expression.text))) {
        emit("eval-exec", call, call.arguments[0] ? sourceLabel(call.arguments[0]) : "eval", call.expression.text, call.arguments[0]);
        return;
      }
      // import(x): loading an attacker-chosen module is code execution
      if (call.expression.kind === ts.SyntaxKind.ImportKeyword && call.arguments[0]) {
        if (taintMask(call.arguments[0], env) & classOf("eval-exec")) {
          emit("eval-exec", call, sourceLabel(call.arguments[0]), "import()", call.arguments[0]);
        }
        return;
      }
      // globalThis[name](...) / const fn = globalThis[name]; fn(...): an attacker-chosen function is invoked
      {
        const callee = unwrapExpr(call.expression);
        let keyExpr: ts.Expression | undefined;
        if (ts.isElementAccessExpression(callee)) {
          const obj = unwrapExpr(callee.expression);
          if (ts.isIdentifier(obj) && GLOBAL_OBJECTS.has(obj.text)) keyExpr = callee.argumentExpression;
        } else if (ts.isIdentifier(callee)) {
          keyExpr = dynCallAliases.get(callee.text);
        }
        if (keyExpr && taintMask(keyExpr, env) & classOf("eval-exec")) {
          emit("eval-exec", call, sourceLabel(keyExpr), "dynamic global function call", keyExpr);
          return;
        }
      }
      const match = matchSink(call, importMap);
      if (!match) return;
      // browser values (location, referrer, a fetched body) are strings or parsed JSON the page chose -- not the
      // query/body parser's arrays
      if (match.id === "type-confusion" && clientSide) return;
      // SSRF is a server-side weakness (exploiting server credentials to reach internal services); a browser
      // component that fetches a user-controlled URL is a reflected-XSS / open-redirect risk, not SSRF.
      if (match.id === "ssrf" && clientSide) return;
      const cls = classOf(match.id);
      let positionCleared: ts.Expression | undefined;
      let cleared = false;
      if (match.id === "ssrf" && match.args[0]) {
        const url: SsrfAssessment<ts.Expression> = assessSsrfUrlResolved(match.args[0], n => taintMask(n, env));
        if (url.verdict === "vulnerable") {
          const culprit = url.culprit!;
          emit("ssrf", call, sourceLabel(culprit), match.sinkExpr, culprit, url.encoded
            ? `URL-encoded value '${sourceLabel(culprit)}' is placed in the host position — encoding does not stop an attacker choosing the host`
            : undefined);
          return;
        }
        if (url.verdict === "safe") { positionCleared = match.args[0]; cleared = true; }
      }
      if (match.id === "sql-injection" && match.args[0]) {
        const sql = assessSqlInjection(decomposeConcatExpr(match.args[0]), n => taintMask(n, env));
        if (sql.verdict === "vulnerable") {
          const culprit = sql.culprit!;
          emit("sql-injection", call, sourceLabel(culprit), match.sinkExpr, culprit, sql.escaped
            ? `Escaped value '${sourceLabel(culprit)}' is placed outside a quoted string literal (an identifier, or an unquoted numeric position) — string-escaping only neutralizes characters that break out of a quoted literal`
            : undefined);
          return;
        }
        if (sql.verdict === "safe") { positionCleared = match.args[0]; cleared = true; }
      }
      if (match.id === "open-redirect" && match.args.length === 1 && isSameSitePath(match.args[0])) { positionCleared = match.args[0]; cleared = true; }
      let taintedArg: ts.Expression | undefined;
      for (const a of match.args) {
        if (a === positionCleared) continue;   // host pinned by a literal, or the SQL query text already proved safe: this operand can't reach the sink through the position this check already cleared
        if (isFunctionExpr(a)) continue; // a callback is not the data reaching the sink
        const m = taintMask(a, env);
        if (m & cls) { taintedArg = a; break; }
        if (wasCleared(m, cls)) cleared = true;
      }
      if (taintedArg) emit(match.id, call, sourceLabel(taintedArg), match.sinkExpr, taintedArg);
      else if (match.id === "xss" && match.args.some(a => escapedInScriptContext(a, env))) {
        const a = match.args.find(x => escapedInScriptContext(x, env))!;
        emit("xss", call, sourceLabel(a), match.sinkExpr, a,
          `HTML-escaped value '${sourceLabel(a)}' is interpolated inside a <script> block — HTML escaping does not neutralize JavaScript string context (a backslash still breaks out)`);
      } else if (match.id === "xss" && match.args.some(a => escapedInUnquotedAttrContext(a, env))) {
        const a = match.args.find(x => escapedInUnquotedAttrContext(x, env))!;
        emit("xss", call, sourceLabel(a), match.sinkExpr, a,
          `HTML-escaped value '${sourceLabel(a)}' is interpolated into an UNQUOTED HTML attribute — HTML escaping doesn't add the missing quotes, so a space still starts a new attribute (e.g. ' onmouseover=alert(1)')`);
      } else if (cleared) suppressedOut?.push({ id: match.id, line: lineOf(call) });
      // SQL built only from proven constants (`"..." + getName()` with getName returning a literal): the line rule's
      // concatenation match on this line is a duplicate this proves wrong
      else if (match.id === "sql-injection" && match.args.length > 0 && match.args.every(a => provenConstantJs(a))) suppressedOut?.push({ id: match.id, line: lineOf(call) });
    };

    /** A literal, a concatenation / template of constants, a `const` local initialised to one (a `let` may be appended
     * to later: `let body = ""; ... body += chunk`), or a call of a function of this file whose every return is one --
     * bounded. */
    const provenConstantJs = (e: ts.Expression, depth = 0): boolean => {
      if (depth > 5) return false;
      const u = unwrapExpr(e);
      if (isLiteralExpr(u)) return true;
      if (ts.isBinaryExpression(u) && u.operatorToken.kind === ts.SyntaxKind.PlusToken) return provenConstantJs(u.left, depth + 1) && provenConstantJs(u.right, depth + 1);
      if (ts.isTemplateExpression(u)) return u.templateSpans.every(s => provenConstantJs(s.expression, depth + 1));
      if (ts.isIdentifier(u)) {
        const f = enclosingFn(u);
        if (f && paramNamesOf(f).includes(u.text)) return false;
        const init = initializerOf.get(u.text);
        const decl = init?.parent;
        const isConst = !!decl && ts.isVariableDeclaration(decl) && ts.isVariableDeclarationList(decl.parent) && (decl.parent.flags & ts.NodeFlags.Const) !== 0;
        return !!init && init !== e && isConst && provenConstantJs(init, depth + 1);
      }
      if (ts.isCallExpression(u) && u.arguments.length === 0) {
        const name = calleeName(u);
        const f = name ? localFn(name) : undefined;
        const rets = f ? returnsOf(f) : [];
        return rets.length > 0 && rets.every(r => provenConstantJs(r, depth + 1));
      }
      // `a ?? "x"`, `a || "x"`, `c ? "x" : "y"`: one of the operands, so constant when every operand is
      if (ts.isBinaryExpression(u) && (u.operatorToken.kind === ts.SyntaxKind.QuestionQuestionToken || u.operatorToken.kind === ts.SyntaxKind.BarBarToken)) {
        return provenConstantJs(u.left, depth + 1) && provenConstantJs(u.right, depth + 1);
      }
      if (ts.isConditionalExpression(u)) return provenConstantJs(u.whenTrue, depth + 1) && provenConstantJs(u.whenFalse, depth + 1);
      // `MAP[key]` / `({ a: "x", b: "y" })[key]`: a lookup in a table of constants returns one of them, whatever the key (the key picks, it never supplies)
      if (ts.isElementAccessExpression(u) || ts.isPropertyAccessExpression(u)) {
        let table: ts.Expression = unwrapExpr(u.expression);
        if (ts.isIdentifier(table)) {
          const init = initializerOf.get(table.text);
          const decl = init?.parent;
          const isConst = !!decl && ts.isVariableDeclaration(decl) && ts.isVariableDeclarationList(decl.parent) && (decl.parent.flags & ts.NodeFlags.Const) !== 0;
          if (!init || !isConst) return false;
          table = unwrapExpr(init);
        }
        return ts.isObjectLiteralExpression(table) && table.properties.length > 0 &&
          table.properties.every(p => ts.isPropertyAssignment(p) && provenConstantJs(p.initializer, depth + 1));
      }
      return false;
    };

    const checkNewExprForSink = (node: ts.NewExpression, env: Env) => {
      if (ts.isIdentifier(node.expression) && node.expression.text === "Function") {
        // A data-flow finding needs a tainted argument: `new Function("specifier", "return import(specifier)")`
        // (constant parameter names and body) evaluates nothing an attacker controls.
        const args = node.arguments ?? [];
        const tainted = args.find(a => taintMask(a, env) & classOf("eval-exec"));
        if (tainted) emit("eval-exec", node, sourceLabel(tainted), "new Function", tainted);
        // Every part is a constant string: proven safe, so the regex layer's line-level match is dropped too.
        else if (args.length > 0 && args.every(a => ts.isStringLiteralLike(a))) suppressedOut?.push({ id: "eval-exec", line: lineOf(node) });
      }
      // new RegExp(userInput): regex injection / ReDoS
      if (ts.isIdentifier(node.expression) && node.expression.text === "RegExp" && node.arguments?.[0]) {
        const a = node.arguments[0];
        if ((taintMask(a, env) & ALL) && !isRegexEscaped(a)) emit("redos", node, sourceLabel(a), "new RegExp", a);
      }
    };

    // Object.assign(new Account(), req.body): the request body decides which fields the object gets
    const checkMassAssignment = (call: ts.CallExpression) => {
      if (calleeText(call.expression) !== "Object.assign" || call.arguments.length < 2) return;
      const target = unwrapExpr(call.arguments[0]);
      if (!ts.isNewExpression(target) && !ts.isIdentifier(target)) return;
      for (const a of call.arguments.slice(1)) {
        const src = unwrapExpr(a);
        if (ts.isPropertyAccessExpression(src) && ts.isIdentifier(src.expression) && SOURCE_ROOTS.has(src.expression.text) &&
            (src.name.text === "body" || src.name.text === "query")) {
          emit("mass-assignment", call, sourceLabel(a), "Object.assign", a,
            `Request object '${sourceLabel(a)}' is copied wholesale onto '${sourceLabel(call.arguments[0])}' via Object.assign — the client decides which properties (role, isAdmin, ...) get set; copy an explicit allowlist of fields`);
          return;
        }
      }
    };

    // secret === untrusted: a non-constant-time comparison is a timing oracle
    const SECRET_NAME_RE = /^(?:secret|token|password|passwd|apikey|api_key|hmac|signature|digest|csrf\w*|\w*_?secret|\w*_?token|\w*_?password|\w*api_?key)$/i;
    const nameOfOperand = (e: ts.Expression): string | null => {
      const u = unwrapExpr(e);
      if (ts.isIdentifier(u)) return u.text;
      if (ts.isPropertyAccessExpression(u)) return u.name.text;
      return null;
    };
    const checkTimingCompare = (node: ts.BinaryExpression, env: Env) => {
      const k = node.operatorToken.kind;
      if (k !== ts.SyntaxKind.EqualsEqualsEqualsToken && k !== ts.SyntaxKind.ExclamationEqualsEqualsToken &&
          k !== ts.SyntaxKind.EqualsEqualsToken && k !== ts.SyntaxKind.ExclamationEqualsToken) return;
      for (const [secretSide, otherSide] of [[node.left, node.right], [node.right, node.left]] as const) {
        const name = nameOfOperand(secretSide);
        if (!name || !SECRET_NAME_RE.test(name)) continue;
        if (isLiteralNode(unwrapExpr(otherSide))) continue;
        // `password !== verify` (both from the signup form): the caller already knows both sides -- no secret to leak
        if (taintMask(secretSide, env) & ALL) continue;
        if (taintMask(otherSide, env) & ALL) {
          emit("timing-attack", node, sourceLabel(otherSide), "===", otherSide,
            `Secret '${sourceLabel(secretSide)}' is compared to attacker-supplied '${sourceLabel(otherSide)}' with an ordinary equality operator — use crypto.timingSafeEqual`);
          return;
        }
      }
    };

    // Taint written into module-scope containers/variables survives past the handler that wrote it
    const recordSticky = (node: ts.Node, env: Env) => {
      // `setDesc(response.data.description)`: the state variable now holds it, wherever it is read
      if (ts.isCallExpression(node) && ts.isIdentifier(node.expression) && stateSetters.has(node.expression.text) && node.arguments[0]) {
        const a = node.arguments[0];
        // a functional update `setX(prev => ...)` returns what the callback builds -- not modelled
        if (!isFunctionExpr(a)) {
          const m = taintMask(a, env) & ALL;
          const key = STATE_KEY(stateSetters.get(node.expression.text)!);
          if (m && ((sticky.get(key) ?? 0) | m) !== (sticky.get(key) ?? 0)) { sticky.set(key, (sticky.get(key) ?? 0) | m); stickyDirty = true; }
        }
        return;
      }
      // `bus.emit("job", payload)`: what each argument of that event carries, for the `bus.on("job", ...)` listener
      const ev = emitterEvent(node, EMIT_METHODS);
      if (ev && ts.isCallExpression(node)) {
        node.arguments.slice(1).forEach((a, i) => {
          const m = taintMask(a, env) & ALL;
          const key = `event:${ev.emitter}:${ev.event}:${i}`;
          if (m && ((sticky.get(key) ?? 0) | m) !== (sticky.get(key) ?? 0)) { sticky.set(key, (sticky.get(key) ?? 0) | m); stickyDirty = true; }
        });
        return;
      }
      let target: ts.Identifier | null = null;
      let mask = 0;
      if (ts.isCallExpression(node) && ts.isPropertyAccessExpression(node.expression) && MUTATING_METHODS.has(node.expression.name.text)) {
        target = rootIdentifier(node.expression.expression);
        mask = node.arguments.reduce((m, a) => (isFunctionExpr(a) ? m : m | taintMask(a, env)), 0);
      } else if (ts.isBinaryExpression(node) && (node.operatorToken.kind === ts.SyntaxKind.EqualsToken || isCompoundAssign(node.operatorToken.kind))) {
        target = rootIdentifier(node.left);
        mask = taintMask(node.right, env);
        // `res.locals.term = req.query.term` in a middleware: the handler after it reads it back
        const locals = ts.isPropertyAccessExpression(node.left) ? resLocalsKey(calleeText(node.left)) : null;
        if (locals && (mask & ALL)) {
          const next = (sticky.get(locals) ?? 0) | (mask & ALL);
          if (next !== (sticky.get(locals) ?? 0)) { sticky.set(locals, next); stickyDirty = true; }
          return;
        }
      }
      if (!target || !(mask & ALL) || !moduleScopeNames.has(target.text) || isShadowed(target)) return;
      // only writes made INSIDE a function are cross-request state; top-level init is ordinary flow
      let inFn = false;
      for (let cur: ts.Node | undefined = node.parent; cur; cur = cur.parent) if (isFunctionLike(cur)) { inFn = true; break; }
      if (!inFn) return;
      const next = (sticky.get(target.text) ?? 0) | (mask & ALL);
      if (next !== (sticky.get(target.text) ?? 0)) { sticky.set(target.text, next); stickyDirty = true; }
    };
    // A helper that reads a module-scope container back (`recall(k) { return targets.get(k); }`) returns request
    // input once that container holds some: its summary was built before any was stored, so add it now.
    const refreshStickyReturns = () => {
      for (const [name, fn] of localFns) {
        const own = returnMask(fn, taintMask, new Map()) & ALL;
        if (!own) continue;
        const shapes = propagating.get(name) ?? [];
        const prev = shapes.find(s => s.index === RETURNS_INPUT_INDEX);
        if (prev && ((prev.mask ?? 0) | own) === (prev.mask ?? 0)) continue;
        propagating.set(name, [...shapes.filter(s => s.index !== RETURNS_INPUT_INDEX), { ...RETURNS_INPUT_SHAPE, mask: (prev?.mask ?? 0) | own }]
          .sort((a, b) => a.index - b.index));
      }
    };

    // Model-instance variable tracking (same-file, one hop): `const x = UserModel.build(data)` / `const x
    // = await UserModel.findByPk(id)` binds x to the model it came from, so a LATER `x.save()` (with no
    // receiver text mentioning the model at all) still knows which model to write to.
    const modelInstanceVars = new Map<string, string>();
    const recordModelInstanceVar = (n: ts.VariableDeclaration) => {
      if (!storedProvenance || !ts.isIdentifier(n.name) || !n.initializer) return;
      let init = unwrapExpr(n.initializer);
      if (ts.isAwaitExpression(init)) init = unwrapExpr(init.expression);
      if (!ts.isCallExpression(init) || !ts.isPropertyAccessExpression(init.expression)) return;
      const recv = init.expression.expression;
      if (!ts.isIdentifier(recv)) return;
      const modelKey = storedProvenance.modelReceivers.get(recv.text);
      const method = init.expression.name.text;
      if (modelKey !== undefined && (MODEL_WRITE_METHODS.has(method) || MODEL_READ_METHODS.has(method))) {
        modelInstanceVars.set(n.name.text, modelKey);
      }
    };

    /** Persisting a value to a model this batch can name is a taint SOURCE for whoever reads that model
     * back later -- see taintCore.ts's StoredProvenanceIO docblock for the batch-wide, round-based
     * convergence this feeds. `.save()` on a known model-instance variable folds in whatever `taintMask`'s
     * existing field-sensitive tracking already knows about it (its own base mask plus any `recv.field =`
     * assignments); every other write method's payload is the call's own data argument. */
    const recordModelWrite = (node: ts.CallExpression, env: Env) => {
      if (!storedProvenance || !ts.isPropertyAccessExpression(node.expression)) return;
      const method = node.expression.name.text;
      const recv = node.expression.expression;
      const fold = (modelKey: string, mask: number) => {
        if (!(mask & ALL)) return;
        storedProvenance.writesOut.set(modelKey, (storedProvenance.writesOut.get(modelKey) ?? 0) | (mask & ALL));
      };
      if (MODEL_SAVE_METHODS.has(method) && ts.isIdentifier(recv)) {
        const modelKey = modelInstanceVars.get(recv.text);
        if (modelKey !== undefined) fold(modelKey, taintMask(recv, env));
        return;
      }
      if (MODEL_UPDATE_INSTANCE_METHODS.has(method) && ts.isIdentifier(recv)) {
        const modelKey = modelInstanceVars.get(recv.text);
        if (modelKey === undefined) return;
        const dataArg = node.arguments[0];
        fold(modelKey, taintMask(recv, env) | (dataArg ? taintMask(dataArg, env) : 0));
        return;
      }
      if (!ts.isIdentifier(recv) || !MODEL_WRITE_METHODS.has(method) || method === "build") return;
      const modelKey = storedProvenance.modelReceivers.get(recv.text);
      if (modelKey === undefined) return;
      // updateOne/updateMany/findOneAndUpdate/findByIdAndUpdate carry the write payload in the LAST
      // argument (a filter/id comes first); create/bulkCreate/insertMany take it as the first (and only
      // data-bearing) argument.
      const isUpdateStyle = method === "updateOne" || method === "updateMany" || method === "findOneAndUpdate" || method === "findByIdAndUpdate";
      const dataArg = isUpdateStyle ? node.arguments[node.arguments.length - 1] : node.arguments[0];
      if (dataArg) fold(modelKey, taintMask(dataArg, env));
    };

    const checkAssignmentForXSS = (node: ts.BinaryExpression, env: Env) => {
      if (node.operatorToken.kind !== ts.SyntaxKind.EqualsToken) return;
      // DOM-based redirect: `location = x` / `window.location = x` / `location.href = x`
      const target = node.left.getText();
      if (/^(?:(?:window|document|self|top)\.)?location(?:\.href)?$/.test(target)) {
        const m = taintMask(node.right, env);
        if (isSameSitePath(node.right)) { if (m & classOf("open-redirect")) suppressedOut?.push({ id: "open-redirect", line: lineOf(node) }); }
        else if (m & classOf("open-redirect")) emit("open-redirect", node, sourceLabel(node.right), target, node.right);
        else if (wasCleared(m, classOf("open-redirect"))) suppressedOut?.push({ id: "open-redirect", line: lineOf(node) });
        return;
      }
      // Koa: a string BUILT from a request value and assigned to the response body is served as HTML when it starts with `<`
      if (target === "ctx.body" && (ts.isTemplateExpression(node.right) || (ts.isBinaryExpression(node.right) && node.right.operatorToken.kind === ts.SyntaxKind.PlusToken))) {
        const m = taintMask(node.right, env);
        if (m & classOf("xss")) emit("xss", node, sourceLabel(node.right), target, node.right);
        else if (wasCleared(m, classOf("xss"))) suppressedOut?.push({ id: "xss", line: lineOf(node) });
        return;
      }
      if (!ts.isPropertyAccessExpression(node.left)) return;
      const prop = node.left.name.text;
      // iframe.srcdoc is a whole HTML document
      if (prop === "innerHTML" || prop === "outerHTML" || prop === "srcdoc") {
        const m = taintMask(node.right, env);
        if (m & classOf("xss")) emit("xss", node, sourceLabel(node.right), `.${prop}`, node.right);
        else if (wasCleared(m, classOf("xss"))) suppressedOut?.push({ id: "xss", line: lineOf(node) });
      }
    };

    // Expression-level checks for one node, with the env at that point.
    // (Statement structure, branching and nested functions are the walker's job.)
    // `vm.runInContext("safeEval(data)", { safeEval, data })`: the code is a constant, but it runs an evaluator
    // from the sandbox on a sandbox value -- attacker data is evaluated all the same (Juice Shop's b2bOrder).
    // Evaluators: `eval`/`Function`, or anything imported from a JS-in-JS evaluator package (notevil,
    // safe-eval, static-eval). A tainted code string itself is the plain vm sink (matchSink).
    const evaluatorLocals = new Set(buildImportBindings(sourceFile)
      .filter(b => EVALUATOR_MODULES.has(b.moduleSpecifier) || (b.importedName === "eval" && !b.namespace))
      .map(b => b.localName));
    const checkVmSandboxEval = (call: ts.CallExpression, env: Env) => {
      const text = calleeText(call.expression);
      const tail = text?.split(".").pop();
      if (!text || !tail || !VM_SANDBOX_TAILS.has(tail) || !(text.startsWith("vm.") || importMap.get(text.split(".")[0]) === "vm")) return;
      const [codeArg, sandboxArg] = call.arguments;
      if (!codeArg || !ts.isStringLiteralLike(codeArg) || !sandboxArg) return;
      let sandbox: ts.Expression | undefined = unwrapExpr(sandboxArg);
      if (ts.isIdentifier(sandbox)) sandbox = initializerOf.get(sandbox.text);
      if (!sandbox || !ts.isObjectLiteralExpression(sandbox)) return;
      const values = new Map<string, ts.Expression>();
      for (const p of sandbox.properties) {
        if (ts.isShorthandPropertyAssignment(p)) values.set(p.name.text, p.name);
        else if (ts.isPropertyAssignment(p) && (ts.isIdentifier(p.name) || ts.isStringLiteral(p.name))) values.set(p.name.text, p.initializer);
      }
      const isEvaluator = (key: string) => {
        if (key === "eval" || key === "Function") return true;
        const v = values.get(key);
        return !!v && ts.isIdentifier(v) && (evaluatorLocals.has(v.text) || v.text === "eval");
      };
      const code = ts.createSourceFile("sandbox.js", codeArg.text, ts.ScriptTarget.Latest, false, ts.ScriptKind.JS);
      const visit = (node: ts.Node): void => {
        if (ts.isCallExpression(node) && ts.isIdentifier(node.expression) && isEvaluator(node.expression.text)) {
          for (const a of node.arguments) {
            if (!ts.isIdentifier(a)) continue;
            const v = values.get(a.text);
            if (v && (taintMask(v, env) & classOf("eval-exec"))) {
              emit("eval-exec", call, sourceLabel(v), text, v,
                `Untrusted '${sourceLabel(v)}' is passed into a vm sandbox as '${a.text}' and evaluated there by ${node.expression.text}(...) — a sandbox does not make evaluating attacker input safe (sandbox escapes, resource exhaustion)`);
              return;
            }
          }
        }
        ts.forEachChild(node, visit);
      };
      visit(code);
    };

    const onVisit = (n: ts.Node, env: Env) => {
      if (ts.isCallExpression(n)) {
        checkCallForSink(n, env);
        checkArgumentInjection(n, env);
        checkCrossFileSinks(n, env);
        checkSameFileSinks(n, env);
        checkVmSandboxEval(n, env);
        // Same-file call binding: seed callee params for tainted args, one hop.
        // Matched by INDEX (via paramShapesOf, including rest-param
        // overflow), not by re-deriving positions ad hoc here.
        const seedName = ts.isIdentifier(n.expression) ? n.expression.text
          : ts.isPropertyAccessExpression(n.expression) && localFns.get(n.expression.name.text)?.isMethod &&
            (n.expression.expression.kind === ts.SyntaxKind.ThisKeyword || !BUILTIN_METHOD_NAMES.has(n.expression.name.text))
            ? n.expression.name.text : null;
        if (seedName && localFns.has(seedName)) {
          const fnName = seedName;
          const fn = localFns.get(fnName)!;
          const shapes = paramShapesOf(fn);
          // param index -> classes tainted at THIS call site (the callee's
          // parameter is only tainted for those classes, not for ALL)
          const taintedIdx = new Map<number, number>();
          n.arguments.forEach((arg, i) => {
            const m = taintMask(arg, env) & ALL;
            if (!m) return;
            const shape = shapes.find(s => s.isRest ? i >= s.index : s.index === i);
            if (shape) taintedIdx.set(shape.index, (taintedIdx.get(shape.index) ?? 0) | m);
          });
          if (taintedIdx.size > 0) {
            const existing = seededParams.get(fnName) ?? new Map<number, number>();
            for (const [i, m] of taintedIdx) existing.set(i, (existing.get(i) ?? 0) | m);
            seededParams.set(fnName, existing);
          }
        }
      }
      if (ts.isCallExpression(n)) { checkMassAssignment(n); recordSticky(n, env); recordModelWrite(n, env); }
      if (ts.isNewExpression(n)) checkNewExprForSink(n, env);
      if (ts.isBinaryExpression(n)) { checkAssignmentForXSS(n, env); checkTimingCompare(n, env); recordSticky(n, env); }
      if (ts.isVariableDeclaration(n)) recordModelInstanceVar(n);
      if (ts.isJsxAttribute(n)) checkDangerousHtml(n, env);
      if (ts.isBinaryExpression(n)) checkBucketWrite(n, env);
      if (ts.isCallExpression(n)) checkMergeCall(n, env);
      if (n.parent && ts.isReturnStatement(n.parent) && n.parent.expression === n) checkNestReturn(n as ts.Expression, env);
      if (ts.isAsExpression(n)) checkParamTypeAssertion(n);
    };

    // `req.query.filter as string`: a compile-time assertion only -- the query/body parser hands over an array or
    // object for `?filter[]=a` / `?filter[k]=v`, and nothing at runtime checks it before it is used as a string
    const checkParamTypeAssertion = (n: ts.AsExpression) => {
      if (clientSide || n.type.kind !== ts.SyntaxKind.StringKeyword) return;
      const e = unwrapExpr(n.expression);
      const base = ts.isPropertyAccessExpression(e) || ts.isElementAccessExpression(e) ? unwrapExpr(e.expression) : undefined;
      if (!base || !ts.isPropertyAccessExpression(base) || !/^(?:query|body)$/.test(base.name.text)) return;
      const root = unwrapExpr(base.expression);
      if (!ts.isIdentifier(root) || !SOURCE_ROOTS.has(root.text)) return;
      emit("type-confusion", n, sourceLabel(e), "as string", e,
        `'${sourceLabel(e)}' is asserted to be a string with \`as string\`, which TypeScript erases — the query/body parser delivers an array or object for \`?x[]=…\` / \`?x[k]=…\`, so check \`typeof ${sourceLabel(e)} === "string"\` before using it`);
    };

    // NestJS sends a handler's returned string as the body, text/html: request input in it is reflected XSS
    const checkNestReturn = (e: ts.Expression, env: Env) => {
      let x = e;
      while (ts.isParenthesizedExpression(x) || ts.isAwaitExpression(x)) x = x.expression;
      // `@Redirect()` handler: the returned `{ url }` is where the browser is sent
      const fn = enclosingFunction(e);
      if (fn && ts.isMethodDeclaration(fn) && decoratorNames(fn).includes("Redirect") && fn.parent && ts.isClassDeclaration(fn.parent)
          && decoratorNames(fn.parent).includes("Controller") && ts.isObjectLiteralExpression(x)) {
        const url = x.properties.find((p): p is ts.PropertyAssignment | ts.ShorthandPropertyAssignment =>
          (ts.isPropertyAssignment(p) || ts.isShorthandPropertyAssignment(p)) && p.name.getText(sourceFile) === "url");
        const v = url ? (ts.isPropertyAssignment(url) ? url.initializer : url.name) : undefined;
        if (v && taintMask(v, env) & classOf("open-redirect")) emit("open-redirect", e, sourceLabel(v), "NestJS @Redirect() url", v);
        return;
      }
      if (!isNestRouteMethod(fn)) return;
      // an object or array is serialized as JSON, not markup
      if (ts.isObjectLiteralExpression(x) || ts.isArrayLiteralExpression(x)) return;
      const m = taintMask(x, env);
      if (m & classOf("xss")) emit("xss", e, sourceLabel(x), "NestJS handler return (text/html)", x);
      else if (wasCleared(m, classOf("xss"))) suppressedOut?.push({ id: "xss", line: lineOf(e) });
    };

    // A local recursive merge (see recursiveMergeAssign), by name: called with request data, it walks `__proto__`
    const mergeFns = new Set<string>();
    {
      const visitFns = (m: ts.Node) => {
        if (isFunctionLike(m) && (m as ts.FunctionLikeDeclaration).body && recursiveMergeAssign(m as ts.FunctionLikeDeclaration, sourceFile)) {
          const nm = functionSelfName(m as ts.FunctionLikeDeclaration);
          if (nm) mergeFns.add(nm);
        }
        ts.forEachChild(m, visitFns);
      };
      visitFns(sourceFile);
    }
    const checkMergeCall = (call: ts.CallExpression, env: Env) => {
      if (!ts.isIdentifier(call.expression) || !mergeFns.has(call.expression.text)) return;
      // the merge's own recursion is not a new entry of request data
      const encl = enclosingFunction(call);
      if (encl && functionSelfName(encl) === call.expression.text) return;
      for (const a of call.arguments) {
        const m = taintMask(a, env);
        if (m & classOf("prototype-pollution")) {
          emit("prototype-pollution", call, sourceLabel(a), `${call.expression.text}() (recursive merge)`, a);
          return;
        }
      }
    };

    /** The ELEMENT read a write's object comes from: `obj[k]` itself, or a local bound to `obj[k]` / `obj[k] || (obj[k] = {})`. */
    const bucketRead = (e: ts.Expression): ts.ElementAccessExpression | undefined => {
      let x: ts.Expression = e;
      while (ts.isParenthesizedExpression(x)) x = x.expression;
      if (ts.isElementAccessExpression(x)) return x;
      if (!ts.isIdentifier(x)) return undefined;
      const init = localInitializer(x);
      if (!init) return undefined;
      let v: ts.Expression = init;
      while (ts.isParenthesizedExpression(v)) v = v.expression;
      if (ts.isBinaryExpression(v) && (v.operatorToken.kind === ts.SyntaxKind.BarBarToken || v.operatorToken.kind === ts.SyntaxKind.QuestionQuestionToken)) v = v.left;
      while (ts.isParenthesizedExpression(v)) v = v.expression;
      return ts.isElementAccessExpression(v) ? v : undefined;
    };
    /** `const b = <init>` in the function enclosing `id` (the last such declaration of that name before it). */
    const localInitializer = (id: ts.Identifier): ts.Expression | undefined => {
      const fn = enclosingFunction(id) ?? sourceFile;
      let found: ts.Expression | undefined;
      const visitDecl = (m: ts.Node) => {
        if (m.pos >= id.pos) return;
        if (ts.isVariableDeclaration(m) && ts.isIdentifier(m.name) && m.name.text === id.text && m.initializer) found = m.initializer;
        ts.forEachChild(m, visitDecl);
      };
      visitDecl(fn);
      return found;
    };
    // `obj[k1][k2] = v` / `b = obj[k1] || (obj[k1] = {}); b[k2] = v` with k1 request-controlled: k1 = "__proto__" makes
    // the bucket Object.prototype, so the write adds a property every object inherits
    const checkBucketWrite = (n: ts.BinaryExpression, env: Env) => {
      if (n.operatorToken.kind !== ts.SyntaxKind.EqualsToken) return;
      if (!ts.isElementAccessExpression(n.left) && !ts.isPropertyAccessExpression(n.left)) return;
      const read = bucketRead(n.left.expression);
      if (!read) return;
      const encl = enclosingFunction(n);
      if (encl?.body && /__proto__|constructor|prototype|hasOwn|Object\.create\(null\)|\bnew Map\b/.test(encl.body.getText(sourceFile))) return;
      const m = taintMask(read.argumentExpression, env);
      if (m & classOf("prototype-pollution")) {
        emit("prototype-pollution", read, sourceLabel(read.argumentExpression), `${read.getText(sourceFile).slice(0, 40)} (computed key)`, read.argumentExpression);
      }
    };

    // React: `<div dangerouslySetInnerHTML={{ __html: x }} />` writes x into the DOM as markup -- innerHTML by another name
    const checkDangerousHtml = (attr: ts.JsxAttribute, env: Env) => {
      // `<a href={link}>` with an attacker-chosen link: a `javascript:` URL runs script when clicked
      if (/^(?:href|action|formAction)$/.test(attr.name.getText())) {
        const v = attr.initializer && ts.isJsxExpression(attr.initializer) ? attr.initializer.expression : undefined;
        if (!v || isLiteralExpr(unwrapExpr(v))) return;
        // a value built as "<fixed prefix>" + input can't become javascript: (`/users/${id}`, `https://x/${q}`)
        if (ts.isTemplateExpression(v) && v.head.text.length > 0) return;
        if (ts.isBinaryExpression(v) && ts.isStringLiteralLike(unwrapExpr(v.left)) && (unwrapExpr(v.left) as ts.StringLiteral).text.length > 0) return;
        const m = taintMask(v, env);
        if (m & classOf("xss")) emit("xss", attr, sourceLabel(v), `<… ${attr.name.getText()}={…}> (javascript: URL)`, v);
        return;
      }
      if (attr.name.getText() !== "dangerouslySetInnerHTML") return;
      const init = attr.initializer && ts.isJsxExpression(attr.initializer) ? attr.initializer.expression : undefined;
      if (!init) return;
      // the object literal written in place, or a variable bound to one: its `__html` member is the markup
      const html = ts.isObjectLiteralExpression(init)
        ? init.properties.find((p): p is ts.PropertyAssignment => ts.isPropertyAssignment(p) && p.name.getText() === "__html")?.initializer
        : init;
      if (!html) return;
      const m = taintMask(html, env);
      if (m & classOf("xss")) emit("xss", attr, sourceLabel(html), "dangerouslySetInnerHTML", html);
      else if (wasCleared(m, classOf("xss"))) suppressedOut?.push({ id: "xss", line: lineOf(attr) });
    };

    // What a callback's parameters receive when it is called back:
    //  - `promise.then(v => ...)`, `arr.map(x => ...)` / forEach / filter / find / some / every / reduce: the
    //    receiver's value (the promise's result, each element);
    //  - a callback handed to a helper -- in this file, or an imported one whose source is in the batch -- that
    //    calls it: whatever the helper calls it with, found by walking the helper's body with the caller's
    //    argument taint (`withId(req, cb) { cb(req.query.id); }`).
    const importBindings = crossFileSources?.size ? buildImportBindings(sourceFile) : [];
    const importedSource = (name: string): { sf: ts.SourceFile; importedName: string } | undefined => {
      const known = crossFilePropagating?.get(name)?.resolvedPath;
      if (known && crossFileSources?.get(known)) return { sf: crossFileSources.get(known)!, importedName: name };
      // Not summarized (it returns and sinks nothing itself): resolve the relative import against the batch.
      const b = importBindings.find(x => x.localName === name && !x.namespace && x.moduleSpecifier.startsWith("."));
      if (!b || !crossFileSources) return undefined;
      const base = [...filePath.split("/").slice(0, -1), ...b.moduleSpecifier.split("/")].reduce<string[]>((acc, seg) => {
        if (seg === "..") acc.pop(); else if (seg !== "." && seg !== "") acc.push(seg);
        return acc;
      }, []).join("/");
      const stem = base.replace(/\.(?:[cm]?js|jsx)$/, "");
      for (const cand of [base, ...["ts", "tsx", "js", "jsx", "mts", "mjs", "cjs"].flatMap(e => [`${stem}.${e}`, `${stem}/index.${e}`])]) {
        const sf = crossFileSources.get(cand);
        if (sf) return { sf, importedName: b.importedName };
      }
      return undefined;
    };
    const helperBody = (name: string): LocalFn | undefined => {
      const local = localFns.get(name);
      if (local) return local;
      const imp = importedSource(name);
      if (!imp) return undefined;
      const fns = collectLocalFunctions(imp.sf);
      return [...fns.values()].find(f => f.exportedNames.includes(imp.importedName)) ?? fns.get(imp.importedName);
    };
    const callbackParamMasks = (call: ts.CallExpression, argIndex: number, env: Env): number[] | undefined => {
      if (argIndex < 0) return undefined;
      // `bus.on("job", job => ...)`: the listener gets what `bus.emit("job", job)` sent, anywhere in the file
      const listen = emitterEvent(call, LISTEN_METHODS);
      if (listen && argIndex === call.arguments.length - 1) {
        const masks = Array.from({ length: 8 }, (_, i) => sticky.get(`event:${listen.emitter}:${listen.event}:${i}`) ?? 0);
        return masks.some(m => m) ? masks : undefined;
      }
      const callee = call.expression;
      if (ts.isPropertyAccessExpression(callee) && CALLBACK_ELEMENT_METHODS.has(callee.name.text) && argIndex === 0) {
        const recv = taintMask(callee.expression, env) & ALL;
        if (!recv) return undefined;
        return callee.name.text.startsWith("reduce") ? [0, recv] : [recv];
      }
      if (!ts.isIdentifier(callee)) return undefined;
      const fn = helperBody(callee.text);
      const cbParam = fn?.params[argIndex];
      if (!fn || !cbParam || !ts.isIdentifier(cbParam.name)) return undefined;
      const cbName = cbParam.name.text;
      const seed: Env = new Map();
      fn.params.forEach((p, i) => {
        const a = call.arguments[i];
        if (i !== argIndex && ts.isIdentifier(p.name) && a && !isFunctionExpr(a)) seed.set(p.name.text, taintMask(a, env) & ALL);
      });
      const out: number[] = [];
      const record = (n: ts.Node, e: Env) => {
        if (ts.isCallExpression(n) && ts.isIdentifier(n.expression) && n.expression.text === cbName) {
          n.arguments.forEach((a, i) => { out[i] = (out[i] ?? 0) | (taintMask(a, e) & ALL); });
        }
      };
      // descend: the helper may call back later, from a closure (`setImmediate(() => callback(captured))`)
      const w = createWalker({ taintMask, sf: fn.body.getSourceFile(), descendFunctions: true, onVisit: record });
      if (ts.isBlock(fn.body)) w.walkNode(fn.body, seed);
      else w.handleExpr(fn.body, seed);
      return out.some(m => m) ? out : undefined;
    };

    const walker = createWalker({
      taintMask, sf: sourceFile, descendFunctions: true, onVisit, callbackParamMasks,
      // Tier-2 message-attribution bookkeeping only (see initializerOf's
      // declaration) -- kept separate from applyDeclAndAssign, since the
      // summary builder reuses that function and has no access to this map.
      onStatement: (node) => {
        if (ts.isVariableStatement(node)) {
          for (const decl of node.declarationList.declarations) {
            if (decl.initializer && ts.isIdentifier(decl.name)) initializerOf.set(decl.name.text, decl.initializer);
            // `const { messages } = req.body`: each destructured name comes from that same expression
            else if (decl.initializer && ts.isObjectBindingPattern(decl.name)) {
              for (const el of decl.name.elements) if (ts.isIdentifier(el.name) && !initializerOf.has(el.name.text)) initializerOf.set(el.name.text, decl.initializer);
            }
          }
        }
      },
    });
    const walkStatements = (node: ts.Node, env: Env) => {
      if (ts.isBlock(node) || ts.isSourceFile(node) || ts.isModuleBlock(node)) walker.walkNode(node, env);
      else walker.handleExpr(node, env); // arrow expression body
    };

    walkStatements(sourceFile, new Map());
    // Module-scope containers can be written by a handler declared AFTER the one that reads them:
    // walk again with what the first pass learned (findings dedupe by id+line).
    for (let i = 0; i < FIXED_POINT_CAP && stickyDirty; i++) {
      stickyDirty = false;
      refreshStickyReturns();
      walkStatements(sourceFile, new Map());
    }

    // Function-level patterns that are not source-to-sink flows.
    structuralChecks(sourceFile, content, (id, node, detail, sink) => emit(id, node, sink, sink, undefined, detail));
    collectBolaFindings(sourceFile, findings, seen, suppressedOut);

    // Second pass, bounded worklist: re-walk any local function whose
    // parameters were seeded as tainted by a call site above, so a sink
    // inside the callee's own body is reachable. Re-walking can itself seed
    // FURTHER functions (or grow an already-seeded function's own index
    // set) via the same visitExpr logic above, which is exactly how a
    // second/third hop (A calls B calls C) gets discovered -- bounded by
    // MAX_PROPAGATION_ROUNDS rather than left as an unbounded/accidental
    // side effect of Map iteration order. `walkedSignatures` skips re-
    // walking a function with a seed set identical to one already walked
    // (wasted, redundant work), while still allowing a re-walk once that
    // function's seed set has genuinely grown.
    const walkedSignatures = new Set<string>();
    for (let outer = 0; outer < FIXED_POINT_CAP; outer++) {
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
          const shapes = paramShapesOf(fn);
          for (const [idx, m] of idxSet) {
            const shape = shapes[idx];
            if (shape) env.set(shape.name, m);
          }
          walkStatements(fn.body, env);
        }
        if (!changed) break;
      }
      // A helper walked with a tainted argument stored it in a module-scope container (`remember(k, v)` doing
      // `targets.set(k, v)`): every handler that reads the container back must see it -- walk the file again.
      if (!stickyDirty) break;
      for (let i = 0; i < FIXED_POINT_CAP && stickyDirty; i++) {
        stickyDirty = false;
        refreshStickyReturns();
        walkStatements(sourceFile, new Map());
      }
    }

    return findings;
  } catch (err) {
    console.error(`[astTaint] threw scanning ${filePath}:`, err);
    recordEngineFailure(filePath, "analysis-failed");
    return [];
  }
}

export function astTaintSeverity(id: AstTaintId): "critical" | "high" | "medium" {
  return SEVERITY[id];
}
export function astTaintLabel(id: AstTaintId): string {
  return LABEL[id];
}
