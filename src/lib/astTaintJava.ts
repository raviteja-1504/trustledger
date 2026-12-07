/**
 * Real AST-based taint engine for Java — Phase 3 (final language) of the
 * multi-language OWASP Top 10 hardening effort (see astTaint.ts for Phase 1
 * / JS-TS and astTaintPython.ts for Phase 2 / Python, whose five-stage
 * architecture -- sources, propagation, interprocedural, sinks, findings --
 * this file mirrors, adapted to java-parser's Concrete Syntax Tree).
 *
 * Uses `java-parser` (Chevrotain-based, pure JavaScript, no native/WASM
 * binary anywhere in its dependency tree -- confirmed directly against the
 * downloaded package). `parse()` is fully SYNCHRONOUS, unlike Phase 2's
 * web-tree-sitter -- there is no warm-cache pattern, no instrumentation.ts
 * hook, and no next.config.mjs tracing entry needed here, because there is
 * no binary asset to mis-bundle/mis-trace/mis-resolve in the first place.
 *
 * The one real ergonomics wrinkle (confirmed by direct parsing, not
 * assumed): a Java call chain like `sb.append(x).append(y)` or
 * `Runtime.getRuntime().exec(cmd)` is a single `primary` CST node whose
 * `primarySuffix` is a FLAT array, not a naturally-recursive structure the
 * way TypeScript's PropertyAccessExpression or tree-sitter's `attribute`
 * nodes are. The grammar also greedily absorbs a leading dotted name
 * (`Runtime.getRuntime`, `request.getParameter`, `String.format`,
 * `sb.append`) into `primaryPrefix.fqnOrRefType` itself -- the first call in
 * a chain has NO separate Dot/Identifier primarySuffix entry, only later
 * chain links do. `walkPrimaryChain` below is a left-to-right fold over
 * `primarySuffix` that threads a running taint state and an accumulated
 * dotted-name array forward, handling both cases uniformly.
 *
 * Runs ADDITIVELY alongside every existing Java regex/taint-proximity
 * detector in scanner.ts, not as a replacement. Reuses existing finding ids
 * (sql-injection, command-injection, xss, ssrf, path-traversal,
 * open-redirect, insecure-deserialization, ldap-injection, xpath-injection)
 * -- confirmed all already wired through cweMap.ts/SIGNAL_META/
 * githubComment.ts/violations page/sarif.ts, so no new UI wiring is needed.
 * Deliberately excludes (stays regex-only, same posture as Phase 2 keeping
 * pickle/yaml and BOLA regex-only): XXE, weak crypto, cookie security,
 * CSRF-disabled, weak CORS, verbose errors, insecure randomness -- all
 * flag/hardening-absence checks, not real data-flow questions. Also
 * explicitly out of scope: SpEL injection (no existing coverage or fixture
 * to validate a new regex against), Spring Boot actuator/debug misconfig
 * (a .properties/.yml flag check, a different `lang` branch entirely),
 * insecure file upload (MultipartFile), TOCTOU.
 */

import { recordEngineFailure } from "./taint/engineFailures";
import { parse } from "java-parser";
import type { CstNode, IToken, CstElement } from "java-parser";
import {
  ALL, FIXED_POINT_CAP, INJECTION, SHADOW, SinkClass, applyClears, applyGuards, buildBackwardTraceGeneric, classOf, cloneEnv, walkIfChain, walkLoop, walkSwitch, walkTry, wasCleared,
  mergeSinkFacts, crossFileTrace, displayFnName, factStepsFromTrace, dropOnPathDuplicates, splitCallArgs,
  type Branch, type Guard, type ParamSinkFact, type SuppressedSink, type TaintEnv, type TraceResolver, type TraceStep,
} from "./taint/taintCore";
import { sourceNames } from "./taint/models/sources";
import { sinkModelFor } from "./taint/models/sinks";
import { sanitizerClears, NUMERIC_CLEARS, CLASS_NAME } from "./taint/sanitizers";
import { propagatorNames } from "./taint/models/propagators";
import { evalConstExpr, type ConstVal } from "./taint/constEval";
import { authzVerdict, classifyGuardName, isOwnerField, type AuthzKind } from "./taint/principal";

export type AstTaintJavaId =
  | "sql-injection" | "command-injection" | "xss" | "ssrf" | "path-traversal"
  | "open-redirect" | "insecure-deserialization" | "ldap-injection" | "xpath-injection"
  | "bola-missing-ownership-check"
  | "header-injection" | "redos" | "ssti" | "mass-assignment" | "timing-attack" | "jwt-none-alg" | "argument-injection"
  | "weak-crypto" | "eval-exec" | "nosql-injection" | "trust-boundary" | "log-injection" | "xxe" | "integer-overflow";

export interface AstTaintJavaFinding {
  id:         AstTaintJavaId;
  line:       number;
  detail:     string;
  sourceExpr: string;
  sinkExpr:   string;
  // True when the finding exists only because an un-annotated entry-point parameter was treated as untrusted input.
  entryPointSeeded?: boolean;
  // Only set for bola-missing-ownership-check (read vs write endpoint
  // severity) -- every other id keeps using the constant SEVERITY table.
  severityOverride?: "critical" | "high" | "medium";
  // Source -> sink trace (best-effort, see taintCore.ts's TraceStep/buildBackwardTraceGeneric docblocks).
  trace?: TraceStep[];
  // Set when the sink is inside another class's method (a cross-file call): where that sink really is.
  calleeSink?: { file: string; line: number; sinkExpr: string; via: string[] };
}

export function parseJavaSource(content: string): CstNode | null {
  try {
    return parse(content);
  } catch (err) {
    console.error("[astTaintJava] parse threw:", err);
    return null;
  }
}

// ── Generic CST helpers ──────────────────────────────────────────────────

function isToken(el: CstElement): el is IToken {
  return "image" in el;
}
function kids(node: CstNode, key: string): CstElement[] {
  return node.children[key] ?? [];
}
// CstElement's non-token members are a discriminated union of specific,
// literal-`name`-typed *CstNode variants (MethodDeclarationCstNode etc.),
// which don't structurally widen to the generic CstNode interface used
// throughout this file -- an explicit cast is required (safe: everything
// that isn't an IToken in this CST is a node with .name/.children/.location).
function nodeKids(node: CstNode, key: string): CstNode[] {
  return kids(node, key).filter(e => !isToken(e)).map(e => e as unknown as CstNode);
}
function tokenKids(node: CstNode, key: string): IToken[] {
  return kids(node, key).filter(isToken);
}
function firstNode(node: CstNode, key: string): CstNode | undefined {
  return nodeKids(node, key)[0];
}
function firstTok(node: CstNode, key: string): IToken | undefined {
  return tokenKids(node, key)[0];
}
function allNodes(node: CstNode, key: string): CstNode[] {
  return nodeKids(node, key);
}

/** Deepest-first search for every node of a given CST production name, anywhere below `root`. */
function findAllNodes(root: CstNode, name: string, acc: CstNode[] = []): CstNode[] {
  for (const key of Object.keys(root.children)) {
    for (const el of root.children[key]) {
      if (isToken(el)) continue;
      if (el.name === name) acc.push(el);
      findAllNodes(el, name, acc);
    }
  }
  return acc;
}

/** Leftmost token anywhere under `node`, by lowest startOffset -- used to resolve a finding's line number. */
const LEFTMOST_TOKEN_CACHE = new WeakMap<CstNode, IToken | null>();
function leftmostToken(node: CstNode): IToken | null {
  const hit = LEFTMOST_TOKEN_CACHE.get(node);
  if (hit !== undefined) return hit;
  let best: IToken | null = null;
  const visit = (n: CstNode) => {
    for (const key of Object.keys(n.children)) {
      for (const el of n.children[key]) {
        if (isToken(el)) {
          if (!best || el.startOffset < best.startOffset) best = el;
        } else {
          visit(el);
        }
      }
    }
  };
  visit(node);
  LEFTMOST_TOKEN_CACHE.set(node, best);
  return best;
}
function lineOf(node: CstNode): number {
  return leftmostToken(node)?.startLine ?? 0;
}

/** Last line any token of `node` reaches (a method's closing brace). */
function lastLineOf(node: CstNode): number {
  let max = 0;
  const visit = (n: CstNode) => {
    for (const kids of Object.values(n.children)) {
      for (const c of kids as Array<CstNode | IToken>) {
        if ("image" in c) max = Math.max(max, c.endLine ?? c.startLine ?? 0);
        else visit(c);
      }
    }
  };
  visit(node);
  return max;
}

function nodeText(node: CstNode): string {
  const tok = leftmostToken(node);
  return tok ? tok.image : "";
}

/** If `node` resolves to a bare string literal (possibly through the usual expression/primary wrapper chain), its unquoted value -- else null. */
function stringLiteralValue(node: CstNode): string | null {
  const literals = findAllNodes(node, "literal");
  for (const lit of literals) {
    const tok = firstTok(lit, "StringLiteral");
    if (tok) return tok.image.slice(1, -1);
  }
  return null;
}

// ── Taint sources ─────────────────────────────────────────────────────────

// Spring/JAX-RS parameter annotations and Servlet request methods: shared JVM source models (taint/models/sources.ts)
const SPRING_SOURCE_ANNOTATIONS = sourceNames("java", "param-annotation");
const SERVLET_SOURCE_CALLS = sourceNames("java", "request-call");
// Vert.x web: RoutingContext / HttpServerRequest readers. JAX-RS: UriInfo.getQueryParameters(), HttpHeaders.getHeaderString(). Wicket: Request.getRequestParameters().
const VERTX_SOURCE_CALLS = new Set(["getParam", "queryParam", "queryParams", "pathParam", "pathParams", "getBodyAsString", "getBodyAsJson", "getBodyAsJsonArray", "getBody",
  "asString", "asJsonObject", "asJsonArray", "getFormAttribute", "formAttributes", "getQueryParameters", "getPathParameters", "getHeaderString", "getRequestHeader", "getRequestHeaders"]);
const VERTX_CONTEXT_RE = /^(?:ctx|rc|routingContext|context|req|request|uriInfo|headers)$/;
const VERTX_CONTEXT_TYPE_RE = /^(?:RoutingContext|HttpServerRequest|UriInfo|HttpHeaders|RequestBody)$/;
const WICKET_SOURCE_CALLS = new Set(["getRequestParameters", "getParameterValue", "getParameterValues", "getQueryParameters", "getPostParameters"]);

// ── Sanitizer/de-taint recognition ──────────────────────────────────────
// Matched by method-name TAIL alone, same permissive-by-design posture as
// the existing `tail === "format"` check below -- any receiver. Covers the
// three real Java escaping libraries: OWASP Java Encoder (Encode.forHtml/
// forHtmlAttribute/forHtmlContent/forJavaScript/forUriComponent), ESAPI
// (encodeForHTML/encodeForJavaScript), and Commons Text/Lang
// (escapeHtml4/escapeHtml3). Now lives in taint/sanitizers.ts, keyed by the
// sink classes each tail actually neutralizes (an HTML encoder clears XSS,
// not SQL/command/path) -- see astTaint.ts for the shared design.

// ── BOLA: Spring resource-identifier / authorization-annotation classification ──

// jjwt SigningKeyResolver(Adapter) / Locator callbacks and the types of the unverified token parts they receive.
const JWT_KEY_RESOLVER_METHODS = new Set(["resolveSigningKey", "resolveSigningKeyBytes", "locate"]);
const JWT_UNVERIFIED_PARAM_TYPE_RE = /^(?:JwsHeader|JwtHeader|ProtectedHeader|Claims)(?:<.*>)?$/;

// Only PathVariable/RequestParam identify "which resource" -- RequestBody is
// the write payload (a different role: the thing being written, not the key
// selecting what's written to) and RequestHeader is rarely a resource id.
// Deliberately NOT the same set as SPRING_SOURCE_ANNOTATIONS above, which
// stays untouched to avoid touching the other 9 detectors' taint semantics.
const RESOURCE_ID_ANNOTATIONS = new Set(["PathVariable", "RequestParam"]);
// An annotated binding parameter is only a RESOURCE id -- the thing a BOLA check must own -- when its
// name looks like one. Without this, `@RequestParam String person`, `@PathVariable int nrOfStars` etc. were
// all treated as object identifiers, matching any Map .get/put or `new X(...)` that happened to take them
// as an argument -- same convention astTaint.ts/astTaintPython.ts/astTaintPHP.ts already use.
const RESOURCE_ID_NAME_RE = /^(?:id|ID|pk|.*_id|.*Id)$/;
const WRITE_VERB_ANNOTATIONS = new Set(["PostMapping", "PutMapping", "PatchMapping", "DeleteMapping"]);
const READ_VERB_ANNOTATIONS = new Set(["GetMapping"]);
const MAPPING_ANNOTATIONS = new Set([...WRITE_VERB_ANNOTATIONS, ...READ_VERB_ANNOTATIONS, "RequestMapping"]);
// @Secured/@RolesAllowed take plain role/authority names (`@Secured("ROLE_ADMIN")`) -- there is no
// expression language here, so presence is always ROLE evidence, never ownership.
const ROLE_ONLY_ANNOTATIONS = new Set(["Secured", "RolesAllowed"]);
// @PreAuthorize/@PostAuthorize take a Spring-EL boolean expression, which CAN encode a real ownership
// check (`"#id == authentication.principal.id"`, `"@orderService.isOwner(#id, authentication)"`) as well
// as a role check (`"hasRole('ADMIN')"`) -- classifySpelAuthz below tells them apart instead of treating
// every annotation the same way presence-only suppression used to (a real, previously-documented false
// negative: @PreAuthorize("hasRole('ADMIN')") suppressed identically to an actual ownership check).
const SPEL_ANNOTATIONS = new Set(["PreAuthorize", "PostAuthorize"]);
const AUTH_SUPPRESSION_ANNOTATIONS = new Set([...ROLE_ONLY_ANNOTATIONS, ...SPEL_ANNOTATIONS]);

/** Call-like names inside a SpEL string (`hasRole('ADMIN')`, `@orderService.isOwner(#id, auth)`) -- the
 * LAST dotted/`@`-prefixed segment before each `(`, with its raw argument text for the object-mention check. */
function spelCallsIn(expr: string): Array<{ name: string; argsText: string }> {
  const out: Array<{ name: string; argsText: string }> = [];
  const re = /(?:@|\b)([\w.]+)\s*\(/g;
  let m: RegExpExecArray | null;
  while ((m = re.exec(expr))) {
    const parts = m[1].split(".");
    const name = parts[parts.length - 1];
    let depth = 1, j = m.index + m[0].length;
    while (j < expr.length && depth > 0) { if (expr[j] === "(") depth++; else if (expr[j] === ")") depth--; j++; }
    out.push({ name, argsText: expr.slice(m.index + m[0].length, j - 1) });
  }
  return out;
}

// `#id == authentication.principal.id` / `#id.equals(authentication.name)` (either order), and
// `returnObject.<owner> == authentication...` for @PostAuthorize checking the method's own return value.
const SPEL_ID_VS_PRINCIPAL_RE = /#(\w+)\s*(?:==|\.equals\()\s*authentication\.(?:principal\.)?(?:name|id)\b/;
const SPEL_PRINCIPAL_VS_ID_RE = /authentication\.(?:principal\.)?(?:name|id)\s*==\s*#(\w+)\b/;
const SPEL_RETURN_OWNER_RE = /returnObject\.(\w+)\s*==\s*authentication\.(?:principal\.)?(?:name|id)\b/;

/** What evidence a @PreAuthorize/@PostAuthorize SpEL expression provides -- ownership, role, both, or
 * neither (an expression this regex-based reading doesn't recognize is left unclassified, the safe
 * direction: unlike the old presence-only check, an unrecognized expression no longer suppresses). */
function classifySpelAuthz(expr: string, resourceIdParamNames: Set<string>): Set<AuthzKind> {
  const kinds = new Set<AuthzKind>();
  for (const m of [...expr.matchAll(new RegExp(SPEL_ID_VS_PRINCIPAL_RE, "g"))]) if (resourceIdParamNames.has(m[1])) kinds.add("ownership");
  for (const m of [...expr.matchAll(new RegExp(SPEL_PRINCIPAL_VS_ID_RE, "g"))]) if (resourceIdParamNames.has(m[1])) kinds.add("ownership");
  if (SPEL_RETURN_OWNER_RE.test(expr) && isOwnerField(SPEL_RETURN_OWNER_RE.exec(expr)![1])) kinds.add("ownership");
  for (const { name, argsText } of spelCallsIn(expr)) {
    const kind = classifyGuardName(name);
    if (!kind) continue;
    const mentionsId = [...resourceIdParamNames].some(id => new RegExp(`#${id}\\b`).test(argsText));
    kinds.add(kind === "role" && mentionsId ? "ownership" : kind);
  }
  return kinds;
}

type HttpVerbTier = "read" | "write" | "unknown";
interface MethodAuthMeta {
  isEndpoint: boolean;
  verbTier: HttpVerbTier;
  /** Evidence from @PreAuthorize/@PostAuthorize/@Secured/@RolesAllowed alone (annotation-level, independent
   * of anything the method body does). */
  annotationEvidence: Set<AuthzKind>;
}

function extractMethodAuthMeta(methodDecl: CstNode, resourceIdParamNames: Set<string>): MethodAuthMeta {
  const anns = annotationsFrom(methodDecl, "methodModifier");
  const isEndpoint = anns.some(a => MAPPING_ANNOTATIONS.has(a));
  const verbTier: HttpVerbTier =
    anns.some(a => WRITE_VERB_ANNOTATIONS.has(a)) ? "write" :
    anns.some(a => READ_VERB_ANNOTATIONS.has(a)) ? "read" : "unknown";
  const annotationEvidence = new Set<AuthzKind>();
  for (const mod of allNodes(methodDecl, "methodModifier")) {
    for (const ann of allNodes(mod, "annotation")) {
      const typeName = firstNode(ann, "typeName");
      const idToks = typeName ? tokenKids(typeName, "Identifier") : [];
      const name = idToks[idToks.length - 1]?.image;
      if (!name) continue;
      if (ROLE_ONLY_ANNOTATIONS.has(name)) annotationEvidence.add("role");
      else if (SPEL_ANNOTATIONS.has(name)) {
        const expr = stringLiteralValue(ann);
        if (expr) for (const k of classifySpelAuthz(expr, resourceIdParamNames)) annotationEvidence.add(k);
        else annotationEvidence.add("role");   // present but unparseable (e.g. a constant reference): presence is still a real, if unclassified, control
      }
    }
  }
  return { isEndpoint, verbTier, annotationEvidence };
}

// ── Environment ──────────────────────────────────────────────────────────

type Env = TaintEnv;
// method name -> (param index -> sink classes that survive to its return value)
type PropagatingJava = Map<string, Map<number, number>>;
type VarTypes = Map<string, string>; // local var name -> declared type's simple name (e.g. "ObjectInputStream")

interface ParamShape { name: string; index: number; isRest: boolean; type: string; annotated: boolean }

/** Which of `args` correspond to `shape`: exactly one arg for a fixed
 * param, every arg from `shape.index` onward for a varargs param. */
function argsForShape<A>(args: readonly A[], shape: ParamShape): A[] {
  return shape.isRest ? args.slice(shape.index) : (args[shape.index] !== undefined ? [args[shape.index]] : []);
}

interface LocalMethod {
  name: string;
  /**
   * Canonical identity: `package.Class.name(ParamType,...)`. The local-methods map is keyed by this, so overloads and
   * same-named methods of different classes are separate entries; `name` stays the secondary (conservative) index.
   */
  key: string;
  /** Innermost enclosing type's simple name (undefined for a method extracted without class context). */
  cls?: string;
  paramShapes: ParamShape[];
  springParamNames: Set<string>;
  // BOLA-specific, additive -- neither touches springParamNames' existing
  // taint-seeding semantics for the other 9 sink categories.
  resourceIdParamNames: Set<string>;  // @PathVariable/@RequestParam subset -- "which resource"
  principalParamNames: Set<string>;   // @AuthenticationPrincipal params -- the authenticated identity, NEVER tainted
  authMeta: MethodAuthMeta;
  isPrivate: boolean;
  body: CstNode | null; // methodBody
}

/** Generalized over the modifier production name -- `variableModifier` for
 * parameters/locals, `methodModifier` for a method declaration itself
 * (confirmed identical `annotation` child shape in both, via a direct parse
 * of a two-annotation method: methodHeader carries no annotation of its
 * own in the common case, both land in methodDeclaration.methodModifier). */
function annotationsFrom(node: CstNode, modifierKey: string): string[] {
  const annotations: string[] = [];
  for (const mod of allNodes(node, modifierKey)) {
    for (const ann of allNodes(mod, "annotation")) {
      const typeName = firstNode(ann, "typeName");
      if (!typeName) continue;
      const idToks = tokenKids(typeName, "Identifier");
      const last = idToks[idToks.length - 1];
      if (last) annotations.push(last.image);
    }
  }
  return annotations;
}

/**
 * Extracts a formal parameter's declared name/annotations/rest-ness across
 * BOTH shapes the grammar produces: `variableParaRegularParameter` (the
 * normal case, name reached through `variableDeclaratorId`) and
 * `variableArityParameter` (`String... args` -- a genuinely SEPARATE
 * production, confirmed directly against a real parse, with its own
 * `Identifier` token reached directly, not through `variableDeclaratorId`).
 * Previously only the regular case was handled, so a varargs parameter was
 * silently dropped from a method's param list entirely.
 */
function paramInfo(fp: CstNode): { name: string; annotations: string[]; isRest: boolean; type: string } | null {
  const vp = firstNode(fp, "variableParaRegularParameter");
  if (vp) {
    const declId = firstNode(vp, "variableDeclaratorId");
    const nameTok = declId ? firstTok(declId, "Identifier") : undefined;
    const ut = firstNode(vp, "unannType");
    return nameTok ? { name: nameTok.image, annotations: annotationsFrom(vp, "variableModifier"), isRest: false, type: ut ? tokensText(ut) : "" } : null;
  }
  const va = firstNode(fp, "variableArityParameter");
  if (va) {
    const nameTok = firstTok(va, "Identifier");
    const ut = firstNode(va, "unannType");
    return nameTok ? { name: nameTok.image, annotations: annotationsFrom(va, "variableModifier"), isRest: true, type: (ut ? tokensText(ut) : "") + "[]" } : null;
  }
  return null;
}

const CONVERTED_PARAM_TYPE_RE = /^(?:int|long|short|byte|float|double|boolean|char|Integer|Long|Short|Byte|Float|Double|Boolean|Character|UUID|BigDecimal|BigInteger|LocalDate|LocalDateTime|LocalTime|Instant|OffsetDateTime|ZonedDateTime|Duration)$/;
function extractMethodInfo(methodDecl: CstNode): LocalMethod | null {
  const header = firstNode(methodDecl, "methodHeader");
  if (!header) return null;
  const declarator = firstNode(header, "methodDeclarator");
  if (!declarator) return null;
  const nameTok = firstTok(declarator, "Identifier");
  if (!nameTok) return null;
  const paramShapes: ParamShape[] = [];
  const springParamNames = new Set<string>();
  const resourceIdParamNames = new Set<string>();
  const principalParamNames = new Set<string>();
  const fpl = firstNode(declarator, "formalParameterList");
  if (fpl) {
    let index = 0;
    for (const fp of allNodes(fpl, "formalParameter")) {
      const info = paramInfo(fp);
      if (!info) continue;
      paramShapes.push({ name: info.name, index, isRest: info.isRest, type: info.type, annotated: info.annotations.length > 0 });
      // (a parameter the framework converts to a number, boolean, UUID or date before the method runs cannot carry a payload)
      if (info.annotations.some(a => SPRING_SOURCE_ANNOTATIONS.has(a)) && !CONVERTED_PARAM_TYPE_RE.test(info.type.replace(/\s+/g, ""))) springParamNames.add(info.name);
      // jjwt key resolution runs BEFORE the signature is verified, so the header/claims it is handed are
      // whatever the caller put in the token (the `kid` header lookup is the classic injection point).
      if (JWT_KEY_RESOLVER_METHODS.has(nameTok.image) && JWT_UNVERIFIED_PARAM_TYPE_RE.test(info.type)) springParamNames.add(info.name);
      if (info.annotations.some(a => RESOURCE_ID_ANNOTATIONS.has(a)) && RESOURCE_ID_NAME_RE.test(info.name)) resourceIdParamNames.add(info.name);
      if (info.annotations.includes("AuthenticationPrincipal")) principalParamNames.add(info.name);
      index++;
    }
  }
  const body = firstNode(methodDecl, "methodBody") ?? null;
  const authMeta = extractMethodAuthMeta(methodDecl, resourceIdParamNames);
  const isPrivate = allNodes(methodDecl, "methodModifier").some(m => tokenKids(m, "Private").length > 0);
  return { name: nameTok.image, key: nameTok.image, paramShapes, springParamNames, resourceIdParamNames, principalParamNames, authMeta, isPrivate, body };
}

/**
 * Indexes methods by BARE NAME ONLY -- Java overload resolution (matching a
 * call site to the specific overload by argument types) is not modeled.
 * If a class declares multiple overloads sharing a name, whichever is
 * encountered last during this single top-to-bottom walk wins the map
 * entry, and every call site to that name shares its propagation profile.
 * A deliberate over-approximation, consistent with Phase 1/2's own
 * bare-name interprocedural policy (astTaint.ts's collectLocalFunctions,
 * astTaintPython.ts's collectLocalFunctionsPy) -- not a precision claim.
 */
/** Per file: built once (the table is read-only afterwards). `makeJavaCtx` runs per method / per seeded parameter, and each used to
 * rebuild every method's info with a whole-file walk. */
const LOCAL_METHODS_CACHE = new WeakMap<CstNode, Map<string, LocalMethod>>();
function collectLocalMethods(root: CstNode): Map<string, LocalMethod> {
  const cached = LOCAL_METHODS_CACHE.get(root);
  if (cached) return cached;
  const methods = new Map<string, LocalMethod>();
  LOCAL_METHODS_CACHE.set(root, methods);
  const pkg = packageNameOf(root);
  const classes = typeRangesOf(root);
  for (const methodDecl of findAllNodes(root, "methodDeclaration")) {
    const info = extractMethodInfo(methodDecl);
    if (!info) continue;
    info.cls = innermostTypeAt(classes, startOf(methodDecl));
    info.key = `${pkg ? pkg + "." : ""}${info.cls ?? ""}.${info.name}(${info.paramShapes.map(s => s.type.replace(/\s+/g, "")).join(",")})`;
    methods.set(info.key, info);
  }
  return methods;
}

/** `package a.b.c;` of the file, or "". */
const PACKAGE_NAME_CACHE = new WeakMap<CstNode, string>();
function packageNameOf(root: CstNode): string {
  const hit = PACKAGE_NAME_CACHE.get(root);
  if (hit !== undefined) return hit;
  const decl = findAllNodes(root, "packageDeclaration")[0];
  const name = decl ? collectAllTokens(decl).filter(t => t.tokenType?.name === "Identifier").map(t => t.image).join(".") : "";
  PACKAGE_NAME_CACHE.set(root, name);
  return name;
}

interface TypeRange { name: string; start: number; end: number }
const typeRangesCache = new WeakMap<CstNode, TypeRange[]>();
/** Every class / interface / enum / record of the file with its source range (the CST has no parent links). */
function typeRangesOf(root: CstNode): TypeRange[] {
  let out = typeRangesCache.get(root);
  if (out) return out;
  out = [];
  for (const kind of ["normalClassDeclaration", "normalInterfaceDeclaration", "enumDeclaration", "recordDeclaration"]) {
    for (const c of findAllNodes(root, kind)) {
      const id = firstNode(c, "typeIdentifier");
      const name = id ? firstTok(id, "Identifier")?.image : undefined;
      if (name) out.push({ name, start: startOf(c), end: endOf(c) });
    }
  }
  typeRangesCache.set(root, out);
  return out;
}
const typeSupersCache = new WeakMap<CstNode, Map<string, string[]>>();
/** class / interface simple name -> the simple names it directly extends or implements. */
function typeSupersOf(root: CstNode): Map<string, string[]> {
  let out = typeSupersCache.get(root);
  if (out) return out;
  out = new Map();
  for (const kind of ["normalClassDeclaration", "normalInterfaceDeclaration"]) {
    for (const c of findAllNodes(root, kind)) {
      const id = firstNode(c, "typeIdentifier");
      const name = id ? firstTok(id, "Identifier")?.image : undefined;
      if (!name) continue;
      const supers: string[] = [];
      for (const key of ["classExtends", "classImplements", "interfaceExtends"]) {
        const n = firstNode(c, key);
        for (const ct of n ? findAllNodes(n, "classType") : []) { const t = tokenKids(ct, "Identifier").pop()?.image; if (t) supers.push(t); }
        for (const ct of n ? findAllNodes(n, "interfaceType") : []) { const t = findAllNodes(ct, "classType")[0]; const id2 = t ? tokenKids(t, "Identifier").pop()?.image : undefined; if (id2) supers.push(id2); }
      }
      out.set(name, supers);
    }
  }
  typeSupersCache.set(root, out);
  return out;
}
/** Is `cls` the type `owner`, or (transitively, bounded) a subtype of it? */
function isSubtypeOf(root: CstNode, cls: string | undefined, owner: string): boolean {
  if (!cls) return false;
  if (cls === owner) return true;
  const supers = typeSupersOf(root);
  const seen = new Set<string>([cls]);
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

function innermostTypeAt(ranges: readonly TypeRange[], at: number): string | undefined {
  let best: TypeRange | undefined;
  for (const r of ranges) if (r.start <= at && at <= r.end && (!best || r.start >= best.start)) best = r;
  return best?.name;
}

// ── Enclosing-method lookup (shared with reachability.ts's resolver) ──────
// Mirrors astTaintGo.ts's findNodeAtRowGo/findEnclosingFunctionNameGo and
// astTaintPython.ts's findNodeAtRowPy/findEnclosingFunctionNamePy, which
// scanner.ts's resolveContainingFunction() already calls per-indicator to
// classify reachability correctly (see reachability.ts's own docblock for
// why a single whole-file string was wrong). Java had no equivalent at all
// before this -- every Java finding silently fell through to the "unknown"
// default and was scored "unreachable" regardless of what was actually
// true.
//
// Chevrotain's CST has no generic "node spanning row X" API the way
// tree-sitter does (only leaf IToken values carry startLine/endLine, not
// non-terminal CstNodes), so this is ONE composite function rather than
// the two-function findNodeAtRowX + findEnclosingFunctionNameX split Go/
// Python use -- a deliberate adaptation to Chevrotain's shape, not a
// mismatch. Finds whichever local method's body token range contains the
// target row, reusing the already-collected LocalMethod map rather than
// re-walking the CST with new logic.

function collectAllTokens(node: CstNode, acc: IToken[] = []): IToken[] {
  for (const key of Object.keys(node.children)) {
    for (const el of node.children[key]) {
      if (isToken(el)) acc.push(el); else collectAllTokens(el, acc);
    }
  }
  return acc;
}

/** `row` is 0-indexed, matching findNodeAtRowGo/findNodeAtRowPy's own
 * convention (scanner.ts always calls with `Math.max(0, line - 1)`).
 * java-parser's own IToken.startLine/endLine are 1-indexed. */
const METHOD_LINE_RANGES = new WeakMap<CstNode, Array<{ name: string; start: number; end: number }>>();
export function findEnclosingFunctionNameJava(cst: CstNode, row: number): string {
  const targetLine = row + 1;
  // Called for every finding of the file: each method's line range is worked out once per tree, not once per finding.
  let ranges = METHOD_LINE_RANGES.get(cst);
  if (!ranges) {
    ranges = [];
    for (const method of collectLocalMethods(cst).values()) {
      if (!method.body) continue;
      const tokens = collectAllTokens(method.body);
      if (tokens.length === 0) continue;
      let start = Infinity, end = -Infinity;
      for (const t of tokens) {
        if (t.startLine !== undefined && t.startLine < start) start = t.startLine;
        if (t.endLine !== undefined && t.endLine > end) end = t.endLine;
      }
      ranges.push({ name: method.name, start, end });
    }
    METHOD_LINE_RANGES.set(cst, ranges);
  }
  for (const r of ranges) if (targetLine >= r.start && targetLine <= r.end) return r.name;
  return "unknown";
}

// ── Sink table ───────────────────────────────────────────────────────────

const SEVERITY: Record<AstTaintJavaId, "critical" | "high" | "medium"> = {
  "sql-injection": "critical", "command-injection": "critical", "xss": "critical",
  "ssrf": "critical", "path-traversal": "critical", "insecure-deserialization": "critical",
  "ldap-injection": "critical", "xpath-injection": "critical", "open-redirect": "medium",
  // Fallback only -- collectBolaFindings always passes a severityOverride
  // (medium for read endpoints, high for write/unknown).
  "bola-missing-ownership-check": "high",
  "header-injection": "high", "redos": "high", "ssti": "critical", "mass-assignment": "high", "timing-attack": "medium",
  "jwt-none-alg": "critical", "weak-crypto": "high", "eval-exec": "critical", "nosql-injection": "critical",
  "argument-injection": "high", "trust-boundary": "medium", "log-injection": "medium", "xxe": "critical", "integer-overflow": "high",
};
const LABEL: Record<AstTaintJavaId, string> = {
  "sql-injection": "SQL Injection", "command-injection": "Command Injection", "xss": "Reflected XSS",
  "ssrf": "Server-Side Request Forgery", "path-traversal": "Path Traversal",
  "insecure-deserialization": "Insecure Deserialization", "ldap-injection": "LDAP Injection",
  "xpath-injection": "XPath Injection", "open-redirect": "Open Redirect",
  "bola-missing-ownership-check": "Broken Object Level Authorization (AST-verified)",
  "header-injection": "HTTP Header Injection", "redos": "ReDoS — Regex DoS", "ssti": "Server-Side Template Injection",
  "mass-assignment": "Mass Assignment", "timing-attack": "Timing Attack", "jwt-none-alg": "JWT Signature Not Verified",
  "weak-crypto": "Weak Cryptography", "eval-exec": "Arbitrary Code Execution", "nosql-injection": "NoSQL Injection",
  "argument-injection": "Argument Injection", "trust-boundary": "Trust Boundary Violation", "log-injection": "Log Injection",
  "xxe": "XML External Entity (XXE)", "integer-overflow": "Uncontrolled Size",
};

// lowercase tag names only, and not glued to an identifier: `Map<String, Object>` is a generic, not markup
const HTML_TAG_RE = /(?<![\w\]>])<\/?[a-z][a-z0-9-]*(?:\s[^<>]*)?\/?>/;

/** Mirrors findReflectedXSSTainted's own corroboration requirement (scanner.ts) -- a bare `.body(x)` returning JSON is not itself dangerous. */
function hasHtmlTagNearby(lines: string[], line: number, window = 8): boolean {
  const start = Math.max(0, line - window);
  for (let i = start; i < Math.min(lines.length, line); i++) {
    if (HTML_TAG_RE.test(lines[i])) return true;
  }
  return false;
}

// ── Core engine ──────────────────────────────────────────────────────────

interface EngineCtx {
  filePath: string;
  content: string;
  lines: string[];
  /** Keyed by canonical identity (LocalMethod.key). */
  localMethods: Map<string, LocalMethod>;
  /** Secondary index by simple name: the conservative fallback when a call cannot be tied to one method. */
  methodsByName: Map<string, LocalMethod[]>;
  /** Simple name of the class whose method is being walked. */
  currentClass?: string;
  // Which of a local method's parameter INDICES have taint that reaches its
  // return value -- see computeReturnTaintPropagatingJava.
  propagatingParams: PropagatingJava;
  // Which of a local method's parameter INDICES were tainted at some call
  // site to it (and for which sink classes) -- consumed by a second pass in
  // scanAstTaintJava that re-walks the method's own body with those params
  // seeded, so a sink call INSIDE the callee (not just in its return)
  // becomes reachable. Java had no equivalent of this mechanism at all
  // before -- astTaint.ts's/astTaintPython.ts's own versions of it were
  // already correct and are mirrored here, not just fixed.
  seededParams: Map<string, Map<number, number>>;
  // Sinks whose argument was tainted for the sink's class but positively
  // cleared by a sanitizer (see astTaint.ts) -- lets scanner.ts drop the
  // regex layer's duplicate for a flow this engine proved safe.
  suppressed?: SuppressedSink[];
  varTypes: VarTypes;
  // Class field names, collected once per file -- used by the BOLA
  // Map-field pseudo-repository sink shape to distinguish a class-level
  // "repository" field from an unrelated local Map used inside one method.
  classFieldNames: Set<string>;
  // File root -- lets guards resolve a literal-collection field/local declared elsewhere in the file.
  root?: CstNode;
  // Class-field container memory: taint written into a field by one method is visible to every method
  // that reads it (stored XSS, second-order SQL). Recorded by the main scan only (recordSticky).
  sticky: Map<string, number>;
  stickyDirty: boolean;
  recordSticky: boolean;
  // Per-method scope facts, set by the caller before it walks a body.
  localNames?: Set<string>;
  currentParams?: Set<string>;
  currentBody?: CstNode;
  // lambda variable name -> its lambda (so `f.apply(x)` resolves to the lambda's body)
  lambdas: Map<string, CstNode>;
  // local String[] arrays whose tainted elements only fill in the value of a harmless "NAME=" entry
  envValueOnly?: Set<string>;
  // iteration variables of enclosing `for (var e : tainted.entrySet())` loops
  entryLoopVars: string[];
  // local methods that are structurally HTML escapers (their body replaces "<" with an entity)
  htmlEscapers: Set<string>;
  findings: AstTaintJavaFinding[];
  seen: Set<string>;
  // Parameter -> sink facts for methods of OTHER classes in the batch, keyed `Type.method` (see
  // computeJavaMethodSinkFacts) -- a call through an injected/typed receiver is checked against these.
  crossFileFacts?: ReadonlyMap<string, readonly ParamSinkFact[]>;
  // Proof pass only (see proveSinksSafeJava): every parameter, field and unmodelled input is assumed tainted and an
  // unmodelled call carries its arguments, so an injection sink whose argument is STILL clean is proven safe.
  proof?: { localClasses: Set<string>; proven: SuppressedSink[] };
  /** `Class.method` of other files in the batch whose return value is request input whatever it is passed
   * (`SeparateClassRequest.getTheParameter` returning `request.getParameter(p)`) -- see computeJavaSourceMethods. */
  sourceMethods?: ReadonlyMap<string, number>;
  /** `Class.method` / `Interface.method` of the batch -> [argument index, classes surviving to the return] -- see
   * computeJavaPassThroughMethods. An interface's entry is the union over its implementations: any of them may run. */
  passMethods?: PassThroughMethods;
  /** `Class.method` of the batch that returns only literals (see computeJavaConstantMethods). */
  constantMethods?: ReadonlySet<string>;
}

export type PassThroughMethods = ReadonlyMap<string, ReadonlyArray<readonly [number, number]>>;

function emit(
  ctx: EngineCtx, id: AstTaintJavaId, node: CstNode, sourceExpr: string, sinkExpr: string,
  severityOverride?: "critical" | "high" | "medium", detailOverride?: string,
) {
  const line = lineOf(node);
  const key = `${id}:${line}`;
  if (ctx.seen.has(key)) return;
  ctx.seen.add(key);
  const traceResolver = javaTraceResolver(ctx);
  ctx.findings.push({
    id, line, sinkExpr, sourceExpr, severityOverride,
    detail: detailOverride ?? (id === "bola-missing-ownership-check"
      ? `Resource identifier '${sourceExpr}' reaches ${sinkExpr}(...) with no @PreAuthorize/@Secured/@RolesAllowed annotation and no ownership comparison (.equals()/==/!=) against the authenticated principal anywhere in the method — real per-parameter AST evidence, not a keyword-proximity guess`
      : `Tainted expression '${sourceExpr}' flows into ${sinkExpr}(...) — real data-flow match, not a line-pattern guess`),
    trace: buildBackwardTraceGeneric(ctx.filePath, node, sourceExpr, sinkExpr, traceResolver),
  });
}

// ── Java recall helpers (sources, carriers, string shapes) ───────────────────

const REQUEST_VAR_RE = /^(?:request|req|httpRequest|servletRequest|httpServletRequest)$/i;
const REQUEST_TYPE_RE = /^(?:Http)?ServletRequest(?:Wrapper)?$|^WebRequest$|^ServerHttpRequest$/;
/** A variable that holds the servlet request: named like one, or declared with a request type. */
function isRequestVar(v: string | null, ctx: { varTypes: Map<string, string> }): boolean {
  return !!v && (REQUEST_VAR_RE.test(v) || REQUEST_TYPE_RE.test(ctx.varTypes.get(v) ?? ""));
}

/** Source-order text of every token under `node`, joined with no separators (`Map<String,String>`). */
/** The trace resolver over this file's methods: the current method body as the scope, plus the interprocedural
 * hooks (a parameter continues at a caller's argument; a call of a local method continues at its `return`). */
/** A file's method list and `primary` (call) nodes with their text, built ONCE per syntax tree. The tree never changes, but the
 * resolver is created for every finding and `callSitesOf` runs for every traced parameter: each used to re-walk the whole file and
 * rebuild every call's text, so a 5,000-line class (java-tron's `Wallet.java`) took over two minutes. */
interface FileTraceIndex { methods: LocalMethod[]; primaries: Array<{ p: CstNode; text: string }> | null }
const FILE_TRACE_INDEX = new WeakMap<CstNode, FileTraceIndex>();
function fileTraceIndex(root: CstNode): FileTraceIndex {
  let index = FILE_TRACE_INDEX.get(root);
  if (!index) {
    index = { methods: findAllNodes(root, "methodDeclaration").map(extractMethodInfo).filter((m): m is LocalMethod => !!m?.body), primaries: null };
    FILE_TRACE_INDEX.set(root, index);
  }
  return index;
}
function primariesOf(root: CstNode): Array<{ p: CstNode; text: string }> {
  const index = fileTraceIndex(root);
  return index.primaries ??= findAllNodes(root, "primary").map(p => ({ p, text: tokensText(p) }));
}

function javaTraceResolver(ctx: EngineCtx): TraceResolver<CstNode> {
  // every method declaration (ctx.localMethods is keyed by name, so two classes' `read` methods would hide one)
  const methods = ctx.root ? fileTraceIndex(ctx.root).methods
    : [...ctx.localMethods.values()].filter((m): m is LocalMethod => !!m?.body);
  const params = (m: LocalMethod) => { const out: string[] = []; for (const s of m.paramShapes) out[s.index] = s.name; return Array.from(out, n => n ?? ""); };
  const methodOfBody = (scope: CstNode) => methods.find(m => m.body === scope) ?? null;
  const enclosingBody = (n: CstNode): CstNode | null => {
    const at = startOf(n);
    const m = methods.find(x => startOf(x.body!) <= at && at <= endOf(x.body!));
    return m?.body ?? null;
  };
  return {
    enclosingScope: () => ctx.currentBody ?? null, assignmentsIn: assignmentsInJava,
    position: startOf, line: lineOf, text: tokensText,
    scopeInfo: scope => { const m = methodOfBody(scope); return m ? { name: m.name, params: params(m), line: lineOf(m.body!) } : null; },
    functionInfo: name => {
      const named = ctx.methodsByName.get(name);
      const m = named?.length === 1 ? named[0] : undefined;
      if (!m?.body) return null;
      const returns = findAllNodes(m.body, "returnStatement")
        .filter(r => !findAllNodes(m.body!, "lambdaExpression").some(l => startOf(l) <= startOf(r) && startOf(r) <= endOf(l)))
        .map(r => firstNode(r, "expression")).filter((e): e is CstNode => !!e)
        .map(e => ({ text: tokensText(e), position: startOf(e), line: lineOf(e) }));
      return { scope: m.body, params: params(m), line: lineOf(m.body), returns };
    },
    // session.getAttribute("k") reads back what session.setAttribute("k", v) stored
    storeWrites: text => {
      const key = /^[\w.()]*\.\s*getAttribute\s*\(\s*"([^"]*)"\s*\)$/.exec(text.trim())?.[1];
      if (key === undefined || !ctx.root) return [];
      const re = new RegExp(`\\.\\s*setAttribute\\s*\\(\\s*"${key.replace(/[.*+?^${}()|[\]\\]/g, "\\$&")}"\\s*,\\s*([\\s\\S]+)\\)$`);
      return primariesOf(ctx.root).flatMap(({ p, text: t }) => {
        const m = re.exec(t);
        return m ? [{ scope: enclosingBody(p), position: startOf(p), line: lineOf(p), rhsText: m[1].trim(), label: t }] : [];
      });
    },
    // `name(…)`, `this.name(…)`, and calls on a receiver (`redirector.redirect(…)`, `new FileService().read(…)`): the
    // text from the method name on, so its arguments are this call's
    callSitesOf: name => {
      const re = new RegExp(`(?:^|\\.\\s*)${name}\\s*\\(`);
      return (ctx.root ? primariesOf(ctx.root) : []).flatMap(({ p, text }) => {
        const m = re.exec(text);
        return m ? [{ scope: enclosingBody(p), position: startOf(p), line: lineOf(p), text: text.slice(m.index + m[0].indexOf(name)) }] : [];
      });
    },
  };
}

/** `tokensText` per node: a node's tokens never change, and the same call / expression nodes are asked for over and over. */
const TOKENS_TEXT_CACHE = new WeakMap<CstNode, string>();
function tokensText(node: CstNode): string {
  const cached = TOKENS_TEXT_CACHE.get(node);
  if (cached !== undefined) return cached;
  const text = computeTokensText(node);
  TOKENS_TEXT_CACHE.set(node, text);
  return text;
}
function computeTokensText(node: CstNode): string {
  const toks: IToken[] = [];
  const visit = (n: CstNode) => {
    for (const key of Object.keys(n.children)) for (const el of n.children[key]) { if (isToken(el)) toks.push(el); else visit(el as unknown as CstNode); }
  };
  visit(node);
  // Keep a single space wherever the source had whitespace between two tokens (`new URL(x)`, `a + b`); the
  // bare join produced `newURL(x)` in every finding's source text and trace.
  let out = "";
  let prevEnd = -1;
  for (const t of toks.sort((a, b) => a.startOffset - b.startOffset)) {
    if (out && t.startOffset > prevEnd + 1) out += " ";
    out += t.image;
    prevEnd = t.endOffset ?? t.startOffset + t.image.length - 1;
  }
  return out;
}

const STRINGY_PARAM_TYPE_RE =/^(?:String|CharSequence|StringBuilder|StringBuffer|String\[\]|List<String>|Set<String>|Collection<String>|Map<String,(?:String|Object|\?)>|byte\[\]|char\[\]|InputStream|Reader|Object\[\])$/;
const NON_ENTRY_METHOD_RE = /^(?:main|equals|hashCode|toString|compareTo|run|call|get\w*|set\w*|is\w*|close|clone|finalize|apply|accept|test)$/;

// Static/utility calls whose RESULT carries the taint of their arguments (string, path, URL, collection
// plumbing that neither validates nor neutralizes anything). Opaque calls stay untainted.
const ARG_CARRYING_TAILS = propagatorNames("java", "call-args");
// Calls that store their arguments in the receiver container.
const MUTATOR_TAILS = new Set(["put", "add", "addAll", "putAll", "push", "offer", "addFirst", "addLast", "putIfAbsent", "set", "insert"]);
// Functional-interface invocations and the fluent methods that hand a value to a callback.
/** Calls whose callback is run once per element of the receiver (stream / collection / optional plumbing). */
const ELEMENT_CALLBACK_TAILS = new Set(["forEach", "forEachOrdered", "peek", "filter", "anyMatch", "allMatch", "noneMatch", "ifPresentOrElse", "removeIf", "computeIfAbsent", "replaceAll"]);

let lambdaWalkDepth = 0;
/** Walk a lambda's body for sinks with its parameters bound to the given taint (bounded: lambdas inside lambdas stop at depth 3). */
function walkLambdaForSinks(lambda: CstNode, argMasks: readonly number[], env: Env, ctx: EngineCtx): void {
  if (lambdaWalkDepth >= 3) return;
  const body = firstNode(lambda, "lambdaBody");
  if (!body) return;
  const lenv = cloneEnv(env);
  lambdaParamNames(lambda).forEach((p, i) => lenv.set(p, argMasks[i] ?? 0));
  lambdaWalkDepth++;
  try { walkForDeclarationsAndSinks(body, lenv, ctx); } finally { lambdaWalkDepth--; }
}

const FUNCTIONAL_TAILS = new Set(["apply", "accept", "test", "call", "applyAsInt", "applyAsLong", "applyAsDouble", "applyAsBoolean"]);
const CALLBACK_TAILS = new Set(["thenApply", "thenApplyAsync", "thenCompose", "thenComposeAsync", "thenAccept", "map", "flatMap", "supplyAsync", "orElseGet", "ifPresent"]);
const HTTP_HEADER_NAME_RE = /^(?:X-[\w-]+|Content-[\w-]+|Location|Set-Cookie|Refresh|Link|Cache-Control|Access-Control-[\w-]+|Authorization|Cookie|Retry-After|WWW-Authenticate|Referer|Origin|Host)$/i;
// Header names that are just as often plain data keys in a JSON/DTO map.
const DATA_KEY_HEADER_NAME_RE = /^(?:Origin|Host|Referer|Link|Location|Authorization|Cookie|Refresh)$/i;
const SECRET_NAME_JAVA_RE = /^(?:[A-Za-z_]*(?:secret|token|password|passwd|apikey|api_key|hmac|signature)[A-Za-z_0-9]*)$/i;
const TEMPLATE_PLACEHOLDER_RE = /\$\{[^}]*\}|\{\{[^}]*\}\}|%\{[^}]*\}|#\{[^}]*\}|<%/;

const SQL_START_RE = /^\s*(?:select|insert|update|delete|with|call|exec(?:ute)?|merge|replace)\b/i;
const HTML_TAG_SHAPE_RE = /<\/?[a-zA-Z][\w-]*(?:\s[^<>]*)?(?:>|$)/;
const LDAP_SHAPE_RE = /\(\s*[&|!]?\s*(?:\(\s*)?[\w.-]+\s*(?:=|~=|>=|<=)\s*$/;
const XPATH_SHAPE_RE = /\/\/?[\w*@.:-]+(?:\/[\w*@.:()-]+)*\[[^\]]*=\s*['"]?$/;
const LDAP_URL_RE = /^ldaps?:\/\//i;
const SCRIPT_CONTEXT_RE = /<script\b[^>]*>(?:(?!<\/script>)[\s\S])*$/i;
// See astTaint.ts's identical JS/TS check's own docblock for the full reasoning: HTML-escaping
// doesn't add the quotes an unquoted attribute value needs.
const UNQUOTED_ATTR_CONTEXT_RE = /<[a-zA-Z][-\w]*(?:\s+[-\w]+(?:=(?:"[^"]*"|'[^']*'|[^\s>]*))?)*\s+[-\w]+=\s*$/;

/** The lambda an argument/initializer expression IS, if any. */
function soleLambda(node: CstNode | undefined): CstNode | undefined {
  if (!node) return undefined;
  if (node.name === "lambdaExpression") return node;
  return firstNode(node, "lambdaExpression");
}

/** Result of calling `lambda` with its leading parameters bound to `argMasks` (captured variables come from `env`). */
function lambdaResultMask(lambda: CstNode, argMasks: readonly number[], env: Env, ctx: EngineCtx): number {
  const lenv = cloneEnv(env);
  lambdaParamNames(lambda).forEach((p, i) => lenv.set(p, argMasks[i] ?? 0));
  const body = firstNode(lambda, "lambdaBody");
  if (!body) return 0;
  const block = firstNode(body, "block");
  if (!block) return taintMask(body, lenv, ctx);
  let m = 0;
  for (const r of findAllNodes(block, "returnStatement")) {
    const e = firstNode(r, "expression");
    if (e) m |= taintMask(e, lenv, ctx);
  }
  return m;
}

/** A string literal expression's unquoted value, or null when the operand is not just a string literal. */
function literalStringOf(node: CstNode): string | null {
  const p = soleUnaryPrimary(node);
  if (!p || allNodes(p, "primarySuffix").length > 0) return null;
  const lit = firstNode(firstNode(p, "primaryPrefix") ?? p, "literal");
  const tok = lit ? firstTok(lit, "StringLiteral") : undefined;
  return tok ? tok.image.slice(1, -1) : null;
}

const htmlEvidenceCache = new WeakMap<CstNode, boolean>();
/** Does this method contain an HTML-tag-shaped string literal (so its returned string is an HTML body)? */
function methodHasHtmlEvidence(body: CstNode): boolean {
  const cached = htmlEvidenceCache.get(body);
  if (cached !== undefined) return cached;
  const hit = collectAllTokens(body).some(t => (t as IToken).tokenType?.name === "StringLiteral" && HTML_TAG_SHAPE_RE.test(t.image));
  htmlEvidenceCache.set(body, hit);
  return hit;
}

/** A local method whose body replaces "<" with an HTML entity is an HTML escaper (recognised structurally). */
function isHtmlEscaperBody(body: CstNode): boolean {
  const images = new Set(collectAllTokens(body).map(t => t.image));
  return images.has('"<"') && (images.has('"&lt;"') || images.has('"&#60;"') || images.has('"&#x3C;"'));
}

/** The names a method body declares (locals, lambda parameters), per body: the walk is the cost, and the body never changes. */
const BODY_NAMES_CACHE = new WeakMap<CstNode, string[]>();
function localNamesOfMethod(method: { paramShapes: { name: string }[]; body: CstNode | null }): Set<string> {
  const names = new Set<string>(method.paramShapes.map(p => p.name));
  if (!method.body) return names;
  let declared = BODY_NAMES_CACHE.get(method.body);
  if (!declared) {
    const found = new Set<string>();
    for (const id of findAllNodes(method.body, "variableDeclaratorId")) {
      const t = firstTok(id, "Identifier");
      if (t) found.add(t.image);
    }
    for (const lam of findAllNodes(method.body, "lambdaExpression")) for (const p of lambdaParamNames(lam)) found.add(p);
    declared = [...found];
    BODY_NAMES_CACHE.set(method.body, declared);
  }
  for (const n of declared) names.add(n);
  return names;
}

/** Record taint written into a class field (visible to other methods). Main scan only. */
function recordFieldSticky(name: string | null, mask: number, ctx: EngineCtx): void {
  if (!name || !ctx.recordSticky || !(mask & ALL) || !ctx.classFieldNames.has(name) || ctx.localNames?.has(name)) return;
  const next = (ctx.sticky.get(name) ?? 0) | (mask & ALL);
  if (next !== (ctx.sticky.get(name) ?? 0)) { ctx.sticky.set(name, next); ctx.stickyDirty = true; }
}

/**
 * A `+` chain that builds a SQL / LDAP / XPath / URL string around an untrusted operand, or drops an
 * HTML-escaped value into a <script> block. Sinks-by-shape: methods that build such strings and RETURN
 * them (instead of calling an execute API in the same method) are still where the injection happens.
 */
function checkConcatShapes(bin: CstNode, env: Env, ctx: EngineCtx): void {
  const ops = tokenKids(bin, "BinaryOperator");
  if (ops.length === 0 || !ops.every(t => t.image === "+") || tokenKids(bin, "AssignmentOperator").length > 0) return;
  let prefix = "";
  for (const operand of allNodes(bin, "unaryExpression")) {
    const lit = literalStringOf(operand);
    if (lit !== null) { prefix += lit; continue; }
    const m = taintMask(operand, env, ctx);
    const src = nodeText(operand);
    if (m & classOf("sql-injection") && SQL_START_RE.test(prefix)) {
      emit(ctx, "sql-injection", bin, src, "SQL string concatenation", undefined,
        `Untrusted '${src}' is concatenated into a SQL statement — use a PreparedStatement with bind parameters`);
    } else if (wasCleared(m, classOf("sql-injection")) && SQL_START_RE.test(prefix)) {
      // the operand is proven not to carry input here (a sanitizer, or a never-run arm): the line rule's match is too
      ctx.suppressed?.push({ id: "sql-injection", line: lineOf(bin) });
    }
    if (m & classOf("ldap-injection") && (LDAP_SHAPE_RE.test(prefix) || LDAP_URL_RE.test(prefix))) {
      emit(ctx, "ldap-injection", bin, src, "LDAP filter concatenation", undefined,
        `Untrusted '${src}' is concatenated into an LDAP filter/URL — escape it (encodeForLDAP) or use parameterized filters`);
    }
    if (m & classOf("xpath-injection") && XPATH_SHAPE_RE.test(prefix)) {
      emit(ctx, "xpath-injection", bin, src, "XPath expression concatenation", undefined,
        `Untrusted '${src}' is concatenated into an XPath expression — use XPath variables/parameters`);
    }
    if (wasCleared(m, classOf("xss")) && SCRIPT_CONTEXT_RE.test(prefix)) {
      emit(ctx, "xss", bin, src, "HTML string", undefined,
        `HTML-escaped value '${src}' is placed inside a <script> block — HTML escaping does not neutralize JavaScript string context`);
    }
    if (wasCleared(m, classOf("xss")) && UNQUOTED_ATTR_CONTEXT_RE.test(prefix)) {
      emit(ctx, "xss", bin, src, "HTML string", undefined,
        `HTML-escaped value '${src}' is interpolated into an UNQUOTED HTML attribute — HTML escaping doesn't add the missing quotes, so a space still starts a new attribute (e.g. ' onmouseover=alert(1)')`);
    }
    prefix += "\u0000";
  }
}

/**
 * Extracts primaryPrefix's dotted-name parts, taint basis, and (if
 * applicable) which local variable this primary's chain is rooted at --
 * needed both to seed the primarySuffix fold below and, for the
 * `.append()` idiom, to propagate taint back onto the receiver variable
 * itself so a LATER, separate `sb.toString()` statement also resolves as
 * tainted (Java commonly builds a StringBuilder across several statements,
 * not as one fluent chain).
 */
/**
 * `classOrInterfaceTypeToInstantiate` is a CST NODE (not a token) whose own
 * `Identifier` child(ren) carry the actual class name -- confirmed directly
 * by parsing `new ObjectInputStream(...)` and inspecting the real tree,
 * since this is exactly the kind of indirection that looks obvious but
 * isn't (the node's name reads as if it might just BE the identifier).
 * Takes the last Identifier for a qualified/generic name.
 */
function extractInstantiatedClassName(uc: CstNode): string | null {
  const classNode = firstNode(uc, "classOrInterfaceTypeToInstantiate");
  if (!classNode) return null;
  const ids = tokenKids(classNode, "Identifier");
  return ids[ids.length - 1]?.image ?? null;
}

function primaryPrefixInfo(prefix: CstNode, env: Env, ctx: EngineCtx, rootIsCallee = false):
  { parts: string[]; taint: number; rootVar: string | null; isNewExprOf: string | null } {
  const fqn = firstNode(prefix, "fqnOrRefType");
  if (fqn) {
    const parts: string[] = [];
    const first = firstNode(fqn, "fqnOrRefTypePartFirst");
    const firstCommon = first ? firstNode(first, "fqnOrRefTypePartCommon") : undefined;
    const firstId = firstCommon ? firstTok(firstCommon, "Identifier") : undefined;
    if (firstId) parts.push(firstId.image);
    for (const rest of allNodes(fqn, "fqnOrRefTypePartRest")) {
      const restCommon = firstNode(rest, "fqnOrRefTypePartCommon");
      const restId = restCommon ? firstTok(restCommon, "Identifier") : undefined;
      if (restId) parts.push(restId.image);
    }
    const rootVar = parts[0] ?? null;
    // Field-sensitive read (Decision 1): a bare dotted reference like
    // `user.name` checks the composite "root.field" key FIRST (set by the
    // new field-assignment handling in walkForDeclarationsAndSinks), falling
    // back to the existing root-object-taint check -- pure recall gain,
    // never removes a `true` result the old root-only check already found.
    // Deliberately scoped to exactly one field level (parts[0]+parts[1]),
    // not the full dotted chain, matching the same one-level scope used on
    // the write side below.
    let taint = rootVar !== null ? (env.get(rootVar) ?? 0) : 0;
    if (rootVar !== null && ctx.sticky.size > 0 && !ctx.localNames?.has(rootVar)) taint |= ctx.sticky.get(rootVar) ?? 0;
    if (parts.length >= 2) taint |= env.get(`${parts[0]}.${parts[1]}`) ?? 0;
    // proof pass: a name that is no local of this method is a field (or inherited state) another method could have
    // filled with input; a class name / package prefix is not data, except System.in; `doSomething(x)`'s name is a call
    if (ctx.proof && rootVar !== null && !ctx.localNames?.has(rootVar) && !(rootIsCallee && parts.length === 1)
      && ((!/^[A-Z]/.test(rootVar) && !(parts.length >= 2 && JAVA_PACKAGE_ROOT_RE.test(rootVar))) || (rootVar === "System" && parts[1] === "in")
        // `OtherClass.data`: a static field another method could have filled (`OtherClass.run()` is a call, not a read)
        || (/^[A-Z]/.test(rootVar) && parts.length >= 2 && !rootIsCallee))) {
      taint |= ALL;
    }
    return { parts, taint, rootVar, isNewExprOf: null };
  }
  const newExpr = firstNode(prefix, "newExpression");
  if (newExpr) {
    const uc = firstNode(newExpr, "unqualifiedClassInstanceCreationExpression");
    const className = uc ? extractInstantiatedClassName(uc) : null;
    const argList = uc ? firstNode(uc, "argumentList") : undefined;
    const args = argList ? allNodes(argList, "expression") : [];
    let taint = args.reduce((m, a) => m | taintMask(a, env, ctx), 0);
    // `new String[] { a, b }` / `new byte[n]`: no class-instance-creation node; the array initializer's elements carry the taint
    if (!uc) taint = findAllNodes(newExpr, "expression").reduce((m, e) => m | taintMask(e, env, ctx), 0);
    return { parts: className ? [className] : [], taint, rootVar: null, isNewExprOf: className };
  }
  const paren = firstNode(prefix, "parenthesisExpression");
  if (paren) {
    const inner = firstNode(paren, "expression");
    // `(new Helper()).run(x)`: the receiver is a fresh instance of a known class, as for `new Helper().run(x)`
    const innerText = inner ? tokensText(inner) : "";
    const ucs = inner && /^new\s*[\w.]+\s*(?:<[^>]*>)?\s*\([^()]*\)$/.test(innerText) ? findAllNodes(inner, "unqualifiedClassInstanceCreationExpression") : [];
    const className = ucs.length === 1 ? extractInstantiatedClassName(ucs[0]) : null;
    return { parts: className ? [className] : [], taint: inner ? taintMask(inner, env, ctx) : 0, rootVar: null, isNewExprOf: className };
  }
  // `(String) header.get("kid")` keeps the operand's taint; `(int) x` yields a number, which no longer carries
  // any injection class (same rule as the PHP/C# engines' numeric casts).
  const cast = firstNode(prefix, "castExpression");
  if (cast) {
    const ref = firstNode(cast, "referenceTypeCastExpression");
    const prim = firstNode(cast, "primitiveCastExpression");
    const body = ref ?? prim;
    const operand = body ? (firstNode(body, "unaryExpressionNotPlusMinus") ?? firstNode(body, "unaryExpression") ?? firstNode(body, "lambdaExpression")) : undefined;
    const m = operand ? taintMask(operand, env, ctx) : 0;
    return { parts: [], taint: prim ? applyClears(m, NUMERIC_CLEARS) : m, rootVar: null, isNewExprOf: null };
  }
  // `switch (x) { case ... -> value; }` used as an expression
  const switchExpr = firstNode(prefix, "switchStatement");
  if (switchExpr) return { parts: [], taint: taintMask(switchExpr, env, ctx), rootVar: null, isNewExprOf: null };
  return { parts: [], taint: 0, rootVar: null, isNewExprOf: null };
}

/**
 * Resolves an assignment LHS (`unaryExpression` operand of a `binaryExpression`
 * carrying an `AssignmentOperator` -- see walkForDeclarationsAndSinks) to its
 * env lookup key: a plain identifier for `x = ...`, or the one-level
 * composite "root.field" key for `obj.field = ...`, reusing the same
 * fqnOrRefType-chain parsing primaryPrefixInfo already does for reads.
 * Returns null for any other LHS shape (array index, parenthesized, etc.) --
 * scoped to static dotted-property access only, matching the read side.
 */
function assignmentTargetKey(lhsUnary: CstNode | undefined, env: Env, ctx: EngineCtx): string | null {
  const primary = lhsUnary ? firstNode(lhsUnary, "primary") : undefined;
  const prefix = primary ? firstNode(primary, "primaryPrefix") : undefined;
  if (!prefix) return null;
  // `this.cmd = ...`: the one suffix allowed is a plain field access (a dot and a name, no call or index)
  const suffixes = allNodes(primary!, "primarySuffix");
  if (suffixes.length === 1 && tokenKids(prefix, "This").length > 0 && tokenKids(suffixes[0], "Dot").length > 0 && !firstNode(suffixes[0], "methodInvocationSuffix")) {
    const field = firstTok(suffixes[0], "Identifier");
    return field ? `this.${field.image}` : null;
  }
  if (suffixes.length !== 0) return null;
  const { parts } = primaryPrefixInfo(prefix, env, ctx);
  if (parts.length === 0) return null;
  if (parts.length === 1) return parts[0];
  return `${parts[0]}.${parts[1]}`;
}

// Source -> sink trace resolver (see taintCore.ts's buildBackwardTraceGeneric docblock). No
// cross-file support here (Java's is explicitly out of scope -- see crossFile.ts's own docblock), so
// the slice always stays inside this one file. Built inside emit() itself (not a fixed module-level
// const like the other tree-sitter engines) because its scope comes from ctx.currentBody, which
// changes with every method the walker enters.

/** `x` when `lhsUnary` reconstructs to nothing but a single bare identifier -- `obj.field`/`arr[i]`
 * reconstruct to more than one token's worth of text and correctly return null. Sidesteps needing to
 * re-derive primaryPrefixInfo's own env/ctx-dependent parts extraction just for this structural check. */
function bareLocalNameJava(lhsUnary: CstNode): string | null {
  const full = tokensText(lhsUnary);
  return /^[A-Za-z_$][A-Za-z0-9_$]*$/.test(full) ? full : null;
}

type JavaAssignment = { name: string; position: number; rhsText: string; line: number };
/** A scope's assignments, once per scope node (the trace asks for them for every variable it follows; callers only filter). */
const ASSIGNMENTS_CACHE = new WeakMap<CstNode, JavaAssignment[]>();
function assignmentsInJava(scope: CstNode): JavaAssignment[] {
  const hit = ASSIGNMENTS_CACHE.get(scope);
  if (hit) return hit;
  const out = computeAssignmentsInJava(scope);
  ASSIGNMENTS_CACHE.set(scope, out);
  return out;
}
function computeAssignmentsInJava(scope: CstNode): Array<{ name: string; position: number; rhsText: string; line: number }> {
  const out: Array<{ name: string; position: number; rhsText: string; line: number }> = [];
  const visit = (n: CstNode) => {
    if (n !== scope && n.name === "lambdaExpression") return; // a nested closure's own assignments aren't this scope's
    if (n.name === "localVariableDeclaration") {
      const vdl = firstNode(n, "variableDeclaratorList");
      for (const vd of vdl ? allNodes(vdl, "variableDeclarator") : []) {
        const declId = firstNode(vd, "variableDeclaratorId");
        const nameTok = declId ? firstTok(declId, "Identifier") : undefined;
        const init = firstNode(vd, "variableInitializer");
        const initExpr = init ? firstNode(init, "expression") : undefined;
        if (nameTok && initExpr) out.push({ name: nameTok.image, position: startOf(n), rhsText: tokensText(initExpr), line: lineOf(initExpr) });
      }
    }
    if (n.name === "binaryExpression") {
      const assignTok = tokenKids(n, "AssignmentOperator")[0];
      if (assignTok?.image === "=") {
        const lhsUnary = firstNode(n, "unaryExpression");
        const rhsExpr = firstNode(n, "expression");
        // a local, or a field of one (`f.name = ...`, recorded under its whole path for a trace through `f.name`)
        const lhsText = lhsUnary ? tokensText(lhsUnary) : "";
        const name = lhsUnary ? bareLocalNameJava(lhsUnary) ?? (/^[A-Za-z_$][\w$]*(?:\.[A-Za-z_$][\w$]*)+$/.test(lhsText) ? lhsText : null) : null;
        if (name && rhsExpr) out.push({ name, position: startOf(n), rhsText: tokensText(rhsExpr), line: lineOf(rhsExpr) });
      }
    }
    // a container write (`values.add(input)`, `map.put(k, v)`): the container now holds the value -- its element
    if (n.name === "primary") {
      const m = /^([A-Za-z_$][\w$]*)\s*\.\s*(\w+)\s*\(([\s\S]*)\)$/.exec(tokensText(n));
      const args = m && MUTATOR_TAILS.has(m[2]) ? splitCallArgs(`(${m[3]})`) ?? [] : [];
      const value = args[args.length - 1];
      if (m && value) out.push({ name: m[1], position: startOf(n), rhsText: value, line: lineOf(n) });
    }
    for (const c of orderedNodeKids(n)) visit(c);
  };
  visit(scope);
  return out;
}

/**
 * Left-to-right fold over `primary`'s flat `primarySuffix` array (see the
 * module docblock for why this must be a fold, not recursion). Always
 * performs its own internal taint bookkeeping (source recognition,
 * append/format propagation, generic sticky passthrough) regardless of
 * `onCall`; `onCall` is an optional side-channel for sink-matching so the
 * SAME fold serves both the pure `isTainted()` predicate and the separate
 * sink-emitting tree walk, without maintaining two parallel implementations.
 */
/** `java.net.URLDecoder.decode(...)` / `org.apache...Base64`: a package prefix, not a variable. */
const JAVA_PACKAGE_ROOT_RE = /^(?:java|javax|jakarta|org|com|net|io|android|sun|kotlin)$/;
/** Proof pass: an unmodelled no-argument call with one of these names may return outside input. */
const PROOF_INPUT_TAIL_RE = /^(?:get|read|fetch|load|recv|receive|input|next|poll|take|lookup|find|query)/;
/** Sinks the proof pass can clear: a value proven independent of every input can't inject into them. */
const PROOF_IDS: ReadonlySet<string> = new Set(["sql-injection", "command-injection", "ldap-injection", "xpath-injection", "path-traversal", "open-redirect", "ssrf"]);

function walkPrimaryChain(
  primary: CstNode, env: Env, ctx: EngineCtx,
  onCall?: (info: CallInfo) => void,
): number {
  const prefix = firstNode(primary, "primaryPrefix");
  if (!prefix) return 0;
  const firstSuffix = allNodes(primary, "primarySuffix")[0];
  const rootIsCallee = !!firstSuffix && !!firstNode(firstSuffix, "methodInvocationSuffix");
  const { parts, taint: prefixTaint, rootVar, isNewExprOf } = primaryPrefixInfo(prefix, env, ctx, rootIsCallee);
  let chainTaint = prefixTaint;
  let nameParts = [...parts];
  let receiverSoFar: string | undefined;
  const receiverOf = () => (nameParts.length >= 2 ? nameParts[nameParts.length - 2] : receiverSoFar);
  const isNewURL = isNewExprOf === "URL";
  const prefixIsThis = tokenKids(prefix, "This").length > 0;
  let calls = 0;

  for (const suffix of allNodes(primary, "primarySuffix")) {
    const dotId = firstTok(suffix, "Identifier");
    const hasDot = tokenKids(suffix, "Dot").length > 0;
    const invocation = firstNode(suffix, "methodInvocationSuffix");

    if (hasDot && dotId && !invocation) {
      // proof pass: `this.field` is state another method could have filled with input
      if (ctx.proof && prefixIsThis && calls === 0) chainTaint |= ALL;
      // `this.cmd` read back after `this.cmd = input` (this method, or another that stored it): the field's own taint
      if (prefixIsThis && calls === 0 && parts.length === 0 && nameParts.length === 0) {
        chainTaint |= (env.get(`this.${dotId.image}`) ?? 0) | (!ctx.localNames?.has(dotId.image) ? (ctx.sticky.get(dotId.image) ?? 0) : 0);
      }
      // A `.identifier` link with no immediate call -- extends the name for the NEXT call.
      receiverSoFar = nameParts[nameParts.length - 1];
      nameParts = [dotId.image];
      continue;
    }
    if (invocation) {
      const argList = firstNode(invocation, "argumentList");
      const args = argList ? allNodes(argList, "expression") : [];
      const tail = nameParts[nameParts.length - 1] ?? "";
      const calleeName = nameParts.join(".");
      const chainTaintBefore = chainTaint;
      const argMasks = args.map(a => taintMask(a, env, ctx));
      const anyArgMask = argMasks.reduce((m, x) => m | x, 0);

      // Known sanitizer/escaping call -- the value passes THROUGH minus only
      // the classes this sanitizer actually neutralizes (an HTML encoder
      // leaves SQL/command/path taint intact), checked BEFORE
      // source/append/format/propagating-param so a sanitized value can't be
      // re-tainted by one of those in this same call. Still reports the call
      // (onCall) for sink-matching/seeding consistency, but skips every
      // taint-increasing branch below.
      // `x.getClass().getName()` / `Foo.class.getName()`: the class's name, an identifier (a bare `getName()` is not -- it may be a user's name)
      const classNameCall = tail === "getName" && /(?:getClass\s*\(\s*\)|\.\s*class)\s*\.\s*getName\s*\(/.test(tokensText(primary));
      const clears = (classNameCall ? CLASS_NAME : null) ?? sanitizerClears("java", calleeName || tail, args.map(a => tokensText(a))) ?? (ctx.htmlEscapers.has(tail) ? classOf("xss") : null);
      if (clears !== null) {
        chainTaint = applyClears(chainTaintBefore | anyArgMask, clears);
        onCall?.({ calleeName, tail, rootVar, args, chainTaintBefore, node: suffix, isNewURL, isNewOf: isNewExprOf, receiverName: receiverOf(), prefix });
        calls++;
        nameParts = [];
        continue;
      }

      // Servlet API source: request.getParameter/getHeader/getParameterValues/getQueryString.
      // Struts: `ServletActionContext.getRequest().getParameter("c")` -- the request comes from the action context, not a variable
      if ((isRequestVar(rootVar, ctx) || (rootVar === "ServletActionContext" && calls >= 1)) && SERVLET_SOURCE_CALLS.has(tail)) {
        chainTaint = ALL;
      }
      // Vert.x (`ctx.request().getParam("x")`, `ctx.queryParam("x")`, `ctx.body().asString()`), JAX-RS UriInfo / HttpHeaders, Wicket request parameters
      if (rootVar && VERTX_SOURCE_CALLS.has(tail) && (isRequestVar(rootVar, ctx) || VERTX_CONTEXT_RE.test(rootVar) || VERTX_CONTEXT_TYPE_RE.test(ctx.varTypes.get(rootVar) ?? ""))) {
        chainTaint = ALL;
      }
      if (WICKET_SOURCE_CALLS.has(tail) && /\borg\.apache\.wicket\b/.test(ctx.content)) chainTaint = ALL;
      if ((tail === "get" || tail === "getValues" || tail === "getNamedKeys") && rootVar && ctx.varTypes.get(rootVar) === "PageParameters") chainTaint = ALL;
      // HTTP session attributes outlive the method: what one request stores (session.setAttribute("k", v)) another
      // reads back (session.getAttribute("k")). Kept like a field -- sticky, the file re-walked when it grows.
      if ((tail === "setAttribute" || tail === "getAttribute") && isSessionHolder(rootVar, calleeName, ctx)) {
        const key = `session:${(args[0] ? stringLiteralValue(args[0]) : null) ?? "*"}`;
        if (tail === "setAttribute" && args.length >= 2 && (argMasks[1] & ALL)) {
          const next = (ctx.sticky.get(key) ?? 0) | (argMasks[1] & ALL);
          if (next !== (ctx.sticky.get(key) ?? 0)) { ctx.sticky.set(key, next); ctx.stickyDirty = true; }
        }
        if (tail === "getAttribute") chainTaint |= (ctx.sticky.get(key) ?? 0) | (ctx.sticky.get("session:*") ?? 0);
      }
      // Network input: socket.getInputStream() / urlConnection.getInputStream() -- what the peer sends
      if (tail === "getInputStream" && rootVar && isNetworkStreamVar(rootVar, ctx)) {
        chainTaint = ALL;
      }
      // Static/utility carriers (Path.of, String.join, URLDecoder.decode, Base64...decode, URI.create, ...)
      // Reflection lookups and expression parsing do not DO anything: the Class / Method / Field / Expression they
      // return stays as attacker-chosen as the name or text it came from, and invoke / newInstance / getValue / Field.set
      // (see checkCallSink) are where that choice takes effect.
      if (REFLECTION_LOOKUP_TAILS.has(tail)) chainTaint |= anyArgMask;
      if (ARG_CARRYING_TAILS.has(tail) || ((tail === "get") && (rootVar === "Paths" || rootVar === "Path"))) {
        // map.getOrDefault(key, fallback): the result is an entry of the map or the fallback -- never the key
        // (a request-chosen id looked up in a fixed table of destinations returns one of those destinations).
        chainTaint |= tail === "getOrDefault" && args.length === 2 ? argMasks[1] : anyArgMask;
        // a decoder RESTORES what an earlier encoder/sanitizer cleared
        if ((tail === "decode" && /URLDecoder|Base64|Decoder/.test(calleeName || (rootVar ?? ""))) || tail === "decodeBase64") {
          chainTaint |= (anyArgMask >>> SHADOW) & ALL;
        }
      }
      // Container stores: `map.put(k, v)`, `list.add(x)` -- the receiver now holds the arguments
      if (MUTATOR_TAILS.has(tail) && rootVar) {
        const nextMask = (env.get(rootVar) ?? 0) | anyArgMask;
        env.set(rootVar, nextMask);
        recordFieldSticky(rootVar, anyArgMask, ctx);
      }
      // `f.apply(x)` on a local lambda variable: the lambda's body with its parameters bound to the arguments
      if (rootVar && FUNCTIONAL_TAILS.has(tail)) {
        const lam = ctx.lambdas.get(rootVar);
        if (lam) {
          chainTaint |= lambdaResultMask(lam, argMasks, env, ctx);
          // a sink INSIDE the lambda is reached when it is called with tainted arguments
          if (argMasks.some(m => (m & ALL) !== 0)) walkLambdaForSinks(lam, argMasks, env, ctx);
        }
        // calling a callback PARAMETER: (recall-biased) as tainted as what it is called with
        else if (ctx.currentParams?.has(rootVar)) chainTaint |= anyArgMask;
      }
      // fluent callbacks (thenApply / supplyAsync / map ...): the lambda sees the receiver value
      if (CALLBACK_TAILS.has(tail)) {
        for (const a of args) {
          const lam = soleLambda(a);
          if (lam) chainTaint |= lambdaResultMask(lam, [chainTaintBefore], env, ctx);
        }
      }
      // A lambda or method reference handed to a callback-taking call sees the receiver's elements: a sink inside
      // it (or inside the referenced local method) runs on tainted data when the receiver is tainted.
      if ((CALLBACK_TAILS.has(tail) || ELEMENT_CALLBACK_TAILS.has(tail)) && (chainTaintBefore & ALL)) {
        for (const a of args) {
          const lam = soleLambda(a);
          if (lam) { walkLambdaForSinks(lam, [chainTaintBefore], env, ctx); continue; }
          const ref = /^(this|[A-Za-z_]\w*)\s*::\s*([A-Za-z_]\w*)$/.exec(tokensText(a).replace(/\s+/g, ""));
          if (!ref) continue;
          const callees = resolveCalleesJava(ctx, { tail: ref[2], args: [a], receiver: ref[1] === "this" ? undefined : ref[1], self: ref[1] === "this" });
          for (const callee of callees) {
            const shape = callee.paramShapes[0];
            if (!shape) continue;
            const existing = ctx.seededParams.get(callee.key) ?? new Map<number, number>();
            existing.set(shape.index, (existing.get(shape.index) ?? 0) | (chainTaintBefore & ALL));
            ctx.seededParams.set(callee.key, existing);
            const surviving = ctx.propagatingParams.get(callee.key)?.get(shape.index);
            if (surviving) chainTaint |= chainTaintBefore & surviving;
          }
        }
      }
      // StringBuilder/StringBuffer .append() -- sticky, and propagate back onto the receiver variable.
      if (tail === "append") {
        chainTaint |= anyArgMask;
        if (rootVar) env.set(rootVar, (env.get(rootVar) ?? 0) | chainTaint);
      }
      // String.format(...) / "...".formatted(...) -- closes a real, confirmed gap.
      if (tail === "format" || tail === "formatted") {
        chainTaint |= anyArgMask;
      }
      // Same-file interprocedural, one hop: a call to a local method whose
      // return value is known (computeReturnTaintPropagatingJava) to depend
      // on SPECIFIC parameters -- e.g. executeQuery(buildQuery(uid)) where
      // buildQuery merely returns a tainted concatenation of uid and never
      // calls a sink itself. Only the arguments at the propagating indices
      // are checked, and only the classes that survive the callee's body.
      // The callee is resolved as a SYMBOL (overload by arity / argument types, class by receiver), and judged by ITS
      // summary; an unresolved overload set contributes the union of its members.
      const callees = resolveCalleesJava(ctx, { tail, args, receiver: receiverOf(), isNewOf: isNewExprOf, self: calls === 0 && nameParts.length === 1 && !receiverOf() });
      const propIdxs = callees.map(c => ({ callee: c, idx: ctx.propagatingParams.get(c.key) })).filter(x => !!x.idx) as Array<{ callee: LocalMethod; idx: Map<number, number> }>;
      if (propIdxs.length) {
        let m = 0;
        for (const { callee, idx } of propIdxs) {
          for (const [i, surviving] of idx) {
            // index -1: what it returns whatever it is passed (outside the proof pass: request input it reads itself;
            // the proof pass resolves -1 below, only for calls it can tie to this file)
            if (i === -1) { if (!ctx.proof) m |= surviving; continue; }
            const shape = callee.paramShapes[i];
            if (!shape) continue;
            for (const a of argsForShape(args, shape)) m |= taintMask(a, env, ctx) & surviving;
          }
        }
        if (m) chainTaint |= m;
      }
      // `fill(list, request.getParameter("c"))` where fill stores its second parameter into its first: the caller's `list` now holds it
      for (const callee of callees) {
        for (const fx of outParamEffectsJava(callee)) {
          const targetText = args[fx.target] ? tokensText(args[fx.target]).replace(/\s+/g, "") : "";
          if (/^[A-Za-z_]\w*$/.test(targetText) && args[fx.source]) env.set(targetText, (env.get(targetText) ?? 0) | taintMask(args[fx.source], env, ctx));
        }
      }
      // `withValue(request.getParameter("c"), v -> exec(v))`: a lambda handed to a local method that calls it with its other parameters
      for (const callee of callees) {
        for (const inv of callbackInvocationsJava(callee)) {
          const lam = args[inv.callbackParam] ? soleLambda(args[inv.callbackParam]) : undefined;
          if (!lam) continue;
          const fed = inv.feeds.reduce((acc, i) => acc | (args[i] ? taintMask(args[i], env, ctx) & ALL : 0), 0);
          if (fed) walkLambdaForSinks(lam, [fed, fed, fed], env, ctx);
        }
      }
      // A getter: a local method that returns a field of the class (`return cmd;` / `return this.cmd;`) returns whatever input some method stored in it
      if (ctx.sticky.size > 0) {
        for (const callee of callees) for (const field of returnedFieldsJava(callee, ctx)) chainTaint |= ctx.sticky.get(field) ?? 0;
      }
      // Cross-file: another class's method that returns request input -- `scr.getTheParameter("x")` on a
      // `SeparateClassRequest scr = new SeparateClassRequest(request)` (see computeJavaSourceMethods)
      if (ctx.sourceMethods?.size) {
        const recv = receiverOf();
        const owner = (calls === 0 ? isNewExprOf : undefined) ?? (recv ? ctx.varTypes.get(recv) ?? (/^[A-Z]/.test(recv) ? recv : undefined) : undefined);
        const fromSource = owner ? ctx.sourceMethods.get(`${owner.replace(/<.*$/, "").split(".").pop()}.${tail}`) : undefined;
        if (fromSource) chainTaint |= fromSource;
      }
      // Cross-file pass-through: `thing.doSomething(param)` on a receiver typed as a class or interface of the batch
      // whose method (every implementation of it, for an interface) returns what it is given.
      if (ctx.passMethods?.size) {
        const recv = receiverOf();
        const owner = (calls === 0 ? isNewExprOf : undefined) ?? (recv ? ctx.varTypes.get(recv) ?? (/^[A-Z]/.test(recv) ? recv : undefined) : undefined);
        const pass = owner ? ctx.passMethods.get(`${owner.replace(/<.*$/, "").split(".").pop()}.${tail}`) : undefined;
        if (pass) for (const [i, surviving] of pass) chainTaint |= (argMasks[i] ?? 0) & surviving;
      }

      // list.get(1) / map.get("keyA") on a collection whose literal slots are known: that slot's value, not the whole receiver
      const slotRead = calls === 0 && rootVar && receiverOf() === rootVar
        ? collectionOpJava(rootVar, tail, args, argMasks, startOf(suffix), ctx) : undefined;
      // the rest of the collection's taint is proven not to be this slot: recorded as cleared
      if (slotRead !== undefined) chainTaint = slotRead | (((env.get(rootVar!) ?? 0) & ALL & ~slotRead) << SHADOW);

      // proof pass: a method of this file (no receiver, `this.`, or an instance of a class declared here) is judged by
      // its pessimistic summary, including what it returns with no tainted argument (index -1: a field, an input);
      // any other call may return what it is given, and a no-argument getter/reader may return input.
      if (ctx.proof && slotRead === undefined) {
        const recv = receiverOf();
        const localTarget = callees.length > 0 && ((calls === 0 && nameParts.length === 1 && !recv) || prefixIsThis
          || (!!isNewExprOf && ctx.proof.localClasses.has(isNewExprOf)) || (!!recv && ctx.proof.localClasses.has(recv)));
        if (localTarget) chainTaint |= propIdxs.reduce((acc, x) => acc | (x.idx.get(-1) ?? 0), 0);
        else {
          chainTaint |= anyArgMask;
          // a reader/getter with no arguments, or a static one (`System.getenv("X")`, `Util.readInput(k)`) may
          // return outside input; an instance call on a local (`map.get(k)`, `s.getBytes()`) returns its receiver's
          const isStatic = (calls === 0 && !recv) || (!!rootVar && /^[A-Z]/.test(rootVar) && !ctx.localNames?.has(rootVar) && calls === 0);
          if ((args.length === 0 || isStatic) && PROOF_INPUT_TAIL_RE.test(tail)) chainTaint |= ALL;
          // `buf.write(tainted)`: what a local object is given, it may hand back later
          if (anyArgMask && rootVar && calls === 0 && ctx.localNames?.has(rootVar)) env.set(rootVar, (env.get(rootVar) ?? 0) | anyArgMask);
        }
      }

      // another class's method that returns only literals (`scr.getTheValue("x")` -> "bar"): a constant, whatever
      // its receiver was built from -- in the proof pass too
      if (ctx.constantMethods?.size) {
        const recv = receiverOf();
        const owner = (calls === 0 ? isNewExprOf : undefined) ?? (recv ? ctx.varTypes.get(recv) ?? (/^[A-Z]/.test(recv) ? recv : undefined) : undefined);
        if (owner && ctx.constantMethods.has(`${owner.replace(/<.*$/, "").split(".").pop()}.${tail}`)) chainTaint = 0;
      }

      // `execute(x)` / `super.execute(x)` / `this.execute(x)`: the first call of the chain, on no receiver.
      const selfCall = calls === 0 && nameParts.length === 1 && !receiverOf() && (parts.length === 1 || prefixIsThis);
      onCall?.({ calleeName, tail, rootVar, args, chainTaintBefore, node: suffix, isNewURL, isNewOf: isNewExprOf, receiverName: receiverOf(), selfCall, prefix, chainText: ctx.content.slice(startOf(primary), startOf(suffix)) });
      calls++;

      // Generic passthrough: any other call keeps existing chain taint sticky
      // (a normal method's return isn't assumed tainted just because some
      // unrelated argument was, mirroring astTaint.ts's own passthrough rule).
      nameParts = [];
      continue;
    }
  }
  return chainTaint;
}

interface CallInfo {
  calleeName: string; tail: string; rootVar: string | null; args: CstNode[];
  chainTaintBefore: number; node: CstNode; isNewURL: boolean; isNewOf: string | null;
  /** The name the method is called ON -- `svc` for `svc.find()` and `this.svc.find()`, `Svc` for `Svc.find()`. */
  receiverName?: string;
  /** A call to the class's own method: `execute(x)`, `super.execute(x)`, `this.execute(x)`. */
  selfCall?: boolean;
  /** The chain's first element (`new URL(x)` in `new URL(x).openStream()`). */
  prefix?: CstNode;
  /** The source text of the chain up to (not including) this call: `new SpelExpressionParser().parseExpression(e)` for the `.getValue()` after it. */
  chainText?: string;
}

function taintMask(node: CstNode, env: Env, ctx: EngineCtx): number {
  switch (node.name) {
    case "primary":
      return walkPrimaryChain(node, env, ctx);
    case "binaryExpression": {
      const operands = allNodes(node, "unaryExpression");
      const ops = tokenKids(node, "BinaryOperator");
      // Chevrotain flattens the whole precedence chain (+, comparisons,
      // instanceof, ...) into ONE binaryExpression production -- including
      // the degenerate case of a single non-binary operand (a bare `id`
      // reference parses as binaryExpression{unaryExpression:[id]} with
      // ZERO operator tokens, confirmed directly; this is not an edge case,
      // it's the common shape for anything that isn't a real `+`/comparison
      // chain). Only a present, non-"+" operator (comparison, instanceof,
      // bitwise) should block propagation -- no operator at all means this
      // is just a wrapper and MUST still recurse into its one operand.
      // arithmetic (`n * 4`, `n << 2`, `n - 1`) keeps only "the request chose this number"; a comparison / bitwise / instanceof yields nothing
      if (ops.length > 0 && !ops.some(t => t.image === "+")) {
        return ops.every(t => /^(?:\*|-|\/|%|<<|>>|>>>)$/.test(t.image)) ? operands.reduce((m, o) => m | (taintMask(o, env, ctx) & SinkClass.CONTROL), 0) : 0;
      }
      return operands.reduce((m, o) => m | taintMask(o, env, ctx), 0);
    }
    case "literal":
      return 0;
    case "conditionalExpression": {
      // `c ? a : b` -- the condition steers control and is NOT part of the value
      if (tokenKids(node, "QuestionMark").length === 0) {
        let m = 0;
        for (const key of Object.keys(node.children)) {
          for (const el of node.children[key]) {
            if (!isToken(el)) m |= taintMask(el as unknown as CstNode, env, ctx);
          }
        }
        return m;
      }
      // a constant condition (`(7 * 18) + num > 200 ? "safe" : param`): only the arm that runs
      const arms = allNodes(node, "expression");
      const cond = firstNode(node, "binaryExpression");
      const c = cond && arms.length === 2 ? constValueJava(cond, ctx) : undefined;
      if (typeof c === "boolean") {
        // the arm that can't run is positively proven not to reach here: its taint is recorded as cleared
        const taken = taintMask(c ? arms[0] : arms[1], env, ctx);
        const dead = taintMask(c ? arms[1] : arms[0], env, ctx) & ALL & ~taken;
        return taken | (dead << SHADOW);
      }
      return arms.reduce((m, e) => m | taintMask(e, env, ctx), 0);
    }
    case "switchStatement": {
      // A switch used as an EXPRESSION: value = union of the arm results, not the subject.
      let m = 0;
      const block = firstNode(node, "switchBlock");
      for (const rule of block ? allNodes(block, "switchRule") : []) {
        for (const c of allNodes(rule, "expression")) m |= taintMask(c, env, ctx);
      }
      for (const y of findAllNodes(node, "yieldStatement")) {
        const e = firstNode(y, "expression");
        if (e) m |= taintMask(e, env, ctx);
      }
      return m;
    }
    default: {
      // Generic fallback for the many transparent wrapper productions
      // (expression, conditionalExpression, unaryExpression, argumentList's
      // own expression wrapper, etc.) -- confirmed by direct parsing that
      // these nest as `expression -> conditionalExpression -> binaryExpression
      // -> unaryExpression -> primary` with no other meaningful content, so
      // recursing into every CstNode child and OR-combining is both correct
      // and avoids hand-enumerating each wrapper type. Deliberately
      // permissive (never de-taints), matching the "accept some imprecision
      // for recall" philosophy established in astTaint.ts.
      let m = 0;
      for (const key of Object.keys(node.children)) {
        for (const el of node.children[key]) {
          if (!isToken(el)) m |= taintMask(el, env, ctx);
        }
      }
      return m;
    }
  }
}

// ── Sink dispatch (invoked via walkPrimaryChain's onCall side-channel) ────

/** The part of a sink argument that carries the taint, as source text: for a `+` concatenation, the first
 * tainted operand; otherwise the whole expression. (nodeText is only the LEFTMOST TOKEN -- for
 * `"SELECT ... '" + id + "'"` that is the SQL literal, which then reads as the "untrusted input".) */
function culpritText(arg: CstNode, env: Env, ctx: EngineCtx): string {
  const bin = findAllNodes(arg, "binaryExpression")[0];   // pre-order: the argument's own top-level binary first
  const operands = bin ? ((bin.children as Record<string, CstNode[] | undefined>).unaryExpression ?? []) : [];
  if (operands.length > 1) {
    const tainted = operands.find(o => (taintMask(o, env, ctx) & ALL) !== 0);
    if (tainted) return tokensText(tainted);
  }
  return tokensText(arg);
}

/**
 * A call into ANOTHER class of the batch -- `userService.find(id)` on an injected/typed field, local or
 * parameter, or a static `UserService.find(id)` -- whose parameter reaches a sink inside that class (see
 * computeJavaMethodSinkFacts). Reported here, at the caller, with the callee's real sink in the trace.
 */
interface JavaImports { pkg: string; explicit: Map<string, string>; wildcard: string[] }
const importsCache = new WeakMap<CstNode, JavaImports>();
function javaImportsOf(root: CstNode): JavaImports {
  let out = importsCache.get(root);
  if (out) return out;
  out = { pkg: packageNameOf(root), explicit: new Map(), wildcard: [] };
  for (const d of findAllNodes(root, "importDeclaration")) {
    if (tokenKids(d, "Static").length > 0) continue;
    const ids = collectAllTokens(d).filter(t => t.tokenType?.name === "Identifier").map(t => t.image);
    if (ids.length === 0) continue;
    if (tokenKids(d, "Star").length > 0 || collectAllTokens(d).some(t => t.image === "*")) out.wildcard.push(ids.join("."));
    else out.explicit.set(ids[ids.length - 1], ids.slice(0, -1).join("."));
  }
  importsCache.set(root, out);
  return out;
}

const factOwnersCache = new WeakMap<object, Map<string, Set<string>>>();
/** simple class name -> the packages declaring a class of that name, read off the fully-qualified fact keys. */
function factOwnersOf(facts: ReadonlyMap<string, unknown>): Map<string, Set<string>> {
  let owners = factOwnersCache.get(facts);
  if (!owners) {
    owners = new Map();
    for (const key of facts.keys()) {
      const parts = key.split(".");
      if (parts.length < 3) continue;                       // a simple `Class.method` key carries no package
      const cls = parts[parts.length - 2];
      if (!/^[A-Z]/.test(cls)) continue;
      (owners.get(cls) ?? owners.set(cls, new Set()).get(cls)!).add(parts.slice(0, -2).join("."));
    }
    factOwnersCache.set(facts, owners);
  }
  return owners;
}

/**
 * The fact key for `Type.method` as seen from this file. A class name declared in several packages is resolved the way
 * the compiler does -- an explicit import, then the file's own package, then a wildcard import -- and left UNRESOLVED
 * (null) when none of those picks exactly one: guessing would report a flow into the wrong class, or hide one.
 */
function factKeyForCall(type: string, method: string, facts: ReadonlyMap<string, unknown>, ctx: EngineCtx): string | null {
  const simple = type.split(".").pop() ?? type;
  const pkgs = factOwnersOf(facts).get(simple);
  if (!pkgs || pkgs.size <= 1) return `${simple}.${method}`;
  if (type.includes(".")) { const pkg = type.split(".").slice(0, -1).join("."); return pkgs.has(pkg) ? `${pkg}.${simple}.${method}` : null; }
  const imp = ctx.root ? javaImportsOf(ctx.root) : undefined;
  const pick = imp?.explicit.get(simple) ?? (imp && pkgs.has(imp.pkg) ? imp.pkg : undefined)
    ?? (() => { const w = (imp?.wildcard ?? []).filter(x => pkgs.has(x)); return w.length === 1 ? w[0] : undefined; })();
  return pick && pkgs.has(pick) ? `${pick}.${simple}.${method}` : null;
}

function checkCrossFileCallJava(info: CallInfo, env: Env, ctx: EngineCtx) {
  const facts = ctx.crossFileFacts;
  const recv = info.receiverName;
  if (!facts || facts.size === 0 || !recv || recv === "this" || recv === "super") return;
  const type = ctx.varTypes.get(recv) ?? (/^[A-Z]/.test(recv) ? recv : undefined);
  if (!type) return;
  const key = factKeyForCall(type.replace(/<.*$/, ""), info.tail, facts, ctx);
  if (!key) return;                       // the simple name matches several classes and nothing here says which: unknown
  const list = facts.get(key);
  if (!list) return;
  for (const fact of list) {
    // the summarised overload must be one this call can reach (parameter count, varargs aware)
    if (fact.param?.arity !== undefined && !(fact.param.varargs ? info.args.length >= fact.param.arity - 1 : info.args.length === fact.param.arity)) continue;
    const bound = fact.isRest ? info.args.slice(fact.index) : info.args[fact.index] ? [info.args[fact.index]] : [];
    for (const a of bound) {
      const m = taintMask(a, env, ctx);
      if (!(m & fact.sinkClass)) {
        if (wasCleared(m, fact.sinkClass)) ctx.suppressed?.push({ id: fact.id, line: lineOf(info.node) });
        continue;
      }
      const line = lineOf(info.node);
      const dedupKey = `${fact.id}:${line}`;
      // one finding per fact id at this call -- the callee's other facts (an XSS beside a log write) still report
      if (ctx.seen.has(dedupKey)) break;
      ctx.seen.add(dedupKey);
      const source = culpritText(a, env, ctx);
      const via = fact.via.length > 1 ? ` (${fact.via.map(displayFnName).join(" -> ")})` : "";
      // The caller's path to this call (the generic builder closes on the call itself), then the callee's own.
      const callerTrace = buildBackwardTraceGeneric(ctx.filePath, info.node, source, key, {
        enclosingScope: () => ctx.currentBody ?? null, assignmentsIn: assignmentsInJava,
        position: startOf, line: lineOf, text: tokensText,
      });
      callerTrace[callerTrace.length - 1] = { ...callerTrace[callerTrace.length - 1], snippet: `${recv}.${info.tail}(...)` };
      const trace = crossFileTrace(callerTrace, key, fact);
      ctx.findings.push({
        id: fact.id as AstTaintJavaId, line, sourceExpr: source, sinkExpr: `${key}() -> ${fact.sinkExpr}`,
        detail: `Tainted expression '${source}' is passed to ${key}(...), which reaches ${fact.sinkExpr}(...) at ${fact.file}:${fact.line} [crosses file boundary via ${type}${via}] — real data-flow match across files, not a line-pattern guess`,
        trace,
        calleeSink: { file: fact.file, line: fact.line, sinkExpr: fact.sinkExpr, via: fact.via },
      });
      break;
    }
  }
}

// `execute` / `evaluate` are common method names: they are a JDBC / XPath sink only on a receiver that can be
// one. Never the class's own method (WebGoat's `super.execute(file, name, user)` was reported as SQL injection),
// and never a receiver whose declared type is something else (`service.evaluate(config)` as XPath injection).
// An undeclared receiver (a chained `conn.createStatement().execute(q)`, an injected field) still counts.
const SQL_RECEIVER_TYPE_RE = /Statement|Connection|Jdbc|EntityManager|Session|Query|DSLContext|DataSource/;
const XPATH_RECEIVER_TYPE_RE = /XPath/;
// DirContext / InitialDirContext / LdapContext / Spring's LdapTemplate / UnboundID's LDAPConnection
const LDAP_RECEIVER_TYPE_RE = /DirContext|Ldap|LDAP/;
function receiverMayBe(info: CallInfo, ctx: EngineCtx, typeRe: RegExp): boolean {
  if (info.selfCall) return false;
  const recv = info.receiverName;
  // A static call names its class: `FindXSS.search(term)` is FindXSS's own search, not an LDAP query.
  const type = recv ? (ctx.varTypes.get(recv) ?? (/^[A-Z]/.test(recv) ? recv : undefined)) : undefined;
  return type === undefined || typeRe.test(type);
}

// `pw` opened on a file (`new PrintWriter(logFile)`, a FileWriter...) writes to disk, not to the browser: WebGoat's
// XXE lesson logging a line to a file was reported as XSS. A writer from the response is still a sink.
function writesToFile(name: string, ctx: EngineCtx): boolean {
  const esc = name.replace(/[$]/g, "\\$&");
  const decl = new RegExp(`\\b${esc}\\s*=\\s*new\\s+(?:[\\w.]+\\.)?(?:PrintWriter|PrintStream|BufferedWriter|OutputStreamWriter)\\s*\\(\\s*([^;]*)`);
  for (const line of ctx.lines) {
    const m = decl.exec(line);
    if (m) return !/response|resp\b|res\b|getWriter|getOutputStream|System\.out/.test(m[1]);
    if (new RegExp(`\\b${esc}\\s*=\\s*new\\s+(?:[\\w.]+\\.)?(?:FileWriter|FileOutputStream)\\b`).test(line)) return true;
  }
  return false;
}

/**
 * Every value in `node` is a constant: string/number literals joined by `+`, and locals of the current method that
 * are only ever assigned literals (`data = "foo"; ... "where name='" + data + "'"`). Proves the sink safe, so the
 * regex layer's line-level SQL match is dropped too. A parameter or a field is never proven.
 */
function provenConstantJava(node: CstNode, ctx: EngineCtx): boolean {
  const toks: IToken[] = [];
  const visit = (n: CstNode) => {
    for (const key of Object.keys(n.children)) for (const el of n.children[key]) { if (isToken(el)) toks.push(el); else visit(el as unknown as CstNode); }
  };
  visit(node);
  if (toks.length === 0) return false;
  const body = ctx.currentBody ? tokensText(ctx.currentBody) : "";
  const LITERAL_RE = /^"(?:[^"\\]|\\.)*"$|^-?\d+$|^null$/;
  // `names = data.split("-")` / `s = t.trim()`: a constant transformed by a string method with constant arguments
  const STRING_METHOD_RE = /^([A-Za-z_]\w*)\s*\.\s*(?:split|trim|strip|toLowerCase|toUpperCase|substring|replace|toString)\s*\(\s*((?:"(?:[^"\\]|\\.)*"|-?\d+)(?:\s*,\s*(?:"(?:[^"\\]|\\.)*"|-?\d+))*)?\s*\)$/;
  const constantLocal = (name: string, depth: number): boolean => {
    if (depth > 4 || ctx.currentParams?.has(name) || ctx.classFieldNames.has(name)) return false;
    const assigned = [...body.matchAll(new RegExp(`(?<![\\w.])${name}\\s*(?:\\[\\s*\\])?\\s*=(?!=)\\s*([^;]*);`, "g"))].map(m => m[1].trim());
    return assigned.length > 0 && assigned.every(v => {
      if (LITERAL_RE.test(v)) return true;
      const call = STRING_METHOD_RE.exec(v);
      return !!call && constantLocal(call[1], depth + 1);
    });
  };
  let bracket = 0;
  for (const t of toks) {
    // names[i]: the index picks an element, it adds no text
    if (t.image === "[") { bracket++; continue; }
    if (t.image === "]") { bracket--; continue; }
    if (bracket > 0) continue;
    if (/Literal$|^TextBlock$/.test(t.tokenType.name) || t.image === "+" || t.image === "(" || t.image === ")") continue;
    if (t.tokenType.name !== "Identifier" || !constantLocal(t.image, 0)) return false;
  }
  return true;
}

/** A local / field / parameter declared as a socket or URL connection (`Socket socket`, `URLConnection c`). */
const NETWORK_STREAM_TYPE_RE = /^(?:java\.net\.)?(?:Socket|SSLSocket|URLConnection|HttpURLConnection|HttpsURLConnection|JarURLConnection)$/;
function isNetworkStreamVar(name: string, ctx: EngineCtx): boolean {
  if (NETWORK_STREAM_TYPE_RE.test(ctx.varTypes.get(name) ?? "")) return true;
  const body = ctx.currentBody ? tokensText(ctx.currentBody) : "";
  return new RegExp(`\\b(?:java\\.net\\.)?(?:Socket|SSLSocket|URLConnection|HttpURLConnection|HttpsURLConnection)\\s+${name}\\b`).test(body);
}

// ── Constant folding and literal-slot collections (the method being walked) ──

const constLocalsCache = new WeakMap<CstNode, Map<string, ConstVal>>();

/** Locals of the current method assigned exactly once, at their declaration, from a constant expression:
 * `int num = 106;`, `String guess = "ABC";`, `char switchTarget = guess.charAt(2);`. */
function constLocalsJava(ctx: EngineCtx): Map<string, ConstVal> {
  const body = ctx.currentBody;
  if (!body) return new Map();
  const cached = constLocalsCache.get(body);
  if (cached) return cached;
  const text = tokensText(body);
  const out = new Map<string, ConstVal>();
  for (const m of text.matchAll(/(?<=^|[;{}])\s*(?:final\s+)?(?:int|long|short|byte|char|String|boolean|double|float|var)\s+([A-Za-z_]\w*)\s*=\s*([^;]+);/g)) {
    const name = m[1];
    if (ctx.currentParams?.has(name) || ctx.classFieldNames.has(name)) continue;
    const writes = text.match(new RegExp(`(?<![\\w.])${name}\\s*(?:[-+*/%]?=(?!=)|\\+\\+|--)|(?:\\+\\+|--)\\s*${name}\\b`, "g"))?.length ?? 0;
    if (writes !== 1) continue;
    const v = evalConstExpr(m[2], n => out.get(n));
    if (v !== undefined) out.set(name, v);
  }
  constLocalsCache.set(body, out);
  return out;
}

/** The value of `node` when it is a compile-time constant of this method (see constLocalsJava), else undefined. */
function constValueJava(node: CstNode, ctx: EngineCtx): ConstVal | undefined {
  const locals = constLocalsJava(ctx);
  return evalConstExpr(tokensText(node), n => locals.get(n));
}

type CollOp = { kind: "add" | "addAt" | "remove" | "put" | "removeKey" | "poison"; idx?: number; key?: string; mask?: number };
const collOpsCache = new WeakMap<CstNode, Map<string, Map<number, CollOp>>>();
const collKindCache = new WeakMap<CstNode, Map<string, "list" | "map" | null>>();
const branchRangesCache = new WeakMap<CstNode, { loops: Array<[number, number]>; branches: Array<[number, number]> }>();
const LIST_CTOR_RE = /^new\s*(?:java\s*\.\s*util\s*\.\s*)?(?:ArrayList|LinkedList|Vector)\s*(?:<[^>]*>)?\s*\(\s*\)$/;
const MAP_CTOR_RE = /^new\s*(?:java\s*\.\s*util\s*\.\s*)?(?:HashMap|LinkedHashMap|TreeMap|Hashtable)\s*(?:<[^>]*>)?\s*\(\s*\)$/;

/** A local created empty in this method (`List<String> l = new ArrayList<>();`) and never reassigned. */
function collectionKindJava(name: string, ctx: EngineCtx): "list" | "map" | null {
  const body = ctx.currentBody;
  if (!body || ctx.currentParams?.has(name) || ctx.classFieldNames.has(name)) return null;
  let kinds = collKindCache.get(body);
  if (!kinds) collKindCache.set(body, kinds = new Map());
  if (kinds.has(name)) return kinds.get(name)!;
  const text = tokensText(body);
  const writes = [...text.matchAll(new RegExp(`(?<![\\w.])${name}\\s*=(?!=)\\s*([^;]+);`, "g"))].map(m => m[1].trim());
  const kind = writes.length !== 1 ? null : LIST_CTOR_RE.test(writes[0]) ? "list" : MAP_CTOR_RE.test(writes[0]) ? "map" : null;
  kinds.set(name, kind);
  return kind;
}

function branchRangesJava(body: CstNode) {
  let r = branchRangesCache.get(body);
  if (!r) {
    const range = (n: CstNode): [number, number] => [startOf(n), endOf(n)];
    r = {
      loops: ["whileStatement", "doStatement", "basicForStatement", "enhancedForStatement"].flatMap(k => findAllNodes(body, k)).map(range),
      // every expression is wrapped in a conditionalExpression node: only a real `?:` is a branch
      branches: [
        ...["ifStatement", "switchStatement", "tryStatement"].flatMap(k => findAllNodes(body, k)),
        ...findAllNodes(body, "conditionalExpression").filter(n => tokenKids(n, "QuestionMark").length > 0),
      ].map(range),
    };
    branchRangesCache.set(body, r);
  }
  return r;
}

/**
 * Record (idempotently, by source offset) a list/map operation on a literal-slot collection, or answer a read:
 * `list.get(1)` after `add("safe"); add(param); add("moresafe"); remove(0)` is "moresafe"'s mask; `map.get("keyA")`
 * is whatever the last `put("keyA", v)` stored. Returns the read's mask, or undefined (not a read, or unknowable).
 */
function collectionOpJava(rootVar: string, tail: string, args: CstNode[], argMasks: number[], at: number, ctx: EngineCtx): number | undefined {
  const kind = collectionKindJava(rootVar, ctx);
  const body = ctx.currentBody;
  if (!kind || !body) return undefined;
  let byVar = collOpsCache.get(body);
  if (!byVar) collOpsCache.set(body, byVar = new Map());
  let ops = byVar.get(rootVar);
  if (!ops) byVar.set(rootVar, ops = new Map());
  const intArg = (n: CstNode | undefined) => { const v = n ? constValueJava(n, ctx) : undefined; return typeof v === "number" && Number.isInteger(v) ? v : undefined; };
  const strArg = (n: CstNode | undefined) => { const v = n ? constValueJava(n, ctx) : undefined; return typeof v === "string" ? v : undefined; };
  let read: { idx?: number; key?: string } | null = null;
  if (kind === "list") {
    if (tail === "add" && args.length === 1) ops.set(at, { kind: "add", mask: argMasks[0] });
    else if (tail === "add" && args.length === 2 && intArg(args[0]) !== undefined) ops.set(at, { kind: "addAt", idx: intArg(args[0]), mask: argMasks[1] });
    else if (tail === "remove" && args.length === 1 && intArg(args[0]) !== undefined) ops.set(at, { kind: "remove", idx: intArg(args[0]) });
    else if (tail === "get" && args.length === 1 && intArg(args[0]) !== undefined) read = { idx: intArg(args[0]) };
    else if (MUTATOR_TAILS.has(tail) || /^(?:set|addAll|clear|remove\w*|replaceAll|sort|retainAll)$/.test(tail)) ops.set(at, { kind: "poison" });
  } else {
    if (tail === "put" && args.length === 2 && strArg(args[0]) !== undefined) ops.set(at, { kind: "put", key: strArg(args[0]), mask: argMasks[1] });
    else if (tail === "remove" && args.length === 1 && strArg(args[0]) !== undefined) ops.set(at, { kind: "removeKey", key: strArg(args[0]) });
    else if (tail === "get" && args.length === 1 && strArg(args[0]) !== undefined) read = { key: strArg(args[0]) };
    else if (MUTATOR_TAILS.has(tail) || /^(?:putAll|clear|remove|compute\w*|merge|putIfAbsent|replace\w*)$/.test(tail)) ops.set(at, { kind: "poison" });
  }
  if (!read) return undefined;
  // replay the operations before the read; one inside a loop, or in a branch the read isn't in, makes it unknowable
  const { loops, branches } = branchRangesJava(body);
  const inside = (p: number, [s, e]: [number, number]) => p >= s && p <= e;
  const before = [...ops].filter(([p]) => p < at).sort((a, b) => a[0] - b[0]);
  const list: number[] = [];
  const map = new Map<string, number>();
  for (const [p, op] of before) {
    if (op.kind === "poison" || loops.some(r => inside(p, r)) || branches.some(r => inside(p, r) && !inside(at, r))) return undefined;
    if (op.kind === "add") list.push(op.mask ?? 0);
    else if (op.kind === "addAt") { if (op.idx! > list.length) return undefined; list.splice(op.idx!, 0, op.mask ?? 0); }
    else if (op.kind === "remove") { if (op.idx! >= list.length) return undefined; list.splice(op.idx!, 1); }
    else if (op.kind === "put") map.set(op.key!, op.mask ?? 0);
    else if (op.kind === "removeKey") map.delete(op.key!);
  }
  if (kind === "list") return read.idx! < list.length ? list[read.idx!] : undefined;
  return map.has(read.key!) ? map.get(read.key!) : undefined;
}

// SLF4J / Log4j / commons-logging / java.util.logging write methods, on a receiver named like a logger
const JAVA_LOG_TAILS = new Set(["trace", "debug", "info", "warn", "error", "fatal", "severe", "warning", "fine", "finer", "finest", "config", "log"]);
const JAVA_LOGGER_RE = /^_?(?:\w*[Ll]ogger|[Ll]og|LOG|LOGGER)$/;

/** A session receiver by name or type, or `request.getSession().…` (the callee text carries the getSession call). */
function isSessionHolder(rootVar: string | null, calleeName: string, ctx: EngineCtx): boolean {
  const recv = rootVar ?? "";
  return /^(?:session|httpSession|sess)$/i.test(recv) || /HttpSession$/.test(ctx.varTypes.get(recv) ?? "") || /getSession\b/.test(calleeName);
}

/** XML parsers that resolve external entities unless configured not to. */
const XML_PARSER_TYPE_RE = /^(?:DocumentBuilder|SAXParser|XMLReader)$/;
/** Any of the standard hardening settings in the file: DOCTYPEs refused, secure processing, external DTDs/entities off. */

/** The method body containing source offset `pos` (or the whole file when none does: a field initialiser, a static block). */
function enclosingScopeJava(ctx: EngineCtx, pos: number): CstNode | undefined {
  if (!ctx.root) return undefined;
  let best: CstNode | undefined;
  for (const m of findAllNodes(ctx.root, "methodDeclaration")) {
    if (startOf(m) <= pos && pos <= endOf(m) && (!best || startOf(m) >= startOf(best))) best = m;
  }
  for (const c of findAllNodes(ctx.root, "constructorDeclaration")) {
    if (startOf(c) <= pos && pos <= endOf(c) && (!best || startOf(c) >= startOf(best))) best = c;
  }
  return best ?? ctx.root;
}

/**
 * Is the XML parser `parserVar`, used at `parsePos`, hardened against external entities? Judged for THIS instance: the
 * factory it was created from (`DocumentBuilder b = f.newDocumentBuilder()` -> `f`), configured BEFORE the parser was
 * created, or the parser itself (an XMLReader / SAXParser's reader) configured before this parse. Hardening of another
 * factory, in another method, or after the parser existed, protects nothing here. Protections recognised:
 * disallow-doctype-decl = true; FEATURE_SECURE_PROCESSING = true; ACCESS_EXTERNAL_DTD = ""; external-general-entities
 * AND external-parameter-entities = false. Anything unknown is NOT hardened.
 */
function xmlParserHardenedJava(parserVar: string, parsePos: number, ctx: EngineCtx): boolean {
  const scope = enclosingScopeJava(ctx, parsePos);
  if (!scope || !ctx.root) return false;
  // where the parser variable was created, and from which factory
  let createdAt = -1;
  let factory: string | null = null;
  const searchIn = (node: CstNode) => {
    for (const d of findAllNodes(node, "variableDeclarator")) {
      const id = firstNode(d, "variableDeclaratorId");
      if (!id || firstTok(id, "Identifier")?.image !== parserVar) continue;
      const init = firstNode(d, "variableInitializer");
      const m = init ? /^(\w+)\s*\.\s*(?:newDocumentBuilder|newSAXParser|getXMLReader)\s*\(/.exec(tokensText(init)) : null;
      if (startOf(d) < parsePos) { createdAt = startOf(d); factory = m ? m[1] : null; }
    }
  };
  searchIn(scope);
  if (createdAt < 0 && scope !== ctx.root) searchIn(ctx.root);   // a field: configured wherever its factory is
  const hardeningOn = (target: string, before: number): Set<string> => {
    const got = new Set<string>();
    const stmts = scope === ctx.root || createdAt < startOf(scope) ? findAllNodes(ctx.root!, "expressionStatement") : findAllNodes(scope, "expressionStatement");
    for (const st of stmts) {
      if (startOf(st) >= before) continue;
      const t = tokensText(st);
      const m = new RegExp("^" + target.replace(/[.*+?^${}()|[\]\\]/g, "\\$&") + "\\s*\\.\\s*(setFeature|setAttribute|setProperty|setExpandEntityReferences)\\s*\\((.*)\\)\\s*;?$").exec(t);
      if (!m) continue;
      const a = m[2];
      if (m[1] === "setFeature") {
        if (/disallow-doctype-decl["']?\s*,\s*true\b/.test(a)) got.add("doctype");
        if (/FEATURE_SECURE_PROCESSING\s*,\s*true\b/.test(a)) got.add("secure-processing");
        if (/external-general-entities["']?\s*,\s*false\b/.test(a)) got.add("general");
        if (/external-parameter-entities["']?\s*,\s*false\b/.test(a)) got.add("parameter");
      } else if (m[1] === "setAttribute" || m[1] === "setProperty") {
        if (/ACCESS_EXTERNAL_DTD\s*,\s*""/.test(a)) got.add("access-dtd");
      } else if (m[1] === "setExpandEntityReferences" && /^false\b/.test(a.trim())) got.add("no-expand");
    }
    return got;
  };
  const safe = (g: Set<string>) => g.has("doctype") || g.has("secure-processing") || g.has("access-dtd") || (g.has("general") && g.has("parameter"));
  if (factory && safe(hardeningOn(factory, createdAt))) return true;
  return safe(hardeningOn(parserVar, parsePos));
}

/** `request.getSession().setAttribute(...)`, or a receiver held as an HttpSession / named `session`. */
function isSessionReceiver(info: CallInfo, ctx: EngineCtx): boolean {
  const recv = info.rootVar ?? "";
  if (/^(?:session|httpSession|sess)$/i.test(recv) || /HttpSession$/.test(ctx.varTypes.get(recv) ?? "")) return true;
  return /getSession\s*\(\s*(?:true|false)?\s*\)\s*\.\s*(?:setAttribute|putValue)\s*\(/.test(ctx.lines[lineOf(info.node) - 1] ?? "");
}

/** java.io.File / java.nio.file.Path instance methods that act on the file system (as opposed to building or describing a path). */
const FILE_OPERATION_TAILS = new Set([
  "delete", "deleteOnExit", "exists", "isFile", "isDirectory", "isHidden", "listFiles", "list", "createNewFile", "mkdir", "mkdirs",
  "renameTo", "length", "canRead", "canWrite", "canExecute", "lastModified", "setReadable", "setWritable", "setLastModified",
]);

/** The initializer text of a local `name` in the method being walked ("" when unknown). */
function localInitText(name: string | null, ctx: EngineCtx): string {
  if (!name || !ctx.currentBody) return "";
  const init = collectLocalDeclInfo(ctx.currentBody).inits.get(name);
  return init ? tokensText(init) : "";
}
/** The lookup argument a reflection chain was built from (`Class.forName(cls)...` -> "cls"), for the finding's source. */
function reflectionLookupArg(text: string): string | undefined {
  return /\b(?:getField|getDeclaredField|getMethod|getDeclaredMethod|getDeclaredConstructor|getConstructor|forName|loadClass|parseExpression)\s*\(\s*([^,)]+?)\s*[,)]/.exec(text)?.[1];
}

const REFLECTION_LOOKUP_TAILS = new Set([
  "forName", "loadClass", "getMethod", "getDeclaredMethod", "getField", "getDeclaredField", "getConstructor", "getDeclaredConstructor",
  "parseExpression", "parseRaw",
]);

function checkCallSink(info: CallInfo, env: Env, ctx: EngineCtx) {
  checkCrossFileCallJava(info, env, ctx);
  const { tail, rootVar, args, chainTaintBefore, node, calleeName } = info;
  const argMasks = args.map(a => taintMask(a, env, ctx));
  const combined = chainTaintBefore | argMasks.reduce((m, x) => m | x, 0);
  const firstTaintedIdx = argMasks.findIndex(m => (m & ALL) !== 0);
  const sourceExpr = firstTaintedIdx >= 0 ? culpritText(args[firstTaintedIdx], env, ctx) : calleeName;

  // One sink per call: a hit emits; a value that was tainted for this sink's
  // class but positively cleared by a sanitizer records a suppression
  // instead (for the regex-layer veto). Each sink is gated on ITS class, so
  // an HTML encoder no longer hides a SQL/command/path sink.
  const fire = (id: AstTaintJavaId, mask: number = combined, source: string = sourceExpr, sink: string = calleeName) => {
    const cls = classOf(id);
    if (mask & cls) emit(ctx, id, node, source, sink);
    else if (wasCleared(mask, cls)) ctx.suppressed?.push({ id, line: lineOf(node) });
  };

  // Only the argument(s) that can be exploited: the SQL text (never bound parameters -- including the ones
  // setString() put on a PreparedStatement receiver), the command string, the redirect location, the URL of
  // a request (not its body), the path of a file operation (not the bytes written).
  const fireArgs = (id: AstTaintJavaId, idxs: readonly number[]) => {
    const present = idxs.filter(i => i < args.length);
    if (present.length === 0) return;
    const mask = present.reduce((m, i) => m | argMasks[i], 0);
    const culprit = present.find(i => argMasks[i] & ALL) ?? present[0];
    fire(id, mask, culpritText(args[culprit], env, ctx));
    // Tainted data only in an argument that can't be exploited here (a bound parameter, the bytes written):
    // a positive proof for this sink, so the regex layer's line-level duplicate is dropped too.
    if (!(mask & classOf(id)) && args.some((_, i) => !present.includes(i) && (argMasks[i] & ALL))) {
      ctx.suppressed?.push({ id, line: lineOf(node) });
    } else if (!(mask & ALL) && present.every(i => provenConstantJava(args[i], ctx))) {
      ctx.suppressed?.push({ id, line: lineOf(node) });
    }
    if (ctx.proof && !(mask & ALL)) recordProofJava(id, present.map(i => args[i]), node, ctx);
  };

  // ByteBuffer.allocate(n) / "x".repeat(n) / Arrays.copyOf(a, n) / Collections.nCopies(n, x) / Array.newInstance(T, n) / list.ensureCapacity(n) / in.readNBytes(n)
  const sizeAt = (/^(?:allocate|allocateDirect)$/.test(tail) && /Buffer\.\w+$/.test(calleeName)) || /^(?:repeat|ensureCapacity|readNBytes)$/.test(tail) || (tail === "nCopies" && rootVar === "Collections") ? 0
    : (/^(?:copyOf|copyOfRange)$/.test(tail) && rootVar === "Arrays") || (tail === "newInstance" && rootVar === "Array") ? 1 : -1;
  if (sizeAt >= 0 && args[sizeAt] && isSizeTaint(argMasks[sizeAt])) {
    emit(ctx, "integer-overflow", node, culpritText(args[sizeAt], env, ctx), calleeName, undefined, sizeDetailJava(culpritText(args[sizeAt], env, ctx), `${calleeName}(...)`));
  }

  const sinkModel = sinkModelFor("java", rootVar ? `${rootVar}.${tail}` : tail);
  if ((tail === "executeQuery" || tail === "executeUpdate" || tail === "execute") && receiverMayBe(info, ctx, SQL_RECEIVER_TYPE_RE)) {
    fireArgs("sql-injection", [0]);
  } else if ((tail === "query" || tail === "update") && /jdbcTemplate/i.test(rootVar ?? "")) {
    fireArgs("sql-injection", [0]);
  } else if (tail === "command" && args.length > 0 && rootVar && (ctx.varTypes.get(rootVar) ?? "") === "ProcessBuilder") {
    // pb.command(argList) / pb.command("sh", "-c", x): the same rules as new ProcessBuilder(...)
    checkProcessBuilderArgs(args, argMasks, (id, _sink, idxs) => fireArgs(id, idxs ?? [0]));
  } else if (tail === "exec" && rootVar !== null) {
    // exec(command[, envp[, dir]]): the command, and the environment when the request controls a whole
    // entry (LD_PRELOAD=..., PATH=..., BASH_ENV=...) or a loader variable's value -- either chooses what
    // runs. A request value filling in a harmless "NAME=" entry, or the working directory, chooses nothing.
    if (!(argMasks[0] & ALL) && args.length >= 2 && (argMasks[1] & classOf("command-injection")) && !envArgValueOnly(args[1], env, ctx)) {
      fire("command-injection", argMasks[1], culpritText(args[1], env, ctx), `${calleeName} (environment)`);
    } else {
      fireArgs("command-injection", [0]);
    }
  } else if (tail === "setEscapeModelStrings" && args.length === 1 && /^\s*false\s*$/.test(tokensText(args[0])) && (chainTaintBefore & classOf("xss"))) {
    // Wicket: a Label / component whose model holds request input, with the HTML escaping of its markup switched off
    fire("xss", chainTaintBefore, "component model", `${calleeName}(false)`);
  } else if (tail === "sendRedirect") {
    fireArgs("open-redirect", [0]);
  } else if (tail === "getRequestDispatcher" && args.length === 1) {
    // request.getRequestDispatcher(target).forward(...): a server-side redirect whose target the request chooses -- it reaches
    // pages and resources the client could not request directly (WEB-INF/*, admin views). Same family as sendRedirect.
    fireArgs("open-redirect", [0]);
  } else if (tail === "header" && args.length >= 2 && /^location$/i.test(stringLiteralValue(args[0]) ?? "")) {
    // Spring's fluent ResponseEntity.status(...).header("Location", next).build()
    // -- a modern REST idiom for redirects, distinct from the classic
    // Servlet response.sendRedirect(...) above but an equally real sink.
    fire("open-redirect", argMasks[1], culpritText(args[1], env, ctx));
  } else if (sinkModel && !sinkModel.model.args.select) {
    // RestTemplate.getForObject(url, ...) and the like (models/sinks.ts)
    fireArgs(sinkModel.model.rule as AstTaintJavaId, sinkModel.positions);
  } else if (sinkModel?.model.args.select === "url-receiver") {
    // openConnection/openStream chained on `new URL(x)`, or on a URL held in a variable (`URL u = new URL(x);
    // u.openConnection()`) whose taint arrives as the receiver's.
    // the source is the `new URL(x)` the call is chained on (the trace follows x), not the method name
    const id = sinkModel.model.rule as AstTaintJavaId;
    if (info.isNewURL) fire(id, combined, info.prefix ? tokensText(info.prefix) : sourceExpr);
    else if (rootVar && (chainTaintBefore & classOf(id))) fire(id, chainTaintBefore, rootVar);
  } else if (rootVar === "Files" && ["readString", "readAllBytes", "write", "newInputStream", "newOutputStream", "delete"].includes(tail)) {
    fireArgs("path-traversal", [0]);
  } else if (tail === "search" && receiverMayBe(info, ctx, LDAP_RECEIVER_TYPE_RE)) {
    // DirContext.search(name, filter[, filterArgs | controls]): the filter only -- filterArgs are the bound
    // ({0}) form, the safe way to put values in a filter.
    fireArgs("ldap-injection", args.length >= 2 ? [1] : [0]);
  } else if (tail === "evaluate" && receiverMayBe(info, ctx, XPATH_RECEIVER_TYPE_RE)) {
    // XPath.evaluate(expression, item[, returnType]): the expression only.
    fireArgs("xpath-injection", [0]);
  } else if (tail === "body" && hasHtmlTagNearby(ctx.lines, lineOf(node))) {
    fire("xss");
  } else if (JAVA_LOG_TAILS.has(tail) && JAVA_LOGGER_RE.test(info.receiverName ?? rootVar ?? "")) {
    // log.warn("login failed for " + user) / IO.logger.log(Level.WARNING, msg): a CR/LF in it forges a separate entry
    fireArgs("log-injection", args.map((_, i) => i));
  } else if ((tail === "setAttribute" || tail === "putValue") && args.length >= 2 && isSessionReceiver(info, ctx)) {
    // session.setAttribute(name, value): request data stored as server-side state that later code trusts
    fireArgs("trust-boundary", [0, 1]);
  } else if (tail === "parse" && args.length > 0 && XML_PARSER_TYPE_RE.test(ctx.varTypes.get(rootVar ?? "") ?? "") && !xmlParserHardenedJava(rootVar!, startOf(node), ctx)) {
    // DocumentBuilder.parse / SAXParser.parse / XMLReader.parse of request data with external entities left on
    // (the JDK default): a DOCTYPE in the input reads local files or makes requests
    fireArgs("xxe", [0]);
  }

  // ── Additional sinks (independent of the else-if chain above) ─────────────────
  const arg0 = args[0];
  // SQL: statement/query factories and String.format around SQL text
  if (["prepareStatement", "prepareCall", "createQuery", "createNativeQuery", "queryForObject", "queryForList", "queryForMap", "batchUpdate", "addBatch"].includes(tail) && arg0) {
    fire("sql-injection", argMasks[0], nodeText(arg0));
    if (!(argMasks[0] & ALL) && provenConstantJava(arg0, ctx)) ctx.suppressed?.push({ id: "sql-injection", line: lineOf(node) });
    if (ctx.proof && !(argMasks[0] & ALL)) recordProofJava("sql-injection", [arg0], node, ctx);
  }
  if (tail === "format" && rootVar === "String" && args.length >= 2 && SQL_START_RE.test(literalStringOf(arg0) ?? "")) {
    fire("sql-injection", argMasks.slice(1).reduce((m, x) => m | x, 0), culpritText(args[1], env, ctx), "String.format");
  }
  // HTTP header injection: response.setHeader(name, value) and header-shaped map puts
  if (["setHeader", "addHeader", "setIntHeader", "setDateHeader", "addDateHeader"].includes(tail) && args.length >= 2) {
    fire("header-injection", argMasks[0] | argMasks[1], culpritText(args[1], env, ctx));
  } else if ((tail === "put" || tail === "add" || tail === "set" || tail === "header") && args.length >= 2) {
    // A name that is also an everyday data key (origin, host, link...) counts only on something that holds
    // headers (`headers.add(...)`, an HttpHeaders, a builder's .header(...)): WebAuthn's
    // clientData.put("origin", o) is JSON, not a response header. Header-only names (X-*, Content-*) count anywhere.
    const key = literalStringOf(arg0);
    const recv = info.receiverName ?? rootVar ?? "";
    const holdsHeaders = tail === "header" || /header/i.test(recv) || /Header/.test(ctx.varTypes.get(recv) ?? "");
    if (key && HTTP_HEADER_NAME_RE.test(key) && (holdsHeaders || !DATA_KEY_HEADER_NAME_RE.test(key))) {
      fire("header-injection", argMasks[1], culpritText(args[1], env, ctx));
    }
  }
  // path traversal: the java.nio.file.Files surface and java.io.File operations. Path.of / Paths.get / new File only
  // BUILD a path (taint passes through them); the operation that finally touches the filesystem is the sink.
  if (FILE_OPERATION_TAILS.has(tail) && (info.isNewOf === "File" || /^(?:File|Path)$/.test(ctx.varTypes.get(rootVar ?? "") ?? "")) && (chainTaintBefore & classOf("path-traversal"))) {
    fire("path-traversal", chainTaintBefore, rootVar ?? "new File");
  }
  if (rootVar === "Files" && ["writeString", "readAllLines", "lines", "copy", "move", "createFile", "createDirectories", "newBufferedReader", "newBufferedWriter", "list", "walk", "deleteIfExists", "exists"].includes(tail)) {
    // copy/move(source, target) take two paths -- except copy(InputStream, target), whose source is data.
    const sourceIsStream = tail === "copy" && !!args[0] && /InputStream|getInputStream\s*\(\s*\)|^(?:in|is|input|stream)$/.test(tokensText(args[0]));
    fireArgs("path-traversal", tail === "copy" || tail === "move" ? (sourceIsStream ? [1] : [0, 1]) : [0]);
  }
  // SSRF: java.net.http, name resolution -- the whole call, receiver chain included (models/sinks.ts)
  if (sinkModel?.model.args.select === "all-arguments") fire(sinkModel.model.rule as AstTaintJavaId);
  // deserialization: new ObjectInputStream(<tainted>).readObject(), XStream, SnakeYAML
  // (the source is the stream variable when there is one, so the trace can follow it back to the request)
  if ((tail === "readObject" || tail === "readUnshared") && (chainTaintBefore & ALL)) fire("insecure-deserialization", chainTaintBefore, rootVar ?? "ObjectInputStream", tail);
  if (tail === "fromXML" && arg0) fire("insecure-deserialization", argMasks[0], nodeText(arg0));
  if ((tail === "load" || tail === "loadAs") && arg0 && (info.isNewOf === "Yaml" || ctx.varTypes.get(rootVar ?? "") === "Yaml")) {
    fire("insecure-deserialization", argMasks[0], nodeText(arg0));
  }
  // code execution: script engines evaluate their argument; SpEL / reflection take effect only when the parsed
  // expression is EVALUATED or the looked-up method / class is INVOKED / INSTANTIATED -- the lookup alone runs nothing
  if (tail === "eval" && arg0) fire("eval-exec", argMasks[0], nodeText(arg0));
  const evalClass = classOf("eval-exec");
  const chosenByAttacker = (chainTaintBefore & evalClass) !== 0;
  const reflectionText = `${calleeName} ${info.chainText ?? ""} ${localInitText(rootVar, ctx)}`;
  if (chosenByAttacker && (tail === "invoke" || tail === "newInstance" || tail === "newProxyInstance")
      && (/^(?:Method|Constructor|Class)$/.test(ctx.varTypes.get(rootVar ?? "") ?? "") || /\b(?:getMethod|getDeclaredMethod|getDeclaredConstructor|getConstructor|forName|loadClass)\b/.test(reflectionText))) {
    fire("eval-exec", chainTaintBefore, reflectionLookupArg(reflectionText) ?? rootVar ?? calleeName);
  }
  if (chosenByAttacker && /^(?:getValue|getValueType|setValue)$/.test(tail)
      && (/^(?:Expression|SpelExpression)$/.test(ctx.varTypes.get(rootVar ?? "") ?? "") || /\bparseExpression\b/.test(reflectionText))) {
    fire("eval-exec", chainTaintBefore, reflectionLookupArg(reflectionText) ?? rootVar ?? calleeName);
  }
  // writing through an attacker-chosen Field is the mass-assignment (the lookup alone is not)
  if ((chainTaintBefore & classOf("mass-assignment")) !== 0 && /^set(?:Boolean|Byte|Char|Double|Float|Int|Long|Short|Accessible)?$/.test(tail) && tail !== "setAccessible"
      && (/^Field$/.test(ctx.varTypes.get(rootVar ?? "") ?? "") || /\b(?:getField|getDeclaredField)\b/.test(reflectionText))) {
    fire("mass-assignment", chainTaintBefore, reflectionLookupArg(reflectionText) ?? rootVar ?? calleeName);
  }
  // regex built from user input
  if (arg0 && ((rootVar === "Pattern" && (tail === "compile" || tail === "matches")) ||
               // String.matches(regex) takes ONE argument; passwordEncoder.matches(raw, encoded) is a hash comparison
               (rootVar !== "Pattern" && ((tail === "matches" && args.length === 1) || tail === "replaceAll" || tail === "replaceFirst" || tail === "split")))) {
    fire("redos", argMasks[0], nodeText(arg0));
  }
  // template with attacker-controlled TEXT: template.replace("${user}", user)
  if ((tail === "replace" || tail === "replaceAll") && arg0 && TEMPLATE_PLACEHOLDER_RE.test(literalStringOf(arg0) ?? "")) {
    fire("ssti", chainTaintBefore, rootVar ?? "template", tail);
  }
  // secret compared with equals(): a timing oracle
  if ((tail === "equals" || tail === "equalsIgnoreCase") && args.length === 1) {
    const argName = tokensText(arg0).split(".").pop()!.replace(/\(\)$/, "");
    const rootIsSecret = !!rootVar && SECRET_NAME_JAVA_RE.test(rootVar);
    if (((chainTaintBefore & ALL) && SECRET_NAME_JAVA_RE.test(argName)) || (rootIsSecret && (argMasks[0] & ALL))) {
      emit(ctx, "timing-attack", node, (chainTaintBefore & ALL) ? (rootVar ?? "value") : nodeText(arg0), "equals", undefined,
        "A secret is compared to attacker-supplied input with equals() — use MessageDigest.isEqual (constant time)");
    }
  }
  // weak digest
  if (tail === "getInstance" && (rootVar === "MessageDigest" || /MessageDigest\.getInstance$/.test(calleeName)) &&
      /^(?:MD5|MD2|MD4|SHA-?1)$/i.test(literalStringOf(arg0) ?? "")) {
    emit(ctx, "weak-crypto", node, literalStringOf(arg0) ?? "", "MessageDigest.getInstance", undefined,
      `MessageDigest.getInstance("${literalStringOf(arg0)}") is a broken/weak hash — use SHA-256+ (and a slow KDF such as bcrypt/Argon2 for passwords)`);
  }
  // servlet writer / print stream
  if (["println", "print", "write", "append", "printf", "format"].includes(tail) && /^(?:response|resp|res|out|writer|pw|printWriter)$/i.test(rootVar ?? "") && arg0 &&
      !writesToFile(rootVar!, ctx)) {
    // printf / format write the format string AND every argument it formats (`out.format(Locale.US, "%s", obj)`)
    const all = tail === "printf" || tail === "format";
    const mask = all ? argMasks.reduce((m, x) => m | x, 0) : argMasks[0];
    const culprit = all ? args[argMasks.findIndex(x => x & ALL)] ?? arg0 : arg0;
    fire("xss", mask, culpritText(culprit, env, ctx));
  }
  // for (var e : tainted.entrySet()) t.put(e.getKey(), e.getValue()): the request decides which keys are set
  if (tail === "put" && args.length === 2 && ctx.entryLoopVars.some(v => tokensText(arg0) === `${v}.getKey()` && tokensText(args[1]) === `${v}.getValue()`)) {
    emit(ctx, "mass-assignment", node, nodeText(arg0), "Map.put", undefined,
      "Every entry of an attacker-controlled map is copied onto the target — the client decides which keys (role, admin, ...) get set; copy an explicit allowlist");
  }

  // Insecure deserialization: <var>.readObject() where <var> was declared
  // ObjectInputStream-typed and its OWN construction was built from tainted
  // data (tracked via env at the localVariableDeclaration site below).
  if (tail === "readObject" && rootVar && ctx.varTypes.get(rootVar) === "ObjectInputStream") {
    fire("insecure-deserialization", env.get(rootVar) ?? 0, rootVar, "readObject");
  }
}

// Environment variables whose value alone picks code to load or run (a library, a search path, a startup file).
const LOADER_ENV_VARS = /^(?:PATH|LD_\w+|DYLD_\w+|BASH_ENV|ENV|SHELLOPTS|BASHOPTS|PS4|IFS|PROMPT_COMMAND|PYTHON\w*|PERL5\w*|PERLLIB|RUBY\w*|NODE_OPTIONS|NODE_PATH|JAVA_TOOL_OPTIONS|_JAVA_OPTIONS|JDK_JAVA_OPTIONS|CLASSPATH|GIT_\w+|PAGER|EDITOR|VISUAL)$/;

/** Every tainted element of this array initializer is `"NAME=" + ...` with a literal, non-loader NAME. */
function envEntriesValueOnly(arrayInit: CstNode, env: Env, ctx: EngineCtx): boolean {
  return findAllNodes(arrayInit, "expression").every(e => {
    if (!(taintMask(e, env, ctx) & ALL)) return true;
    const first = collectAllTokens(e)[0];
    const m = first && (first as IToken).tokenType?.name === "StringLiteral" ? /^"([A-Za-z_]\w*)=/.exec(first.image) : null;
    return !!m && !LOADER_ENV_VARS.test(m[1]);
  });
}

/** The envp argument of exec(): a local array known to be value-only, or an inline `new String[]{...}` that is. */
function envArgValueOnly(arg: CstNode, env: Env, ctx: EngineCtx): boolean {
  const name = bareIdentifierOf(arg);
  if (name !== null) return ctx.envValueOnly?.has(name) ?? false;
  const init = findAllNodes(arg, "arrayInitializer")[0];
  return init ? envEntriesValueOnly(init, env, ctx) : false;
}

const SHELL_PROGRAMS_JAVA =/^(?:(?:\/usr)?\/bin\/)?(?:sh|bash|zsh|dash|ksh)$|^(?:cmd|cmd\.exe|powershell|powershell\.exe|pwsh)$/i;
const SHELL_COMMAND_FLAGS_JAVA = /^(?:-c|\/c|\/k|-command|-encodedcommand)$/i;

/**
 * `new ProcessBuilder(program, arg1, ...)` runs no shell: each element is passed to the program verbatim. So:
 * a tainted PROGRAM (or a single List/array argument, whose contents we can't see) is command injection; a
 * tainted element after an explicit shell + `-c` is command injection too; any other tainted element is at
 * most ARGUMENT injection (it can start with `-`), and not even that after a literal `--`.
 */
function checkProcessBuilderArgs(
  args: CstNode[], argMasks: number[], fire: (id: AstTaintJavaId, sink: string, idxs?: readonly number[]) => void,
) {
  if (args.length <= 1) { fire("command-injection", "new ProcessBuilder", [0]); return; }
  const lit = args.map(a => literalStringOf(a));
  fire("command-injection", "new ProcessBuilder", [0]);
  const shellAt = lit[0] !== null && SHELL_PROGRAMS_JAVA.test(lit[0] ?? "")
    ? lit.findIndex((s, i) => i > 0 && s !== null && SHELL_COMMAND_FLAGS_JAVA.test(s)) : -1;
  if (shellAt > 0) { fire("command-injection", "new ProcessBuilder", args.map((_, i) => i).filter(i => i > shellAt)); return; }
  const endOfOptions = lit.findIndex((s, i) => i > 0 && s === "--");
  const exposed = args.map((_, i) => i).filter(i => i > 0 && (endOfOptions < 0 || i < endOfOptions) && (argMasks[i] & ALL));
  if (exposed.length) fire("argument-injection", "new ProcessBuilder", exposed);
}

/** `new ProcessBuilder(...)`/`new File(...)`/`new FileInputStream(...)`/`new FileOutputStream(...)` -- the constructor call itself is the sink, no chained method needed. */
const isSizeTaint = (m: number) => (m & SinkClass.CONTROL) !== 0 && (m & INJECTION) === 0;
/** What a request-chosen size does when it reaches an allocator: one request can exhaust memory (or wrap negative). */
function sizeDetailJava(src: string, sink: string): string {
  return `Attacker-controlled size '${src.slice(0, 60)}' is handed to ${sink} with no upper bound checked first — one request can exhaust the heap (or overflow to a negative size); cap it (if (n > MAX) ...) or use Math.min`;
}
const SIZED_CONSTRUCTORS_JAVA = /^(?:ArrayList|Vector|ArrayDeque|HashMap|LinkedHashMap|HashSet|LinkedHashSet|ConcurrentHashMap|StringBuilder|StringBuffer|ByteArrayOutputStream|CharArrayWriter|PriorityQueue|BitSet)$/;

function checkNewExpressionSink(prefix: CstNode, env: Env, ctx: EngineCtx, primaryNode: CstNode) {
  const newExpr = firstNode(prefix, "newExpression");
  if (!newExpr) return;
  // new byte[n] / new int[a][b]: the dimension is the size
  const arrayNew = firstNode(newExpr, "arrayCreationExpression");
  if (arrayNew) {
    for (const dim of findAllNodes(arrayNew, "dimExpr")) {
      const e = firstNode(dim, "expression");
      if (e && isSizeTaint(taintMask(e, env, ctx))) { emit(ctx, "integer-overflow", primaryNode, culpritText(e, env, ctx), "new array", undefined, sizeDetailJava(culpritText(e, env, ctx), "an array allocation")); break; }
    }
    return;
  }
  const uc = firstNode(newExpr, "unqualifiedClassInstanceCreationExpression");
  if (!uc) return;
  const className = extractInstantiatedClassName(uc);
  if (!className) return;
  const argList = firstNode(uc, "argumentList");
  const args = argList ? allNodes(argList, "expression") : [];
  const argMasks = args.map(a => taintMask(a, env, ctx));
  // Any bit (taint OR shadow) counts: a value that was tainted and then
  // sanitized must still reach `fire` so the suppression gets recorded.
  const firstIdx = argMasks.findIndex(m => m !== 0);
  if (firstIdx < 0) return;
  if (SIZED_CONSTRUCTORS_JAVA.test(className) && args.length >= 1 && isSizeTaint(argMasks[0])) {
    emit(ctx, "integer-overflow", primaryNode, culpritText(args[0], env, ctx), `new ${className}`, undefined, sizeDetailJava(culpritText(args[0], env, ctx), `new ${className}(...)`));
  }
  // `idxs` = the constructor arguments that can be exploited (all of them when omitted).
  const fire = (id: AstTaintJavaId, sink: string, idxs?: readonly number[]) => {
    const cls = classOf(id);
    const checked = (idxs ?? args.map((_, i) => i)).filter(i => i < args.length);
    const combined = checked.reduce((m, i) => m | argMasks[i], 0);
    const culprit = checked.find(i => argMasks[i] & cls) ?? checked[0] ?? firstIdx;
    if (combined & cls) emit(ctx, id, primaryNode, culpritText(args[culprit], env, ctx), sink);
    // cleared by a sanitizer, or tainted only in arguments that can't be exploited here (see fireArgs)
    else if (wasCleared(combined, cls) || args.some((_, i) => !checked.includes(i) && (argMasks[i] & ALL))) {
      ctx.suppressed?.push({ id, line: lineOf(primaryNode) });
    }
  };
  if (className === "ProcessBuilder") checkProcessBuilderArgs(args, argMasks, fire);
  // new File(parent, child) only BUILDS a path (see FILE_OPERATION_TAILS for where it becomes a sink); the streams /
  // readers / writers open it, taking (file[, append|mode]).
  if (className === "FileInputStream" || className === "FileOutputStream" ||
      className === "FileReader" || className === "FileWriter" || className === "RandomAccessFile") {
    fire("path-traversal", `new ${className}`, [0]);
  }
  // new Socket(host, port), auth0 jwks-rsa's key URL (models/sinks.ts)
  const sinkModel = sinkModelFor("java", `new ${className}`);
  if (sinkModel) fire(sinkModel.model.rule as AstTaintJavaId, `new ${className}`, sinkModel.positions);
  if (className === "BasicDBObject") fire("nosql-injection", "new BasicDBObject");
  // Spring MVC redirects: new RedirectView(url), and a view name of "redirect:" + url (WebGoat's open-redirect
  // lesson) -- the request decides where the browser is sent. A plain view name renders a template instead.
  if (className === "RedirectView") fire("open-redirect", "new RedirectView", [0]);
  if (className === "ModelAndView" && args[0] && /^\s*"redirect:/.test(tokensText(args[0]))) fire("open-redirect", "new ModelAndView(\"redirect:\" + ...)", [0]);
}

/**
 * For each of `method`'s parameters INDEPENDENTLY (seed only that one param
 * tainted, all others left untainted), does `method`'s return value become
 * tainted? Returns the set of parameter INDICES whose taint actually
 * reaches the return -- not a single per-method boolean (which would mean a
 * call like buildLog(safeId, taintedMessage), where only userId -- not
 * message -- flows into the return, incorrectly firing). Sound because
 * isTainted is purely OR-shaped (every combinator is `||`/`.some()`,
 * nothing de-taints), so seeding a superset of params can only ever taint a
 * superset of what seeding a subset taints. Mirrors astTaint.ts's
 * computeReturnTaintPropagating / astTaintPython.ts's
 * computeReturnTaintPropagatingPy exactly.
 *
 * Nested calls inside `method`'s own body are resolved using `ctx` AS GIVEN
 * -- no longer forced to an empty-map "shallowCtx" internally. Boundedness
 * now comes entirely from the caller (buildPropagatingMapJava's round cap),
 * matching JS/Python's own `isTaintedFn`-parameter refactor (Decision 3):
 * the same function now serves both a genuinely-shallow one-shot call (pass
 * a ctx with empty propagatingParams/localMethods) and the bounded
 * fixed-point below (pass ctx with the in-progress round map).
 */
function computeReturnTaintPropagatingJava(method: LocalMethod, ctx: EngineCtx): Map<number, number> {
  // param index -> sink classes that still survive to the return value
  const propagatingIdx = new Map<number, number>();
  if (!method.body) return propagatingIdx;
  // proof pass: also what the method returns with NO tainted parameter (a field, an unmodelled input), as index -1
  const seeds: Array<{ name: string | null; index: number }> = method.paramShapes.map(s => ({ name: s.name, index: s.index }));
  // index -1, nothing seeded: what the method returns whatever it is passed -- a helper that reads the request itself
  // (`return request.getParameter("u")`); in the proof pass, also a field or an unmodelled input
  seeds.push({ name: null, index: -1 });
  for (const shape of seeds) {
    let surviving = 0;
    // Path-sensitive: the mask is taken at EACH return with the env on that
    // path; a return inside a lambda is not this method's. Sink checks run
    // against a throwaway ctx copy.
    const walker = createWalkerJava({
      // a summary walk seeds parameters hypothetically: what it would "prove" at a sink is not a proof
      ...ctx, findings: [], seen: new Set(), suppressed: undefined, seededParams: new Map(), recordSticky: false,
      proof: ctx.proof && { ...ctx.proof, proven: [] },
      localNames: localNamesOfMethod(method), currentParams: new Set(method.paramShapes.map(p => p.name)),
      currentBody: method.body ?? undefined, entryLoopVars: [], currentClass: method.cls, varTypes: methodTypeEnv(ctx, method),
    },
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

// Caps every bounded fixed-point loop below (same-file propagating-map
// convergence and the call-site-seeding worklist) -- named and shared for
// the same reason astTaint.ts's own MAX_PROPAGATION_ROUNDS is, and matching
// its value exactly.
const MAX_PROPAGATION_ROUNDS = FIXED_POINT_CAP;

/**
 * Builds the same-file `propagatingParams` map via a bounded fixed-point
 * iteration instead of one pass with every nested call opaque -- Decision 3,
 * generalizing what was already an ACCIDENTAL multi-hop guarantee in this
 * file's call-site-seeding second pass (live Map iteration) into an
 * explicit, documented, capped algorithm here too, mirroring astTaint.ts's/
 * astTaintPython.ts's own buildPropagatingMap. Sound without extra
 * cycle-breaking machinery because propagation is monotonic (each round only
 * ever ADDS indices, never removes one, and every method's index set is
 * bounded by its own parameter count) -- convergence is never in doubt, the
 * round cap only bounds worst-case cost on a large file's call graph.
 */
function buildPropagatingMapJava(localMethods: Map<string, LocalMethod>, baseCtx: EngineCtx): PropagatingJava {
  const propagating: PropagatingJava = new Map();
  for (let round = 0; round < MAX_PROPAGATION_ROUNDS; round++) {
    let changed = false;
    const roundCtx: EngineCtx = { ...baseCtx, propagatingParams: propagating };
    for (const [name, method] of localMethods) {
      const found = computeReturnTaintPropagatingJava(method, roundCtx);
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

/**
 * NEW mechanism, closing a real gap: astTaint.ts/astTaintPython.ts both
 * already have a positionally-correct "seed a callee's tainted params from
 * a call site, then re-walk its body" pass so a sink call INSIDE a local
 * function/method (not just in its return expression) is reachable when
 * called with tainted arguments -- astTaintJava.ts never had this at all.
 * Records which parameter INDICES were tainted at this call site into
 * ctx.seededParams; a second full pass in scanAstTaintJava consumes it.
 */
// Static types of the primitives / literals Java overload resolution can tell apart without a type checker.
const NUMERIC_RANK: Record<string, number> = { byte: 1, short: 2, char: 2, int: 3, long: 4, float: 5, double: 6 };
const BOXED: Record<string, string> = { Byte: "byte", Short: "short", Character: "char", Integer: "int", Long: "long", Float: "float", Double: "double", Boolean: "boolean" };
function simpleTypeName(t: string): string {
  const base = t.replace(/<.*$/s, "").replace(/\[\]/g, "[]").trim();
  const noPkg = base.split(".").pop() ?? base;
  return BOXED[noPkg] ?? noPkg;
}

/** The static type of an argument when it is evident (a literal, a `new`, a typed local), else undefined. */
function argStaticType(arg: CstNode, ctx: EngineCtx): string | undefined {
  const t = tokensText(arg).trim();
  if (/^"/.test(t)) return "String";
  if (/^-?\d+$/.test(t)) return "int";
  if (/^-?\d+[lL]$/.test(t)) return "long";
  if (/^-?\d*\.\d+[fF]?$/.test(t) || /^-?\d+[dDfF]$/.test(t)) return /[fF]$/.test(t) ? "float" : "double";
  if (/^(?:true|false)$/.test(t)) return "boolean";
  if (/^'/.test(t)) return "char";
  const ctor = /^new\s+([A-Z]\w*)/.exec(t);
  if (ctor) return ctor[1];
  if (/^[A-Za-z_$][\w$]*$/.test(t)) { const v = ctx.varTypes.get(t); return v ? simpleTypeName(v) : undefined; }
  return undefined;
}

/** Could an argument of static type `arg` be passed for a parameter declared `param`? Unknown -> yes (never exclude on a guess). */
function argFitsParam(arg: string | undefined, param: string): boolean {
  if (!arg) return true;
  const a = simpleTypeName(arg), q = simpleTypeName(param);
  if (a === q || q === "Object" || q.length === 1) return true;               // exact, Object, a type variable
  const ar = NUMERIC_RANK[a], pr = NUMERIC_RANK[q];
  if (ar !== undefined && pr !== undefined) return ar <= pr;                    // widening
  if (a === "boolean" || q === "boolean") return a === q;
  const primitive = (x: string) => x in NUMERIC_RANK;
  if (primitive(a) !== primitive(q)) return !primitive(a) ? false : /^(?:Number|Comparable|Serializable)$/.test(q);
  if (a === "String") return /^(?:CharSequence|Comparable|Serializable)$/.test(q);   // String is final: only its supertypes
  return true;                                                                  // class types: subtyping unknown
}

/**
 * Which local methods a call can reach. By name first, then arity (varargs aware), then the receiver's class, then the
 * static types of the arguments among the remaining overloads. When the call still cannot be tied to one method every
 * remaining candidate is returned (a union -- conservative), never a single guessed one.
 */
function resolveCalleesJava(
  ctx: EngineCtx,
  call: { tail: string; args: CstNode[]; receiver?: string; isNewOf?: string | null; self?: boolean },
): LocalMethod[] {
  const all = ctx.methodsByName.get(call.tail);
  if (!all || all.length === 0) return [];
  const argc = call.args.length;
  let c = all.filter(m => {
    const fixed = m.paramShapes.filter(s => !s.isRest).length;
    return m.paramShapes.some(s => s.isRest) ? argc >= fixed : argc === fixed;
  });
  if (c.length === 0) c = [...all];
  // receiver class
  const owner = call.self ? ctx.currentClass
    : call.isNewOf ?? (call.receiver ? simpleTypeName(ctx.varTypes.get(call.receiver) ?? (/^[A-Z]/.test(call.receiver) ? call.receiver : "")) : undefined);
  if (owner) {
    const ownerIsLocal = typeRangesOf(ctx.root!).some(r => r.name === owner);
    if (ownerIsLocal) {
      const inOwner = c.filter(m => isSubtypeOf(ctx.root!, m.cls, owner));   // the declared type's own method, or an implementation / override
      if (inOwner.length) c = inOwner;
    } else if (!call.self && call.receiver && ctx.varTypes.has(call.receiver) && !/^[A-Z]/.test(call.receiver)) {
      // a typed variable of a library / other-file class (list.get(i), svc.find(i)): not a method of this file
      // unless one of this file's classes could be a subtype -- unknowable here, so keep the candidates
    }
  }
  if (c.length > 1) {
    const types = call.args.map(a => argStaticType(a, ctx));
    const fit = c.filter(m => m.paramShapes.every((s, i) => s.isRest || i >= types.length || argFitsParam(types[i], s.type)));
    if (fit.length) c = fit;
  }
  return c;
}

/**
 * Out-parameter effects of a local method: `static void fill(List<String> l, String v) { l.add(v); }` leaves the caller's list holding the value.
 * Each effect says "the argument at `target` now also holds what the one at `source` holds". Found by reading the body for a store into a
 * parameter (`p.add(e)`, `p.put(k, e)`, `p.append(e)`, `p[i] = e`, `p.f = e`) whose value mentions another parameter.
 */
interface OutParamEffectJava { target: number; source: number }
const OUT_PARAM_EFFECTS_JAVA = new WeakMap<LocalMethod, OutParamEffectJava[]>();
const STORE_METHODS_RE = "add|addAll|addFirst|addLast|offer|push|put|putAll|putIfAbsent|append|insert|set|setAttribute|setProperty";
function outParamEffectsJava(m: LocalMethod): OutParamEffectJava[] {
  const hit = OUT_PARAM_EFFECTS_JAVA.get(m);
  if (hit) return hit;
  const out: OutParamEffectJava[] = [];
  if (m.body && m.paramShapes.length >= 2) {
    const text = tokensText(m.body);
    const names = m.paramShapes.map(p => p.name);
    const mentions = (value: string): number[] => names.map((n, i) => (new RegExp(`\\b${n}\\b`).test(value) ? i : -1)).filter(i => i >= 0);
    m.paramShapes.forEach((target, t) => {
      const forms = [
        new RegExp(`\\b${target.name}\\s*\\.\\s*(?:${STORE_METHODS_RE})\\s*\\(([^;]*)\\)\\s*;`, "g"),
        new RegExp(`\\b${target.name}\\s*(?:\\[[^\\]]*\\]|\\.\\s*[A-Za-z_]\\w*)\\s*=(?!=)\\s*([^;]+);`, "g"),
      ];
      for (const re of forms) {
        let hitM: RegExpExecArray | null;
        while ((hitM = re.exec(text))) {
          for (const src of mentions(hitM[1])) if (src !== t && !out.some(e => e.target === t && e.source === src)) out.push({ target: t, source: src });
        }
      }
    });
  }
  OUT_PARAM_EFFECTS_JAVA.set(m, out);
  return out;
}

/**
 * Callback parameters a local method invokes: `static void withValue(String v, Consumer<String> cb) { cb.accept(v); }` hands `v` to the lambda
 * passed as `cb`. For each parameter it calls (`cb.accept(...)` / apply / run / test / get / call / execute / handle), the parameters its
 * arguments mention -- the ones whose taint reaches the lambda's own parameters.
 */
interface CallbackInvocationJava { callbackParam: number; feeds: number[] }
const CALLBACK_INVOCATIONS_JAVA = new WeakMap<LocalMethod, CallbackInvocationJava[]>();
function callbackInvocationsJava(m: LocalMethod): CallbackInvocationJava[] {
  const hit = CALLBACK_INVOCATIONS_JAVA.get(m);
  if (hit) return hit;
  const out: CallbackInvocationJava[] = [];
  if (m.body && m.paramShapes.length >= 2) {
    const text = tokensText(m.body);
    m.paramShapes.forEach((cb, j) => {
      const re = new RegExp(`\\b${cb.name}\\s*\\.\\s*(?:accept|apply|run|test|get|call|execute|handle|invoke)\\s*\\(([^;]*)\\)`, "g");
      const feeds = new Set<number>();
      let hitM: RegExpExecArray | null;
      while ((hitM = re.exec(text))) {
        m.paramShapes.forEach((p, i) => { if (i !== j && new RegExp(`\\b${p.name}\\b`).test(hitM![1])) feeds.add(i); });
      }
      if (feeds.size) out.push({ callbackParam: j, feeds: [...feeds] });
    });
  }
  CALLBACK_INVOCATIONS_JAVA.set(m, out);
  return out;
}

/** Class fields a method returns as they are: `return cmd;` (when no parameter or local of that name hides the field) or `return this.cmd;`. */
const RETURNED_FIELDS_CACHE = new WeakMap<LocalMethod, string[]>();
function returnedFieldsJava(m: LocalMethod, ctx: EngineCtx): string[] {
  const hit = RETURNED_FIELDS_CACHE.get(m);
  if (hit) return hit;
  const out: string[] = [];
  if (m.body) {
    const bodyText = tokensText(m.body);
    for (const r of findAllNodes(m.body, "returnStatement")) {
      const e = firstNode(r, "expression");
      const text = e ? tokensText(e).replace(/\s+/g, "") : "";
      const viaThis = /^this\.([A-Za-z_]\w*)$/.exec(text);
      const bare = /^([A-Za-z_]\w*)$/.exec(text);
      const name = viaThis?.[1] ?? bare?.[1];
      if (!name || !ctx.classFieldNames.has(name)) continue;
      // a bare name is the field only when no parameter or declaration in the method hides it
      if (!viaThis && (m.paramShapes.some(p => p.name === name) || new RegExp(`\\b(?!return\\b|throw\\b|new\\b|else\\b)[A-Za-z_][\\w.]*(?:<[^>]*>)?(?:\\[\\])*\\s+${name}\\s*(?:=|;|:)`).test(bodyText))) continue;
      if (!out.includes(name)) out.push(name);
    }
  }
  RETURNED_FIELDS_CACHE.set(m, out);
  return out;
}

function seedLocalMethodParams(
  info: CallInfo, env: Env, ctx: EngineCtx,
) {
  const callees = resolveCalleesJava(ctx, { tail: info.tail, args: info.args, receiver: info.receiverName, isNewOf: info.isNewOf, self: info.selfCall });
  if (callees.length === 0) return;
  const masks = info.args.map(arg => taintMask(arg, env, ctx) & ALL);
  if (!masks.some(m => m)) return;
  for (const callee of callees) {
    // param index -> classes tainted at THIS call site, for THIS overload
    const taintedIdx = new Map<number, number>();
    masks.forEach((m, i) => {
      if (!m) return;
      const shape = callee.paramShapes.find(s => s.isRest ? i >= s.index : s.index === i);
      if (shape) taintedIdx.set(shape.index, (taintedIdx.get(shape.index) ?? 0) | m);
    });
    if (taintedIdx.size === 0) continue;
    const existing = ctx.seededParams.get(callee.key) ?? new Map<number, number>();
    for (const [i, m] of taintedIdx) existing.set(i, (existing.get(i) ?? 0) | m);
    ctx.seededParams.set(callee.key, existing);
  }
}

// ── Location / ordering helpers (Chevrotain children are keyed by production, not source order) ──

function startOf(n: CstNode): number {
  return n.location?.startOffset ?? leftmostToken(n)?.startOffset ?? 0;
}
function endOf(n: CstNode): number {
  return n.location?.endOffset ?? startOf(n);
}
/** Every CstNode child, in SOURCE order. */
function orderedNodeKids(node: CstNode): CstNode[] {
  const out: CstNode[] = [];
  for (const key of Object.keys(node.children)) for (const el of node.children[key]) if (!isToken(el)) out.push(el as unknown as CstNode);
  return out.sort((a, b) => startOf(a) - startOf(b));
}

/**
 * Unwraps the transparent expression wrapper chain (expression ->
 * conditionalExpression -> binaryExpression -> unaryExpression -> primary) to
 * its single `primary`, or null when anything real is in the way (a ternary,
 * a binary operator, a prefix/suffix operator, a second operand).
 */
function soleUnaryPrimary(node: CstNode): CstNode | null {
  let cur: CstNode = node;
  for (let guard = 0; guard < 12; guard++) {
    if (cur.name === "primary") return cur;
    if (cur.name === "conditionalExpression" && tokenKids(cur, "QuestionMark").length > 0) return null;
    if (cur.name === "binaryExpression" && (tokenKids(cur, "BinaryOperator").length > 0 || tokenKids(cur, "Instanceof").length > 0)) return null;
    if (cur.name === "unaryExpression" && (tokenKids(cur, "UnaryPrefixOperator").length > 0 || tokenKids(cur, "UnarySuffixOperator").length > 0)) return null;
    const next = orderedNodeKids(cur);
    if (next.length !== 1) return null;
    cur = next[0];
  }
  return null;
}

/** `"a"`, `5`, `'c'`, `true` -- but never `null` (a null check proves nothing). */
function isLiteralExprJava(node: CstNode): boolean {
  const p = soleUnaryPrimary(node);
  if (!p || allNodes(p, "primarySuffix").length > 0) return false;
  const lit = firstNode(firstNode(p, "primaryPrefix") ?? p, "literal");
  return !!lit && leftmostToken(lit)?.image !== "null";
}

interface ChainEl { name: string; args?: CstNode[]; literal?: boolean }
/** A plain `a.b(x).c(y)` / `"lit".m(x)` chain as [{a},{b,args:[x]},{c,args:[y]}], or null for anything more exotic. */
function chainOfPrimary(primary: CstNode): ChainEl[] | null {
  const prefix = firstNode(primary, "primaryPrefix");
  if (!prefix) return null;
  const els: ChainEl[] = [];
  const fqn = firstNode(prefix, "fqnOrRefType");
  const lit = firstNode(prefix, "literal");
  if (fqn) {
    const first = firstNode(fqn, "fqnOrRefTypePartFirst");
    const firstId = first ? firstTok(firstNode(first, "fqnOrRefTypePartCommon") ?? first, "Identifier") : undefined;
    if (!firstId) return null;
    els.push({ name: firstId.image });
    for (const rest of allNodes(fqn, "fqnOrRefTypePartRest")) {
      const id = firstTok(firstNode(rest, "fqnOrRefTypePartCommon") ?? rest, "Identifier");
      if (id) els.push({ name: id.image });
    }
  } else if (lit) {
    els.push({ name: leftmostToken(lit)?.image ?? "", literal: leftmostToken(lit)?.image !== "null" });
  } else {
    return null;
  }
  for (const suffix of allNodes(primary, "primarySuffix")) {
    const inv = firstNode(suffix, "methodInvocationSuffix");
    const id = firstTok(suffix, "Identifier");
    if (inv) {
      const last = els[els.length - 1];
      if (!last || last.args) return null;
      const argList = firstNode(inv, "argumentList");
      last.args = argList ? allNodes(argList, "expression") : [];
    } else if (tokenKids(suffix, "Dot").length > 0 && id) {
      els.push({ name: id.image });
    } else {
      return null; // array index, method reference, ...
    }
  }
  return els;
}

// ── Narrow validation guards ────────────────────────────────────────────────
// Same policy as every other engine: only unambiguous proofs that a bare
// variable is safe -- literal equality, membership in a literal collection
// (`ALLOWED.contains(x)`, `Set.of("a","b").contains(x)`), strict numeric type
// tests (`x instanceof Integer`), `StringUtils.isNumeric(x)`. NOT recognized:
// regex matches, prefix checks, custom validators.

const NUMERIC_INSTANCEOF_JAVA = new Set([
  "Integer", "Long", "Short", "Byte", "Double", "Float", "Boolean", "BigDecimal", "BigInteger",
]);
const LITERAL_COLLECTION_FACTORIES = new Set(["List", "Set", "Arrays"]);
const COLLECTION_MUTATORS = new Set(["add", "addAll", "put", "putAll", "remove", "removeAll", "retainAll", "clear", "set"]);
const WRAPPING_COLLECTIONS = new Set(["HashSet", "LinkedHashSet", "TreeSet", "ArrayList", "LinkedList", "ImmutableSet", "ImmutableList"]);

/** `List.of("a","b")` / `Set.of(...)` / `Arrays.asList(...)` (all literal args), or `new HashSet<>(<that>)`. */
function isLiteralCollectionExprJava(expr: CstNode, depth = 0): boolean {
  const p = soleUnaryPrimary(expr);
  if (!p) return false;
  const chain = chainOfPrimary(p);
  if (chain && chain.length === 2 && LITERAL_COLLECTION_FACTORIES.has(chain[0].name) && (chain[1].name === "of" || chain[1].name === "asList")) {
    const args = chain[1].args ?? [];
    return args.length > 0 && args.every(isLiteralExprJava);
  }
  if (depth === 0) {
    const newExpr = firstNode(firstNode(p, "primaryPrefix") ?? p, "newExpression");
    const uc = newExpr ? firstNode(newExpr, "unqualifiedClassInstanceCreationExpression") : undefined;
    const cls = uc ? extractInstantiatedClassName(uc) : null;
    const argList = uc ? firstNode(uc, "argumentList") : undefined;
    const args = argList ? allNodes(argList, "expression") : [];
    return !!cls && WRAPPING_COLLECTIONS.has(cls) && args.length === 1 && isLiteralCollectionExprJava(args[0], 1);
  }
  return false;
}

/** A field/local EVERY declaration of which is a literal collection and which is never reassigned or mutated. */
/** Per file: every declarator by name, every name assigned to, every name a collection mutator is called on. Built once --
 * `isLiteralCollectionVarJava` runs for every container write and used to walk the whole file three times each time. */
interface CollectionIndex { declsByName: Map<string, CstNode[]>; assigned: Set<string>; mutated: Set<string> }
const COLLECTION_INDEX = new WeakMap<CstNode, CollectionIndex>();
function collectionIndex(root: CstNode): CollectionIndex {
  let index = COLLECTION_INDEX.get(root);
  if (index) return index;
  const declsByName = new Map<string, CstNode[]>();
  for (const vd of findAllNodes(root, "variableDeclarator")) {
    const id = firstNode(vd, "variableDeclaratorId");
    const declared = id ? firstTok(id, "Identifier")?.image : undefined;
    if (declared === undefined) continue;
    const list = declsByName.get(declared);
    if (list) list.push(vd); else declsByName.set(declared, [vd]);
  }
  const assigned = new Set<string>();
  for (const bin of findAllNodes(root, "binaryExpression")) {
    if (tokenKids(bin, "AssignmentOperator").length === 0) continue;
    const lhs = firstNode(bin, "unaryExpression");
    const target = lhs ? bareIdentifierOf(lhs) : null;
    if (target !== null) assigned.add(target);
  }
  const mutated = new Set<string>();
  for (const primary of findAllNodes(root, "primary")) {
    const chain = chainOfPrimary(primary);
    if (chain && chain[1] && COLLECTION_MUTATORS.has(chain[1].name)) mutated.add(chain[0].name);
  }
  index = { declsByName, assigned, mutated };
  COLLECTION_INDEX.set(root, index);
  return index;
}
function isLiteralCollectionVarJava(name: string, root: CstNode): boolean {
  const index = collectionIndex(root);
  const decls = index.declsByName.get(name) ?? [];
  if (decls.length === 0) return false;
  for (const vd of decls) {
    const init = firstNode(vd, "variableInitializer");
    const expr = init ? firstNode(init, "expression") : undefined;
    if (!expr || !isLiteralCollectionExprJava(expr)) return false;
  }
  if (index.assigned.has(name)) return false;
  if (index.mutated.has(name)) return false;
  return true;
}

// Chevrotain flattens a whole precedence chain into ONE binaryExpression:
// operands are `unaryExpression` children, operators are BinaryOperator /
// Instanceof tokens (in different keys, so they must be re-interleaved by
// offset). Conditions are decomposed here once, generically, for both the
// validation guards and the BOLA ownership check.

interface CondItem { off: number; key: string; node?: CstNode; tok?: IToken }
interface CondHandlers<T extends { holds: "true" | "false" }> {
  compare(l: CstNode, op: string, r: CstNode): T[];
  instanceOf(l: CstNode, typeNode: CstNode | undefined): T[];
  /** A bare method-call / identifier primary used as a condition. */
  call(primary: CstNode): T[];
}

function flipHolds<T extends { holds: "true" | "false" }>(t: T): T {
  return { ...t, holds: t.holds === "true" ? "false" : "true" };
}

function condItems(bin: CstNode): CondItem[] {
  const out: CondItem[] = [];
  for (const key of Object.keys(bin.children)) {
    for (const el of bin.children[key]) {
      if (isToken(el)) out.push({ off: el.startOffset, key, tok: el });
      else out.push({ off: startOf(el as unknown as CstNode), key, node: el as unknown as CstNode });
    }
  }
  return out.sort((a, b) => a.off - b.off);
}

function unarySides<T extends { holds: "true" | "false" }>(u: CstNode, h: CondHandlers<T>): T[] {
  const prefix = tokenKids(u, "UnaryPrefixOperator");
  if (prefix.some(t => t.image !== "!") || tokenKids(u, "UnarySuffixOperator").length > 0) return [];
  const primary = firstNode(u, "primary");
  if (!primary) return [];
  const paren = firstNode(firstNode(primary, "primaryPrefix") ?? primary, "parenthesisExpression");
  const inner = paren && allNodes(primary, "primarySuffix").length === 0 ? firstNode(paren, "expression") : undefined;
  const base = inner ? condSidesJava(inner, h) : h.call(primary);
  return prefix.length % 2 === 1 ? base.map(flipHolds) : base;
}

function segmentSides<T extends { holds: "true" | "false" }>(seg: CondItem[], h: CondHandlers<T>): T[] {
  const ops = seg.filter(i => i.tok && i.key === "BinaryOperator");
  const operands = seg.filter(i => i.node && i.key === "unaryExpression").map(i => i.node!);
  const inst = seg.find(i => i.tok && i.key === "Instanceof");
  if (inst) {
    const typeNode = seg.find(i => i.node && i.off > inst.off && i.key !== "unaryExpression")?.node;
    return operands.length === 1 && ops.length === 0 ? h.instanceOf(operands[0], typeNode) : [];
  }
  if (ops.length === 0 && operands.length === 1) return unarySides(operands[0], h);
  if (ops.length === 1 && operands.length === 2 && /^(?:==|!=|<=?|>=?)$/.test(ops[0].tok!.image)) {
    return h.compare(operands[0], ops[0].tok!.image, operands[1]);
  }
  return [];
}

function binarySides<T extends { holds: "true" | "false" }>(bin: CstNode, h: CondHandlers<T>): T[] {
  const segs: CondItem[][] = [[]];
  const logical: string[] = [];
  for (const it of condItems(bin)) {
    if (it.tok && it.key === "BinaryOperator" && (it.tok.image === "&&" || it.tok.image === "||")) {
      logical.push(it.tok.image);
      segs.push([]);
    } else {
      segs[segs.length - 1].push(it);
    }
  }
  const per = segs.map(s => segmentSides(s, h));
  if (logical.length === 0) return per[0];
  // `a && b`: both hold when true. `a || b`: both fail when false. Mixed: no claim.
  if (logical.every(o => o === "&&")) return per.flat().filter(t => t.holds === "true");
  if (logical.every(o => o === "||")) return per.flat().filter(t => t.holds === "false");
  return [];
}

function condSidesJava<T extends { holds: "true" | "false" }>(expr: CstNode, h: CondHandlers<T>): T[] {
  let node: CstNode | undefined = expr;
  if (node.name === "expression") node = firstNode(node, "conditionalExpression");
  if (node?.name === "conditionalExpression") {
    if (tokenKids(node, "QuestionMark").length > 0) return [];
    node = firstNode(node, "binaryExpression");
  }
  return node?.name === "binaryExpression" ? binarySides(node, h) : [];
}

/** Is `name` declared (anywhere in the file) with an initializer that normalises or canonicalises the path? */
function isNormalisedPathVarJava(name: string, root: CstNode): boolean {
  for (const d of findAllNodes(root, "variableDeclarator")) {
    const id = firstNode(d, "variableDeclaratorId");
    if (!id || firstTok(id, "Identifier")?.image !== name) continue;
    const init = firstNode(d, "variableInitializer");
    return !!init && /\.\s*(?:normalize|getCanonicalFile|getCanonicalPath|toRealPath)\s*\(/.test(tokensText(init));
  }
  return false;
}

function guardHandlersJava(root: CstNode): CondHandlers<Guard> {
  return {
    compare(l, op, r) {
      const holds: "true" | "false" = op === "==" ? "true" : "false";
      const lName = bareIdentifierOf(l), rName = bareIdentifierOf(r);
      // n < 4096 / n <= MAX / 4096 > n: an upper bound -- the value can no longer be an arbitrary request-chosen size
      if (op !== "==" && op !== "!=") {
        const isCap = (b: CstNode) => isLiteralExprJava(b) || /^[A-Z][A-Z0-9_]{2,}$/.test(tokensText(b).trim()) || /\.(?:length|size\(\))$/.test(tokensText(b).replace(/\s+/g, ""));
        if (lName && isCap(r)) return [{ name: lName, holds: op === "<" || op === "<=" ? "true" : "false", clears: SinkClass.CONTROL }];
        if (rName && isCap(l)) return [{ name: rName, holds: op === ">" || op === ">=" ? "true" : "false", clears: SinkClass.CONTROL }];
        return [];
      }
      if (lName && isLiteralExprJava(r)) return [{ name: lName, holds }];
      if (rName && isLiteralExprJava(l)) return [{ name: rName, holds }];
      return [];
    },
    instanceOf(l, typeNode) {
      const name = bareIdentifierOf(l);
      const typeName = typeNode ? collectAllTokens(typeNode).filter(t => t.tokenType?.name === "Identifier").pop()?.image : undefined;
      return name && typeName && NUMERIC_INSTANCEOF_JAVA.has(typeName) ? [{ name, holds: "true" }] : [];
    },
    call(primary) {
      const chain = chainOfPrimary(primary);
      const m = chain?.[chain.length - 1];
      if (!chain || !m?.args) return [];
      const recv = chain.slice(0, -1);
      const arg0 = m.args[0];
      // "lit".equals(x) / x.equals("lit") / equalsIgnoreCase
      if ((m.name === "equals" || m.name === "equalsIgnoreCase") && m.args.length === 1 && recv.length === 1 && !recv[0].args) {
        if (recv[0].literal) { const n = bareIdentifierOf(arg0); if (n) return [{ name: n, holds: "true" }]; }
        else if (isLiteralExprJava(arg0)) return [{ name: recv[0].name, holds: "true" }];
      }
      // canonical containment: `resolved.startsWith(base)` / `resolved.getPath().startsWith(base)` where `resolved` was
      // normalised / canonicalised -- a prefix test on a path that was not (`/srv/../etc` starts with `/srv`) proves nothing
      if (m.name === "startsWith" && m.args?.length === 1 && !/getParameter|getHeader|getQueryString|request\b/.test(tokensText(arg0))) {
        const subject = recv.length === 2 && recv[1].args && ["getPath", "getCanonicalPath", "getAbsolutePath", "toString"].includes(recv[1].name) ? [recv[0]] : recv;
        if (subject.length === 1 && !subject[0].args && isNormalisedPathVarJava(subject[0].name, root)) {
          return [{ name: subject[0].name, holds: "true", clears: classOf("path-traversal") }];
        }
      }
      // ALLOWED.contains(x) / Set.of("a","b").contains(x)
      if (m.name === "contains" && m.args.length === 1) {
        const n = bareIdentifierOf(arg0);
        if (n) {
          if (recv.length === 1 && !recv[0].args && isLiteralCollectionVarJava(recv[0].name, root)) return [{ name: n, holds: "true" }];
          if (recv.length === 2 && LITERAL_COLLECTION_FACTORIES.has(recv[0].name) && (recv[1].name === "of" || recv[1].name === "asList")
              && recv[1].args && recv[1].args.length > 0 && recv[1].args.every(isLiteralExprJava)) return [{ name: n, holds: "true" }];
        }
      }
      // StringUtils.isNumeric(x) / NumberUtils.isDigits(x) -- all-digits checks
      if (recv.length === 1 && !recv[0].args && ((recv[0].name === "StringUtils" && m.name === "isNumeric") || (recv[0].name === "NumberUtils" && m.name === "isDigits"))) {
        const n = arg0 ? bareIdentifierOf(arg0) : null;
        if (n) return [{ name: n, holds: "true" }];
      }
      return [];
    },
  };
}

// ── Path-sensitive statement walk ───────────────────────────────────────────
// One walker serves the interprocedural summary builder (no lambdas,
// collects return masks) and the main scan (sink checks, lambdas walked on a
// cloned env). Branches walk each arm on a CLONE of the env and join with
// may-taint OR (shared combinators in taint/taintCore.ts); an arm ending in
// return/throw is dropped from the join, and code after a terminating
// statement is dead and not walked.

interface WalkOptsJava {
  /** Walk lambda bodies (main scan) or ignore them (summaries). */
  descendFunctions: boolean;
  /** Called for each `return expr`, with the env on that path. */
  onReturn?: (expr: CstNode, env: Env, mask: (n: CstNode, e: Env) => number) => void;
}

const SEQ_WRAPPERS_JAVA = new Set([
  "statement", "statementWithoutTrailingSubstatement", "blockStatement", "labeledStatement", "synchronizedStatement",
]);

/** True when control cannot fall out of the end of `n` (return / throw, a block containing one, or an if whose every arm does). */
function statementTerminatesJava(n: CstNode | undefined): boolean {
  if (!n) return false;
  if (n.name === "returnStatement" || n.name === "throwStatement") return true;
  if (n.name === "blockStatements") return nodeKids(n, "blockStatement").some(statementTerminatesJava);
  if (n.name === "ifStatement") {
    const stmts = nodeKids(n, "statement");
    return stmts.length === 2 && statementTerminatesJava(stmts[0]) && statementTerminatesJava(stmts[1]);
  }
  return orderedNodeKids(n).some(statementTerminatesJava);
}

function lambdaParamNames(lambda: CstNode): string[] {
  const lp = firstNode(lambda, "lambdaParameters");
  if (!lp) return [];
  const names: string[] = [];
  const direct = firstTok(lp, "Identifier");
  if (direct) names.push(direct.image);
  for (const id of findAllNodes(lp, "variableDeclaratorId")) {
    const t = firstTok(id, "Identifier");
    if (t) names.push(t.image);
  }
  return names;
}

function createWalkerJava(ctx: EngineCtx, opts: WalkOptsJava) {
  const root = ctx.root;
  const guardHandlers = root ? guardHandlersJava(root) : undefined;
  const mask = (n: CstNode, e: Env) => taintMask(n, e, ctx);
  const guardsOf = (cond: CstNode | undefined): Guard[] => (cond && guardHandlers ? condSidesJava(cond, guardHandlers) : []);

  /** A never-run arm (constant condition) that would have assigned tainted data: the variables it assigns are
   * positively proven not to hold that data -- recorded as cleared, so the regex layer's duplicate is vetoed too. */
  const markPruned = (arms: readonly CstNode[], env: Env) => {
    for (const arm of arms) {
      const text = tokensText(arm);
      let m = 0;
      for (const id of text.match(/[A-Za-z_]\w*/g) ?? []) m |= env.get(id) ?? 0;
      m &= ALL;
      if (!m) continue;
      for (const a of text.matchAll(/(?<![\w.])([A-Za-z_]\w*)\s*=(?!=)/g)) {
        const cur = env.get(a[1]) ?? 0;
        env.set(a[1], cur | ((m & ~cur & ALL) << SHADOW));
      }
    }
  };

  const walkStmts = (nodes: readonly CstNode[], env: Env): boolean => {
    for (const n of nodes) if (walk(n, env)) return true; // dead code after a terminator is not walked
    return false;
  };

  const walk = (node: CstNode, env: Env): boolean => {
    switch (node.name) {
      case "lambdaExpression": {
        if (opts.descendFunctions) {
          // A lambda sees captured outer variables (cloned env); its own
          // parameters shadow same-named outer ones and start untainted.
          const fenv = cloneEnv(env);
          for (const p of lambdaParamNames(node)) fenv.set(p, 0);
          const body = firstNode(node, "lambdaBody");
          if (body) walk(body, fenv);
        }
        return false;
      }

      case "block": {
        const bs = firstNode(node, "blockStatements");
        return bs ? walk(bs, env) : false;
      }
      case "blockStatements":
        return walkStmts(nodeKids(node, "blockStatement"), env);

      case "ifStatement": {
        const cond = firstNode(node, "expression");
        const stmts = nodeKids(node, "statement");
        // `if ((500 / 42) + num > 200)` with `int num = 196`: only the arm that runs
        const c = cond ? constValueJava(cond, ctx) : undefined;
        if (typeof c === "boolean") {
          walk(cond!, env);
          const taken = c ? stmts[0] : stmts[1];
          const dead = c ? stmts[1] : stmts[0];
          const term = taken ? walk(taken, env) : false;
          if (dead) markPruned([dead], env);
          return term;
        }
        const branches: Branch[] = [{
          visitCond: (e) => { if (cond) walk(cond, e); },
          guards: () => guardsOf(cond),
          body: (e) => (stmts[0] ? walk(stmts[0], e) : false),
        }];
        if (stmts[1]) branches.push({ body: (e) => walk(stmts[1], e) });
        return walkIfChain(env, branches);
      }

      case "whileStatement": {
        const cond = firstNode(node, "expression");
        if (cond) walk(cond, env);
        const body = firstNode(node, "statement");
        return walkLoop(env, (e) => (body ? walk(body, e) : false));
      }

      case "doStatement": {
        const body = firstNode(node, "statement");
        const cond = firstNode(node, "expression");
        const term = walkLoop(env, (e) => (body ? walk(body, e) : false));
        if (cond) walk(cond, env);
        return term;
      }

      case "basicForStatement": {
        const init = firstNode(node, "forInit");
        if (init) walk(init, env);
        const cond = firstNode(node, "expression");
        if (cond) walk(cond, env);
        const update = firstNode(node, "forUpdate");
        const body = firstNode(node, "statement");
        return walkLoop(env, (e) => {
          const t = body ? walk(body, e) : false;
          if (!t && update) walk(update, e);
          return t;
        });
      }

      case "enhancedForStatement": {
        const iter = firstNode(node, "expression");
        if (iter) walk(iter, env);
        const rmask = iter ? mask(iter, env) : 0;
        const decl = firstNode(node, "localVariableDeclaration");
        const vdl = decl ? firstNode(decl, "variableDeclaratorList") : undefined;
        for (const vd of vdl ? allNodes(vdl, "variableDeclarator") : []) {
          const id = firstNode(vd, "variableDeclaratorId");
          const nameTok = id ? firstTok(id, "Identifier") : undefined;
          if (nameTok) env.set(nameTok.image, rmask);
          // for (var e : tainted.entrySet()): remember the entry variable so e.getKey()/e.getValue() copies are recognised
          if (nameTok && iter && rmask & ALL && /entrySet\(\)$/.test(tokensText(iter))) ctx.entryLoopVars.push(nameTok.image);
        }
        const body = firstNode(node, "statement");
        const term = walkLoop(env, (e) => (body ? walk(body, e) : false));
        ctx.entryLoopVars.length = 0;
        return term;
      }

      case "tryStatement": {
        const t = firstNode(node, "tryWithResourcesStatement") ?? node;
        const resources = firstNode(t, "resourceSpecification");
        if (resources) walk(resources, env);
        const body = firstNode(t, "block");
        const catchesNode = firstNode(t, "catches");
        const catches = (catchesNode ? nodeKids(catchesNode, "catchClause") : []).map(c => {
          const param = firstNode(c, "catchFormalParameter");
          const id = param ? firstNode(param, "variableDeclaratorId") : undefined;
          const nameTok = id ? firstTok(id, "Identifier") : undefined;
          const cbody = firstNode(c, "block");
          return { bind: nameTok ? [nameTok.image] : [], body: (e: Env) => (cbody ? walk(cbody, e) : false) };
        });
        const fin = firstNode(t, "finally");
        const finBody = fin ? firstNode(fin, "block") : undefined;
        return walkTry(
          env,
          (e) => (body ? walk(body, e) : false),
          catches,
          finBody ? (e) => walk(finBody, e) : undefined,
        );
      }

      case "switchStatement": {
        const subject = firstNode(node, "expression");
        if (subject) walk(subject, env);
        const subjectName = subject ? bareIdentifierOf(subject) : null;
        const block = firstNode(node, "switchBlock");
        const clauses = block
          ? [...nodeKids(block, "switchBlockStatementGroup"), ...nodeKids(block, "switchRule")].sort((a, b) => startOf(a) - startOf(b))
          : [];
        const clauseBody = (cl: CstNode) => cl.name === "switchBlockStatementGroup"
          ? nodeKids(cl, "blockStatements")
          : orderedNodeKids(cl).filter(n => n.name !== "switchLabel");
        // switch on a constant (`guess.charAt(2)` with `String guess = "ABC"`): only the matching case, falling through
        // to the next break -- when every label is a constant too, so "no case matched" is provable
        const sv = subject ? constValueJava(subject, ctx) : undefined;
        if (sv !== undefined) {
          const labelValues = clauses.map(cl => nodeKids(cl, "switchLabel").flatMap(l => nodeKids(l, "caseConstant").map(cc => constValueJava(cc, ctx))));
          if (labelValues.every(vs => vs.every(v => v !== undefined))) {
            let idx = labelValues.findIndex(vs => vs.includes(sv));
            if (idx < 0) idx = clauses.findIndex(cl => nodeKids(cl, "switchLabel").some(l => tokenKids(l, "Default").length > 0));
            const ran = new Set<number>();
            let term = false;
            for (let k = idx; k >= 0 && k < clauses.length; k++) {
              ran.add(k);
              if (walkStmts(clauseBody(clauses[k]), env)) { term = true; break; }
              if (clauses[k].name === "switchRule" || /\bbreak\b/.test(tokensText(clauses[k]))) break;
            }
            markPruned(clauses.filter((_, k) => !ran.has(k)), env);
            return term;
          }
        }
        return walkSwitch(env, clauses.map(cl => {
          const labels = nodeKids(cl, "switchLabel");
          const isDefault = labels.some(l => tokenKids(l, "Default").length > 0);
          const literalLabels = labels.length > 0 && labels.every(l => {
            const consts = nodeKids(l, "caseConstant");
            return consts.length > 0 && consts.every(isLiteralExprJava);
          });
          const bodyNodes = cl.name === "switchBlockStatementGroup"
            ? nodeKids(cl, "blockStatements")
            : orderedNodeKids(cl).filter(n => n.name !== "switchLabel");
          return {
            isDefault,
            // `case "a": case "b":` -- inside, the subject IS one of the literals.
            pre: (e: Env) => { if (subjectName && !isDefault && literalLabels) applyGuards(e, [subjectName]); },
            body: (e: Env) => walkStmts(bodyNodes, e),
          };
        }));
      }

      case "returnStatement": {
        const expr = firstNode(node, "expression");
        if (expr) {
          walk(expr, env);
          opts.onReturn?.(expr, env, mask);
          // Spring MVC: a returned view name of "redirect:" + value sends the browser wherever the value says
          if (/^\s*"redirect:/.test(tokensText(expr)) && (mask(expr, env) & classOf("open-redirect"))) {
            emit(ctx, "open-redirect", node, nodeText(expr), "return \"redirect:\" + ...");
          }
          // a method that builds HTML and returns it hands attacker markup to whoever renders the string
          if (ctx.currentBody && methodHasHtmlEvidence(ctx.currentBody) && (mask(expr, env) & classOf("xss"))) {
            emit(ctx, "xss", node, nodeText(expr), "returned HTML string", undefined,
              `Untrusted '${nodeText(expr)}' is returned inside an HTML string built by this method — encode it (OWASP Java Encoder) before it is rendered`);
          }
        }
        return true;
      }

      case "throwStatement":
        for (const c of orderedNodeKids(node)) walk(c, env);
        return true;

      default:
        break;
    }

    // Statement wrappers: a sequence of one real child -- terminates when it does.
    if (SEQ_WRAPPERS_JAVA.has(node.name)) return walkStmts(orderedNodeKids(node), env);

    if (node.name === "localVariableDeclaration") {
      // unannType -> unannReferenceType -> unannClassOrInterfaceType ->
      // unannClassType -> Identifier[] -- the simple type name is several
      // wrapper layers deep, not a direct child of unannType.
      const typeNode = firstNode(node, "localVariableType");
      const unannType = typeNode ? firstNode(typeNode, "unannType") : undefined;
      const unannClassType = unannType ? findAllNodes(unannType, "unannClassType")[0] : undefined;
      const declaredTypeSimpleName = unannClassType
        ? tokenKids(unannClassType, "Identifier").pop()?.image
        : undefined;

      const vdl = firstNode(node, "variableDeclaratorList");
      for (const vd of vdl ? allNodes(vdl, "variableDeclarator") : []) {
        const declId = firstNode(vd, "variableDeclaratorId");
        const nameTok = declId ? firstTok(declId, "Identifier") : undefined;
        if (!nameTok) continue;
        const init = firstNode(vd, "variableInitializer");
        const initExpr = init ? firstNode(init, "expression") : undefined;
        // `Object[] obj = {"a", bar};`: an array initializer has no expression child -- it holds its elements
        const arrayInit = init && !initExpr ? firstNode(init, "arrayInitializer") : undefined;
        env.set(nameTok.image, initExpr ? taintMask(initExpr, env, ctx)
          : arrayInit ? findAllNodes(arrayInit, "expression").reduce((m, e) => m | taintMask(e, env, ctx), 0) : 0);
        ctx.envValueOnly ??= new Set();
        if (arrayInit && envEntriesValueOnly(arrayInit, env, ctx)) ctx.envValueOnly.add(nameTok.image);
        else ctx.envValueOnly.delete(nameTok.image);
        if (declaredTypeSimpleName) ctx.varTypes.set(nameTok.image, declaredTypeSimpleName);
        // FunctionLike f = x -> ...;  remember the lambda so f.apply(v) resolves to its body
        const lam = soleLambda(init) ?? soleLambda(initExpr);
        if (lam) ctx.lambdas.set(nameTok.image, lam); else ctx.lambdas.delete(nameTok.image);
      }
    }

    // Assignment: `x = expr;`, `x += expr;`, `obj.field = expr;`. Chevrotain
    // flattens a plain reference AND an assignment into the SAME
    // `binaryExpression` production -- an assignment is the one with a
    // present `AssignmentOperator` child. A compound operator keeps whatever
    // taint the target already had (OR), unlike plain `=`.
    if (node.name === "binaryExpression") {
      const assignTok = tokenKids(node, "AssignmentOperator")[0];
      if (assignTok) {
        const lhsUnary = firstNode(node, "unaryExpression");
        const rhsExpr = firstNode(node, "expression");
        const key = assignmentTargetKey(lhsUnary, env, ctx);
        if (key) {
          const m = rhsExpr ? taintMask(rhsExpr, env, ctx) : 0;
          env.set(key, assignTok.image === "=" ? m : m | (env.get(key) ?? 0));
          // a write to a class field is visible to every method that reads it
          const parts = key.split(".");
          recordFieldSticky(parts[0] === "this" ? parts[1] ?? null : parts[0], m, ctx);
        }
      }
    }

    // a + chain that builds SQL / LDAP / XPath / URL text around an untrusted operand
    if (node.name === "binaryExpression") checkConcatShapes(node, env, ctx);

    // Sink-visiting: every `primary` anywhere is a candidate call-chain root.
    if (node.name === "primary") {
      const prefix = firstNode(node, "primaryPrefix");
      if (prefix) checkNewExpressionSink(prefix, env, ctx, node);
      walkPrimaryChain(node, env, ctx, (info) => { checkCallSink(info, env, ctx); seedLocalMethodParams(info, env, ctx); });
    }

    for (const key of Object.keys(node.children)) {
      for (const el of node.children[key]) {
        if (!isToken(el)) walk(el as unknown as CstNode, env);
      }
    }
    return false;
  };

  return { walk };
}

/** Main-scan entry: walks one method body (or a seeded re-walk) with sink checks and call-site seeding. */
function walkForDeclarationsAndSinks(node: CstNode, env: Env, ctx: EngineCtx) {
  createWalkerJava(ctx, { descendFunctions: true }).walk(node, env);
}

// ── BOLA: sink shapes, ownership-comparison detection, per-method emission ──

function collectClassFieldNames(root: CstNode): Set<string> {
  const fields = new Set<string>();
  for (const fd of findAllNodes(root, "fieldDeclaration")) {
    const vdl = firstNode(fd, "variableDeclaratorList");
    for (const vd of vdl ? allNodes(vdl, "variableDeclarator") : []) {
      const declId = firstNode(vd, "variableDeclaratorId");
      const nameTok = declId ? firstTok(declId, "Identifier") : undefined;
      if (nameTok) fields.add(nameTok.image);
    }
  }
  return fields;
}

/** Class field name -> declared simple type (`private final UserService users;` -> users: UserService). */
const FILE_FIELD_TYPES_CACHE = new WeakMap<CstNode, Map<string, string>>();
function collectClassFieldTypes(root: CstNode): Map<string, string> {
  // a whole-file walk, asked for again by every method of a class the per-class table doesn't know (callers copy or only iterate it)
  let types = FILE_FIELD_TYPES_CACHE.get(root);
  if (types) return types;
  types = new Map<string, string>();
  FILE_FIELD_TYPES_CACHE.set(root, types);
  for (const fd of findAllNodes(root, "fieldDeclaration")) {
    const unannType = firstNode(fd, "unannType");
    const classType = unannType ? findAllNodes(unannType, "unannClassType")[0] : undefined;
    const type = classType ? tokenKids(classType, "Identifier").pop()?.image : undefined;
    if (!type) continue;
    const vdl = firstNode(fd, "variableDeclaratorList");
    for (const vd of vdl ? allNodes(vdl, "variableDeclarator") : []) {
      const declId = firstNode(vd, "variableDeclaratorId");
      const nameTok = declId ? firstTok(declId, "Identifier") : undefined;
      if (nameTok && !types.has(nameTok.image)) types.set(nameTok.image, type);
    }
  }
  return types;
}

/**
 * Cross-file SUMMARY: for each non-private method of each class in this file, which parameters reach which
 * sinks -- keyed `Class.method`, and also `Interface.method` / `Superclass.method` for every type the class
 * implements or extends (a controller usually injects `UserService`, the interface, while the SQL lives in
 * `UserServiceImpl`). Computed by walking the method body with ONE parameter seeded at a time through the
 * very same context and sink logic the main scan uses, so a summary can never disagree with what a direct
 * finding would report. `incoming` makes it multi-hop: a service method whose parameter reaches a
 * repository's sink gets that fact too (with the repository's real sink location).
 */
export function computeJavaMethodSinkFacts(
  content: string, filePath: string, cst: CstNode, incoming: ReadonlyMap<string, readonly ParamSinkFact[]>,
): Map<string, ParamSinkFact[]> {
  const out = new Map<string, ParamSinkFact[]>();
  try {
    const { ctx, localMethods } = makeJavaCtx(content, filePath, cst, undefined, incoming);
    const localFunctionRanges = findAllNodes(cst, "methodDeclaration")
      .map(m => ({ name: extractMethodInfo(m)?.name ?? "", start: lineOf(m), end: lastLineOf(m) }))
      .filter(f => f.name);
    for (const cls of findAllNodes(cst, "normalClassDeclaration")) {
      const clsName = firstNode(cls, "typeIdentifier") ? firstTok(firstNode(cls, "typeIdentifier")!, "Identifier")?.image : undefined;
      if (!clsName) continue;
      const supers: string[] = [];
      for (const key of ["classExtends", "classImplements"]) {
        const n = firstNode(cls, key);
        for (const ct of n ? findAllNodes(n, "classType") : []) {
          const id = tokenKids(ct, "Identifier").pop()?.image;
          if (id) supers.push(id);
        }
      }
      const body = firstNode(cls, "classBody");
      for (const cbd of body ? allNodes(body, "classBodyDeclaration") : []) {
        const cmd = firstNode(cbd, "classMemberDeclaration");
        const md = cmd ? firstNode(cmd, "methodDeclaration") : undefined;
        const info = md ? extractMethodInfo(md) : null;
        if (!info?.body || info.isPrivate || info.paramShapes.length === 0) continue;
        const facts: ParamSinkFact[] = [];
        info.paramShapes.forEach((shape, i) => {
          ctx.findings = [];
          ctx.seen = new Set();
          ctx.seededParams = new Map();
          enterMethodJava(ctx, [...localMethods.values()].find(m => m.body === info.body) ?? info);
          ctx.entryLoopVars.length = 0;
          const env: Env = new Map([[shape.name, ALL]]);
          walkForDeclarationsAndSinks(info.body!, env, ctx);
          drainSeededParamsJava(ctx, localMethods);
          // One fact per real sink: a SQL string built on one line and executed on the next is one flow, and
          // the fact should point at where it runs (dropOnPathDuplicates).
          for (const f of dropOnPathDuplicates(ctx.findings)) {
            if (f.id === "bola-missing-ownership-check") continue;
            const where = f.calleeSink;
            mergeSinkFacts(facts, [{
              index: i, isRest: shape.isRest, param: { name: shape.name, arity: info.paramShapes.length, varargs: info.paramShapes.some(x => x.isRest) },
              id: f.id, sinkClass: classOf(f.id),
              sinkExpr: where?.sinkExpr ?? f.sinkExpr, file: where?.file ?? filePath, line: where?.line ?? f.line,
              via: [`${clsName}.${info.name}`, ...(where?.via ?? [])],
              steps: f.trace?.length ? factStepsFromTrace(f.trace, `${clsName}.${info.name}`, filePath, lineOf(md!), shape.name,
                { fnEnd: lastLineOf(md!), functions: localFunctionRanges, lines: ctx.lines }) : undefined,
            }]);
          }
        });
        if (facts.length === 0) {
          // no sink to report, but the class EXISTS: an empty fully-qualified entry is what lets a call site tell that the
          // simple name `Svc` is declared in more than one package (and so must be resolved by import, not guessed)
          const qualifiedPkg = packageNameOf(cst);
          if (qualifiedPkg && !out.has(`${qualifiedPkg}.${clsName}.${info.name}`)) out.set(`${qualifiedPkg}.${clsName}.${info.name}`, []);
          continue;
        }
        // keyed by the class's simple name (and every type it extends / implements, which a controller injects) AND by its
        // fully qualified name, so two same-named classes of different packages stay distinguishable at the call site
        const pkg = packageNameOf(cst);
        for (const key of [...[clsName, ...supers].map(o => `${o}.${info.name}`), ...(pkg ? [`${pkg}.${clsName}.${info.name}`] : [])]) {
          const list = out.get(key) ?? [];
          mergeSinkFacts(list, facts);
          out.set(key, list);
        }
      }
    }
  } catch (err) {
    console.error(`[astTaintJava] threw computing method sink facts for ${filePath}:`, err);
    recordEngineFailure(filePath, "analysis-failed");
  }
  return out;
}

/** Every method with a body named `name` in the file -- `localMethods` keeps one per name, so of two classes'
 * `read` methods (a service delegating to a handler) only the last declared was ever walked. */
const methodsByNameCache = new WeakMap<CstNode, Map<string, LocalMethod[]>>();
function methodsNamedJava(_ctx: EngineCtx, key: string, localMethods: Map<string, LocalMethod>): LocalMethod[] {
  // seeded parameters are recorded per canonical method (overload and class included), so exactly that method is walked
  const m = localMethods.get(key);
  return m?.body ? [m] : [];
}

/** Enter a method for a walk: its scope facts, its class, and a type environment of ITS OWN (fields of its class, then
 * its parameters, then its locals -- each overriding the last), so a name typed one way in one method is not typed that
 * way in another. */
const methodTypeEnvCache = new WeakMap<LocalMethod, Map<string, string>>();
function methodTypeEnv(ctx: EngineCtx, m: LocalMethod): Map<string, string> {
  let env = methodTypeEnvCache.get(m);
  if (!env) {
    env = new Map(fieldTypesOfClass(ctx, m.cls));
    for (const p of m.paramShapes) env.set(p.name, p.type);
    if (m.body) for (const [name, type] of collectLocalDeclInfo(m.body).types) env.set(name, type);
    methodTypeEnvCache.set(m, env);
  }
  return new Map(env);   // a walk records declarations it meets: never into the shared copy
}
function enterMethodJava(ctx: EngineCtx, m: LocalMethod): void {
  ctx.localNames = localNamesOfMethod(m);
  ctx.currentParams = new Set(m.paramShapes.map(p => p.name));
  ctx.currentBody = m.body ?? undefined;
  ctx.currentClass = m.cls;
  ctx.varTypes = methodTypeEnv(ctx, m);
}

const classFieldTypesCache = new WeakMap<CstNode, Map<string, Map<string, string>>>();
/** Field types of one class (nested classes' fields excluded), falling back to the file's fields when it is unknown. */
function fieldTypesOfClass(ctx: EngineCtx, cls: string | undefined): Map<string, string> {
  if (!ctx.root) return new Map();
  let byClass = classFieldTypesCache.get(ctx.root);
  if (!byClass) {
    byClass = new Map();
    const ranges = typeRangesOf(ctx.root);
    for (const fd of findAllNodes(ctx.root, "fieldDeclaration")) {
      const owner = innermostTypeAt(ranges, startOf(fd));
      if (!owner) continue;
      const unannType = firstNode(fd, "unannType");
      const classType = unannType ? findAllNodes(unannType, "unannClassType")[0] : undefined;
      const type = classType ? tokenKids(classType, "Identifier").pop()?.image : undefined;
      if (!type) continue;
      const vdl = firstNode(fd, "variableDeclaratorList");
      for (const vd of vdl ? allNodes(vdl, "variableDeclarator") : []) {
        const nameTok = firstTok(firstNode(vd, "variableDeclaratorId") ?? vd, "Identifier");
        if (nameTok) (byClass.get(owner) ?? byClass.set(owner, new Map()).get(owner)!).set(nameTok.image, type);
      }
    }
    classFieldTypesCache.set(ctx.root, byClass);
  }
  return (cls && byClass.get(cls)) || collectClassFieldTypes(ctx.root);
}

/** Re-walk same-file methods whose parameters a walk just seeded (a public method handing its argument to a
 * private helper that sinks it), bounded -- the summary pass's copy of runJavaScan's second pass. */
function drainSeededParamsJava(ctx: EngineCtx, localMethods: Map<string, LocalMethod>): void {
  const walked = new Set<string>();
  for (let round = 0; round < MAX_PROPAGATION_ROUNDS; round++) {
    let changed = false;
    for (const [methodName, idxSet] of Array.from(ctx.seededParams.entries())) {
      const signature = `${methodName}:${[...idxSet].sort((a, b) => a[0] - b[0]).map(([i, m]) => `${i}=${m}`).join(",")}`;
      if (walked.has(signature)) continue;
      walked.add(signature);
      for (const method of methodsNamedJava(ctx, methodName, localMethods)) {
        changed = true;
        enterMethodJava(ctx, method);
        const env: Env = new Map();
        for (const [idx, m] of idxSet) {
          const shape = method.paramShapes[idx];
          if (shape) env.set(shape.name, m);
        }
        walkForDeclarationsAndSinks(method.body!, env, ctx);
      }
    }
    if (!changed) break;
  }
}

/** Method-scoped declared-type / initializer index -- deliberately NOT
 * ctx.varTypes, which is a single flat map populated across the ENTIRE file
 * with no per-method clearing (an accepted imprecision for the existing
 * deserialization check that must not be extended to this new feature). */
// One walk of a method body per body, not one per lookup: a caller resolving a variable's initializer ran this for every variable it met, so a
// long method (an MD5 implementation, 730 lines) was walked thousands of times. CST nodes are stable objects, so the body itself is the key.
const localDeclInfoCache = new WeakMap<CstNode, { types: Map<string, string>; inits: Map<string, CstNode> }>();
function collectLocalDeclInfo(body: CstNode): { types: Map<string, string>; inits: Map<string, CstNode> } {
  const cached = localDeclInfoCache.get(body);
  if (cached) return cached;
  const info = computeLocalDeclInfo(body);
  localDeclInfoCache.set(body, info);
  return info;
}
function computeLocalDeclInfo(body: CstNode): { types: Map<string, string>; inits: Map<string, CstNode> } {
  const types = new Map<string, string>();
  const inits = new Map<string, CstNode>();
  for (const decl of findAllNodes(body, "localVariableDeclaration")) {
    const typeNode = firstNode(decl, "localVariableType");
    const unannType = typeNode ? firstNode(typeNode, "unannType") : undefined;
    const unannClassType = unannType ? findAllNodes(unannType, "unannClassType")[0] : undefined;
    const simpleName = unannClassType ? tokenKids(unannClassType, "Identifier").pop()?.image : undefined;
    const vdl = firstNode(decl, "variableDeclaratorList");
    for (const vd of vdl ? allNodes(vdl, "variableDeclarator") : []) {
      const declId = firstNode(vd, "variableDeclaratorId");
      const nameTok = declId ? firstTok(declId, "Identifier") : undefined;
      if (!nameTok) continue;
      if (simpleName) types.set(nameTok.image, simpleName);
      const init = firstNode(vd, "variableInitializer");
      const initExpr = init ? firstNode(init, "expression") : undefined;
      if (initExpr) inits.set(nameTok.image, initExpr);
    }
  }
  return { types, inits };
}

function collectTokenText(node: CstNode, out: string[]): void {
  for (const key of Object.keys(node.children)) {
    for (const el of node.children[key]) {
      if (isToken(el)) out.push(el.image); else collectTokenText(el, out);
    }
  }
}
function allTokenText(node: CstNode): string {
  const out: string[] = [];
  collectTokenText(node, out);
  // No separator -- tokens concatenate back to (whitespace-insensitive) real
  // source layout, e.g. "authentication" + "." + "getName" + "(" + ")" ->
  // "authentication.getName()", so PRINCIPAL_CALL_RE's tight patterns like
  // \.getName\s*\( actually match. A space separator would insert " " between
  // every token (including around "." and "("), breaking that match.
  return out.join("");
}
function collectIdentifiers(node: CstNode, acc: Set<string> = new Set()): Set<string> {
  for (const key of Object.keys(node.children)) {
    for (const el of node.children[key]) {
      if (isToken(el)) { if (key === "Identifier") acc.add(el.image); }
      else collectIdentifiers(el, acc);
    }
  }
  return acc;
}

const PRINCIPAL_CALL_RE = /getPrincipal|getAuthentication|SecurityContextHolder|getCurrentUser|\.getName\s*\(/;

function isResourceIdOperand(ids: Set<string>, resourceIdParamNames: Set<string>): boolean {
  return [...ids].some(id => resourceIdParamNames.has(id));
}
function isPrincipalOperand(ids: Set<string>, text: string, principalNames: Set<string>): boolean {
  return [...ids].some(id => principalNames.has(id)) || PRINCIPAL_CALL_RE.test(text);
}

/** `==`/`!=` binaryExpression operands -- both sides are real CST nodes. */
function comparisonSuppresses(
  leftNode: CstNode, rightNode: CstNode,
  resourceIdParamNames: Set<string>, principalNames: Set<string>,
): boolean {
  const lIds = collectIdentifiers(leftNode), rIds = collectIdentifiers(rightNode);
  const lTxt = allTokenText(leftNode), rTxt = allTokenText(rightNode);
  const lIsRes = isResourceIdOperand(lIds, resourceIdParamNames), lIsPrin = isPrincipalOperand(lIds, lTxt, principalNames);
  const rIsRes = isResourceIdOperand(rIds, resourceIdParamNames), rIsPrin = isPrincipalOperand(rIds, rTxt, principalNames);
  return (lIsRes && rIsPrin) || (lIsPrin && rIsRes);
}

/** `.equals(...)` -- walkPrimaryChain's onCall side-channel only exposes the
 * receiver as a bare `rootVar` string (no full CST node for the receiver
 * side), so the receiver is tested as a single-identifier/bare-text operand
 * rather than via collectIdentifiers/allTokenText. Slightly weakens
 * receiver-side call-chain detection (e.g. a chained
 * `SecurityContextHolder.getContext().getAuthentication()` receiver reduces
 * to just its root "SecurityContextHolder", which PRINCIPAL_CALL_RE still
 * matches) -- an accepted, minor simplification, not a redesign. */
function comparisonSuppressesEquals(
  rootVar: string | null, argNode: CstNode,
  resourceIdParamNames: Set<string>, principalNames: Set<string>,
): boolean {
  if (!rootVar) return false;
  const rIds = collectIdentifiers(argNode), rTxt = allTokenText(argNode);
  const lIsRes = resourceIdParamNames.has(rootVar);
  const lIsPrin = principalNames.has(rootVar) || PRINCIPAL_CALL_RE.test(rootVar);
  const rIsRes = isResourceIdOperand(rIds, resourceIdParamNames), rIsPrin = isPrincipalOperand(rIds, rTxt, principalNames);
  return (lIsRes && rIsPrin) || (lIsPrin && rIsRes);
}

/** Reduces an argument expression to its single bare identifier IFF it's
 * exactly that -- one unqualified name, zero primarySuffix entries (no
 * method call, no field access, no array index). Used only for the one-hop
 * backward check below (`.save(entity)` -> was `entity` built from the
 * resource id). */
function bareIdentifierOf(arg: CstNode): string | null {
  const primaries = findAllNodes(arg, "primary");
  if (primaries.length !== 1) return null;
  const primary = primaries[0];
  if (allNodes(primary, "primarySuffix").length !== 0) return null;
  const prefix = firstNode(primary, "primaryPrefix");
  const fqn = prefix ? firstNode(prefix, "fqnOrRefType") : undefined;
  if (!fqn) return null;
  if (allNodes(fqn, "fqnOrRefTypePartRest").length !== 0) return null; // qualified name, not bare
  const first = firstNode(fqn, "fqnOrRefTypePartFirst");
  const firstCommon = first ? firstNode(first, "fqnOrRefTypePartCommon") : undefined;
  const firstId = firstCommon ? firstTok(firstCommon, "Identifier") : undefined;
  return firstId?.image ?? null;
}

/** The resource-id params `arg` references, directly or one hop back through a
 * local variable's own initializer (covers `.save(entity)` where `entity` was
 * built from the tainted id earlier in the method). */
function resourceIdsIn(arg: CstNode, resourceIdParamNames: Set<string>, localInits: Map<string, CstNode>): Set<string> {
  const direct = [...collectIdentifiers(arg)].filter(id => resourceIdParamNames.has(id));
  if (direct.length > 0) return new Set(direct);
  const bare = bareIdentifierOf(arg);
  if (bare && localInits.has(bare)) {
    return new Set([...collectIdentifiers(localInits.get(bare)!)].filter(id => resourceIdParamNames.has(id)));
  }
  return new Set();
}

interface BolaSinkCandidate { node: CstNode; sourceExpr: string; sinkExpr: string; idNames: Set<string> }

const BOLA_REPO_LOOKUP_METHODS = new Set(["findById", "getOne", "getById"]);
// deleteById/delete/save -- standard Spring Data CRUD method names. `.update(...)`
// is deliberately NOT included: ambiguous with JDBC's own unrelated
// jdbcTemplate.update SQL-injection sink, not a standard Spring Data method
// name, and no confirmed fixture to validate a bare `.update(...)` match
// against (a high false-positive-risk pattern without one).
const BOLA_REPO_WRITE_METHODS = new Set(["deleteById", "delete", "save"]);
// Map-shaped field-backed pseudo-repository access -- putAll excluded, it
// never itself carries a resource-id-shaped key argument (owasp_test_app.java's
// updateUser is still caught via its own .getOrDefault(userId,...)/.put(userId,...)
// calls on the same field, independently).
const BOLA_MAP_ACCESS_METHODS = new Set(["get", "getOrDefault", "put", "remove"]);

// A field initialised as an immutable table (`DESTINATIONS = Map.of(1, "/a", 2, "/b")`) is a fixed allowlist, not
// a store of anyone's records: looking an id up in it is how a safe redirect works (WebGoat's
// OpenRedirectSecureController), not a missing ownership check.
function isImmutableTable(field: string, fileText: string): boolean {
  if (!/^\w+$/.test(field)) return false;
  return new RegExp(`\\b${field}\\s*=\\s*(?:[\\w.]+\\.)?(?:Map\\.(?:of|ofEntries|copyOf)|ImmutableMap\\.|Collections\\.unmodifiableMap)\\b`).test(fileText);
}

function checkBolaSinkCandidate(
  info: { calleeName: string; tail: string; rootVar: string | null; args: CstNode[]; node: CstNode },
  resourceIdParamNames: Set<string>, classFieldNames: Set<string>, localInits: Map<string, CstNode>,
  candidates: BolaSinkCandidate[], fileText = "",
) {
  const { tail, rootVar, args, node, calleeName } = info;
  if (args.length === 0) return;
  if (BOLA_REPO_LOOKUP_METHODS.has(tail) || BOLA_REPO_WRITE_METHODS.has(tail)) {
    const idNames = resourceIdsIn(args[0], resourceIdParamNames, localInits);
    if (idNames.size > 0) candidates.push({ node, sourceExpr: nodeText(args[0]), sinkExpr: calleeName, idNames });
    return;
  }
  if (BOLA_MAP_ACCESS_METHODS.has(tail) && rootVar !== null && classFieldNames.has(rootVar) && !isImmutableTable(rootVar, fileText)) {
    const idNames = resourceIdsIn(args[0], resourceIdParamNames, localInits);
    if (idNames.size > 0) candidates.push({ node, sourceExpr: nodeText(args[0]), sinkExpr: calleeName, idNames });
  }
}

/**
 * BOLA constructor-sink candidates (Decision 4 gap-fix): `new ClassName(id)`
 * where `id` is a resource-id-sourced argument -- the confirmed WebGoat
 * IDOREditOtherProfile.java/IDORViewOtherProfile.java shape
 * (`new UserProfile(userId)`), which checkBolaSinkCandidate's method-name
 * vocabulary (findById/save/Map get-put/etc) never recognized since it's
 * not a method call at all. Not reachable via walkPrimaryChain's `onCall`
 * (which only fires on `methodInvocationSuffix`, never `newExpression`), so
 * this walks `primary` nodes directly, mirroring checkNewExpressionSink's
 * existing constructor-argument pattern instead of onCall.
 *
 * Deliberately NOT restricted to a specific class-name vocabulary -- any
 * constructor receiving a resource id, inside an endpoint method that (per
 * collectBolaFindings' existing gates, unchanged here) has no
 * @PreAuthorize/@Secured/@RolesAllowed annotation and no ownership
 * comparison anywhere in its body, is exactly the shape this phase's plan
 * approved flagging. Accepts some imprecision for recall, same posture as
 * every other check in this file (e.g. `tail === "format"` matching any
 * receiver by name alone).
 */
function checkBolaConstructorSinkCandidates(
  method: LocalMethod, resourceIdParamNames: Set<string>, localInits: Map<string, CstNode>,
  candidates: BolaSinkCandidate[],
) {
  if (!method.body) return;
  for (const primary of findAllNodes(method.body, "primary")) {
    const prefix = firstNode(primary, "primaryPrefix");
    const newExpr = prefix ? firstNode(prefix, "newExpression") : undefined;
    if (!newExpr) continue;
    const uc = firstNode(newExpr, "unqualifiedClassInstanceCreationExpression");
    if (!uc) continue;
    const className = extractInstantiatedClassName(uc);
    if (!className) continue;
    // `new IllegalArgumentException("Owner not found with id: " + ownerId)` builds an error message, it loads no record
    if (/(?:Exception|Error|Throwable)$/.test(className)) continue;
    const argList = firstNode(uc, "argumentList");
    const args = argList ? allNodes(argList, "expression") : [];
    if (args.length === 0) continue;
    const idNames = resourceIdsIn(args[0], resourceIdParamNames, localInits);
    if (idNames.size > 0) candidates.push({ node: primary, sourceExpr: nodeText(args[0]), sinkExpr: `new ${className}`, idNames });
  }
}

/** Ancestors of `target` from `root` down to (excluding) `target`, found by source-offset containment. */
function pathTo(root: CstNode, target: CstNode): CstNode[] {
  const ts = startOf(target), te = endOf(target);
  const path: CstNode[] = [];
  let cur: CstNode = root;
  for (let guard = 0; guard < 400; guard++) {
    if (cur === target) break;
    path.push(cur);
    const next = orderedNodeKids(cur).find(c => c === target || (startOf(c) <= ts && endOf(c) >= te));
    if (!next) break;
    cur = next;
  }
  return path;
}

/** blockStatement -> statement -> ifStatement, or undefined. */
function unwrapIfStatement(bs: CstNode): CstNode | undefined {
  let cur: CstNode | undefined = bs;
  for (let guard = 0; guard < 4 && cur; guard++) {
    if (cur.name === "ifStatement") return cur;
    const kidsOf = orderedNodeKids(cur);
    cur = kidsOf.length === 1 ? kidsOf[0] : undefined;
  }
  return undefined;
}

interface OwnSide { holds: "true" | "false"; kind?: AuthzKind }

/**
 * Does an ownership comparison for one of `idNames` DOMINATE `sink`? Walks the
 * sink's ancestors: it must sit in the arm of an if (or ternary) whose
 * condition establishes ownership on that side, or come after an earlier
 * sibling if whose OTHER arm always terminates (return/throw). A comparison
 * that is unused, follows the lookup, or guards a different branch no longer
 * suppresses -- the old check was "a comparison exists anywhere in the method".
 */
/** A guard call in the condition, judged by name (classifyGuardName) -- ownership-level when it's handed the
 * resource id itself, role-level otherwise (`if (!accessControl.canAccess(id, principal))` vs
 * `if (!user.hasRole("ADMIN"))`). Runs independently of the equals/isOwner checks above: a condition can
 * carry BOTH kinds of evidence (`id.equals(principal.getId()) || accessControl.canAccess(id, principal)`). */
function guardCallSideJava(primary: CstNode, idNames: Set<string>, ctx: EngineCtx): OwnSide | null {
  let best: OwnSide | null = null;
  walkPrimaryChain(primary, new Map(), ctx, (info) => {
    const kind = classifyGuardName(info.tail);
    if (!kind) return;
    const mentionsId = info.args.some(a => resourceIdsIn(a, idNames, new Map()).size > 0);
    const actual: AuthzKind = kind === "role" && mentionsId ? "ownership" : kind;
    if (!best || (actual === "ownership" && best.kind !== "ownership")) best = { holds: "true", kind: actual };
  });
  return best;
}

/**
 * Does an ownership OR role comparison for one of `idNames` DOMINATE `sink`? Walks the sink's ancestors: it
 * must sit in the arm of an if (or ternary) whose condition establishes the evidence on that side, or come
 * after an earlier sibling if whose OTHER arm always terminates (return/throw). A comparison that is
 * unused, follows the lookup, or guards a different branch no longer suppresses -- the old check was "a
 * comparison exists anywhere in the method". Returns the KIND of evidence that dominated (a role check is a
 * real control, but the caller downgrades rather than fully suppresses on it), or null if nothing does.
 */
function ownershipDominatesJava(
  sink: CstNode, body: CstNode, idNames: Set<string>, principalNames: Set<string>,
  localInits: Map<string, CstNode>, ctx: EngineCtx,
): AuthzKind | null {
  const make = (resolve: boolean): CondHandlers<OwnSide> => ({
    compare: (l, op, r) => ((op === "==" || op === "!=") && comparisonSuppresses(l, r, idNames, principalNames) ? [{ holds: op === "==" ? "true" : "false", kind: "ownership" }] : []),
    instanceOf: () => [],
    call: (primary) => {
      let hit: OwnSide | null = null;
      const chain = chainOfPrimary(primary);
      // `isOwner` -- a boolean local resolved ONE hop to its initializer
      if (resolve && chain && chain.length === 1 && !chain[0].args && localInits.has(chain[0].name)) {
        return condSidesJava(localInits.get(chain[0].name)!, make(false));
      }
      walkPrimaryChain(primary, new Map(), ctx, (info) => {
        if (info.tail !== "equals") return;
        if (info.rootVar === "Objects" && info.args.length === 2) {
          if (comparisonSuppresses(info.args[0], info.args[1], idNames, principalNames)) hit = { holds: "true", kind: "ownership" };
        } else if (info.args[0] && comparisonSuppressesEquals(info.rootVar, info.args[0], idNames, principalNames)) {
          hit = { holds: "true", kind: "ownership" };
        }
      });
      const hitKind: AuthzKind | undefined = (hit as OwnSide | null)?.kind;
      if (hitKind !== "ownership") {
        const guard = guardCallSideJava(primary, idNames, ctx);
        if (guard && (hitKind === undefined || guard.kind === "ownership")) hit = guard;
      }
      return hit ? [hit as OwnSide] : [];
    },
  });
  const own = make(true);
  const sidesOf = (cond: CstNode | undefined, isBinary = false): OwnSide[] =>
    !cond ? [] : isBinary ? binarySides(cond, own) : condSidesJava(cond, own);
  const kindOf = (sides: OwnSide[], holds: "true" | "false"): AuthzKind => {
    const matching = sides.filter(s => s.holds === holds);
    return matching.some(s => s.kind === "ownership") ? "ownership" : "role";
  };

  // A role-only match, at any ancestor level or from any preceding sibling guard clause, does not stop
  // the search: a LATER or nested one might still establish real ownership, which must win, not be
  // shadowed by an earlier role-only match.
  let found: AuthzKind | null = null;
  const record = (kind: AuthzKind) => { if (kind === "ownership" || !found) found = kind; };

  const path = pathTo(body, sink);
  for (let i = 0; i < path.length - 1 && found !== "ownership"; i++) {
    const a = path[i], child = path[i + 1];
    if (a.name === "ifStatement") {
      const cond = firstNode(a, "expression");
      const stmts = nodeKids(a, "statement");
      if (cond && child !== cond) {
        const sides = sidesOf(cond);
        if (child === stmts[0] && sides.some(s => s.holds === "true")) record(kindOf(sides, "true"));
        if (child === stmts[1] && sides.some(s => s.holds === "false")) record(kindOf(sides, "false"));
      }
    } else if (a.name === "conditionalExpression" && tokenKids(a, "QuestionMark").length > 0) {
      const condBin = firstNode(a, "binaryExpression");
      const arms = nodeKids(a, "expression");
      if (condBin && child !== condBin) {
        const sides = sidesOf(condBin, true);
        if (child === arms[0] && sides.some(s => s.holds === "true")) record(kindOf(sides, "true"));
        if (child === arms[1] && sides.some(s => s.holds === "false")) record(kindOf(sides, "false"));
      }
    } else if (a.name === "blockStatements") {
      const list = nodeKids(a, "blockStatement");
      const idx = list.indexOf(child);
      for (let j = 0; j < idx && found !== "ownership"; j++) {
        const ifN = unwrapIfStatement(list[j]);
        if (!ifN) continue;
        const cond = firstNode(ifN, "expression");
        const stmts = nodeKids(ifN, "statement");
        const sides = sidesOf(cond);
        // the arm that does NOT establish ownership never reaches what follows
        if (sides.some(s => s.holds === "false") && statementTerminatesJava(stmts[0])) record(kindOf(sides, "false"));
        if (sides.some(s => s.holds === "true") && stmts[1] && statementTerminatesJava(stmts[1])) record(kindOf(sides, "true"));
      }
    }
  }
  return found;
}

/**
 * Per-method post-check, not per-call-site: candidate sinks are collected
 * during a structural pass, and each is emitted unless an ownership
 * comparison for ITS resource id dominates it (ownershipDominatesJava).
 * Deliberately does NOT use isTainted/env -- this is a purely structural
 * check (which annotation sourced this parameter, is it compared against a
 * principal-shaped expression), independent of the taint-propagation
 * machinery the rest of the engine uses.
 */
function collectBolaFindings(method: LocalMethod, ctx: EngineCtx) {
  if (!method.body) return;
  if (!method.authMeta.isEndpoint) return;
  if (method.resourceIdParamNames.size === 0) return;

  const { types: localTypes, inits: localInits } = collectLocalDeclInfo(method.body);
  const principalNames = new Set<string>([
    ...method.principalParamNames,
    ...[...localTypes].filter(([, t]) => /Principal|Authentication|UserDetails/i.test(t)).map(([n]) => n),
  ]);

  const candidates: BolaSinkCandidate[] = [];
  const fileText = ctx.lines.join("\n");
  for (const primary of findAllNodes(method.body, "primary")) {
    walkPrimaryChain(primary, new Map(), ctx, (info) => {
      checkBolaSinkCandidate(info, method.resourceIdParamNames, ctx.classFieldNames, localInits, candidates, fileText);
    });
  }
  checkBolaConstructorSinkCandidates(method, method.resourceIdParamNames, localInits, candidates);

  const baseSeverity: "medium" | "high" = method.authMeta.verbTier === "read" ? "medium" : "high";
  for (const c of candidates) {
    const evidence = new Set<AuthzKind>(method.authMeta.annotationEvidence);
    const dominating = ownershipDominatesJava(c.node, method.body, c.idNames, principalNames, localInits, ctx);
    if (dominating) evidence.add(dominating);
    const verdict = authzVerdict(evidence);
    if (verdict === "proven") continue;
    const roleOnly = verdict === "role-only";
    emit(ctx, "bola-missing-ownership-check", c.node, c.sourceExpr, c.sinkExpr, roleOnly ? "medium" : baseSeverity,
      roleOnly
        ? `Resource identifier '${c.sourceExpr}' reaches ${c.sinkExpr}(...) behind a role/permission check, but nothing establishes that the caller owns THIS object — a role limits who can reach the endpoint, not which objects they may read or change`
        : undefined);
  }
}

// ── Entry point ──────────────────────────────────────────────────────────

export interface JavaScanOptions {
  /**
   * Also treat the un-annotated String/collection/byte[] parameters of public methods that nothing in the
   * file calls as untrusted input (library/handler code without framework annotations). Findings that exist
   * ONLY because of this are returned with `entryPointSeeded: true` so callers can lower their confidence.
   * Default false: only annotated parameters and request.getParameter()-style calls are sources.
   */
  entryPoints?: boolean;
  /** Parameter -> sink facts for other classes' methods in the batch (see computeJavaMethodSinkFacts). */
  crossFileFacts?: ReadonlyMap<string, readonly ParamSinkFact[]>;
  /** `Class.method` keys another file of the batch calls: not entry points (their callers say what they get). */
  calledElsewhere?: ReadonlySet<string>;
  /** `Class.method` -> classes of request input it returns (see computeJavaSourceMethods). */
  sourceMethods?: ReadonlyMap<string, number>;
  /** `Class.method` / `Interface.method` -> arguments its return value carries (see computeJavaPassThroughMethods). */
  passMethods?: PassThroughMethods;
  /** `Class.method` that returns only literals (see computeJavaConstantMethods). */
  constantMethods?: ReadonlySet<string>;
}

/**
 * Cross-file SOURCES (Java): methods of this file's classes whose return value is request input with no tainted
 * argument -- a request wrapper (`return request.getParameter(p)`), a cookie reader -- keyed `Class.method` for
 * every class declared here. `incoming` is the batch's previous round, so a wrapper of a wrapper resolves too.
 * A method returning a constant (`return "bar"`) or only what it was passed is not a source.
 */
export function computeJavaSourceMethods(
  content: string, filePath: string, cst: CstNode, incoming: ReadonlyMap<string, number>,
): Map<string, number> {
  const out = new Map<string, number>();
  try {
    const { ctx, localMethods } = makeJavaCtx(content, filePath, cst, undefined, undefined);
    ctx.sourceMethods = incoming;
    const classes = [...content.matchAll(/\b(?:class|interface|enum)\s+([A-Z]\w*)/g)].map(m => m[1]);
    for (const [name, method] of localMethods) {
      if (!method.body) continue;
      let returned = 0;
      const walker = createWalkerJava({
        ...ctx, findings: [], seen: new Set(), suppressed: undefined, seededParams: new Map(), recordSticky: false,
        localNames: localNamesOfMethod(method), currentParams: new Set(method.paramShapes.map(p => p.name)),
        currentBody: method.body, entryLoopVars: [], currentClass: method.cls, varTypes: methodTypeEnv(ctx, method),
      }, { descendFunctions: false, onReturn: (expr, env, mask) => { returned |= mask(expr, env); } });
      walker.walk(method.body, new Map());
      returned &= ALL;
      if (returned) for (const c of classes) out.set(`${c}.${method.name}`, returned);
    }
  } catch (err) {
    console.error(`[astTaintJava] threw computing source methods for ${filePath}:`, err);
    recordEngineFailure(filePath, "analysis-failed");
  }
  return out;
}

/**
 * Cross-file PASS-THROUGHS (Java): methods of this file's classes whose return value carries a parameter's taint
 * (`return i;`, `return new StringBuilder(i).toString();`), keyed `Class.method` for each class declared here AND
 * `Interface.method` / `Superclass.method` for the types they implement or extend -- so a call through the
 * interface (`ThingInterface thing = ThingFactory.createThing(); thing.doSomething(param)`) carries the argument.
 * Several files implementing one interface merge by union (see scanner.ts): whichever implementation runs.
 */
export function computeJavaPassThroughMethods(content: string, filePath: string, cst: CstNode): Map<string, Array<[number, number]>> {
  const out = new Map<string, Array<[number, number]>>();
  try {
    const { ctx, localMethods } = makeJavaCtx(content, filePath, cst, undefined, undefined);
    const propagating = buildPropagatingMapJava(localMethods, ctx);
    // a class answers to its own name and to every type it extends / implements (a controller injects the interface)
    const ownersOf = new Map<string, Set<string>>();
    for (const m of content.matchAll(/\b(?:class|interface|enum)\s+([A-Z]\w*)(?:\s*<[^>{]*>)?((?:\s+(?:extends|implements)\s+[\w.<>,\s]+?)*)\s*\{/g)) {
      const owners = new Set<string>([m[1]]);
      for (const t of (m[2] ?? "").replace(/<[^>]*>/g, "").split(/\bextends\b|\bimplements\b|,/)) {
        const simple = t.trim().split(".").pop();
        if (simple && /^[A-Z]\w*$/.test(simple)) owners.add(simple);
      }
      ownersOf.set(m[1], owners);
    }
    // overloads of one name share a call-site key: what any of them passes through counts (the call may be any)
    const merged = new Map<string, Map<number, number>>();
    for (const [key, idx] of propagating) {
      const method = localMethods.get(key);
      if (!method) continue;
      for (const o of ownersOf.get(method.cls ?? "") ?? []) {
        const slot = merged.get(`${o}.${method.name}`) ?? new Map<number, number>();
        for (const [i, surviving] of idx) if (i >= 0 && (surviving & ALL)) slot.set(i, (slot.get(i) ?? 0) | surviving);
        if (slot.size) merged.set(`${o}.${method.name}`, slot);
      }
    }
    for (const [k, slot] of merged) out.set(k, [...slot] as Array<[number, number]>);
  } catch (err) {
    console.error(`[astTaintJava] threw computing pass-through methods for ${filePath}:`, err);
    recordEngineFailure(filePath, "analysis-failed");
  }
  return out;
}

/**
 * Cross-file CONSTANTS (Java): methods that return nothing but literals (`getTheValue(p) { return "bar"; }`), keyed
 * `Class.method`. Only for a file declaring a single class (a nested class could own a same-named method), and scanner.ts
 * keeps a key only when the class is declared once in the batch. A call of one is a constant -- in the proof pass too,
 * where a receiver built from the request would otherwise make every method of it suspect.
 */
export function computeJavaConstantMethods(content: string, cst: CstNode): string[] {
  const classes = [...content.matchAll(/\b(?:class|interface|enum)\s+([A-Z]\w*)/g)].map(m => m[1]);
  if (classes.length !== 1) return [];
  const out: string[] = [];
  try {
    const isConstant = (m: LocalMethod): boolean => {
      if (!m.body) return false;
      const rets = findAllNodes(m.body, "returnStatement").map(r => tokensText(r));
      return rets.length > 0 && rets.every(r => /^return\s*(?:"(?:[^"\\]|\\.)*"|-?\d+|null|true|false)\s*;$/.test(r));
    };
    // a name is constant only when EVERY overload of it is: the call site may not say which one runs
    const byName = new Map<string, LocalMethod[]>();
    for (const m of collectLocalMethods(cst).values()) (byName.get(m.name) ?? byName.set(m.name, []).get(m.name)!).push(m);
    for (const [name, group] of byName) if (group.every(isConstant)) out.push(`${classes[0]}.${name}`);
  } catch (err) {
    console.error("[astTaintJava] threw computing constant methods:", err);
  }
  return out;
}

export function scanAstTaintJava(
  content: string, filePath: string, cst: CstNode,
  // Sinks whose argument was tainted for the sink's class but positively
  // cleared by a sanitizer -- see EngineCtx.suppressed.
  suppressedOut?: SuppressedSink[],
  opts?: JavaScanOptions,
): AstTaintJavaFinding[] {
  const strict = runJavaScan(content, filePath, cst, suppressedOut, false, opts?.crossFileFacts, undefined, opts?.sourceMethods, opts?.passMethods, opts?.constantMethods);
  if (!opts?.entryPoints) return strict;
  const relaxed = runJavaScan(content, filePath, cst, suppressedOut, true, opts?.crossFileFacts, opts?.calledElsewhere, opts?.sourceMethods, opts?.passMethods, opts?.constantMethods);
  const have = new Set(strict.map(f => `${f.id}:${f.line}`));
  return [...strict, ...relaxed.filter(f => !have.has(`${f.id}:${f.line}`)).map(f => ({ ...f, entryPointSeeded: true }))];
}

/** The per-file engine context both the main scan and the cross-file summary pass walk with. */
/**
 * A sink proven safe in the proof pass: its own line, and the line that builds each local feeding it -- the regex
 * layer reports `String sql = "... '" + bar + "'";`, not the execute() call below it. Only a local assigned exactly
 * once (its declaration) is followed, so the line vetoed holds the very value proven clean; up to three hops.
 */
function recordProofJava(id: string, args: CstNode[], node: CstNode, ctx: EngineCtx): void {
  if (!ctx.proof || !PROOF_IDS.has(id)) return;
  ctx.proof.proven.push({ id, line: lineOf(node) });
  if (!ctx.currentBody) return;
  const assigns = assignmentsInJava(ctx.currentBody);
  const seen = new Set<string>();
  let frontier = [...new Set(args.flatMap(a => [...collectIdentifiers(a)]))];
  for (let hop = 0; hop < 3 && frontier.length; hop++) {
    const next: string[] = [];
    for (const name of frontier) {
      if (seen.has(name)) continue;
      seen.add(name);
      const defs = assigns.filter(a => a.name === name);
      if (defs.length !== 1) continue;
      ctx.proof.proven.push({ id, line: defs[0].line });
      next.push(...(defs[0].rhsText.match(/[A-Za-z_$][\w$]*/g) ?? []));
    }
    frontier = next;
  }
}

/**
 * The proof pass: every method walked once with ALL its parameters tainted, every field tainted, unmodelled calls
 * carrying their arguments and summaries recomputed under the same assumptions. An injection sink whose argument
 * is still clean cannot depend on any input -- `bar = new Test().doSomething(request, param)` whose body switches on
 * a constant, `thing.doSomething("constant")` -- so the regex layer's line match is a false positive and is vetoed.
 * Nothing found here is reported; it only adds proofs.
 */
function proveSinksSafeJava(ctx: EngineCtx, localMethods: Map<string, LocalMethod>, suppressedOut: SuppressedSink[]): void {
  const proof = { localClasses: new Set([...ctx.content.matchAll(/\b(?:class|interface|enum)\s+([A-Z]\w*)/g)].map(m => m[1])), proven: [] as SuppressedSink[] };
  const pctx: EngineCtx = {
    ...ctx, findings: [], seen: new Set(), suppressed: undefined, seededParams: new Map(), recordSticky: false, sticky: new Map(),
    stickyDirty: false, lambdas: new Map(), entryLoopVars: [], proof,
  };
  pctx.propagatingParams = buildPropagatingMapJava(localMethods, pctx);
  for (const [, method] of localMethods) {
    if (!method.body) continue;
    enterMethodJava(pctx, method);
    pctx.entryLoopVars.length = 0;
    const env: Env = new Map();
    for (const p of method.paramShapes) env.set(p.name, ALL);
    walkForDeclarationsAndSinks(method.body, env, pctx);
  }
  suppressedOut.push(...proof.proven);
}

function methodsByNameOf(localMethods: Map<string, LocalMethod>): Map<string, LocalMethod[]> {
  const out = new Map<string, LocalMethod[]>();
  for (const m of localMethods.values()) (out.get(m.name) ?? out.set(m.name, []).get(m.name)!).push(m);
  return out;
}

function makeJavaCtx(
  content: string, filePath: string, cst: CstNode, suppressedOut: SuppressedSink[] | undefined,
  crossFileFacts: ReadonlyMap<string, readonly ParamSinkFact[]> | undefined,
  // other classes' methods that return request input / what they are given -- known BEFORE the local methods'
  // summaries are built, or a helper wrapping `thing.doSomething(param)` would be summarised as returning nothing
  crossFileMethods?: { sourceMethods?: ReadonlyMap<string, number>; passMethods?: PassThroughMethods; constantMethods?: ReadonlySet<string> },
): { ctx: EngineCtx; localMethods: Map<string, LocalMethod> } {
  const lines = content.split("\n");
  const localMethods = collectLocalMethods(cst);
  const ctx: EngineCtx = {
    filePath, content, lines, localMethods, methodsByName: methodsByNameOf(localMethods), propagatingParams: new Map(), seededParams: new Map(),
    varTypes: new Map(), classFieldNames: collectClassFieldNames(cst), root: cst, findings: [], seen: new Set(),
    suppressed: suppressedOut,
    sticky: new Map(), stickyDirty: false, recordSticky: false, lambdas: new Map(), entryLoopVars: [], htmlEscapers: new Set(),
    crossFileFacts, sourceMethods: crossFileMethods?.sourceMethods, passMethods: crossFileMethods?.passMethods,
    constantMethods: crossFileMethods?.constantMethods,
  };
  // structural HTML escapers, and parameter types (so a `HttpServletRequest r` parameter is recognised as the request)
  for (const m of localMethods.values()) {
    if (m.body && isHtmlEscaperBody(m.body)) ctx.htmlEscapers.add(m.name);
  }
  // Field types, lowest precedence: an injected service -- `@Autowired UserService users;` or a
  // constructor-injected `private final UserService users;` -- is how a controller reaches the service layer.
  for (const [name, type] of collectClassFieldTypes(cst)) if (!ctx.varTypes.has(name)) ctx.varTypes.set(name, type);
  // Struts2: the framework fills an action's properties from the request through their setters, so a field with a `setX(String)` is request input
  if (/\bextends\s+(?:[\w.]+\.)?ActionSupport\b/.test(content) || (/\b(?:struts|xwork)/i.test(content) && /\bimplements\s+(?:[\w.]+\s*,\s*)*(?:[\w.]+\.)?Action\b/.test(content))) {
    for (const m of content.matchAll(/\bvoid\s+set([A-Z]\w*)\s*\(\s*(?:final\s+)?(?:String|String\s*\[\s*\]|List<String>)\s+\w+\s*\)/g)) {
      const prop = m[1][0].toLowerCase() + m[1].slice(1);
      if (ctx.classFieldNames.has(prop)) ctx.sticky.set(prop, ALL);
    }
  }
  const propagating = buildPropagatingMapJava(localMethods, ctx);
  for (const [name, idx] of propagating) ctx.propagatingParams.set(name, idx);
  return { ctx, localMethods };
}

function runJavaScan(
  content: string, filePath: string, cst: CstNode, suppressedOut: SuppressedSink[] | undefined, withEntryPoints: boolean,
  crossFileFacts?: ReadonlyMap<string, readonly ParamSinkFact[]>,
  calledElsewhere?: ReadonlySet<string>,
  sourceMethods?: ReadonlyMap<string, number>,
  passMethods?: PassThroughMethods,
  constantMethods?: ReadonlySet<string>,
): AstTaintJavaFinding[] {
  try {
    const { ctx, localMethods } = makeJavaCtx(content, filePath, cst, suppressedOut, crossFileFacts, { sourceMethods, passMethods, constantMethods });
    const declaredClasses = calledElsewhere?.size ? [...content.matchAll(/\b(?:class|interface|enum)\s+([A-Z]\w*)/g)].map(m => m[1]) : [];
    const calledFromAnotherFile = (name: string) => declaredClasses.some(c => calledElsewhere!.has(`${c}.${name}`));

    // Which local methods are called from elsewhere in the file? The rest are ENTRY POINTS: their
    // String/collection/byte[] parameters are the untrusted input (library/handler code without framework annotations).
    const calledNames = new Set<string>();
    for (const [, m] of localMethods) {
      if (!m.body) continue;
      for (const p of findAllNodes(m.body, "primary")) {
        walkPrimaryChain(p, new Map(), ctx, (info) => { if (info.tail !== m.name) calledNames.add(info.tail); });
      }
    }
    const isEntryPoint = (m: LocalMethod): boolean =>
      !!m.body && !m.isPrivate && m.springParamNames.size === 0 && !calledNames.has(m.name) && !calledFromAnotherFile(m.name) &&
      !NON_ENTRY_METHOD_RE.test(m.name) && m.paramShapes.some(p => !p.annotated && STRINGY_PARAM_TYPE_RE.test(p.type));

    const enter = (m: LocalMethod) => {
      enterMethodJava(ctx, m);
      ctx.entryLoopVars.length = 0;
    };

    ctx.recordSticky = true;
    const walkAll = (withBola: boolean) => {
      for (const [, method] of localMethods) {
        if (!method.body) continue;
        enter(method);
        const env: Env = new Map();
        // Only Spring-annotated params are true sources at method entry -- an un-annotated parameter is not
        // automatically tainted (unlike the interprocedural pre-pass above, which deliberately seeds each param
        // independently to answer a different, broader question) -- EXCEPT the parameters of entry points.
        method.springParamNames.forEach(p => env.set(p, ALL));
        if (withEntryPoints && isEntryPoint(method)) {
          for (const p of method.paramShapes) if (!p.annotated && STRINGY_PARAM_TYPE_RE.test(p.type)) env.set(p.name, ALL);
        }
        walkForDeclarationsAndSinks(method.body, env, ctx);
        if (withBola) collectBolaFindings(method, ctx);
      }
    };
    walkAll(true);
    // A field written by a method declared AFTER the one that reads it: walk again with what the first pass learned.
    for (let i = 0; i < FIXED_POINT_CAP && ctx.stickyDirty; i++) {
      ctx.stickyDirty = false;
      walkAll(false);
    }

    // Second pass, bounded worklist (Decision 3): re-walk any local method
    // whose params were seeded tainted by a call site above, so a sink
    // inside the callee's own body is reachable -- Java parity with
    // astTaint.ts's/astTaintPython.ts's own second pass (see
    // seedLocalMethodParams's docblock). Re-walking can itself seed FURTHER
    // methods (or grow an already-seeded method's own index set), which is
    // how a second/third hop (A calls B calls C) gets discovered -- now
    // explicitly capped at MAX_PROPAGATION_ROUNDS instead of relying on
    // live-Map-iteration order for its multi-hop convergence (previously
    // documented here as "guaranteed" as a side effect, not as a bound).
    // `walkedSignatures` skips re-walking a method with a seed set identical
    // to one already walked, while still allowing a re-walk once that
    // method's seed set has genuinely grown.
    const walkedSignatures = new Set<string>();
    const seededPass = () => { for (let round = 0; round < MAX_PROPAGATION_ROUNDS; round++) {
      const toWalk = Array.from(ctx.seededParams.entries());
      let changed = false;
      for (const [methodName, idxSet] of toWalk) {
        const signature = `${methodName}:${[...idxSet].sort((a, b) => a[0] - b[0]).map(([i, m]) => `${i}=${m}`).join(",")}`;
        if (walkedSignatures.has(signature)) continue;
        walkedSignatures.add(signature);
        // every method of that name (two classes' `read` methods: the call may be either)
        for (const method of methodsNamedJava(ctx, methodName, localMethods)) {
          changed = true;
          enter(method);
          const env: Env = new Map();
          for (const [idx, m] of idxSet) {
            const shape = method.paramShapes[idx];
            if (shape) env.set(shape.name, m);
          }
          walkForDeclarationsAndSinks(method.body!, env, ctx);
        }
      }
      if (!changed) break;
    } };
    seededPass();
    // A seeded walk can itself store input in a field (`setCmd(request.getParameter("c"))` runs `this.cmd = c` with c tainted): everything that
    // reads that field must be walked again with it, and that can seed further methods.
    for (let i = 0; i < FIXED_POINT_CAP && ctx.stickyDirty; i++) {
      ctx.stickyDirty = false;
      walkAll(false);
      seededPass();
    }

    // A hand-rolled JWT payload decode in a file that never verifies a signature
    if (!/\bJwts\b|SignedJWT|JWSVerifier|io\.jsonwebtoken|com\.auth0|nimbusds|\.verify\(/.test(content)) {
      for (const [, method] of localMethods) {
        if (!method.body) continue;
        const text = content.slice(startOf(method.body), endOf(method.body) + 1);
        if (/\.split\(\s*"(?:\\\\\.|\.)"\s*\)/.test(text) && /Base64/.test(text)) {
          emit(ctx, "jwt-none-alg", method.body, "token", "manual JWT decode", undefined,
            "JWT payload is base64-decoded by hand and the file never verifies a signature — claims (role, sub, ...) are attacker-controlled; use a JWT library's verify()");
        }
      }
    }

    // Once per file (the strict scan): sinks proven independent of every input veto the regex duplicates.
    if (!withEntryPoints && suppressedOut) proveSinksSafeJava(ctx, localMethods, suppressedOut);

    void filePath;
    return ctx.findings;
  } catch (err) {
    console.error(`[astTaintJava] threw scanning ${filePath}:`, err);
    recordEngineFailure(filePath, "analysis-failed");
    return [];
  }
}

export function astTaintJavaSeverity(id: AstTaintJavaId): "critical" | "high" | "medium" {
  return SEVERITY[id];
}
export function astTaintJavaLabel(id: AstTaintJavaId): string {
  return LABEL[id];
}
