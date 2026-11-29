/**
 * Per-language sanitizer tables, keyed by the sink classes each one actually
 * neutralizes. Replaces six flat name sets that cleared taint for EVERY sink
 * class -- html.escape/Encode.forHtml/htmlspecialchars silently cleared SQL,
 * command and path taint too (a false negative), and filter_var cleared
 * regardless of its filter constant.
 *
 * Contract (unchanged from before): an OPAQUE call -- one not in these
 * tables and not a known propagating function -- still returns untainted.
 * Flipping that default is a separate, large false-positive decision. What
 * changed is what a KNOWN sanitizer does: it now returns
 * `argMask & ~clears` instead of a hard clear, so the classes it does not
 * neutralize stay tainted.
 */

import { ALL, SinkClass as C, URL_SAFE } from "./taintCore";
import { anchoredPatternClears, charClassClears, delimitedPatternBody, removesLineBreaks } from "./charClass";

export type SanitizerLang = "js" | "py" | "go" | "java" | "cs" | "php" | "rb" | "kt" | "rs" | "cpp";

/** A fixed mask, or a function of the callee text and argument source texts
 * (for entries whose effect depends on a receiver or a flag argument). */
type Clears = number | ((callee: string, args: readonly string[]) => number);

interface Table { exact: Record<string, Clears>; tail: Record<string, Clears> }

const XSS = C.XSS;
const NUMERIC = ALL & ~C.CONTROL; // coercion to a number/bool/uuid neutralizes every INJECTION class (not "attacker-controlled")
/** Exported for engines that model numeric CASTS (C# `(int)x`, PHP `(int)$x`) rather than calls. */
export const NUMERIC_CLEARS = NUMERIC;

/** `Math.min(n, 4096)` / `n.coerceAtMost(4096)`: one operand is a literal cap, so the size no longer comes from the request (CONTROL cleared). */
const CAPPED: Clears = (_callee, args) => args.some(a => /^\s*\(?\s*-?\d[\d_]*[LlUu]?\s*\)?\s*$/.test(a) || /^[A-Z][A-Z0-9_]{2,}$/.test(a.trim())) ? C.CONTROL : 0;

/** zod schema chain that confines a parsed value (see zodSchemaClears). The schema must start from `z.`. */
const ZOD_CONFINING = /^z\.(?:coerce\.)?(?:number|int|boolean|bigint|enum|nativeEnum|literal)\b|\.(?:uuid|cuid2?|ulid|int|nonnegative|positive)\s*\(/;
/** What a zod `z.…parse(x)` chain clears: the injection classes when the schema fixes the value's shape, nothing otherwise. Only for a chain
 * rooted at `z.` (the caller checks): `.parse` in general is NOT a sanitizer (`JSON.parse` decodes, `url.parse` splits). */
export function zodSchemaClears(chainText: string): number {
  return /^z\./.test(chainText) && ZOD_CONFINING.test(chainText) ? NUMERIC : 0;
}

/** What a class's name clears: markup and line breaks (XSS, header / log injection). Not SQL or paths: a name is not proven safe there. */
export const CLASS_NAME: number = C.XSS | C.HEADER;

const TABLES: Record<SanitizerLang, Table> = {
  js: {
    exact: {
      // Angular's DomSanitizer.sanitize(SecurityContext.HTML, value)
      "this.sanitizer.sanitize": XSS, "this.domSanitizer.sanitize": XSS, "sanitizer.sanitize": XSS, "domSanitizer.sanitize": XSS,
      "DOMPurify.sanitize": XSS, "sanitizeHtml": XSS, "he.encode": XSS, "he.escape": XSS,
      "escapeHtml": XSS, "xss": XSS, "validator.escape": XSS, "_.escape": XSS, "lodash.escape": XSS,
      "encodeURIComponent": URL_SAFE, "encodeURI": C.REDIRECT | C.HEADER,
      // a JSON string escapes CR/LF (\r \n): one header line, one log entry
      "JSON.stringify": C.HEADER,
      "path.basename": C.PATH,
      "parseInt": NUMERIC, "parseFloat": NUMERIC, "Number": NUMERIC, "Boolean": NUMERIC, "BigInt": NUMERIC,
      // String(x) keeps every string-injection class but defeats operator-object (NoSQL) injection
      "String": C.NOSQL,
      // mysql/mysql2/node-mysql `Connection.escape(value)` (also exposed as the standalone `mysql.escape`),
      // and the `sqlstring` package's own `SqlString.escape` -- quote-escapers, valid only inside a quoted
      // string literal (see taint/sinkShape.ts's assessSqlInjection for the position check that consumes this).
      "mysql.escape": C.SQL, "connection.escape": C.SQL, "pool.escape": C.SQL, "SqlString.escape": C.SQL,
      "sqlstring.escape": C.SQL,
    },
    tail: {},
  },
  py: {
    exact: {
      "markupsafe.escape": XSS, "Markup.escape": XSS, "bleach.clean": XSS, "html.escape": XSS,
      "django.utils.html.escape": XSS, "flask.escape": XSS, "escape": XSS, "escape_html": XSS, "html_escape": XSS,
      "sanitize_html": XSS, "escape_for_html": XSS,
      // str(x) keeps every string-injection class but defeats operator-object (NoSQL) injection
      "str": C.NOSQL,
      // pymysql/MySQLdb quote-escapers -- valid only inside a quoted string literal (see
      // taint/sinkShape.ts's assessSqlInjection for the position check that consumes this).
      "pymysql.escape_string": C.SQL, "MySQLdb.escape_string": C.SQL, "escape_string": C.SQL,
      "shlex.quote": C.CMD,
      "os.path.basename": C.PATH, "werkzeug.utils.secure_filename": C.PATH, "secure_filename": C.PATH,
      "urllib.parse.quote": URL_SAFE, "urllib.parse.quote_plus": URL_SAFE,
      "int": NUMERIC, "float": NUMERIC, "bool": NUMERIC, "uuid.UUID": NUMERIC,
    },
    tail: {},
  },
  go: {
    exact: {
      "html.EscapeString": XSS, "template.HTMLEscapeString": XSS, "template.JSEscapeString": XSS,
      // encoding/json escapes < > & as < > & by default: its output can't carry markup
      "json.Marshal": XSS, "json.MarshalIndent": XSS,
      "url.QueryEscape": URL_SAFE, "url.PathEscape": URL_SAFE,
      "filepath.Base": C.PATH, "path.Base": C.PATH,
      "strconv.Atoi": NUMERIC, "strconv.ParseInt": NUMERIC, "strconv.ParseUint": NUMERIC,
      "strconv.ParseFloat": NUMERIC, "strconv.ParseBool": NUMERIC,
      // a parsed IP is digits, dots and colons: no injection syntax -- but still a network destination
      "net.ParseIP": NUMERIC & ~C.SSRF,
      // strconv.Quote escapes CR/LF; replacing "\n" (or "\r") with text free of line breaks -- CodeQL's Go
      // log-injection sanitizer: the two are usually chained, each step accepted on its own
      "strconv.Quote": C.HEADER, "strconv.QuoteToASCII": C.HEADER,
      // the replacement may not put a line break back: a real \n / \r escape is an ODD run of backslashes before it
      // ("\\n" writes a backslash and an n -- the usual way to make the break visible in the log)
      "strings.ReplaceAll": (_callee, args) => (/^"(?:\\r)?\\n"$|^"\\r"$/.test((args[1] ?? "").trim()) && !/(?:^|[^\\])(?:\\\\)*\\[rn]|\n/.test(args[2] ?? "") ? C.HEADER : 0),
      "strings.Replace": (_callee, args) => (/^"(?:\\r)?\\n"$|^"\\r"$/.test((args[1] ?? "").trim()) && !/(?:^|[^\\])(?:\\\\)*\\[rn]|\n/.test(args[2] ?? "") ? C.HEADER : 0),
    },
    tail: {},
  },
  java: {
    exact: {},
    tail: {
      forHtml: XSS, forHtmlAttribute: XSS, forHtmlContent: XSS, forJavaScript: XSS,
      forUriComponent: URL_SAFE, encodeForHTML: XSS, encodeForJavaScript: XSS,
      escapeHtml4: XSS, escapeHtml3: XSS, htmlEscape: XSS, escapeXml10: XSS, escapeXml11: XSS,
      encodeForSQL: C.SQL, encodeForOS: C.CMD, encodeForLDAP: C.LDAP, encodeForXPath: C.XPATH,
      parseInt: NUMERIC, parseLong: NUMERIC, parseDouble: NUMERIC, parseBoolean: NUMERIC,
      // A class's own name is an identifier: it cannot hold markup or a line break, whatever object (even a deserialized one) it came from.
      getSimpleName: CLASS_NAME, getCanonicalName: CLASS_NAME, getTypeName: CLASS_NAME, getPackageName: CLASS_NAME,
    },
  },
  cs: {
    exact: {},
    tail: {
      HtmlEncode: XSS, JavaScriptStringEncode: XSS, UrlEncode: URL_SAFE, EscapeDataString: URL_SAFE,
      GetFileName: C.PATH,
      // Receiver-aware: `Encode` alone is also Base64/other encoders that
      // neutralize nothing -- only the web encoders do.
      Encode: (callee) =>
        /HtmlEncoder/.test(callee) ? XSS
          : /JavaScriptEncoder/.test(callee) ? XSS
            : /UrlEncoder/.test(callee) ? URL_SAFE : 0,
      // Only numeric/bool/Guid parsers -- JObject.Parse/Uri.Parse etc. return
      // attacker-shaped data and must stay tainted.
      Parse: (callee) =>
        /^(?:int|long|short|byte|double|float|decimal|bool|Guid|Int32|Int64|Int16|Double|Single|Decimal|Boolean)\.Parse$/.test(callee) ? NUMERIC : 0,
      ToInt32: NUMERIC, ToInt64: NUMERIC, ToDouble: NUMERIC, ToBoolean: NUMERIC, ToDecimal: NUMERIC,
    },
  },
  php: {
    exact: {
      htmlspecialchars: XSS, htmlentities: XSS, strip_tags: XSS,
      escapeshellarg: C.CMD, escapeshellcmd: C.CMD,
      mysqli_real_escape_string: C.SQL,
      // WordPress: output escapers, the text sanitizer (strips tags and line breaks), esc_sql (a string-literal escaper), absint (a number)
      esc_html: XSS, esc_attr: XSS, esc_textarea: XSS, esc_js: XSS, esc_url: XSS, esc_html__: XSS, esc_attr__: XSS, wp_kses: XSS, wp_kses_post: XSS,
      wp_strip_all_tags: XSS, sanitize_text_field: XSS, sanitize_textarea_field: XSS,
      sanitize_key: XSS | C.PATH | C.INCLUDE, sanitize_title: XSS | C.PATH | C.INCLUDE, sanitize_file_name: XSS | C.PATH | C.INCLUDE,
      esc_sql: C.SQL, absint: NUMERIC,
      // Drupal 7, CodeIgniter 3 / 4, CakePHP, Yii, Laravel
      check_plain: XSS, filter_xss: XSS, filter_xss_admin: XSS, html_escape: XSS, esc: XSS, h: XSS, e: XSS,
      "Xss::filter": XSS, "Xss::filterAdmin": XSS, "Html::escape": XSS, "SafeMarkup::checkPlain": XSS, "Html::encode": XSS, "HtmlPurifier::process": XSS,
      // the last path segment: no directory, so it can't climb out of (or include from outside) its directory
      basename: C.PATH | C.INCLUDE,
      // an existing local file's absolute path (or false) -- never a URL or stream wrapper, so it fetches nothing
      // remote; WHICH local file is still the caller's (path traversal stays)
      realpath: C.SSRF,
      pathinfo: (_callee, args) => (/PATHINFO_(?:EXTENSION|FILENAME|BASENAME)/.test(args[1] ?? "") ? C.PATH | C.INCLUDE : 0),
      // preg_replace('/[^a-z0-9_-]/', '', $x) leaves only that alphabet; removing CR/LF leaves one header line
      preg_replace: (_callee, args) => {
        if (!/^(['"])\1$/.test((args[1] ?? "").trim())) return 0;
        const body = delimitedPatternBody(args[0] ?? "");
        const negated = body ? /^\[\^((?:\\.|[^\]\\])+)\][+*]?$/.exec(body) : null;
        if (negated) return charClassClears(negated[1]) ?? 0;
        // a class or alternation of nothing but \r / \n / \0 escapes, removing both CR and LF
        return removesLineBreaks(body ?? "") ? C.HEADER : 0;
      },
      str_replace: (_callee, args) => (/\\r/.test(args[0] ?? "") && /\\n/.test(args[0] ?? "") && /^(['"])\1$/.test((args[1] ?? "").trim()) ? C.HEADER : 0),
      urlencode: URL_SAFE, rawurlencode: URL_SAFE,
      intval: NUMERIC, floatval: NUMERIC, boolval: NUMERIC, abs: NUMERIC,
      // filter_var neutralizes nothing by itself: what it does depends
      // entirely on the filter constant (2nd arg). FILTER_DEFAULT /
      // FILTER_UNSAFE_RAW / an omitted filter clear nothing.
      filter_var: (_callee, args) => {
        const f = args[1] ?? "";
        // an IP is digits, dots and colons -- but still a network destination unless private/reserved ranges are refused
        if (/FILTER_VALIDATE_IP\b/.test(f)) return /FILTER_FLAG_NO_PRIV_RANGE/.test(args[2] ?? "") && /FILTER_FLAG_NO_RES_RANGE/.test(args[2] ?? "") ? NUMERIC : NUMERIC & ~C.SSRF;
        if (/FILTER_VALIDATE_(?:INT|FLOAT|BOOLEAN|BOOL|EMAIL|MAC)\b/.test(f)) return NUMERIC;
        if (/FILTER_SANITIZE_NUMBER_(?:INT|FLOAT)\b/.test(f)) return NUMERIC;
        if (/FILTER_SANITIZE_(?:SPECIAL_CHARS|FULL_SPECIAL_CHARS|ENCODED)\b/.test(f)) return XSS;
        return 0;
      },
    },
    // Receiver-style sanitizers: mysqli->real_escape_string, PDO->quote.
    tail: {
      real_escape_string: C.SQL, quote: C.SQL,
      // Magento / Laminas escapers, CodeIgniter's xss_clean, CI / Joomla database escaping (a string-literal escaper: safe inside quotes)
      escapeHtml: XSS, escapeHtmlAttr: XSS, escapeJs: XSS, escapeUrl: XSS, escapeCss: XSS, xss_clean: XSS,
      escape: C.SQL, escape_str: C.SQL, escapeString: C.SQL, qstr: C.SQL, quoteName: C.SQL,
    },
  },
  // Ruby: function-style calls only. Method-on-receiver conversions (x.to_i, x.shellescape) are modelled in
  // astTaintRuby.ts, where the receiver -- not an argument -- is the value being cleared.
  rb: {
    exact: {
      "ERB::Util.html_escape": XSS, "ERB::Util.h": XSS, "CGI.escapeHTML": XSS, "Rack::Utils.escape_html": XSS,
      "h": XSS, "html_escape": XSS, "sanitize": XSS, "strip_tags": XSS, "escape_javascript": XSS, "j": XSS,
      "Loofah.fragment": XSS, "Rails::Html::FullSanitizer.new.sanitize": XSS,
      "Shellwords.escape": C.CMD, "Shellwords.shellescape": C.CMD, "Shellwords.join": C.CMD,
      "File.basename": C.PATH | C.INCLUDE,
      "CGI.escape": URL_SAFE, "ERB::Util.url_encode": URL_SAFE, "ERB::Util.u": URL_SAFE, "URI.encode_www_form_component": URL_SAFE,
      "Rack::Utils.escape": URL_SAFE, "Rack::Utils.escape_path": URL_SAFE,
      "Integer": NUMERIC, "Float": NUMERIC, "Rational": NUMERIC, "Complex": NUMERIC, "BigDecimal": NUMERIC,
      // These return a complete, safely quoted SQL fragment (a literal, not an escaped substring).
      "JSON.generate": C.HEADER, "JSON.dump": C.HEADER,
      "ActiveRecord::Base.sanitize_sql": C.SQL, "ActiveRecord::Base.sanitize_sql_array": C.SQL,
      "sanitize_sql": C.SQL, "sanitize_sql_array": C.SQL, "sanitize_sql_for_conditions": C.SQL,
    },
    // connection.quote / ActiveRecord::Base.connection.quote / conn.quote_string
    tail: {
      quote: C.SQL, quote_string: C.SQL, quote_column_name: C.SQL, quote_table_name: C.SQL, sanitize_sql_like: C.SQL, sanitize_sql_for_order: C.SQL,
      // s.gsub(/[\r\n]/, "_") / s.delete("\r\n"): no line break left -- one header line, one log entry
      gsub: (_callee, args) => {
        // s.gsub('<', '<') / ('<', '&lt;'): no tag can open, in HTML or inside a <script> (json_escape's chain)
        if (/^['"]<['"]$/.test((args[0] ?? "").trim()) && /^['"](?:\\u003c|&lt;|&#0*60;|&#x0*3c;)['"]$/i.test((args[1] ?? "").trim())) return XSS;
        const body = /^\/(.*)\/[a-z]*$/s.exec((args[0] ?? "").trim())?.[1];
        if (body === undefined) return 0;
        if (removesLineBreaks(body) && !/\\[rn]/.test(args[1] ?? "")) return C.HEADER;
        // s.gsub(/[^a-zA-Z0-9_]/, '') keeps only that class: what a value made of those characters alone proves
        const kept = /^\[\^((?:[^\]\\]|\\.)+)\][+*]?$/.exec(body);
        return kept && /^(['"])\1$/.test((args[1] ?? "").trim()) ? anchoredPatternClears(`^[${kept[1]}]*$`) ?? 0 : 0;
      },
      delete: (_callee, args) => (/\\r/.test(args[0] ?? "") && /\\n/.test(args[0] ?? "") ? C.HEADER : 0),
      // a quoted / JSON rendering escapes CR and LF
      inspect: C.HEADER, to_json: C.HEADER,
    },
  },
  // Kotlin runs on the JVM and calls the same libraries: Java's tail table, plus JVM/Kotlin calls whose tail alone
  // is too generic to trust (`encode`, `fromString`, `getName`, `clean`). Receiver conversions (x.toInt()) are
  // modelled in astTaintKotlin.ts.
  kt: {
    exact: {
      "URLEncoder.encode": URL_SAFE, "UriUtils.encode": URL_SAFE, "UriUtils.encodePathSegment": URL_SAFE,
      "UriUtils.encodeQueryParam": URL_SAFE,
      "UUID.fromString": NUMERIC, "Integer.valueOf": NUMERIC, "Long.valueOf": NUMERIC, "BigDecimal": NUMERIC,
      "FilenameUtils.getName": C.PATH, "StringUtils.cleanPath": 0,
      "Jsoup.clean": XSS, "HtmlUtils.htmlEscape": XSS, "StringEscapeUtils.escapeHtml4": XSS, "Encode.forHtml": XSS,
      "Regex.escape": 0, "Pattern.quote": 0,
      "minOf": CAPPED,
    },
    tail: {
      coerceAtMost: CAPPED, coerceIn: CAPPED,
      forHtml: XSS, forHtmlAttribute: XSS, forHtmlContent: XSS, forJavaScript: XSS,
      forUriComponent: URL_SAFE, encodeForHTML: XSS, encodeForJavaScript: XSS,
      escapeHtml4: XSS, escapeHtml3: XSS, htmlEscape: XSS, escapeXml10: XSS, escapeXml11: XSS,
      encodeForSQL: C.SQL, encodeForOS: C.CMD, encodeForLDAP: C.LDAP, encodeForXPath: C.XPATH,
      parseInt: NUMERIC, parseLong: NUMERIC, parseDouble: NUMERIC, parseBoolean: NUMERIC,
    },
  },
  // Rust: path-style calls, matched on their last two segments (`html_escape::encode_text`, `Uuid::parse_str`).
  // Method conversions (x.parse::<i64>(), path.file_name()) are modelled in astTaintRust.ts.
  rs: {
    exact: {
      "html_escape::encode_text": XSS, "html_escape::encode_safe": XSS, "html_escape::encode_double_quoted_attribute": XSS,
      "html_escape::encode_single_quoted_attribute": XSS, "ammonia::clean": XSS, "askama_escape::escape": XSS,
      "v_htmlescape::escape": XSS, "maud::Escaper": XSS,
      "urlencoding::encode": URL_SAFE, "percent_encoding::utf8_percent_encode": URL_SAFE, "utf8_percent_encode": URL_SAFE,
      "form_urlencoded::byte_serialize": URL_SAFE,
      "shell_escape::escape": C.CMD, "shell_words::quote": C.CMD, "shlex::quote": C.CMD, "shlex::try_quote": C.CMD,
      "sanitize_filename::sanitize": C.PATH,
      "Uuid::parse_str": NUMERIC, "Uuid::from_str": NUMERIC, "i64::from_str": NUMERIC, "i32::from_str": NUMERIC,
      "u64::from_str": NUMERIC, "u32::from_str": NUMERIC, "usize::from_str": NUMERIC, "f64::from_str": NUMERIC,
      "bool::from_str": NUMERIC, "NaiveDate::parse_from_str": NUMERIC,
      "regex::escape": 0, "fancy_regex::escape": 0,
    },
    tail: {},
  },
  // C/C++: matched on the function's base name (`std::stoi` -> `stoi`, see astTaintCpp.ts baseApi). A parsed
  // number has no injection syntax left -- and is still attacker-CONTROLLED (a size, an index).
  cpp: {
    exact: {
      atoi: NUMERIC, atol: NUMERIC, atoll: NUMERIC, atof: NUMERIC, strtol: NUMERIC, strtoul: NUMERIC, strtoll: NUMERIC,
      strtoull: NUMERIC, strtod: NUMERIC, strtof: NUMERIC, wcstol: NUMERIC, wcstoul: NUMERIC, _wtoi: NUMERIC,
      stoi: NUMERIC, stol: NUMERIC, stoul: NUMERIC, stoll: NUMERIC, stof: NUMERIC, stod: NUMERIC,
      // the last path component: no directory, so it can't climb out of the one it is joined to
      basename: C.PATH, PathFindFileName: C.PATH, PathFindFileNameA: C.PATH, PathFindFileNameW: C.PATH,
    },
    tail: {},
  },
};

/** Every sanitizer entry, read-only, as the model registry lists them (taint/models/registry.ts). */
export function sanitizerEntries(): Array<{ lang: SanitizerLang; name: string; match: "exact" | "tail"; clears: number | "depends-on-arguments" }> {
  return (Object.keys(TABLES) as SanitizerLang[]).flatMap(lang => (["exact", "tail"] as const).flatMap(match =>
    Object.entries(TABLES[lang][match]).map(([name, c]) => ({ lang, name, match, clears: typeof c === "function" ? "depends-on-arguments" as const : c }))));
}

/**
 * Classes neutralized by calling `calleeText` (with the given argument source
 * texts), or `null` if it is not a known sanitizer at all. `0` means "known
 * name, but this particular use neutralizes nothing" (e.g. filter_var with
 * FILTER_DEFAULT) -- distinct from null only in that the value still passes
 * THROUGH the call instead of being treated as opaque.
 */
export function sanitizerClears(
  lang: SanitizerLang, calleeText: string, args: readonly string[] = [],
): number | null {
  const table = TABLES[lang];
  const tailName = calleeText.split(".").pop() ?? calleeText;
  // Own-property lookups only: these are plain objects, so a bare
  // `table.exact["toString"]`/["constructor"] would otherwise hit
  // Object.prototype and read a real (non-sanitizer) function as a match.
  const has = (o: Record<string, Clears>, k: string) => Object.prototype.hasOwnProperty.call(o, k);
  const entry = has(table.exact, calleeText) ? table.exact[calleeText]
    : has(table.tail, tailName) ? table.tail[tailName]
      : undefined;
  if (entry === undefined) return null;
  return typeof entry === "function" ? entry(calleeText, args) : entry;
}
