import type { FileAnalysis, ScanIndicator } from "./scanner";

/**
 * A helper that runs `exec(cmd)` / `os.system(cmd)` on its own parameter is the shell-command pattern rule's finding
 * ("a shell command is run from a value that is not a constant"). When the scan shows every call of that helper passes
 * a literal for that parameter, no input reaches the shell: the finding is kept, as information, with the reason.
 *
 * Conservative by construction: any call whose argument is not a plain literal (a variable, an expression, a spread, a
 * call we cannot read on one line), and any helper nobody calls in this scan, leaves the finding as it was. Calls are
 * matched by NAME across the whole batch, so an unrelated function of the same name only ever adds a call to check.
 */

const PATTERN_DETAIL = "A shell command is run from a value that is not a constant";
const SOURCE_EXT_RE = /\.(?:js|jsx|mjs|cjs|ts|tsx|py)$/i;
const NOT_A_FUNCTION = new Set(["if", "for", "while", "switch", "catch", "function", "return", "else", "with", "constructor"]);

const SHELL_CALL_RE = /\b(?:\w+\s*\.\s*)?(?:exec|execSync|system|popen|call|run|check_output|check_call|Popen)\s*\(\s*([A-Za-z_$][\w$]*)\s*[,)]/;

interface Helper { name: string; paramIndex: number; param: string }

const paramNames = (list: string): string[] =>
  list.split(",").map(p => p.trim().replace(/^\*{0,2}/, "").replace(/^\.\.\./, "").split(/[\s:=?]/)[0]).filter(Boolean);

/** The nearest function above `lineIdx` that is less indented than the line and takes `ident` as a parameter. */
function enclosingHelper(lines: string[], lineIdx: number, ident: string, python: boolean): Helper | null {
  const indentOf = (l: string) => /^\s*/.exec(l)![0].length;
  const sinkIndent = indentOf(lines[lineIdx]);
  for (let i = lineIdx; i >= 0; i--) {
    const l = lines[i];
    // the sink's own line may be the whole function (`function run(cmd) { exec(cmd); }`); above it, only a less indented line encloses it
    if (!l.trim() || (i !== lineIdx && indentOf(l) >= sinkIndent)) continue;
    const m = python
      ? /^\s*(?:async\s+)?def\s+(\w+)\s*\(([^)]*)\)/.exec(l)
      : /\bfunction\s*\*?\s*([A-Za-z_$][\w$]*)\s*\(([^)]*)\)/.exec(l)
        ?? /(?:const|let|var)\s+([A-Za-z_$][\w$]*)\s*=\s*(?:async\s*)?(?:function\s*)?\(([^)]*)\)\s*(?:=>|\{)/.exec(l)
        ?? /^\s*(?:(?:public|private|protected|static|async)\s+)*([A-Za-z_$][\w$]*)\s*\(([^)]*)\)\s*(?::\s*[^={]+)?\{/.exec(l);
    if (!m || NOT_A_FUNCTION.has(m[1])) {
      // an enclosing block that is not a function (an `if`, a loop): keep looking outward
      if (python && /^\s*(?:class|def)\b/.test(l)) return null;
      continue;
    }
    const idx = paramNames(m[2]).indexOf(ident);
    return idx < 0 ? null : { name: m[1], paramIndex: idx, param: ident };
  }
  return null;
}

/** The argument texts of the call that opens at `openIdx` (on one line), or null when it does not close there. */
function callArgs(line: string, openIdx: number): string[] | null {
  const out: string[] = [];
  let depth = 0, cur = "", quote = "";
  for (let k = openIdx; k < line.length; k++) {
    const ch = line[k];
    if (quote) { cur += ch; if (ch === "\\") cur += line[++k] ?? ""; else if (ch === quote) quote = ""; continue; }
    if (ch === "\"" || ch === "'" || ch === "`") { quote = ch; cur += ch; continue; }
    if (ch === "(" || ch === "[" || ch === "{") { depth++; if (depth > 1) cur += ch; continue; }
    if (ch === ")" || ch === "]" || ch === "}") { depth--; if (depth === 0) { if (cur.trim()) out.push(cur.trim()); return out; } cur += ch; continue; }
    if (ch === "," && depth === 1) { out.push(cur.trim()); cur = ""; continue; }
    cur += ch;
  }
  return null;
}

const isLiteral = (a: string): boolean =>
  /^(?:"(?:[^"\\]|\\.)*"|'(?:[^'\\]|\\.)*'|`[^`$]*`|-?\d+(?:\.\d+)?)$/.test(a);

/** Calls of `helper` in `content`: true = all constant, false = one is not, null = no call found. */
function callsOnlyConstants(content: string, helper: Helper, python: boolean): boolean | null {
  const name = helper.name.replace(/\$/g, "\\$");
  const callRe = new RegExp(`(?<![\\w$])${name}\\s*\\(`, "g");
  // a line that DEFINES a function of this name is not a call of it
  const defRe = new RegExp(`(?:\\bdef\\s+|\\bfunction\\s*\\*?\\s*|\\b(?:const|let|var)\\s+)${name}\\b|^\\s*(?:(?:public|private|protected|static|async)\\s+)*${name}\\s*\\([^)]*\\)\\s*(?::\\s*[^={]+)?\\{`);
  let seen = 0;
  for (const line of content.split("\n")) {
    if (/^\s*(?:#|\/\/|\*|\/\*)/.test(line) || defRe.test(line)) continue;
    for (const m of line.matchAll(callRe)) {
      const args = callArgs(line, m.index! + m[0].length - 1);
      if (!args) return false;                       // a call we cannot read: not judged
      let arg: string | undefined = args[helper.paramIndex];
      if (python) {
        const kw = args.find(a => new RegExp(`^${helper.param}\\s*=(?!=)`).test(a));
        if (kw) arg = kw.replace(/^[^=]+=/, "").trim();
      }
      if (arg === undefined || /^\*|^\.\.\./.test(arg) || !isLiteral(arg)) return false;
      seen++;
    }
  }
  return seen > 0 ? true : null;
}

/** Paths whose findings changed. */
export function demoteConstantOnlyHelpers(files: FileAnalysis[], contents: ReadonlyMap<string, string>): string[] {
  const changed: string[] = [];
  for (const f of files) {
    if (!SOURCE_EXT_RE.test(f.file_path)) continue;
    const content = contents.get(f.file_path);
    if (!content) continue;
    const python = /\.py$/i.test(f.file_path);
    let lines: string[] | null = null;
    let touched = false;
    for (const ind of f.indicators as ScanIndicator[]) {
      if (ind.id !== "command-injection" || ind.sourceExpr != null || ind.line == null || !ind.detail?.startsWith(PATTERN_DETAIL)) continue;
      lines ??= content.split("\n");
      const sink = SHELL_CALL_RE.exec(lines[ind.line - 1] ?? "");
      if (!sink) continue;
      const helper = enclosingHelper(lines, ind.line - 1, sink[1], python);
      if (!helper) continue;
      let verdict: boolean | null = null;
      let any = false;
      for (const [path, text] of contents) {
        if (!SOURCE_EXT_RE.test(path) || /\.py$/i.test(path) !== python) continue;
        const v = callsOnlyConstants(text, helper, python);
        if (v === false) { verdict = false; break; }
        if (v === true) any = true;
      }
      if (verdict === false || !any) continue;
      ind.severity = "info";
      ind.detail = `${ind.detail ?? ""} [Every call of ${helper.name}() in this scan passes a literal for '${helper.param}', so no input reaches this shell command here -- the helper is still risky if it is later called with input.]`;
      touched = true;
    }
    if (touched) changed.push(f.file_path);
  }
  return changed;
}
