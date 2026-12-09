/**
 * One-click fixes in the pull request: GitHub "suggested changes" the reviewer applies with a click.
 *
 * Only for findings whose fix is a MECHANICAL rewrite of the flagged line -- one exact match on the line, replaced
 * the same way every time, with nothing else needed (no import, no new variable, no surrounding change). Everything
 * else keeps the advice in the PR comment: a suggestion that doesn't compile, or silently changes behaviour beyond the
 * fix, would be worse than none. Only lines this PR added are eligible (GitHub can only suggest on the diff, and a
 * reviewer shouldn't be asked to fix code the PR didn't touch).
 *
 * Each suggestion carries a hidden marker keyed on (file, rule, line text), so a later push never posts the same
 * suggestion twice. Pure: the worker does the GitHub calls.
 */
import crypto from "crypto";

export const MAX_SUGGESTIONS_PER_PUSH = 10;
const MARKER_PREFIX = "<!-- trustledger-fix:";

interface MechanicalFix {
  rule: string;
  re: RegExp;
  replace: (m: RegExpExecArray) => string;
  title: string;
  note: string;
}

const FIXES: MechanicalFix[] = [
  // TLS verification switched off -> back on
  { rule: "tls-verification-disabled", re: /\bverify\s*=\s*False\b/, replace: () => "verify=True",
    title: "Turn TLS certificate verification back on",
    note: "If the server uses a private CA, pass its bundle instead: `verify=\"/path/to/ca.pem\"`." },
  { rule: "tls-verification-disabled", re: /\brejectUnauthorized(\s*):(\s*)false\b/, replace: m => `rejectUnauthorized${m[1]}:${m[2]}true`,
    title: "Turn TLS certificate verification back on",
    note: "If the server uses a private CA, pass it with the `ca` option instead of disabling verification." },
  { rule: "tls-verification-disabled", re: /\bInsecureSkipVerify(\s*):(\s*)true\b/, replace: m => `InsecureSkipVerify${m[1]}:${m[2]}false`,
    title: "Turn TLS certificate verification back on",
    note: "If the server uses a private CA, add it to `RootCAs` instead of skipping verification." },
  // Weak hashes -> SHA-256
  { rule: "weak-crypto", re: /\bcreateHash\(\s*(["'`])(?:md5|sha1|md4)\1\s*\)/i, replace: m => `createHash(${m[1]}sha256${m[1]})`,
    title: "Use SHA-256 instead of a broken hash",
    note: "For passwords use a password hash (bcrypt, scrypt, argon2) instead. If this hash is stored or compared with existing values, migrate them too." },
  { rule: "weak-crypto", re: /\bhashlib\.(?:md5|sha1)\(/, replace: () => "hashlib.sha256(",
    title: "Use SHA-256 instead of a broken hash",
    note: "For passwords use a password hash (bcrypt, scrypt, argon2) instead. If this hash is stored or compared with existing values, migrate them too." },
  { rule: "weak-crypto", re: /\bMessageDigest\.getInstance\(\s*"(?:MD5|SHA-?1)"\s*\)/i, replace: () => "MessageDigest.getInstance(\"SHA-256\")",
    title: "Use SHA-256 instead of a broken hash",
    note: "For passwords use a password hash (bcrypt, scrypt, argon2) instead. If this hash is stored or compared with existing values, migrate them too." },
];

export interface SuggestionFinding { id: string; line?: number; severity?: string }
export interface FixSuggestionComment { path: string; line: number; body: string; marker: string }

/** The fixed line, or null when no mechanical fix applies (no rule match, or the pattern isn't on the line exactly once). */
export function mechanicalFix(rule: string, lineText: string): { fixed: string; fix: MechanicalFix } | null {
  for (const fix of FIXES) {
    if (fix.rule !== rule) continue;
    const global = new RegExp(fix.re.source, fix.re.flags.includes("g") ? fix.re.flags : fix.re.flags + "g");
    const all = [...lineText.matchAll(global)];
    if (all.length !== 1) continue;
    const m = fix.re.exec(lineText)!;
    const fixed = lineText.slice(0, m.index) + fix.replace(m) + lineText.slice(m.index + m[0].length);
    if (fixed !== lineText) return { fixed, fix };
  }
  return null;
}

export function suggestionMarker(path: string, rule: string, lineText: string): string {
  const h = crypto.createHash("sha256").update(`${path}\n${rule}\n${lineText.trim()}`).digest("hex").slice(0, 16);
  return `${MARKER_PREFIX}${h} -->`;
}

/** Markers already posted on the PR, read from its review comments' bodies. */
export function postedMarkers(bodies: readonly string[]): Set<string> {
  const out = new Set<string>();
  for (const b of bodies) for (const m of (b ?? "").matchAll(/<!-- trustledger-fix:[0-9a-f]{16} -->/g)) out.add(m[0]);
  return out;
}

/**
 * Suggestions for this push: findings on lines the PR added, with a mechanical fix, not posted before, at most `max`.
 * `added` is per path: "all" for a new file, else the added line numbers (prDiff.ts).
 */
export function buildFixSuggestions(input: {
  files: ReadonlyArray<{ path: string; content: string; findings: readonly SuggestionFinding[] }>;
  added: ReadonlyMap<string, "all" | ReadonlySet<number> | null>;
  posted: ReadonlySet<string>;
  max?: number;
}): FixSuggestionComment[] {
  const out: FixSuggestionComment[] = [];
  const seen = new Set<string>();
  const max = input.max ?? MAX_SUGGESTIONS_PER_PUSH;
  for (const f of input.files) {
    const added = input.added.get(f.path);
    if (!added) continue;
    const lines = f.content.split("\n");
    for (const finding of [...f.findings].sort((a, b) => (a.line ?? 0) - (b.line ?? 0))) {
      if (out.length >= max) return out;
      const ln = finding.line;
      if (!ln || ln < 1 || ln > lines.length) continue;
      if (added !== "all" && !added.has(ln)) continue;
      const text = lines[ln - 1].replace(/\r$/, "");
      if (text.includes("```")) continue;             // would close the suggestion block early
      const fixed = mechanicalFix(finding.id, text);
      if (!fixed) continue;
      const marker = suggestionMarker(f.path, finding.id, text);
      if (input.posted.has(marker) || seen.has(marker)) continue;
      seen.add(marker);
      out.push({
        path: f.path, line: ln, marker,
        body: `**${fixed.fix.title}** (TrustLedger \`${finding.id}\`)\n\n\`\`\`suggestion\n${fixed.fixed}\n\`\`\`\n\n${fixed.fix.note}\n\n${marker}`,
      });
    }
  }
  return out;
}
