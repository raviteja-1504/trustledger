/**
 * Policy as code: a repository's `.trustledger.yml`, read from its DEFAULT BRANCH only.
 *
 *   # .trustledger.yml
 *   gate:
 *     block_on: [critical, high, medium]      # risk levels whose unattested files block the merge
 *     signoffs:                               # distinct reviewers a file needs (1-3)
 *       critical: 2
 *       high: 2
 *     allow_self_attestation: false           # may a PR's author sign off its own files
 *
 * Rules:
 *  - Tighten-only. The organisation's Settings are the floor; the file can add risk levels to block, raise sign-off
 *    counts and forbid self-attestation, never the reverse. A value that would loosen the org's gate is ignored (and
 *    reported), so anyone who can push to the default branch still cannot switch the gate off.
 *  - Default branch only. A pull request cannot change the policy it is judged by: the file is synced on pushes to the
 *    default branch (webhook/github, lib/repoPolicySync.ts), never read from a PR head.
 *  - An invalid file is rejected whole and the last valid policy stays in force (a typo must not silently loosen
 *    anything); deleting the file returns the repository to the org's gate. Every change is in the audit log.
 *
 * The file format is a strict YAML subset (no new dependency): nested maps by two-space indentation, scalars, inline
 * lists `[a, b]`, `#` comments. Anything else is an error with its line number.
 */
import type { BlockingRisk, GateSettings } from "./mergeGate";

export const POLICY_PATH = ".trustledger.yml";
export const POLICY_MAX_BYTES = 16 * 1024;

export interface RepoPolicy {
  block_on?: BlockingRisk[];
  signoffs?: Partial<Record<BlockingRisk, number>>;
  allow_self_attestation?: boolean;
}

type Scalar = string | number | boolean | null;
type Value = Scalar | Scalar[] | { [k: string]: Value };

export class PolicyParseError extends Error {
  constructor(message: string, readonly line?: number) { super(line ? `line ${line}: ${message}` : message); }
}

function scalar(raw: string, line: number): Scalar {
  const s = raw.trim();
  if (s === "" || s === "~" || s === "null") return null;
  if (s === "true") return true;
  if (s === "false") return false;
  if (/^-?\d+$/.test(s)) return Number(s);
  const q = /^"([^"\\]*)"$|^'([^']*)'$/.exec(s);
  if (q) return q[1] ?? q[2];
  if (/^[A-Za-z0-9_.\-/]+$/.test(s)) return s;
  throw new PolicyParseError(`unsupported value "${s.slice(0, 40)}"`, line);
}

/** Parse the YAML subset into nested objects. Throws PolicyParseError. */
export function parsePolicyYaml(text: string): Record<string, Value> {
  if (text.length > POLICY_MAX_BYTES) throw new PolicyParseError(`file is larger than ${POLICY_MAX_BYTES / 1024} KB`);
  const root: Record<string, Value> = {};
  // Stack of open maps with the indentation of their keys.
  const stack: Array<{ indent: number; obj: Record<string, Value> }> = [{ indent: 0, obj: root }];
  let pendingKey: { key: string; indent: number; parent: Record<string, Value>; line: number } | null = null;

  const lines = text.replace(/^\uFEFF/, "").split(/\r?\n/);
  for (let n = 0; n < lines.length; n++) {
    const lineNo = n + 1;
    const raw = lines[n];
    if (/\t/.test(raw.match(/^\s*/)![0])) throw new PolicyParseError("tabs are not allowed for indentation", lineNo);
    const noComment = raw.replace(/\s+#.*$/, "").replace(/^#.*$/, "");
    if (noComment.trim() === "" || noComment.trim() === "---") continue;
    const indent = noComment.length - noComment.trimStart().length;
    const m = /^([A-Za-z_][A-Za-z0-9_]*)\s*:(.*)$/.exec(noComment.trim());
    if (!m) throw new PolicyParseError("expected `key: value`", lineNo);
    const [, key, rest] = m;

    if (pendingKey) {
      if (indent > pendingKey.indent) {
        const child: Record<string, Value> = {};
        pendingKey.parent[pendingKey.key] = child;
        stack.push({ indent, obj: child });
      } else {
        pendingKey.parent[pendingKey.key] = null;
      }
      pendingKey = null;
    }
    while (stack.length > 1 && indent < stack[stack.length - 1].indent) stack.pop();
    const top = stack[stack.length - 1];
    if (indent !== top.indent) throw new PolicyParseError("unexpected indentation", lineNo);
    if (Object.prototype.hasOwnProperty.call(top.obj, key)) throw new PolicyParseError(`"${key}" appears twice`, lineNo);

    const v = rest.trim();
    if (v === "") { pendingKey = { key, indent, parent: top.obj, line: lineNo }; top.obj[key] = null; continue; }
    if (v.startsWith("[")) {
      if (!v.endsWith("]")) throw new PolicyParseError("an inline list must close on the same line", lineNo);
      const inner = v.slice(1, -1).trim();
      top.obj[key] = inner === "" ? [] : inner.split(",").map(x => scalar(x, lineNo));
      continue;
    }
    top.obj[key] = scalar(v, lineNo);
  }
  return root;
}

const RISKS: Record<string, BlockingRisk> = { critical: "CRITICAL", high: "HIGH", medium: "MEDIUM" };

/** Validate the parsed file into a RepoPolicy. Unknown keys are errors (a misspelt key must not be silently ignored). */
export function policyFromYaml(text: string): RepoPolicy {
  const doc = parsePolicyYaml(text);
  for (const k of Object.keys(doc)) if (k !== "gate" && k !== "version") throw new PolicyParseError(`unknown top-level key "${k}"`);
  if (doc.version != null && doc.version !== 1) throw new PolicyParseError("only `version: 1` is supported");
  const gate = doc.gate;
  if (gate == null) return {};
  if (typeof gate !== "object" || Array.isArray(gate)) throw new PolicyParseError("`gate` must be a map");
  const out: RepoPolicy = {};
  for (const [k, v] of Object.entries(gate)) {
    if (k === "block_on") {
      if (!Array.isArray(v)) throw new PolicyParseError("`gate.block_on` must be a list, e.g. [critical, high]");
      const risks = v.map(x => RISKS[String(x).toLowerCase()]);
      if (risks.some(r => !r)) throw new PolicyParseError("`gate.block_on` may contain only critical, high, medium");
      out.block_on = [...new Set(risks)];
    } else if (k === "signoffs") {
      if (!v || typeof v !== "object" || Array.isArray(v)) throw new PolicyParseError("`gate.signoffs` must be a map, e.g. critical: 2");
      out.signoffs = {};
      for (const [rk, rv] of Object.entries(v)) {
        const r = RISKS[rk.toLowerCase()];
        if (!r) throw new PolicyParseError(`unknown risk level "${rk}" in gate.signoffs`);
        if (typeof rv !== "number" || rv < 1 || rv > 3) throw new PolicyParseError(`gate.signoffs.${rk} must be 1, 2 or 3`);
        out.signoffs[r] = rv;
      }
    } else if (k === "allow_self_attestation") {
      if (typeof v !== "boolean") throw new PolicyParseError("`gate.allow_self_attestation` must be true or false");
      out.allow_self_attestation = v;
    } else {
      throw new PolicyParseError(`unknown key "gate.${k}"`);
    }
  }
  return out;
}

/** Only well-formed stored policy (the column is jsonb). */
export function readStoredPolicy(raw: unknown): RepoPolicy | null {
  if (!raw || typeof raw !== "object" || Array.isArray(raw)) return null;
  const r = raw as Record<string, unknown>;
  const out: RepoPolicy = {};
  if (Array.isArray(r.block_on)) out.block_on = r.block_on.filter((x): x is BlockingRisk => x === "CRITICAL" || x === "HIGH" || x === "MEDIUM");
  if (r.signoffs && typeof r.signoffs === "object") {
    out.signoffs = {};
    for (const k of ["CRITICAL", "HIGH", "MEDIUM"] as const) {
      const n = (r.signoffs as Record<string, unknown>)[k];
      if (typeof n === "number" && n >= 1 && n <= 3) out.signoffs[k] = Math.trunc(n);
    }
  }
  if (typeof r.allow_self_attestation === "boolean") out.allow_self_attestation = r.allow_self_attestation;
  return out;
}

/**
 * The org's gate tightened by the repository's policy. Never looser than `org` on any axis: blocking is OR-ed,
 * sign-offs take the larger number, self-attestation needs both to allow it.
 */
export function applyRepoPolicy(org: GateSettings, policy: RepoPolicy | null | undefined): GateSettings {
  if (!policy) return org;
  const blocks = new Set(policy.block_on ?? []);
  const out: GateSettings = {
    ...org,
    block_on_critical: org.block_on_critical || blocks.has("CRITICAL"),
    block_on_high: org.block_on_high || blocks.has("HIGH"),
    block_on_medium: org.block_on_medium === true || blocks.has("MEDIUM"),
    signoffs: { ...(org.signoffs ?? {}) },
    allow_self_attestation: org.allow_self_attestation !== false && policy.allow_self_attestation !== false,
  };
  for (const r of ["CRITICAL", "HIGH", "MEDIUM"] as const) {
    const want = policy.signoffs?.[r];
    if (want != null) out.signoffs![r] = Math.max(out.signoffs![r] ?? 1, want);
  }
  return out;
}

/** What in the file has no effect because the org's own gate is already at least as strict (shown to the user). */
export function ignoredLoosenings(org: GateSettings, policy: RepoPolicy): string[] {
  const out: string[] = [];
  const blocks = new Set(policy.block_on ?? []);
  if (policy.block_on) {
    if (org.block_on_critical && !blocks.has("CRITICAL")) out.push("block_on leaves out critical, but the organisation blocks it");
    if (org.block_on_high && !blocks.has("HIGH")) out.push("block_on leaves out high, but the organisation blocks it");
    if (org.block_on_medium && !blocks.has("MEDIUM")) out.push("block_on leaves out medium, but the organisation blocks it");
  }
  for (const r of ["CRITICAL", "HIGH", "MEDIUM"] as const) {
    const want = policy.signoffs?.[r], have = org.signoffs?.[r] ?? 1;
    if (want != null && want < have) out.push(`signoffs.${r.toLowerCase()} is ${want}, but the organisation requires ${have}`);
  }
  if (policy.allow_self_attestation === true && org.allow_self_attestation === false) out.push("allow_self_attestation is true, but the organisation forbids it");
  return out;
}
