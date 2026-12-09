/**
 * The review policy read two ways:
 *
 *   policyChanges   -- what differs from the last saved policy, one line per setting in words ("Block merges on HIGH:
 *                      off → on"), so nothing is lost or saved by surprise. Webhook URLs are secrets: only "set",
 *                      "changed" or "removed" is said, never the address.
 *   policyInPractice -- what the policy means for a pull request, in plain sentences.
 * Pure.
 */
import type { OrgPolicy } from "./policy";

export interface PolicyChange { label: string; from: string; to: string }

const onOff = (v: boolean | undefined) => (v ? "on" : "off");
const pct = (v: number) => `${Math.round(v * 100)}%`;
const plural = (n: number, one: string, many = `${one}s`) => `${n} ${n === 1 ? one : many}`;

type Field = { key: keyof OrgPolicy; label: string; show: (p: OrgPolicy) => string };
const FIELDS: Field[] = [
  { key: "block_on_critical", label: "Block merges on CRITICAL", show: p => onOff(p.block_on_critical) },
  { key: "block_on_high", label: "Block merges on HIGH", show: p => onOff(p.block_on_high) },
  { key: "block_on_medium", label: "Block merges on MEDIUM", show: p => onOff(p.block_on_medium) },
  { key: "attestations_critical", label: "Sign-offs for CRITICAL files", show: p => String(p.attestations_critical) },
  { key: "attestations_high", label: "Sign-offs for HIGH files", show: p => String(Math.max(1, p.attestations_high)) },
  { key: "attestations_medium", label: "Sign-offs for MEDIUM files", show: p => String(Math.max(1, p.attestations_medium)) },
  { key: "allow_self_attestation", label: "Authors may sign off their own pull requests", show: p => onOff(p.allow_self_attestation !== false) },
  { key: "ai_flag_threshold", label: "AI evidence flag threshold", show: p => pct(p.ai_flag_threshold) },
  { key: "attest_sla_hours", label: "Sign-off deadline", show: p => (p.attest_sla_hours == null ? "default" : `${p.attest_sla_hours} h`) },
];
const SECRET_FIELDS: Array<{ key: "slack_webhook" | "teams_webhook"; label: string }> = [
  { key: "slack_webhook", label: "Slack webhook" }, { key: "teams_webhook", label: "Microsoft Teams webhook" },
];

export function policyChanges(saved: OrgPolicy, current: OrgPolicy): PolicyChange[] {
  const out: PolicyChange[] = [];
  for (const f of FIELDS) {
    const from = f.show(saved), to = f.show(current);
    if (from !== to) out.push({ label: f.label, from, to });
  }
  for (const f of SECRET_FIELDS) {
    const a = (saved[f.key] ?? "").trim(), b = (current[f.key] ?? "").trim();
    if (a === b) continue;
    out.push({ label: f.label, from: a ? "set" : "not set", to: !b ? "removed" : a ? "changed" : "set" });
  }
  return out;
}

export function policyInPractice(p: OrgPolicy): string[] {
  const gates: Array<[string, boolean, number]> = [
    ["CRITICAL", p.block_on_critical, p.attestations_critical],
    ["HIGH", p.block_on_high, Math.max(1, p.attestations_high)],
    ["MEDIUM", p.block_on_medium, Math.max(1, p.attestations_medium)],
  ];
  const on = gates.filter(([, blocked]) => blocked);
  const lines: string[] = [];
  if (on.length === 0) {
    lines.push("Nothing blocks a merge: findings are reported, but a pull request can always merge.");
  } else {
    const notAuthor = p.allow_self_attestation === false;
    for (const [level, , n] of on) {
      lines.push(`A pull request with an unsigned ${level} file can't merge until ${plural(n, "reviewer")} sign${n === 1 ? "s" : ""} it off${notAuthor ? `, none of them its author` : ""}.`);
    }
    const open = gates.filter(([, blocked]) => !blocked).map(([l]) => l);
    if (open.length) lines.push(`${open.join(" and ")} files are reported but never block a merge.`);
    if (!notAuthor) lines.push("An author may sign off their own files, so a single person can merge their own risky change.");
  }
  lines.push(`Files more than ${pct(p.ai_flag_threshold)} AI-written are flagged for review whatever their findings.`);
  return lines;
}
