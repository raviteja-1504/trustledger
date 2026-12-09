/**
 * Two API-inventory checks on top of the report (OWASP API9: improper inventory management):
 *
 *   inventoryDrift      -- in each repository that has an OpenAPI spec: endpoints the code serves that the spec
 *                          doesn't document ("undocumented": shadow APIs nobody reviews or tests against the
 *                          contract), and operations the spec documents that no scanned code serves ("spec only":
 *                          stale docs, or a zombie route served from somewhere the scan doesn't see). Matched on
 *                          the endpoint key (repo + method + normalised path), so `/users/:id` and `/users/{id}` agree.
 *                          ANY routes (a catch-all) are left out: they match nothing exactly.
 *   sensitiveUnprotected -- open endpoints with no auth visible whose PATH says they are sensitive: admin/internal
 *                          tooling, bulk data export, payments, credentials. Login/sign-up/webhooks are public by
 *                          design and are not matched.
 * Pure.
 */
import type { InventoryEndpoint } from "./apiSecurityReport";

/** The endpoint key, or (an older payload without one) repo + method + path. */
const keyOf = (e: InventoryEndpoint) => e.key || `${e.repo} ${e.method.toUpperCase()} ${e.path}`;

export interface RepoDrift { repo: string; undocumented: InventoryEndpoint[]; specOnly: InventoryEndpoint[] }

export function inventoryDrift(endpoints: readonly InventoryEndpoint[]): RepoDrift[] {
  const byRepo = new Map<string, { code: Map<string, InventoryEndpoint>; spec: Map<string, InventoryEndpoint> }>();
  for (const e of endpoints) {
    if (e.method.toUpperCase() === "ANY") continue;
    let r = byRepo.get(e.repo);
    if (!r) { r = { code: new Map(), spec: new Map() }; byRepo.set(e.repo, r); }
    const side = e.source === "spec" ? r.spec : r.code;
    if (!side.has(keyOf(e))) side.set(keyOf(e), e);
  }
  const out: RepoDrift[] = [];
  for (const [repo, { code, spec }] of byRepo) {
    // Without a spec there is no contract to drift from; without code, nothing to compare it with.
    if (spec.size === 0 || code.size === 0) continue;
    const undocumented = [...code.values()].filter(e => !spec.has(keyOf(e)));
    const specOnly = [...spec.values()].filter(e => !code.has(keyOf(e)));
    if (undocumented.length || specOnly.length) out.push({ repo, undocumented, specOnly });
  }
  return out.sort((a, b) => b.undocumented.length - a.undocumented.length || b.specOnly.length - a.specOnly.length || a.repo.localeCompare(b.repo));
}

export type SensitiveKind = "admin" | "export" | "payments" | "credentials";

const SENSITIVE: Array<{ kind: SensitiveKind; label: string; match: RegExp }> = [
  { kind: "admin", label: "admin / internal", match: /^(admin|internal|debug|_debug|actuator|management|ops|console|superuser|staff)$/ },
  { kind: "credentials", label: "credentials", match: /^(tokens?|api-?keys?|secrets?|credentials?|passwords?|password-reset|reset-password|change-password|2fa|mfa)$/ },
  { kind: "payments", label: "payments", match: /^(payments?|billing|checkout|invoices?|refunds?|payouts?|charges?|subscriptions?|transfers?|wallets?)$/ },
  { kind: "export", label: "bulk data", match: /^(export|exports|download|downloads|backup|backups|dump|bulk|reports?)$/ },
];

export const SENSITIVE_LABEL: Record<SensitiveKind, string> = Object.fromEntries(SENSITIVE.map(s => [s.kind, s.label])) as Record<SensitiveKind, string>;

/** The sensitive kind a path belongs to, by its whole segments (`/api/v1/admin/users` → admin); null when none.
 *  A parameter segment (`:admin`, `{admin}`) never matches: the patterns are anchored to the whole segment. */
export function sensitiveKind(path: string): SensitiveKind | null {
  const segments = path.toLowerCase().split(/[/?#]/).filter(Boolean);
  for (const s of SENSITIVE) if (segments.some(seg => s.match.test(seg))) return s.kind;
  return null;
}

/** Open endpoints with no auth visible on a sensitive path, admin first. */
export function sensitiveUnprotected(endpoints: readonly InventoryEndpoint[]): Array<InventoryEndpoint & { sensitive: SensitiveKind }> {
  const order: Record<SensitiveKind, number> = { admin: 0, credentials: 1, payments: 2, export: 3 };
  const seen = new Set<string>();
  const out: Array<InventoryEndpoint & { sensitive: SensitiveKind }> = [];
  for (const e of endpoints) {
    if (e.auth !== "none" || e.resolution || seen.has(keyOf(e))) continue;
    const kind = sensitiveKind(e.path);
    if (!kind) continue;
    seen.add(keyOf(e));
    out.push({ ...e, sensitive: kind });
  }
  return out.sort((a, b) => order[a.sensitive] - order[b.sensitive] || a.repo.localeCompare(b.repo) || a.path.localeCompare(b.path));
}
