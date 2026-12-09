/**
 * "Since your last visit": what changed on the dashboard between this visit and the previous one, so someone who
 * opens it once a day sees the movement (new scans, sign-offs, a Trust Score drop, new overdue files) without
 * comparing numbers from memory.
 *
 * Stored per browser and org in localStorage as { baseline, current }:
 *   - current is overwritten with the latest numbers on every load;
 *   - when current is older than VISIT_GAP_MS the previous visit has ended, so current becomes the baseline first.
 * The diff is always against the baseline, so reloads and range switches within one visit don't reset it.
 *
 * Period-bound numbers (awaiting attestation, overdue) are compared only when both snapshots used the same range;
 * the Trust Score and open secrets are org-wide and always compared. Scans and sign-offs come from event timestamps
 * after the baseline, not from counts. A number that wasn't loaded (null) is never compared.
 */

export const VISIT_GAP_MS = 30 * 60_000;
const KEY_PREFIX = "tl_dash_visit:v1:";

export interface VisitSnapshot {
  at: number;
  /** The dashboard range the period-bound numbers were taken with, e.g. "90" or "custom:2026-01-01..2026-02-01". */
  range: string;
  trustScore: number | null;
  openSecrets: number | null;
  awaiting: number | null;
  overdue: number | null;
}

export interface VisitStore { baseline: VisitSnapshot | null; current: VisitSnapshot }

export interface VisitChange {
  key: "scans" | "signoffs" | "trust" | "overdue" | "awaiting" | "secrets";
  text: string;
  /** true: the change is good news; false: bad; null: neutral (activity). */
  good: boolean | null;
}

export interface VisitDiff { since: number; changes: VisitChange[] }

export const visitKey = (orgId: string) => `${KEY_PREFIX}${orgId}`;

function isSnapshot(v: unknown): v is VisitSnapshot {
  const s = v as VisitSnapshot;
  return !!s && typeof s === "object" && typeof s.at === "number" && Number.isFinite(s.at) && typeof s.range === "string";
}

/** Parses a stored value; anything malformed reads as no history. */
export function parseStore(raw: string | null): VisitStore | null {
  if (!raw) return null;
  try {
    const v = JSON.parse(raw) as VisitStore;
    if (!isSnapshot(v?.current)) return null;
    return { baseline: isSnapshot(v.baseline) ? v.baseline : null, current: v.current };
  } catch { return null; }
}

/** The store after recording `snap`: a new visit (current older than the gap) moves current to the baseline. */
export function recordVisit(prev: VisitStore | null, snap: VisitSnapshot): VisitStore {
  if (!prev) return { baseline: null, current: snap };
  const newVisit = snap.at - prev.current.at > VISIT_GAP_MS;
  return { baseline: newVisit ? prev.current : prev.baseline, current: snap };
}

const plural = (n: number, one: string, many = `${one}s`) => `${n} ${n === 1 ? one : many}`;

/**
 * What changed since the baseline. events: the dashboard's activity (scans and sign-offs) with ISO timestamps.
 * null when there is no earlier visit to compare with.
 */
export function diffVisit(
  store: VisitStore | null,
  events: ReadonlyArray<{ type: string; timestamp: string }>,
): VisitDiff | null {
  const base = store?.baseline;
  if (!base || !store) return null;
  const cur = store.current;
  const changes: VisitChange[] = [];

  const after = events.filter(e => { const t = Date.parse(e.timestamp); return Number.isFinite(t) && t > base.at; });
  const scans = after.filter(e => e.type === "scan").length;
  const signoffs = after.filter(e => e.type === "attestation").length;
  if (scans) changes.push({ key: "scans", text: `${plural(scans, "new scan")}`, good: null });
  if (signoffs) changes.push({ key: "signoffs", text: `${plural(signoffs, "sign-off")}`, good: true });

  const delta = (a: number | null, b: number | null) => (a == null || b == null ? 0 : b - a);
  const t = delta(base.trustScore, cur.trustScore);
  if (t) changes.push({ key: "trust", text: `Trust Score ${t > 0 ? "+" : "−"}${Math.abs(t)}`, good: t > 0 });

  if (base.range === cur.range) {
    const o = delta(base.overdue, cur.overdue);
    if (o) changes.push({ key: "overdue", text: o > 0 ? `${plural(o, "new overdue file")}` : `${plural(-o, "fewer overdue file")}`, good: o < 0 });
    const w = delta(base.awaiting, cur.awaiting);
    if (w) changes.push({ key: "awaiting", text: w > 0 ? `${w} more awaiting attestation` : `${-w} fewer awaiting attestation`, good: w < 0 });
  }

  const s = delta(base.openSecrets, cur.openSecrets);
  if (s) changes.push({ key: "secrets", text: s > 0 ? `${plural(s, "new open secret")}` : `${plural(-s, "secret")} closed`, good: s < 0 });

  return { since: base.at, changes };
}

/** "3h ago", "2 days ago". */
export function agoLabel(since: number, now: number): string {
  const m = Math.max(0, Math.floor((now - since) / 60_000));
  if (m < 60) return `${Math.max(1, m)}m ago`;
  const h = Math.floor(m / 60);
  if (h < 48) return `${h}h ago`;
  return `${Math.floor(h / 24)} days ago`;
}
