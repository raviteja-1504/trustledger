/**
 * Repositories: every connected repository in one table -- how risky it is now, which way that is moving, and whether
 * TrustLedger is actually watching it. The coverage gaps are the point: a repository nobody scans looks clean.
 *
 *   buildInventory -- one row per repository:
 *       risk          the open findings of its latest completed scan, as Fix First scores them (lib/fixFirst.ts), plus
 *                     its default branch's open findings (the latest baseline, lib/baselineScan.ts) weighted by severity;
 *       default branch open findings now and the change against the oldest baseline of the last TREND_DAYS;
 *       sign-off      critical/high files of the latest scan with an attestation;
 *       gaps          never scanned, quiet for STALE_DAYS, last scan failed, last scan partial, default branch never
 *                     scanned (only when baselines are set up on the database).
 *   summarize      -- coverage across the org and how concentrated the risk is.
 *
 * Switched-off repositories are listed but not judged: nothing is expected of them. Pure, client-safe.
 */
import type { FixItem, Severity } from "./fixFirst";
import { SEVERITY_WEIGHT } from "./fixFirst";

const DAY = 86_400_000;
export const STALE_DAYS = 30;
export const TREND_DAYS = 30;
export const RECENT_DAYS = 7;
export const CONTRIBUTOR_DAYS = 90;
export const CONTRIBUTOR_LIMIT = 3;
/** Share of the org's risk the "concentration" figure is about. */
export const CONCENTRATION_SHARE = 80;

export type Gap = "never_scanned" | "stale" | "last_failed" | "partial" | "no_baseline";

export const GAP_INFO: Record<Gap, { label: string; why: string; action: string }> = {
  never_scanned: { label: "Never scanned", why: "Connected, but no pull request or default-branch push has been scanned.", action: "Open a pull request or push to the default branch to start scanning it." },
  stale: { label: `Quiet for ${STALE_DAYS}+ days`, why: `Nothing scanned in the last ${STALE_DAYS} days: its numbers may be out of date.`, action: "If it's still in use, push or re-run a scan; if not, switch it off in Settings." },
  last_failed: { label: "Last scan failed", why: "Its newest scan didn't finish, so the newest code isn't covered.", action: "Open the trace to see where it stopped, then re-run it." },
  partial: { label: "Partly scanned", why: "Its latest scan read only some of the files it should have.", action: "Open the scan to see which files were skipped and why." },
  no_baseline: { label: "Default branch not scanned", why: "Pull requests are scanned, but the code already on the default branch never was.", action: "Push to the default branch to record the debt it carries." },
};

export interface InvRepo { repo_full_name: string; is_active: boolean; default_branch: string | null; created_at: string }
export interface InvScan { id: string; repo_full_name: string; created_at: string; status?: string | null; pr_author?: string | null; files_total?: number | null; files_scanned?: number | null }
export interface InvBaseline { repo_full_name: string; created_at: string; complete?: boolean | null; summary: { critical?: number; high?: number; medium?: number; low?: number; total?: number; open?: number } | null }

export interface InventoryInput {
  repos: readonly InvRepo[];
  /** Scans the viewer may see, any status. */
  scans: readonly InvScan[];
  /** Fix First items of each repository's latest completed scan. */
  findings: readonly FixItem[];
  /** Per repository: critical/high files in its latest completed scan, and how many of them are attested. */
  signoff: ReadonlyMap<string, { required: number; attested: number }>;
  /** Per repository: open secrets in its latest completed scan. */
  secrets: ReadonlyMap<string, number>;
  /** Default-branch baselines, any order; null when baselines aren't set up on this database. */
  baselines: readonly InvBaseline[] | null;
  now: number;
}

export interface RepoRow {
  repo: string;
  active: boolean;
  defaultBranch: string | null;
  connectedAt: string;
  /** Newest scan or baseline, whichever is later. */
  lastActivity: string | null;
  /** Newest scan of any status. */
  lastScan: { id: string; at: string; status: string } | null;
  /** Newest completed scan (what the findings, sign-off and secrets are from). */
  scanId: string | null;
  scans30d: number;
  findings: { total: number; bySeverity: Record<Severity, number>; reachable: number; score: number };
  debt: { open: number; critical: number; high: number; at: string; complete: boolean; delta: number | null } | null;
  signoff: { required: number; attested: number };
  secrets: number;
  contributors: string[];
  gaps: Gap[];
  /** Fix First score + the default branch's open findings weighted by severity. Relative. */
  risk: number;
}

const byNewest = <T extends { created_at: string }>(a: T, b: T) => b.created_at.localeCompare(a.created_at);
const num = (v: unknown) => (typeof v === "number" && Number.isFinite(v) ? v : 0);

/** The default branch's open findings, weighted by severity. Counts by severity include accepted findings, so they are scaled to the open share. */
function debtPoints(s: InvBaseline["summary"]): number {
  if (!s) return 0;
  const weighted = num(s.critical) * SEVERITY_WEIGHT.critical + num(s.high) * SEVERITY_WEIGHT.high + num(s.medium) * SEVERITY_WEIGHT.medium + num(s.low) * SEVERITY_WEIGHT.low;
  const total = num(s.total);
  return total > 0 ? weighted * Math.min(1, num(s.open) / total) : 0;
}

export function buildInventory(input: InventoryInput): RepoRow[] {
  const { now } = input;
  const scansOf = new Map<string, InvScan[]>();
  for (const s of input.scans) scansOf.set(s.repo_full_name, [...(scansOf.get(s.repo_full_name) ?? []), s]);
  const baselinesOf = new Map<string, InvBaseline[]>();
  for (const b of input.baselines ?? []) baselinesOf.set(b.repo_full_name, [...(baselinesOf.get(b.repo_full_name) ?? []), b]);
  const findingsOf = new Map<string, FixItem[]>();
  for (const f of input.findings) findingsOf.set(f.repo, [...(findingsOf.get(f.repo) ?? []), f]);

  return input.repos.map(r => {
    const scans = [...(scansOf.get(r.repo_full_name) ?? [])].sort(byNewest);
    const newest = scans[0] ?? null;
    const done = scans.find(s => s.status == null || s.status === "completed") ?? null;
    const bases = [...(baselinesOf.get(r.repo_full_name) ?? [])].sort(byNewest);
    const base = bases[0] ?? null;
    const lastActivity = [newest?.created_at, base?.created_at].filter((x): x is string => !!x).sort().pop() ?? null;

    const items = findingsOf.get(r.repo_full_name) ?? [];
    const bySeverity: Record<Severity, number> = { critical: 0, high: 0, medium: 0, low: 0 };
    for (const i of items) bySeverity[i.severity]++;
    const score = Math.round(items.reduce((s, i) => s + i.score, 0) * 10) / 10;

    let debt: RepoRow["debt"] = null;
    if (base) {
      const since = now - TREND_DAYS * DAY;
      const older = bases.filter(b => b !== base && Date.parse(b.created_at) >= since).pop();       // the oldest in the window
      debt = {
        open: num(base.summary?.open), critical: num(base.summary?.critical), high: num(base.summary?.high),
        at: base.created_at, complete: base.complete !== false, delta: older ? num(base.summary?.open) - num(older.summary?.open) : null,
      };
    }

    const authors = new Map<string, number>();
    for (const s of scans) {
      if (s.pr_author && Date.parse(s.created_at) >= now - CONTRIBUTOR_DAYS * DAY) authors.set(s.pr_author, (authors.get(s.pr_author) ?? 0) + 1);
    }

    const gaps: Gap[] = [];
    if (r.is_active) {
      if (!newest && !base) gaps.push("never_scanned");
      else if (lastActivity && now - Date.parse(lastActivity) > STALE_DAYS * DAY) gaps.push("stale");
      if (newest?.status === "failed") gaps.push("last_failed");
      if (done && typeof done.files_scanned === "number" && done.files_scanned < (done.files_total ?? 0)) gaps.push("partial");      // an unknown count is not a gap
      if (input.baselines !== null && newest && !base) gaps.push("no_baseline");
    }

    return {
      repo: r.repo_full_name, active: r.is_active, defaultBranch: r.default_branch, connectedAt: r.created_at, lastActivity,
      lastScan: newest ? { id: newest.id, at: newest.created_at, status: newest.status ?? "completed" } : null,
      scanId: done?.id ?? null,
      scans30d: scans.filter(s => Date.parse(s.created_at) >= now - STALE_DAYS * DAY).length,
      findings: { total: items.length, bySeverity, reachable: items.filter(i => i.reachability !== "unreachable" && i.reachability !== "unknown").length, score },
      debt,
      signoff: input.signoff.get(r.repo_full_name) ?? { required: 0, attested: 0 },
      secrets: input.secrets.get(r.repo_full_name) ?? 0,
      contributors: [...authors].sort((a, b) => b[1] - a[1] || a[0].localeCompare(b[0])).slice(0, CONTRIBUTOR_LIMIT).map(([a]) => a),
      gaps,
      risk: Math.round((score + (base ? debtPoints(base.summary) : 0)) * 10) / 10,
    };
  });
}

export interface InventorySummary {
  monitored: number;
  off: number;
  /** Monitored repositories with a scan or baseline in the last RECENT_DAYS. */
  recent: number;
  withGaps: number;
  gapCounts: Record<Gap, number>;
  /** The fewest repositories holding CONCENTRATION_SHARE% of the risk; null when there is none. */
  concentration: { repos: number; of: number } | null;
}

export function summarize(rows: readonly RepoRow[], now: number): InventorySummary {
  const on = rows.filter(r => r.active);
  const gapCounts = Object.fromEntries((Object.keys(GAP_INFO) as Gap[]).map(g => [g, on.filter(r => r.gaps.includes(g)).length])) as Record<Gap, number>;
  const risky = on.filter(r => r.risk > 0).sort((a, b) => b.risk - a.risk);
  const total = risky.reduce((s, r) => s + r.risk, 0);
  let concentration: InventorySummary["concentration"] = null;
  if (total > 0) {
    let sum = 0, k = 0;
    while (k < risky.length && (sum / total) * 100 < CONCENTRATION_SHARE) sum += risky[k++].risk;
    concentration = { repos: k, of: on.length };
  }
  return {
    monitored: on.length, off: rows.length - on.length,
    recent: on.filter(r => r.lastActivity && now - Date.parse(r.lastActivity) <= RECENT_DAYS * DAY).length,
    withGaps: on.filter(r => r.gaps.length > 0).length, gapCounts, concentration,
  };
}

export type InventorySort = "risk" | "gaps" | "activity" | "name";

/** Rows in display order: monitored before switched-off, then by the chosen key (name breaks ties). */
export function sortInventory(rows: readonly RepoRow[], by: InventorySort): RepoRow[] {
  const key: Record<InventorySort, (a: RepoRow, b: RepoRow) => number> = {
    risk: (a, b) => b.risk - a.risk,
    gaps: (a, b) => b.gaps.length - a.gaps.length || b.risk - a.risk,
    activity: (a, b) => (b.lastActivity ?? "").localeCompare(a.lastActivity ?? ""),
    name: () => 0,
  };
  return [...rows].sort((a, b) => Number(b.active) - Number(a.active) || key[by](a, b) || a.repo.localeCompare(b.repo));
}
