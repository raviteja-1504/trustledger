/**
 * Trust Score explanations built from what the score already records:
 *
 *   scoreDrivers -- WHY the score moved: each dimension's point change between a past daily snapshot
 *                   (trust_score_history.dimensions, 0-1 per dimension) and now, biggest first.
 *   nextBand     -- how far the next band is, and which of the biggest-win actions get there. Actions in one
 *                   dimension never add more than that dimension still has to give (its gain), so the plan is
 *                   never more optimistic than the score allows.
 */
import type { Dimension, GovernanceScore, ScoreAction } from "./governanceScore";

export interface ScoreDriver { key: string; label: string; points: number }

/** Band floors, lowest first (lib/governanceScore.ts band()). */
export const BAND_FLOORS: ReadonlyArray<{ band: GovernanceScore["band"]; min: number }> = [
  { band: "Poor", min: 400 }, { band: "Fair", min: 550 }, { band: "Good", min: 700 }, { band: "Excellent", min: 850 },
];

/** Point change per dimension from `past` (a history snapshot) to now. Dimensions the snapshot lacks are skipped. */
export function scoreDrivers(dimensions: readonly Dimension[], past: { dimensions: Record<string, number> } | null | undefined): ScoreDriver[] {
  if (!past?.dimensions) return [];
  const out: ScoreDriver[] = [];
  for (const d of dimensions) {
    const was = past.dimensions[d.key];
    if (typeof was !== "number" || !Number.isFinite(was)) continue;
    const points = Math.round(d.value * d.max_points) - Math.round(was * d.max_points);
    if (points !== 0) out.push({ key: d.key, label: d.label, points });
  }
  return out.sort((a, b) => Math.abs(b.points) - Math.abs(a.points) || a.label.localeCompare(b.label));
}

export interface NextBandPlan {
  band: GovernanceScore["band"];
  /** The current band's floor (0 below Poor) and the next band's: the progress bar's ends. */
  from: number;
  to: number;
  needed: number;
  /** The fewest biggest-win actions that close the gap; all of them when they can't. */
  steps: Array<ScoreAction & { dim: string }>;
  /** Whether those steps reach the band. */
  reachable: boolean;
}

/** null when already Excellent. */
export function nextBand(total: number, dimensions: readonly Dimension[]): NextBandPlan | null {
  const next = BAND_FLOORS.find(b => b.min > total);
  if (!next) return null;
  const needed = next.min - total;
  const actions = dimensions.flatMap(d => d.actions.map(a => ({ ...a, dim: d.label, key: d.key })))
    .sort((a, b) => b.gain - a.gain);
  const left = new Map(dimensions.map(d => [d.key, d.gain]));
  const steps: NextBandPlan["steps"] = [];
  let got = 0;
  for (const a of actions) {
    if (got >= needed) break;
    const add = Math.min(a.gain, left.get(a.key) ?? 0);
    if (add <= 0) continue;
    left.set(a.key, (left.get(a.key) ?? 0) - add);
    got += add;
    steps.push({ label: a.label, href: a.href, gain: add, dim: a.dim });
  }
  const from = [...BAND_FLOORS].reverse().find(b => b.min <= total)?.min ?? 0;
  return { band: next.band, from, to: next.min, needed, steps, reachable: got >= needed };
}
