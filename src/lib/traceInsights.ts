/**
 * Reading a trace without reading every step:
 *
 *   diagnose        -- for a trace that failed, got stuck or errored: the step it stopped at, how long it ran, the
 *                      slowest timed step, and what to do next for that kind of failure.
 *   failurePatterns -- failures grouped by what went wrong (the failing step and its message with ids, numbers and
 *                      hashes blanked), so ten traces with the same cause read as one problem, with the repos it hit.
 * Pure.
 */

export interface TraceEventLike { kind: string; level: string; message: string | null; created_at: string; duration_ms: number | null }
export interface TraceLike { trace_id: string; status: string; repo: string | null; started_at: string | null; last_at: string | null; events: TraceEventLike[] }

export const PROBLEM_STATUSES: ReadonlySet<string> = new Set(["failed", "stuck", "error"]);

const NEXT_STEP: Record<string, string> = {
  "scan.enqueue_failed": "The scan was never queued, so nothing ran. Check the queue service; pushing a new commit retries it.",
  "scan.failed": "The scanner stopped with an error (see the message). Push a new commit to retry once the cause is fixed.",
  "checkrun.failed": "GitHub's check run couldn't be updated: check the GitHub App still has the Checks permission on this repository.",
  "api.error": "A request failed. The reference is the one the user was shown; the details hold the error.",
  "audit.checkpoint_refused": "The audit log failed verification, so no checkpoint was signed. Run the check on the Audit page.",
};
const STUCK_STEP = "Queued but never finished: the worker likely timed out or was stopped. Push a new commit to scan again.";

export interface Diagnosis { stoppedAt: string; failedKind: string | null; elapsedMs: number | null; slowest: { kind: string; ms: number } | null; nextStep: string | null }

const byTime = (a: TraceEventLike, b: TraceEventLike) => a.created_at.localeCompare(b.created_at);
/** The step that failed: the first error-level event, else (stuck) none. */
const failing = (events: TraceEventLike[]) => [...events].sort(byTime).find(e => e.level === "error") ?? null;

export function diagnose(t: TraceLike): Diagnosis | null {
  if (!PROBLEM_STATUSES.has(t.status) || t.events.length === 0) return null;
  const ev = [...t.events].sort(byTime);
  const fail = failing(ev);
  const first = Date.parse(ev[0].created_at), last = Date.parse(ev[ev.length - 1].created_at);
  const timed = ev.filter(e => e.duration_ms != null && e.duration_ms > 0).sort((a, b) => b.duration_ms! - a.duration_ms!)[0];
  return {
    stoppedAt: (fail ?? ev[ev.length - 1]).kind,
    failedKind: fail?.kind ?? null,
    elapsedMs: Number.isFinite(first) && Number.isFinite(last) ? last - first : null,
    slowest: timed ? { kind: timed.kind, ms: timed.duration_ms! } : null,
    nextStep: fail ? NEXT_STEP[fail.kind] ?? null : t.status === "stuck" ? STUCK_STEP : null,
  };
}

/** A message with the parts that differ between occurrences blanked: uuids, hex ids, numbers, quoted values. */
export function messageShape(msg: string | null): string {
  if (!msg) return "";
  return msg
    .replace(/[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}/gi, "…")
    .replace(/\b[0-9a-f]{7,}\b/gi, "…")
    .replace(/\d+/g, "#")
    .replace(/(["'`])[^"'`]*\1/g, "\"…\"")
    .replace(/\s+/g, " ")
    .trim();
}

export interface FailurePattern { kind: string; message: string; count: number; repos: string[]; traceIds: string[]; lastAt: string }

export function failurePatterns(traces: readonly TraceLike[]): FailurePattern[] {
  const m = new Map<string, FailurePattern>();
  for (const t of traces) {
    if (!PROBLEM_STATUSES.has(t.status)) continue;
    const fail = failing(t.events);
    const kind = fail?.kind ?? (t.status === "stuck" ? "stuck" : t.events[t.events.length - 1]?.kind ?? "unknown");
    const message = fail ? messageShape(fail.message) : "";
    const key = `${kind}\u0000${message}`;
    const p = m.get(key) ?? { kind, message, count: 0, repos: [], traceIds: [], lastAt: "" };
    p.count++;
    p.traceIds.push(t.trace_id);
    if (t.repo && !p.repos.includes(t.repo)) p.repos.push(t.repo);
    const at = t.last_at ?? t.started_at ?? "";
    if (at > p.lastAt) p.lastAt = at;
    m.set(key, p);
  }
  return [...m.values()].sort((a, b) => b.count - a.count || b.lastAt.localeCompare(a.lastAt));
}
