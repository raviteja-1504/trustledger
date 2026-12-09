/**
 * Where a monthly quota is heading at this month's pace: usage so far spread over the days elapsed (UTC), projected
 * to the month's end, and -- if that passes the limit before it is reached -- the day it will run out. Nothing to say
 * for an unlimited quota (-1), nothing used yet, or a limit already reached (the meter says that). Pure.
 */
const DAY = 86_400_000;

export interface Pace { projected: number; runsOutOn: Date | null }

/** When monthly quotas reset (the 1st, 00:00 UTC, as lib/planGate.ts counts) and how many days away that is (rounded up). */
export function nextReset(now: Date): { at: Date; days: number } {
  const at = new Date(Date.UTC(now.getUTCFullYear(), now.getUTCMonth() + 1, 1));
  return { at, days: Math.ceil((at.getTime() - now.getTime()) / DAY) };
}

export function monthPace(used: number, limit: number, now: Date): Pace | null {
  if (used <= 0 || used >= limit) return null;          // an unlimited quota (-1) is always "reached" here
  const start = Date.UTC(now.getUTCFullYear(), now.getUTCMonth(), 1);
  const end = Date.UTC(now.getUTCFullYear(), now.getUTCMonth() + 1, 1);
  const elapsedDays = Math.max(1, (now.getTime() - start) / DAY);      // the first day counts as a whole one
  const perDay = used / elapsedDays;
  const projected = Math.round(perDay * ((end - start) / DAY));
  const out = start + (limit / perDay) * DAY;
  return { projected, runsOutOn: out < end ? new Date(out) : null };
}
