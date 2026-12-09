import { monthPace, nextReset } from "@/lib/usagePace";

const at = (iso: string) => new Date(iso);

describe("monthPace", () => {
  it("projects this month's pace and the day the limit runs out", () => {
    // 2 used by 5 Oct 12:00 (4.5 days in): 0.444/day, 31-day month → ~14; 3 run out after 6.75 days → 7 Oct 18:00
    expect(monthPace(2, 3, at("2026-10-05T12:00:00Z"))).toEqual({ projected: 14, runsOutOn: at("2026-10-07T18:00:00Z") });
  });

  it("a slow pace doesn't run out this month", () => {
    expect(monthPace(1, 3, at("2026-10-20T00:00:00Z"))).toEqual({ projected: 2, runsOutOn: null });
  });

  it("the first hours of a month count as a whole day (no wild projection)", () => {
    expect(monthPace(1, 3, at("2026-02-01T01:00:00Z"))).toEqual({ projected: 28, runsOutOn: at("2026-02-04T00:00:00Z") });
  });

  it("nothing to say: unlimited, nothing used, or already at the limit", () => {
    const now = at("2026-10-10T00:00:00Z");
    expect(monthPace(5, -1, now)).toBeNull();
    expect(monthPace(0, 3, now)).toBeNull();
    expect(monthPace(3, 3, now)).toBeNull();
    expect(monthPace(4, 3, now)).toBeNull();
  });
});

describe("nextReset", () => {
  it("the 1st of next month, 00:00 UTC, and whole days to it (rounded up)", () => {
    expect(nextReset(new Date("2026-11-08T12:00:00Z"))).toEqual({ at: new Date("2026-12-01T00:00:00Z"), days: 23 });
    expect(nextReset(new Date("2026-12-31T23:00:00Z"))).toEqual({ at: new Date("2027-01-01T00:00:00Z"), days: 1 });
    expect(nextReset(new Date("2026-11-01T00:00:00Z")).days).toBe(30);
  });
});
