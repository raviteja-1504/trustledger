import { agoLabel, diffVisit, parseStore, recordVisit, VISIT_GAP_MS, type VisitSnapshot } from "@/lib/sinceLastVisit";

const T0 = Date.parse("2026-12-01T09:00:00Z");
const snap = (over: Partial<VisitSnapshot> = {}): VisitSnapshot => ({
  at: T0, range: "90", trustScore: 700, openSecrets: 2, awaiting: 5, overdue: 1, ...over,
});

describe("recordVisit", () => {
  it("first visit has no baseline, so nothing to compare", () => {
    const s = recordVisit(null, snap());
    expect(s).toEqual({ baseline: null, current: snap() });
    expect(diffVisit(s, [])).toBeNull();
  });

  it("a load after the gap starts a new visit: the previous numbers become the baseline", () => {
    const first = recordVisit(null, snap());
    const second = recordVisit(first, snap({ at: T0 + VISIT_GAP_MS + 1, trustScore: 720 }));
    expect(second.baseline).toEqual(snap());
  });

  it("reloads within one visit keep the baseline (and a load exactly at the gap is still the same visit)", () => {
    const base = snap({ at: T0 - 86400_000 });
    const s = recordVisit({ baseline: base, current: snap() }, snap({ at: T0 + VISIT_GAP_MS }));
    expect(s.baseline).toBe(base);
    expect(s.current.at).toBe(T0 + VISIT_GAP_MS);
  });
});

describe("diffVisit", () => {
  const base = snap();
  it("counts scans and sign-offs after the baseline only, and every changed number with its direction", () => {
    const d = diffVisit({ baseline: base, current: snap({ at: T0 + 86400_000, trustScore: 688, openSecrets: 0, awaiting: 7, overdue: 3 }) }, [
      { type: "scan", timestamp: "2026-12-01T10:00:00Z" },
      { type: "scan", timestamp: "2026-12-01T11:00:00Z" },
      { type: "attestation", timestamp: "2026-12-01T12:00:00Z" },
      { type: "scan", timestamp: "2026-12-01T09:00:00Z" },   // exactly at the baseline: not new
      { type: "scan", timestamp: "2026-11-30T10:00:00Z" },
      { type: "scan", timestamp: "not a date" },
    ])!;
    expect(d.since).toBe(T0);
    expect(d.changes).toEqual([
      { key: "scans", text: "2 new scans", good: null },
      { key: "signoffs", text: "1 sign-off", good: true },
      { key: "trust", text: "Trust Score −12", good: false },
      { key: "overdue", text: "2 new overdue files", good: false },
      { key: "awaiting", text: "2 more awaiting attestation", good: false },
      { key: "secrets", text: "2 secrets closed", good: true },
    ]);
  });

  it("improvements read as good news", () => {
    const d = diffVisit({ baseline: base, current: snap({ trustScore: 731, awaiting: 4, overdue: 0, openSecrets: 3 }) }, [])!;
    expect(d.changes).toEqual([
      { key: "trust", text: "Trust Score +31", good: true },
      { key: "overdue", text: "1 fewer overdue file", good: true },
      { key: "awaiting", text: "1 fewer awaiting attestation", good: true },
      { key: "secrets", text: "1 new open secret", good: false },
    ]);
  });

  it("period-bound numbers are compared only for the same range; unknown numbers never", () => {
    const d = diffVisit({ baseline: base, current: snap({ range: "7", awaiting: 0, overdue: 0, trustScore: null, openSecrets: 5 }) }, [])!;
    expect(d.changes.map(c => c.key)).toEqual(["secrets"]);
  });

  it("nothing moved → an empty list (the strip says 'No changes')", () => {
    expect(diffVisit({ baseline: base, current: snap({ at: T0 + 3600_000 }) }, [])).toEqual({ since: T0, changes: [] });
  });
});

describe("parseStore", () => {
  it("malformed or missing → no history; a malformed baseline is dropped", () => {
    expect(parseStore(null)).toBeNull();
    expect(parseStore("{")).toBeNull();
    expect(parseStore(JSON.stringify({ current: { at: "x", range: "90" } }))).toBeNull();
    expect(parseStore(JSON.stringify({ baseline: { at: 1 }, current: snap() }))).toEqual({ baseline: null, current: snap() });
    expect(parseStore(JSON.stringify({ baseline: snap({ at: 1 }), current: snap() }))!.baseline!.at).toBe(1);
  });
});

describe("agoLabel", () => {
  it("minutes, hours, then days", () => {
    expect(agoLabel(T0, T0 + 10_000)).toBe("1m ago");
    expect(agoLabel(T0, T0 + 45 * 60_000)).toBe("45m ago");
    expect(agoLabel(T0, T0 + 5 * 3600_000)).toBe("5h ago");
    expect(agoLabel(T0, T0 + 3 * 86400_000)).toBe("3 days ago");
  });
});
