import { controlChanges, people, PEOPLE_LIMIT } from "@/lib/auditHighlights";
import type { AuditView } from "@/lib/auditEvents";

let id = 0;
const v = (type: string, category: AuditView["category"], at: string, actor: string | null = "ana@x.io"): AuditView =>
  ({ id: ++id, type, label: type.replace(/_/g, " "), category, severity: "warning", title: type, facts: [], actor, repo: null, link: null, at, entry_hash: null, prev_hash: null });

describe("controlChanges", () => {
  it("access, settings, integrations and evidence events only, grouped, with distinct people and the latest time", () => {
    const got = controlChanges([
      v("member_role_changed", "access", "2026-10-01T00:00:00Z", "Ana@x.io"), v("member_role_changed", "access", "2026-10-03T00:00:00Z", "ana@x.io"),
      v("member_role_changed", "access", "2026-10-02T00:00:00Z", "bo@x.io"),
      v("org_settings_changed", "settings", "2026-10-04T00:00:00Z", null),
      v("repo_disabled", "integrations", "2026-10-01T00:00:00Z"), v("data_exported", "evidence", "2026-10-05T00:00:00Z"),
      v("attestation", "reviews", "2026-10-06T00:00:00Z"), v("scan_complete", "scans", "2026-10-06T00:00:00Z"),
      v("secret_detected", "findings", "2026-10-06T00:00:00Z"), v("incident_created", "incidents", "2026-10-06T00:00:00Z"),
    ]);
    expect(got.map(c => [c.type, c.count, c.people, c.latestAt.slice(0, 10)])).toEqual([
      ["member_role_changed", 3, 2, "2026-10-03"],
      ["data_exported", 1, 1, "2026-10-05"],          // ties on count: most recent first
      ["org_settings_changed", 1, 0, "2026-10-04"],   // by the system: nobody
      ["repo_disabled", 1, 1, "2026-10-01"],
    ]);
  });

  it("same count and time: by label", () => {
    expect(controlChanges([v("b_x", "access", "2026-10-01T00:00:00Z"), v("a_x", "access", "2026-10-01T00:00:00Z")]).map(c => c.type)).toEqual(["a_x", "b_x"]);
  });
});

describe("people", () => {
  it("those making control changes first, then the busiest; no actor is skipped; capped", () => {
    const got = people([
      v("attestation", "reviews", "t", "busy@x.io"), v("attestation", "reviews", "t", "busy@x.io"), v("attestation", "reviews", "t", "busy@x.io"),
      v("member_role_changed", "access", "t", "admin@x.io"),
      v("scan_complete", "scans", "t", null),
      v("attestation", "reviews", "t", "b@x.io"), v("attestation", "reviews", "t", "a@x.io"),
    ]);
    expect(got).toEqual([
      { actor: "admin@x.io", total: 1, controlChanges: 1 },
      { actor: "busy@x.io", total: 3, controlChanges: 0 },
      { actor: "a@x.io", total: 1, controlChanges: 0 },
      { actor: "b@x.io", total: 1, controlChanges: 0 },
    ]);
    expect(people(Array.from({ length: 8 }, (_, i) => v("attestation", "reviews", "t", `p${i}@x.io`)))).toHaveLength(PEOPLE_LIMIT);
  });
});
