import { accessReview, STALE_INVITE_DAYS, type MemberLike } from "@/lib/teamAccessReview";

const NOW = Date.parse("2026-10-20T00:00:00Z");
let n = 0;
const m = (role: string, o: Partial<MemberLike> = {}): MemberLike => ({ email: `${role}${++n}@x.io`, role, user_id: `u${n}`, github_login: `gh${n}`, created_at: "2026-01-01T00:00:00Z", ...o });
const keys = (ms: MemberLike[], custom: string[] = []) => accessReview(ms, new Set(custom), NOW).map(f => f.key);

describe("accessReview", () => {
  it("a tidy team: two admins of six, a reviewer, logins linked, no old invites", () => {
    expect(keys([m("admin"), m("admin"), m("security_reviewer"), m("developer"), m("developer"), m("developer")])).toEqual([]);
  });

  it("one admin in a team of two or more; alone is fine", () => {
    const f = accessReview([m("admin", { email: "boss@x.io" }), m("security_reviewer"), m("security_reviewer")], new Set(), NOW);
    expect(f.map(x => [x.key, x.emails])).toEqual([["single_admin", ["boss@x.io"]]]);
    expect(keys([m("admin")])).toEqual([]);
  });

  it("more than a third admins, only from four active members; pending invites don't count", () => {
    expect(keys([m("admin"), m("admin"), m("developer"), m("developer")])).toEqual(["many_admins"]);       // 2 of 4
    expect(keys([m("admin"), m("admin"), m("security_reviewer"), m("developer"), m("developer"), m("developer")])).toEqual([]); // 2 of 6
    expect(keys([m("admin"), m("admin"), m("developer")])).toEqual([]);                                     // 3 members
    expect(keys([m("admin"), m("admin"), m("developer"), m("developer", { user_id: null, created_at: "2026-10-19T00:00:00Z" })])).toEqual([]);
  });

  it("fewer than two who can sign off; skipped when custom roles are in use", () => {
    const f = accessReview([m("admin", { email: "a@x.io" }), m("developer"), m("developer")], new Set(), NOW);
    expect(f.map(x => [x.key, x.title, x.emails])).toEqual([
      ["single_admin", "Only one admin", ["a@x.io"]],
      ["few_signers", "Only one person can sign off high-risk code", ["a@x.io"]],
    ]);
    expect(keys([m("admin"), m("developer"), m("developer")], ["u1"])).toEqual(["single_admin"]);
    expect(keys([m("security_reviewer"), m("security_reviewer")])).toEqual([]);
  });

  it("nobody who can sign off", () => {
    expect(accessReview([m("developer"), m("developer")], new Set(), NOW).find(f => f.key === "few_signers")!.title).toBe("Nobody can sign off high-risk code");
  });

  it("invites older than a week that were never used", () => {
    const old = new Date(NOW - (STALE_INVITE_DAYS + 1) * 86_400_000).toISOString(), recent = new Date(NOW - (STALE_INVITE_DAYS - 1) * 86_400_000).toISOString();
    const f = accessReview([m("admin"), m("admin"), m("developer", { user_id: null, created_at: old, email: "old@x.io" }), m("developer", { user_id: null, created_at: recent })], new Set(), NOW);
    expect(f.map(x => [x.key, x.title, x.emails])).toEqual([["stale_invites", "1 invite unused for over a week", ["old@x.io"]]]);
  });

  it("reviewers with no GitHub login (developers can't sign off, so theirs doesn't matter here)", () => {
    const f = accessReview([m("admin"), m("admin", { github_login: null, email: "a@x.io" }), m("security_reviewer", { github_login: null, email: "r@x.io" }),
      m("developer", { github_login: null }), m("developer"), m("developer")], new Set(), NOW);
    expect(f.map(x => [x.key, x.title, x.emails])).toEqual([["no_github", "2 reviewers have no GitHub login linked", ["a@x.io", "r@x.io"]]]);
  });
});
