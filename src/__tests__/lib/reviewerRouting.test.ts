import { ownersFor, parseCodeowners, rankReviewers, reviewerWorkload, type RoutingMember } from "@/lib/reviewerRouting";

describe("CODEOWNERS", () => {
  const rules = parseCodeowners([
    "# comment",
    "*                    @acme/everyone",
    "*.js                 @js-owner",
    "/docs/               @docs-owner",
    "apps/                @apps-owner        # inline comment",
    "/build/logs/         ",
    "src/payments/**/*.ts @pay-owner pay@acme.dev",
    "**/secrets           @sec-owner",
  ].join("\n"));

  it.each([
    ["README.md", ["@acme/everyone"]],
    ["web/app.js", ["@js-owner"]],
    ["docs/guide/intro.md", ["@docs-owner"]],
    ["nested/docs/x.md", ["@acme/everyone"]],              // "/docs/" is anchored to the root
    ["apps/web/x.md", ["@apps-owner"]],
    ["deep/apps/web/x.md", ["@apps-owner"]],               // "apps/" without a leading slash matches at any depth
    ["build/logs/out.txt", []],                            // a rule with no owners un-owns
    ["src/payments/card/charge.ts", ["@pay-owner", "pay@acme.dev"]],
    ["src/payments/charge.ts", ["@pay-owner", "pay@acme.dev"]],
    ["config/secrets/key.ts", ["@sec-owner"]],
  ])("%s -> %j", (path, owners) => {
    expect(ownersFor(path, rules)).toEqual(owners);
  });

  it("the last matching rule wins", () => {
    expect(ownersFor("a.js", parseCodeowners("*.js @first\n*.js @second"))).toEqual(["@second"]);
  });
});

const member = (email: string, login: string | null, attest = { critical: true, high: true, medium: true }): RoutingMember =>
  ({ email, name: null, github_login: login, can_attest: attest });

describe("rankReviewers", () => {
  const NOW = Date.parse("2026-12-09T00:00:00Z");
  const members = [
    member("owner@acme.dev", "owner"),
    member("expert@acme.dev", "expert"),
    member("busy@acme.dev", "busy"),
    member("dev@acme.dev", "dev", { critical: false, high: false, medium: true }),
    member("author@acme.dev", "author"),
  ];
  const history = [
    { reviewer_email: "expert@acme.dev", file_path: "src/pay/charge.ts" },
    { reviewer_email: "expert@acme.dev", file_path: "src/pay/refund.ts" },
    { reviewer_email: "busy@acme.dev", file_path: "src/pay/charge.ts" },
  ];
  const workload = [
    { assigned_email: "busy@acme.dev", risk_score: "HIGH", created_at: "2026-12-01T00:00:00Z", sla_deadline: "2026-12-05T00:00:00Z" },
    { assigned_email: "busy@acme.dev", risk_score: "HIGH", created_at: "2026-12-01T00:00:00Z", sla_deadline: null },
  ];
  const rank = (over: Partial<Parameters<typeof rankReviewers>[0]> = {}) => rankReviewers({
    path: "src/pay/charge.ts", risk: "CRITICAL", owners: ["@owner", "@acme/payments"], members, history, workload, author: "author", now: NOW, ...over,
  });

  it("CODEOWNER first, then history, with the busy reviewer last; author and unqualified members excluded", () => {
    const { suggestions, teams } = rank();
    expect(suggestions.map(s => s.email)).toEqual(["owner@acme.dev", "expert@acme.dev", "busy@acme.dev"]);
    expect(suggestions[0].reasons).toContain("CODEOWNER");
    expect(suggestions[1].reasons).toEqual(["signed off this file 1×", "signed off 1 file in src/pay", "no open items"]);
    expect(suggestions[2]).toMatchObject({ open_items: 2, overdue_items: 1 });
    expect(teams).toEqual(["@acme/payments"]);
  });

  it("a MEDIUM file can go to a member who may attest only MEDIUM", () => {
    expect(rank({ risk: "MEDIUM", limit: 10 }).suggestions.map(s => s.email)).toContain("dev@acme.dev");
    expect(rank({ limit: 10 }).suggestions.map(s => s.email)).not.toContain("dev@acme.dev");
  });

  it("the PR author is never suggested, even as CODEOWNER", () => {
    expect(rank({ owners: ["@author"], limit: 10 }).suggestions.map(s => s.email)).not.toContain("author@acme.dev");
  });

  it("an email owner matches the member's email", () => {
    expect(rank({ owners: ["Expert@Acme.dev"] }).suggestions[0]).toMatchObject({ email: "expert@acme.dev", codeowner: true });
  });

  it("open work outweighs a little more history", () => {
    const r = rankReviewers({
      path: "src/x/a.ts", risk: "HIGH", owners: [], author: null, now: NOW,
      members: [member("light@acme.dev", "light"), member("loaded@acme.dev", "loaded")],
      history: [{ reviewer_email: "loaded@acme.dev", file_path: "src/x/b.ts" }],
      workload: [{ assigned_email: "loaded@acme.dev", risk_score: "LOW", created_at: "2026-12-08T00:00:00Z", sla_deadline: null }],
    });
    expect(r.suggestions.map(s => s.email)).toEqual(["light@acme.dev", "loaded@acme.dev"]);
    expect(r.suggestions[1].score).toBeLessThan(r.suggestions[0].score);
  });

  it("history alone can't outrank a CODEOWNER", () => {
    const lots = Array.from({ length: 50 }, () => ({ reviewer_email: "expert@acme.dev", file_path: "src/pay/charge.ts" }));
    expect(rank({ history: lots }).suggestions[0].email).toBe("owner@acme.dev");
  });
});

describe("reviewerWorkload", () => {
  it("per reviewer: open, critical, overdue, debt, oldest and sign-offs in 30 days; non-reviewers left out", () => {
    const NOW = Date.parse("2026-12-09T00:00:00Z");
    const members = [member("a@x", "a"), member("b@x", "b"), member("v@x", "v", { critical: false, high: false, medium: false })];
    const open = [
      { assigned_email: "a@x", risk_score: "CRITICAL", created_at: "2026-12-08T00:00:00Z", sla_deadline: "2026-12-08T12:00:00Z" },
      { assigned_email: "A@X", risk_score: "MEDIUM", created_at: "2026-12-07T00:00:00Z", sla_deadline: null },
    ];
    const signoffs = [{ reviewer_email: "b@x", created_at: "2026-12-01T00:00:00Z" }, { reviewer_email: "b@x", created_at: "2026-10-01T00:00:00Z" }];
    expect(reviewerWorkload(members, open, signoffs, NOW)).toEqual([
      { email: "a@x", name: null, github_login: "a", open: 2, critical: 1, overdue: 1, debt: 240, oldest_hours: 48, signed_off_30d: 0 },
      { email: "b@x", name: null, github_login: "b", open: 0, critical: 0, overdue: 0, debt: 0, oldest_hours: 0, signed_off_30d: 1 },
    ]);
  });
});
