import { policyChanges, policyInPractice } from "@/lib/policyChanges";
import { PRESETS, type OrgPolicy } from "@/lib/policy";

const base: OrgPolicy = { ...PRESETS.standard, slack_webhook: "", alert_email: "" };

describe("policyChanges", () => {
  it("nothing changed: nothing to say (the preset name changing to Custom is not a setting)", () => {
    expect(policyChanges(base, { ...base, name: "Custom" })).toEqual([]);
  });

  it("each changed setting in words, in a fixed order", () => {
    expect(policyChanges(base, { ...base, block_on_medium: true, attestations_critical: 2, allow_self_attestation: false, ai_flag_threshold: 0.8, attest_sla_hours: 48 })).toEqual([
      { label: "Block merges on MEDIUM", from: "off", to: "on" },
      { label: "Sign-offs for CRITICAL files", from: "1", to: "2" },
      { label: "Authors may sign off their own pull requests", from: "on", to: "off" },
      { label: "AI evidence flag threshold", from: "65%", to: "80%" },
      { label: "Sign-off deadline", from: "default", to: "48 h" },
    ]);
  });

  it("sign-off counts below one read as one (as they are enforced), so 0 → 1 is no change", () => {
    expect(policyChanges({ ...base, attestations_medium: 0 }, { ...base, attestations_medium: 1 })).toEqual([]);
    expect(policyChanges({ ...base, allow_self_attestation: undefined }, { ...base, allow_self_attestation: true })).toEqual([]);
  });

  it("webhooks: set, changed or removed -- never the URL itself", () => {
    const url = "https://hooks.example.test/services/T0/B0/abc";
    const c = policyChanges({ ...base, slack_webhook: "" , teams_webhook: url }, { ...base, slack_webhook: url, teams_webhook: "" });
    expect(c).toEqual([
      { label: "Slack webhook", from: "not set", to: "set" },
      { label: "Microsoft Teams webhook", from: "set", to: "removed" },
    ]);
    expect(policyChanges({ ...base, slack_webhook: url }, { ...base, slack_webhook: `${url}x` })).toEqual([{ label: "Slack webhook", from: "set", to: "changed" }]);
    expect(JSON.stringify(c)).not.toContain("hooks.example");
    expect(policyChanges({ ...base, slack_webhook: " " }, { ...base, slack_webhook: "" })).toEqual([]);
  });
});

describe("policyInPractice", () => {
  it("the standard preset: CRITICAL and HIGH block, MEDIUM is reported, authors may sign their own", () => {
    expect(policyInPractice(base)).toEqual([
      "A pull request with an unsigned CRITICAL file can't merge until 1 reviewer signs it off.",
      "A pull request with an unsigned HIGH file can't merge until 1 reviewer signs it off.",
      "MEDIUM files are reported but never block a merge.",
      "An author may sign off their own files, so a single person can merge their own risky change.",
      "Files more than 65% AI-written are flagged for review whatever their findings.",
    ]);
  });

  it("strict with separation of duties", () => {
    expect(policyInPractice({ ...base, block_on_medium: true, attestations_critical: 2, attestations_medium: 0, allow_self_attestation: false, ai_flag_threshold: 0.5 })).toEqual([
      "A pull request with an unsigned CRITICAL file can't merge until 2 reviewers sign it off, none of them its author.",
      "A pull request with an unsigned HIGH file can't merge until 1 reviewer signs it off, none of them its author.",
      "A pull request with an unsigned MEDIUM file can't merge until 1 reviewer signs it off, none of them its author.",
      "Files more than 50% AI-written are flagged for review whatever their findings.",
    ]);
  });

  it("no gate at all", () => {
    expect(policyInPractice({ ...base, block_on_critical: false, block_on_high: false })[0]).toBe("Nothing blocks a merge: findings are reported, but a pull request can always merge.");
    expect(policyInPractice({ ...base, block_on_critical: false, block_on_high: false })).toHaveLength(2);
  });
});
