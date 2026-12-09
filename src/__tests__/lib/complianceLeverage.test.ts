import { complianceLeverage, CHECK_HREF } from "@/lib/complianceLeverage";
import { CHECK_INFO, evaluateFramework, FRAMEWORKS, type CheckKey, type CheckResult, type EvidenceStatus, type FrameworkDef } from "@/lib/controlEvidence";

const check = (key: CheckKey, status: EvidenceStatus, gaps: string[] = []): CheckResult =>
  ({ key, label: CHECK_INFO[key].label, basis: CHECK_INFO[key].basis, status, score: 0, summary: "", gaps });
const all = (over: Partial<Record<CheckKey, EvidenceStatus>>): Record<CheckKey, CheckResult> =>
  Object.fromEntries((Object.keys(CHECK_INFO) as CheckKey[]).map(k => [k, check(k, over[k] ?? "pass", over[k] ? [`${k} gap`] : [])])) as Record<CheckKey, CheckResult>;

const fw = (id: FrameworkDef["id"], short: string, controls: Array<[string, CheckKey[]]>): FrameworkDef =>
  ({ id, name: short, short, standard: "", scope: "", not_covered: [], controls: controls.map(([cid, checks]) => ({ id: cid, name: cid, checks, statement: "", owner: "", frequency: "", test: "" })) }) as unknown as FrameworkDef;

describe("complianceLeverage", () => {
  const frameworks = [
    fw("soc2", "SOC 2", [["CC1", ["secrets"]], ["CC2", ["secrets", "review"]], ["CC3", ["scanning"]], ["CC4", ["audit_trail"]]]),
    fw("iso27001", "ISO", [["A1", ["secrets"]], ["A2", ["review", "remediation"]], ["A3", ["ai_policy"]]]),
  ];

  it("ranks failing/partial checks by the controls they alone hold back, then by all they touch", () => {
    const got = complianceLeverage(frameworks, all({ secrets: "fail", review: "partial", remediation: "fail", ai_policy: "not_tested" }));
    expect(got.map(l => [l.check.key, l.affected.length, l.clears])).toEqual([
      ["secrets", 3, 2],        // CC1, A1 only gap; CC2 shares with review
      ["review", 2, 0],         // CC2, A2: always shares
      ["remediation", 1, 0],    // A2
    ]);
  });

  it("at equal counts, failing before partial, whatever the names", () => {
    // labels: "Findings fixed on time" (remediation) < "Leaked secrets resolved" (secrets)
    const f = [fw("soc2", "SOC 2", [["C1", ["remediation"]], ["C2", ["secrets"]]])];
    expect(complianceLeverage(f, all({ remediation: "partial", secrets: "fail" })).map(l => l.check.key)).toEqual(["secrets", "remediation"]);
    expect(complianceLeverage(f, all({ remediation: "fail", secrets: "partial" })).map(l => l.check.key)).toEqual(["remediation", "secrets"]);
  });

  it("what it alone clears outranks how much it touches", () => {
    // review touches 3 controls but always alongside another gap; secrets touches 2 and is their only gap
    const f = [fw("soc2", "SOC 2", [["C1", ["review", "scanning"]], ["C2", ["review", "scanning"]], ["C3", ["review", "scanning"]], ["C4", ["secrets"]], ["C5", ["secrets"]]])];
    expect(complianceLeverage(f, all({ review: "fail", scanning: "partial", secrets: "fail" })).map(l => [l.check.key, l.affected.length, l.clears]))
      .toEqual([["secrets", 2, 2], ["review", 3, 0], ["scanning", 3, 0]]);
  });

  it("where each check is worked on, and what it touches", () => {
    const [secrets] = complianceLeverage(frameworks, all({ secrets: "fail" }));
    expect(secrets.affected).toEqual([
      { framework: "soc2", short: "SOC 2", control_id: "CC1" }, { framework: "soc2", short: "SOC 2", control_id: "CC2" }, { framework: "iso27001", short: "ISO", control_id: "A1" },
    ]);
    expect(secrets.clears).toBe(3);
    expect(secrets.href).toBe("/secrets");
    expect(Object.keys(CHECK_HREF).sort()).toEqual(Object.keys(CHECK_INFO).sort());
  });

  it("nothing failing or partial (no evidence yet doesn't count) → nothing to show", () => {
    expect(complianceLeverage(frameworks, all({ ai_policy: "not_tested" }))).toEqual([]);
  });

  it("agrees with the real frameworks: fixing a check that clears N controls turns N more controls to evidence", () => {
    const checks = all({ secrets: "fail", review: "partial" });
    const before = FRAMEWORKS.flatMap(f => evaluateFramework(f, checks)).filter(c => c.status === "pass").length;
    const top = complianceLeverage(FRAMEWORKS, checks)[0];
    const after = FRAMEWORKS.flatMap(f => evaluateFramework(f, { ...checks, [top.check.key]: { ...checks[top.check.key], status: "pass" } })).filter(c => c.status === "pass").length;
    expect(after - before).toBe(top.clears);
  });
});
