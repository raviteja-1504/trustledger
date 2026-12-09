/**
 * Compliance evidence page: frameworks and controls come from measured facts, no compliance percentages or invented
 * audit dates; PCI DSS only when it applies; old EU AI Act exceptions land under AI code governance.
 */
import React from "react";
import { fireEvent, render, screen, waitFor, within } from "@testing-library/react";
import type { ComplianceFacts } from "@/lib/controlEvidence";

jest.mock("@/components/AuthGuard",    () => ({ __esModule: true, default: ({ children }: { children: React.ReactNode }) => <>{children}</> }));
jest.mock("@/components/PageSkeleton", () => ({ __esModule: true, default: ({ children }: { children: React.ReactNode }) => <>{children}</> }));
jest.mock("@/lib/toast", () => ({ useToastHelpers: () => ({ success: jest.fn(), error: jest.fn(), info: jest.fn(), warn: jest.fn() }) }));
jest.mock("@/lib/auth", () => ({ useAuth: () => ({ profile: { org_id: "org-1", org_name: "Acme", email: "admin@acme.test" } }) }));
jest.mock("@/lib/roles", () => ({ useRole: () => ({ permissions: { canTriage: true } }) }));

const facts: ComplianceFacts = {
  period_start: "2026-07-21T00:00:00.000Z", period_end: "2026-10-19T00:00:00.000Z",
  repos: { active: 3, scanned: 3 }, prs_scanned: 12,
  risky: { total: 10, reviewed: 10, ai_heavy_total: 2, ai_heavy_reviewed: 2 },
  reviews: { total: 10, independent: 8, self: 2, unknown: 0 },
  findings: { open: 1, open_with_deadline: 1, overdue: 0 },
  secrets: { open: 0, open_critical: 0, resolved_in_period: 0 },
  audit: { valid: true, total: 50, broken_at: null },
  access: { members: 4, can_attest: 2 },
  ai: { available: true, policy_configured: true, compliance: 1, open_violations: 0, files_analyzed: 30 },
};

let pci = false;
let factsNow: ComplianceFacts = facts;
const calls: string[] = [];
jest.mock("@/lib/useRealData", () => ({
  isSeedMode: () => false,
  authedFetch: jest.fn(async (url: string) => {
    calls.push(url);
    if (url.startsWith("/api/evidence/collect")) return { facts: factsNow };
    if (url === "/api/settings") return { org: { pci_applicable: pci } };
    if (url === "/api/compliance-exceptions") return { exceptions: [{
      id: "e1", control_id: "Art.13", framework_id: "euai", title: "Old transparency exception", description: null,
      risk_accepted: true, owner_email: "admin@acme.test", due_date: null, remediation: null, status: "open", created_at: "2026-09-01T00:00:00Z",
    }] };
    if (url === "/api/team") return { members: [{ email: "admin@acme.test" }] };
    if (url.startsWith("/api/evidence/gaps")) return {
      framework_id: "soc2", mapping_version: "1.0", scope_disclaimer: "Technical evidence only.",
      summary: { controls: 1, with_gaps: 1, unowned: 1, untracked_gaps: 1, overdue: 0, resolved_but_gap_remains: 0 },
      controls: [
        { control_id: "CC8.1", control_name: "Changes are reviewed", status: "missing", owner: null, gaps: [{ evidence_type: "pr_approval", kind: "missing" }], remediations: [], flags: ["no_owner", "gap_untracked"] },
        { control_id: "CC7.1", control_name: "Vulnerabilities are tracked", status: "partial", owner: "admin@acme.test", gaps: [{ evidence_type: "security_scan", kind: "expired" }], remediations: [{ id: "e9", title: "Rescan monthly", status: "open", owner_email: "admin@acme.test", due_date: "2030-01-01", risk_accepted: false, overdue: false }], flags: [] },
      ],
    };
    throw new Error(`unexpected ${url}`);
  }),
}));

import CompliancePage from "@/app/compliance/page";

beforeEach(() => { pci = false; factsNow = facts; calls.length = 0; });

describe("Compliance evidence page", () => {
  it("shows each framework's evidence counts, no percentages, and no PCI DSS unless it applies", async () => {
    render(<CompliancePage />);
    const soc2 = await screen.findByRole("button", { name: /^SOC 2/ });
    await waitFor(() => expect(soc2).toHaveTextContent("3 of 4 controls with evidence"));
    expect(soc2).toHaveTextContent("1 failing");
    expect(screen.queryByRole("button", { name: /PCI DSS/ })).not.toBeInTheDocument();
    expect(screen.getByRole("button", { name: /AI code governance/ })).toHaveTextContent("1 exception");
    expect(document.body.textContent).not.toMatch(/\d+%\s*(compliant|overall)|Audit in \d+d|Audit-ready|EU AI Act Art/i);
    expect(calls.find(c => c.startsWith("/api/evidence/collect"))).toMatch(/period_start=/);
  });

  it("lists controls with the measured checks and their gaps", async () => {
    render(<CompliancePage />);
    await screen.findByText("Changes are authorised, tested and approved");
    expect(screen.getAllByText(/8 of 10 comparable sign-offs were by someone other than the pull request author/).length).toBeGreaterThan(0);
    expect(screen.getAllByText(/Gap: 2 self-approvals/).length).toBeGreaterThan(0);
    expect(screen.getByText(/A SOC 2 report can only be issued by a licensed CPA firm/)).toBeInTheDocument();
  });

  it("names the one fix that closes the most gaps across frameworks", async () => {
    render(<CompliancePage />);
    const lev = await screen.findByRole("region", { name: "Fix once, close many" });
    // 2 self-approvals: the independent-review check fails, and it backs controls in more than one framework
    const first = within(lev).getAllByRole("listitem")[0];
    expect(first).toHaveTextContent("Reviewer is not the author");
    expect(first).toHaveTextContent(/Holds back \d+ controls? across/);
    expect(within(first).getByRole("link", { name: /Work on it/ })).toHaveAttribute("href", "/settings/team");
  });

  it("shows the four fixes worth most when more checks are failing", async () => {
    factsNow = { ...facts, risky: { ...facts.risky, reviewed: 4 }, secrets: { open: 3, open_critical: 1, resolved_in_period: 0 },
      findings: { open: 5, open_with_deadline: 5, overdue: 4 }, audit: { valid: false, total: 50, broken_at: 7 } };
    const { evaluateChecks } = jest.requireActual("@/lib/controlEvidence");
    const failing = Object.values(evaluateChecks(factsNow) as Record<string, { status: string }>).filter(c => c.status === "fail" || c.status === "partial");
    expect(failing.length).toBeGreaterThan(4);
    render(<CompliancePage />);
    const lev = await screen.findByRole("region", { name: "Fix once, close many" });
    await waitFor(() => expect(within(lev).getAllByRole("listitem")).toHaveLength(4));
  });

  it("each control carries its write-up; partial coverage and what the evidence doesn't cover are stated", async () => {
    const { FRAMEWORKS } = jest.requireActual("@/lib/controlEvidence");
    const soc2 = FRAMEWORKS.find((f: { id: string }) => f.id === "soc2");
    render(<CompliancePage />);
    await screen.findByText("Changes are authorised, tested and approved");
    const cc81 = soc2.controls.find((c: { id: string }) => c.id === "CC8.1");
    expect(screen.getByText(cc81.statement)).toBeInTheDocument();
    expect(screen.getAllByText("Owner").length).toBe(soc2.controls.length);
    const cc61 = soc2.controls.find((c: { id: string }) => c.id === "CC6.1");
    expect(screen.getByText(cc61.partial)).toBeInTheDocument();
    expect(within(screen.getByRole("list", { name: "Not covered by this evidence" })).getAllByRole("listitem")).toHaveLength(soc2.not_covered.length);
    // CC8.1's checks are period evidence; CC7.1's fix deadlines and secrets are read as they stand now
    expect(screen.getAllByText("Over the period").length).toBeGreaterThan(0);
    expect(screen.getAllByText("At collection time").length).toBeGreaterThan(0);
    // only the change-control card points to the register
    const link = screen.getByRole("link", { name: /in the change register/ });
    expect(link).toHaveAttribute("href", "/reports?fw=SOC2");
    expect(screen.getAllByRole("link", { name: /in the change register/ })).toHaveLength(1);
  });

  it("the evidence download carries the write-ups and what isn't covered", async () => {
    const blobs: Blob[] = [];
    URL.createObjectURL = jest.fn((b: Blob) => { blobs.push(b); return "blob:x"; });
    URL.revokeObjectURL = jest.fn();
    const click = jest.spyOn(HTMLAnchorElement.prototype, "click").mockImplementation(() => {});
    render(<CompliancePage />);
    await screen.findByText("Changes are authorised, tested and approved");
    fireEvent.click(screen.getByRole("button", { name: "Download evidence (JSON)" }));
    const pkg = JSON.parse(await new Promise<string>(res => { const r = new FileReader(); r.onload = () => res(r.result as string); r.readAsText(blobs[0]); }));
    expect(pkg.not_covered.length).toBeGreaterThan(2);
    expect(pkg.controls.find((c: { id: string }) => c.id === "CC8.1")).toMatchObject({ statement: expect.any(String), owner: expect.any(String), test: expect.any(String) });
    expect(pkg.controls.find((c: { id: string }) => c.id === "CC6.1").partial_coverage).toEqual(expect.any(String));
    click.mockRestore();
  });

  it("shows PCI DSS when the org has a cardholder data environment", async () => {
    pci = true;
    render(<CompliancePage />);
    expect(await screen.findByRole("button", { name: /PCI DSS v4\.0/ })).toBeInTheDocument();
  });

  it("control map shows which control each check evidences, per framework", async () => {
    render(<CompliancePage />);
    await screen.findByText("Changes are authorised, tested and approved");
    fireEvent.click(screen.getByRole("tab", { name: "Control map" }));
    const row = screen.getByText("Reviewer is not the author", { selector: "p" }).closest("tr")!;
    expect(within(row).getByText("CC8.1")).toBeInTheDocument();
    expect(within(row).getByText("A.8.32")).toBeInTheDocument();
    expect(within(row).getByText("AIG-3")).toBeInTheDocument();
    expect(within(row).getByText("Failing")).toBeInTheDocument();
  });

  it("an old EU AI Act exception appears under AI code governance", async () => {
    render(<CompliancePage />);
    fireEvent.click(await screen.findByRole("button", { name: /AI code governance/ }));
    fireEvent.click(screen.getByRole("tab", { name: /Exceptions/ }));
    expect(await screen.findByText("Old transparency exception")).toBeInTheDocument();
    expect(screen.getByText(/control no longer in the AI governance set/)).toBeInTheDocument();
  });
});

describe("Compliance page: owners and gaps tab", () => {
  it("opens from the tab bar and loads the selected framework's report", async () => {
    render(<CompliancePage />);
    fireEvent.click(await screen.findByRole("tab", { name: "Owners & gaps" }));
    expect(await screen.findByRole("article", { name: "Control CC8.1" })).toBeInTheDocument();
    expect(calls).toContain("/api/evidence/gaps?framework=soc2");
    expect(screen.getByRole("note")).toHaveTextContent("not a compliance verdict");
    expect(screen.getByText("Gap nobody is working on")).toBeInTheDocument();
  });

  it("points out the controls the signed-in user owns", async () => {
    render(<CompliancePage />);
    fireEvent.click(await screen.findByRole("tab", { name: "Owners & gaps" }));
    const mine = await screen.findByRole("region", { name: "Your controls" });
    expect(mine).toHaveTextContent("You own 1 control: 1 needs attention");
    fireEvent.click(screen.getByRole("button", { name: /^Mine \(1\)/ }));
    expect(screen.getAllByRole("article")).toHaveLength(1);
    expect(screen.getByRole("article", { name: "Control CC7.1" })).toBeInTheDocument();
  });

  it("is not fetched until the tab is opened", async () => {
    render(<CompliancePage />);
    await screen.findByRole("tab", { name: "Owners & gaps" });
    expect(calls.some(c => c.startsWith("/api/evidence/gaps"))).toBe(false);
  });
});
