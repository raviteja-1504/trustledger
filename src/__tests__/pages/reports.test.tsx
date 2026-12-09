/**
 * Reports page: generating the signed PDF downloads it; a failure says what actually went wrong (signing not set
 * up, rate limit, permission, render failure); a failed data load shows an error, never placeholder repos.
 */
import React from "react";
import { fireEvent, render, screen, waitFor, within } from "@testing-library/react";
import type { DashboardData } from "@/types";

jest.mock("@/components/AuthGuard", () => ({ __esModule: true, default: ({ children }: { children: React.ReactNode }) => <>{children}</> }));
jest.mock("@/components/BrandLogo", () => ({ BrandWordmark: () => null }));
const push = jest.fn();
jest.mock("next/navigation", () => ({ useSearchParams: () => null, useRouter: () => ({ push }) }));
let role = "admin";
let history: unknown[] = [];
jest.mock("@/lib/auth", () => ({ useAuth: () => ({ profile: { org_id: "org-1", org_name: "Acme", email: "ada@acme.test", role } }) }));
jest.mock("@/lib/useRealData", () => ({
  isSeedMode: () => false,
  authedFetch: jest.fn(async (url: string) => {
    if (url.startsWith("/api/settings")) return { org: { pci_applicable: true } };
    if (url.startsWith("/api/report/history")) return { reports: history };
    if (url.startsWith("/api/violation-status")) return { overrides: {} };
    if (url.startsWith("/api/evidence/collect")) throw new Error("not needed");
    return {};
  }),
}));

const dashboard = {
  repos: [{ repo: "acme/api", ai_pct: 0.4, attestation_rate: 0.5, last_scan: "2026-10-18", scan_count: 3, file_count: 30, latest_scan_id: "s1" }],
  overall_ai_pct: 0.4, attestation_rate: 0.5, unattested_deploy_count: 1, scan_count: 3, file_count: 30,
  risk_trend: [], top_risk_files: [{ repo: "acme/api", file_path: "src/pay.ts", ai_pct: 0.9, risk_score: "CRITICAL", attested: false, scan_id: "s1", pr_number: 7 }],
} as unknown as DashboardData;

let dashFails = false;
let reportRes: () => unknown;
jest.mock("@/lib/api", () => ({
  api: {
    dashboard: jest.fn(async () => { if (dashFails) throw new Error("down"); return dashboard; }),
    generateReport: jest.fn(async () => reportRes()),
  },
}));

import ReportsPage from "@/app/reports/page";
import { api } from "@/lib/api";

// Just what the page reads from a fetch Response (jsdom here has no Response class).
const fakeRes = (status: number, type: string, body: unknown) => ({
  ok: status >= 200 && status < 300, status,
  headers: { get: (h: string) => (h.toLowerCase() === "content-type" ? type : null) },
  json: async () => { if (typeof body === "string") throw new SyntaxError("not json"); return body; },
  blob: async () => body,
});
const json = (status: number, body: unknown) => fakeRes(status, "application/json", body);
// The page loads several sources before the button is ready; under full-suite load that can pass the 1s default.
jest.setTimeout(30_000);
const generateButton = () => screen.findByRole("button", { name: /Generate Signed .* Report/ }, { timeout: 10_000 });

beforeEach(() => {
  dashFails = false;
  role = "admin";
  history = [];
  push.mockClear();
  (api.generateReport as jest.Mock).mockClear();
  (URL as unknown as { createObjectURL: unknown }).createObjectURL = jest.fn(() => "blob:x");
  (URL as unknown as { revokeObjectURL: unknown }).revokeObjectURL = jest.fn();
});

describe("an unattested file's button follows the viewer's role", () => {
  it("a developer can't sign the CRITICAL file off: 'View' opens the file, not the attestation form", async () => {
    role = "developer";
    render(<ReportsPage />);
    // The row re-mounts while the page's sources load, so click the button as it is now until it takes.
    await waitFor(() => {
      fireEvent.click(screen.getByRole("button", { name: "View" }));
      expect(push).toHaveBeenCalledWith("/pr/s1?file=src%2Fpay.ts");
    }, { timeout: 10_000 });
    expect(screen.queryByRole("button", { name: "Attest" })).not.toBeInTheDocument();
  });

  it("someone who may sign it off gets Attest, which opens the sign-off", async () => {
    render(<ReportsPage />);
    await waitFor(() => {
      fireEvent.click(screen.getByRole("button", { name: "Attest" }));
      expect(push).toHaveBeenCalledWith("/pr/s1?attest=src%2Fpay.ts");
    }, { timeout: 10_000 });
  });
});

describe("Reports page", () => {
  it("a generated report saves the PDF and the signed evidence record it was rendered from", async () => {
    reportRes = () => json(200, { report_id: "R1", pdf_base64: btoa("%PDF-1.4"), evidence: { record: { report_id: "R1" }, signature: { algorithm: "Ed25519" } } });
    const names: string[] = [];
    const click = jest.spyOn(HTMLAnchorElement.prototype, "click").mockImplementation(function (this: HTMLAnchorElement) { names.push(this.download); });
    render(<ReportsPage />);
    fireEvent.click(await generateButton());
    await waitFor(() => expect(click).toHaveBeenCalledTimes(2), { timeout: 10_000 });
    expect(api.generateReport).toHaveBeenCalledWith(expect.objectContaining({ framework: "SOC2", format: "bundle" }));
    expect(names.some(n => n.endsWith(".pdf"))).toBe(true);
    expect(names.some(n => n.endsWith("-evidence.json"))).toBe(true);
    expect(screen.queryByText(/couldn't render/i)).not.toBeInTheDocument();
    click.mockRestore();
  });

  it.each([
    [json(503, { error: "report_signing_not_configured" }), /no signing key.*EXPORT_SIGNING_KEY/],
    [json(429, { error: "rate_limited" }), /Too many reports/],
    [json(403, { error: "forbidden" }), /can't generate reports/],
    [json(500, { error: "report_render_failed", pdf_render_failed: true }), /couldn't render a PDF/],
    [fakeRes(502, "text/html", "<html>gateway</html>"), /couldn't render a PDF/],
    [fakeRes(200, "application/json", { unexpected: true }), /couldn't render a PDF/],
  ])("a failed generate says why (%#)", async (res, msg) => {
    reportRes = () => res;
    render(<ReportsPage />);
    fireEvent.click(await generateButton());
    expect(await screen.findByText(msg)).toBeInTheDocument();
  });

  it("SOC 2 / ISO / PCI carry the change register (built on request); AI governance doesn't", async () => {
    render(<ReportsPage />);
    expect(await screen.findByText("Change-Management Register (CC8.1)", {}, { timeout: 10_000 })).toBeInTheDocument();
    expect(screen.getByRole("button", { name: "Build change register" })).toBeInTheDocument();
    fireEvent.click(screen.getByRole("button", { name: "ISO 27001" }));
    expect(screen.getByText("Change-Management Register (A.8.32)")).toBeInTheDocument();
    fireEvent.click(screen.getByRole("button", { name: "AI governance" }));
    expect(screen.queryByText(/Change-Management Register/)).toBeNull();
  });

  it("before sending: a gap after the last report for the framework is named and can be closed in one click", async () => {
    const d = (offset: number) => new Date(Date.now() + offset * 86_400_000).toISOString().slice(0, 10);
    history = [
      { id: "h1", framework: "SOC2", period_start: `${d(-200)}T00:00:00Z`, period_end: `${d(-60)}T23:59:59Z`, generated_by_email: null, signature: "s", created_at: `${d(-59)}T00:00:00Z` },
      { id: "h2", framework: "ISO27001", period_start: `${d(-60)}T00:00:00Z`, period_end: `${d(-40)}T23:59:59Z`, generated_by_email: null, signature: "s", created_at: `${d(-39)}T00:00:00Z` },
    ];
    render(<ReportsPage />);
    const box = await screen.findByRole("region", { name: "Before you send it" }, { timeout: 10_000 });
    await waitFor(() => expect(box).toHaveTextContent(/days not covered between your last SOC 2 report \(ended \d{4}-\d{2}-\d{2}\)/));
    expect(box).toHaveTextContent("SOC 2 Type II periods are usually at least 3 months");
    fireEvent.click(within(box).getByRole("button", { name: `Start on ${d(-59)}` }));
    await waitFor(() => expect(box).toHaveTextContent("Continues your last SOC 2 report"));
    expect(box).not.toHaveTextContent("not covered");
  });

  it("a failed data load shows an error, not placeholder repositories", async () => {
    dashFails = true;
    render(<ReportsPage />);
    expect(await screen.findByText("Couldn't load report data")).toBeInTheDocument();
    expect(document.body.textContent).not.toMatch(/payments-api|fraud-detection|card_validator/);
  });
});

describe("limits", () => {
  it("the Generate button says how many reports an organisation can generate per hour", async () => {
    render(<ReportsPage />);
    expect(await screen.findByTestId("report-limit", {}, { timeout: 10_000 })).toHaveTextContent("Limit: 20 generated reports per organisation per hour.");
  });
});
