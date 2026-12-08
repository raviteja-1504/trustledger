/**
 * Violations page: with the org's own tracker connected (Settings → Integrations), a violation can be sent to it, and
 * the created ticket is linked in place. Without a connection there is no button.
 */
import React from "react";
import { fireEvent, render, screen, waitFor } from "@testing-library/react";

jest.mock("@/components/AuthGuard",    () => ({ __esModule: true, default: ({ children }: { children: React.ReactNode }) => <>{children}</> }));
jest.mock("@/components/PageSkeleton", () => ({ __esModule: true, default: ({ children }: { children: React.ReactNode }) => <>{children}</> }));
jest.mock("@/lib/toast", () => ({ useToastHelpers: () => ({ success: jest.fn(), error: jest.fn(), info: jest.fn(), warn: jest.fn() }) }));
jest.mock("@/lib/auth", () => ({ useAuth: () => ({ profile: { org_id: "org-1", org_slug: "acme", role: "admin" } }) }));
jest.mock("@/lib/realtime", () => ({ useViolationsRealtime: () => {} }));
jest.mock("@/lib/offlineData", () => ({ readSeed: () => null }));

const now = new Date().toISOString();
jest.mock("@/lib/api", () => ({
  api: {
    dashboard: async () => ({
      attestation_rate: 0, unattested_deploy_count: 1, sla_breach_count: 0, repos: [{ repo: "acme/api", ai_pct: 0.2, attestation_rate: 0, scan_count: 1, file_count: 1, last_scan: now, latest_scan_id: "s1" }],
      top_risk_files: [{ repo: "acme/api", scan_id: "s1", file_path: "src/pay.ts", risk_score: "CRITICAL", ai_pct: 0.5, attested: false, pr_number: 3, created_at: now }],
      risk_trend: [], recent_activity: [],
    }),
  },
}));

const calls: { url: string; init?: { method?: string; body?: string } }[] = [];
let integrations: { provider: string; connected: boolean }[] = [];
jest.mock("@/lib/useRealData", () => ({
  isSeedMode: () => false,
  authedFetch: jest.fn(async (url: string, init?: { method?: string; body?: string }) => {
    calls.push({ url, init });
    if (url === "/api/integrations/ticket/config") return { integrations };
    if (url === "/api/integrations/ticket") return { ok: true, ticket_key: "SEC-42", ticket_url: "https://acme.atlassian.net/browse/SEC-42" };
    if (url === "/api/violation-status" && !init) return { overrides: {} };
    if (url.startsWith("/api/team")) return { members: [] };
    return { scans: [] };
  }),
}));

import ViolationsPage from "@/components/threats/ViolationsView";
import { invalidateServerStatuses } from "@/lib/violationStatuses";

beforeEach(() => { calls.length = 0; localStorage.clear(); invalidateServerStatuses(); integrations = []; });

it("with Jira connected, a violation becomes a ticket in the org's tracker and the ticket is linked", async () => {
  integrations = [{ provider: "jira", connected: true }];
  render(<ViolationsPage />);
  // the fixture's CRITICAL file yields more than one violation (the file, and the deploy it blocks): one button each
  const buttons = await screen.findAllByRole("button", { name: /Create a Jira ticket/ });
  fireEvent.click(buttons[0]);
  const link = await screen.findByRole("link", { name: /SEC-42/ });
  expect(link).toHaveAttribute("href", "https://acme.atlassian.net/browse/SEC-42");
  expect(screen.getAllByRole("button", { name: /Create a Jira ticket/ })).toHaveLength(buttons.length - 1);
  const posts = calls.filter(c => c.url === "/api/integrations/ticket");
  expect(posts).toHaveLength(1);
  const body = JSON.parse(posts[0].init!.body!);
  expect(body).toMatchObject({ provider: "jira", priority: "highest", repo: "acme/api" });
  expect(body.title).toMatch(/^\[TrustLedger\] /);
  expect(typeof body.violation_id).toBe("string");
});

it("with no tracker connected there is no ticket button", async () => {
  render(<ViolationsPage />);
  await waitFor(() => expect(calls.some(c => c.url === "/api/integrations/ticket/config")).toBe(true));
  await screen.findAllByRole("button", { name: /Escalate/ });
  expect(screen.queryByRole("button", { name: /ticket/i })).not.toBeInTheDocument();
});
