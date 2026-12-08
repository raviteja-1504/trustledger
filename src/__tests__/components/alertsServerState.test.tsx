/**
 * Alerts the server holds take their state from the server (components/threats/AlertsView.tsx): a browser copy used to
 * override it, so an alert marked resolved in one browser stayed resolved there even when the update failed or someone
 * reopened it elsewhere, and a failed update was swallowed.
 */
import { render, screen, fireEvent, waitFor } from "@testing-library/react";
import "@testing-library/jest-dom";

jest.mock("@/components/AuthGuard", () => ({ __esModule: true, default: ({ children }: { children: React.ReactNode }) => <>{children}</> }));
jest.mock("@/lib/auth", () => ({ useAuth: () => ({ profile: { org_id: "org-1", org_slug: "acme", email: "me@acme.dev" } }) }));
jest.mock("@/lib/offlineData", () => ({ readSeed: () => null }));
jest.mock("@/lib/api", () => ({ api: { dashboard: async () => null } }));
jest.mock("@/lib/violationStatuses", () => ({ loadStatuses: async () => ({}) }));
jest.mock("@/lib/toast", () => ({ useToastHelpers: () => ({ success: jest.fn(), error: jest.fn(), info: jest.fn() }) }));

const ID = "11111111-2222-3333-4444-555555555555";
let serverStatus = "firing";
let patchFails = false;
const patches: unknown[] = [];
jest.mock("@/lib/useRealData", () => ({
  isSeedMode: () => false,
  authedFetch: jest.fn(async (path: string, init?: { method?: string; body?: string }) => {
    if (path.startsWith("/api/alerts") && init?.method === "PATCH") {
      patches.push(JSON.parse(init.body ?? "{}"));
      if (patchFails) throw new Error("server_error");
      serverStatus = JSON.parse(init.body ?? "{}").status;
      return { ok: true };
    }
    if (path.startsWith("/api/alerts")) {
      return { alerts: [{ id: ID, title: "Merge blocked: acme/api #7", body: "2 files", severity: "P1", source: "policy", status: serverStatus,
        repo: "acme/api", fired_at: "2026-12-09T00:00:00Z", channel: "in-app", notes: [], history: [] }] };
    }
    return {};
  }),
}));

import AlertsView from "@/components/threats/AlertsView";

beforeEach(() => {
  serverStatus = "firing"; patchFails = false; patches.length = 0;
  // a stale browser copy claiming the alert is resolved
  localStorage.setItem("tl_alerts_state", JSON.stringify({ statuses: { [ID]: "resolved" }, ackBy: {}, snoozeUntil: {}, resolvedAt: {}, notes: {}, history: {} }));
});

it("a stored alert shows the server's state, not a stale browser copy", async () => {
  render(<AlertsView />);
  expect(await screen.findByRole("button", { name: "Acknowledge" })).toBeInTheDocument();   // firing, per the server
  expect(screen.queryByRole("button", { name: "Re-fire" })).toBeNull();
});

it("acknowledging sends it to the server and shows what the server then holds", async () => {
  localStorage.clear();
  render(<AlertsView />);
  fireEvent.click(await screen.findByRole("button", { name: "Acknowledge" }));
  await waitFor(() => expect(patches).toEqual([expect.objectContaining({ id: ID, status: "acknowledged" })]));
  expect(await screen.findByRole("button", { name: "Resolve" })).toBeInTheDocument();
});

it("a failed update is reported and the alert stays as the server has it", async () => {
  localStorage.clear();
  patchFails = true;
  render(<AlertsView />);
  fireEvent.click(await screen.findByRole("button", { name: "Acknowledge" }));
  expect(await screen.findByText(/couldn't be updated\. Nothing was changed/)).toBeInTheDocument();
  expect(screen.getByRole("button", { name: "Acknowledge" })).toBeInTheDocument();
  expect(screen.queryByRole("button", { name: "Resolve" })).toBeNull();
});
