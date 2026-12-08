/**
 * Settings shows the Policies and Integrations tabs (the server-enforced review policy and each org's Jira/Linear
 * connection live there), and the Integrations tab never shows made-up GitHub numbers when the stats can't load.
 */
import { render, screen, fireEvent, waitFor } from "@testing-library/react";

jest.mock("@/components/settings/ApiAccessTab", () => ({ ApiAccessTab: () => null }));
jest.mock("@/components/settings/DeleteOrganisation", () => () => null);
jest.mock("@/components/settings/MfaPolicy", () => () => null);
jest.mock("@/components/settings/ScanQueue", () => () => null);
jest.mock("@/components/settings/RepositoriesTab", () => () => null);
jest.mock("@/components/AuthGuard", () => ({ children }: { children: React.ReactNode }) => <>{children}</>);
jest.mock("@/lib/api", () => ({ api: { dashboard: jest.fn(async () => { throw new Error("offline"); }) } }));
jest.mock("@/lib/useRealData", () => ({ authedFetch: jest.fn(async () => ({ integrations: [] })) }));
jest.mock("@/lib/auth", () => ({ useAuth: () => ({ profile: null }) }));
jest.mock("@/lib/toast", () => ({ useToastHelpers: () => ({ success: jest.fn(), error: jest.fn() }) }));
jest.mock("@/lib/roles", () => ({
  ...jest.requireActual("@/lib/roles"),
  useRole: () => ({ role: "admin", can: () => true, isAdmin: true }),
  useTeamMembers: () => ({ members: [], loading: false, invite: jest.fn(), remove: jest.fn(), updateRole: jest.fn() }),
}));

import SettingsPage from "@/app/settings/page";

it("shows the Policies and Integrations tabs", () => {
  render(<SettingsPage />);
  expect(screen.getByRole("button", { name: "Policies" })).toBeInTheDocument();
  expect(screen.getByRole("button", { name: "Integrations" })).toBeInTheDocument();
});

it("Integrations: no invented GitHub stats or 'Connected' badge when stats fail to load; Jira and Linear are there", async () => {
  render(<SettingsPage />);
  fireEvent.click(screen.getByRole("button", { name: "Integrations" }));
  await waitFor(() => expect(screen.getByText(/repos monitored/)).toBeInTheDocument());
  expect(screen.getByText(/— repos monitored/)).toBeInTheDocument();
  expect(screen.queryByText(/^5 repos monitored|51 scans/)).toBeNull();
  expect(screen.getAllByText(/Jira/).length).toBeGreaterThan(0);
  expect(screen.getAllByText(/Linear/).length).toBeGreaterThan(0);
  expect(screen.queryByText(/^GitLab$/)).toBeNull();
});
