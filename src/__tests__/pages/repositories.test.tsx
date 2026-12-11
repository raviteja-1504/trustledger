/**
 * Repositories page: the summary, the coverage gaps (each one filters the table), the table's links into the
 * repository page and Fix First, the switched-off list, sorting and the empty / error states.
 */
import React from "react";
import { act, fireEvent, render, screen, within } from "@testing-library/react";
import type { InventorySummary, RepoRow } from "@/lib/repoInventory";

jest.mock("@/components/AuthGuard", () => ({ __esModule: true, default: ({ children }: { children: React.ReactNode }) => <>{children}</> }));
const fetchMock = jest.fn();
jest.mock("@/lib/useRealData", () => ({ authedFetch: (...a: unknown[]) => fetchMock(...a) }));

import RepositoriesPage from "@/app/repositories/page";

const iso = (d: number) => new Date(Date.now() - d * 86_400_000).toISOString();
const row = (repo: string, o: Partial<RepoRow> = {}): RepoRow => ({
  repo, active: true, defaultBranch: "main", connectedAt: iso(100), lastActivity: iso(1), lastScan: { id: `s-${repo}`, at: iso(1), status: "completed" }, scanId: `s-${repo}`, scans30d: 3,
  findings: { total: 0, bySeverity: { critical: 0, high: 0, medium: 0, low: 0 }, reachable: 0, score: 0 }, debt: null,
  signoff: { required: 0, attested: 0 }, secrets: 0, contributors: [], gaps: [], risk: 0, ...o,
});
const summary = (o: Partial<InventorySummary> = {}): InventorySummary => ({
  monitored: 3, off: 1, recent: 2, withGaps: 2, gapCounts: { never_scanned: 1, stale: 0, last_failed: 1, partial: 0, no_baseline: 0 }, concentration: { repos: 1, of: 3 }, ...o,
});
const repos: RepoRow[] = [
  row("o/api", {
    risk: 53.5, findings: { total: 4, bySeverity: { critical: 1, high: 2, medium: 1, low: 0 }, reachable: 3, score: 13.5 },
    debt: { open: 7, critical: 1, high: 3, at: iso(2), complete: false, delta: 2 }, signoff: { required: 3, attested: 1 }, secrets: 2,
    contributors: ["ana", "bo"], gaps: ["last_failed"], lastScan: { id: "q", at: iso(0.1), status: "failed" },
  }),
  row("o/web", { risk: 4, debt: { open: 1, critical: 0, high: 0, at: iso(2), complete: true, delta: -3 }, signoff: { required: 2, attested: 2 } }),
  row("o/new", { gaps: ["never_scanned"], lastScan: null, scanId: null, lastActivity: null }),
  row("o/old", { active: false }),
];

async function show(p: unknown) {
  fetchMock.mockResolvedValue(p);
  await act(async () => { render(<RepositoriesPage />); });
}
beforeEach(() => fetchMock.mockReset());

it("summary, gaps, and a table that links into the repository and Fix First", async () => {
  await show({ repos, summary: summary(), scope: "org", baselines: true });
  expect(fetchMock).toHaveBeenCalledWith("/api/repos/inventory");
  const stats = screen.getByRole("region", { name: "Summary" });
  expect(stats).toHaveTextContent("67%");
  expect(stats).toHaveTextContent("2 of 3");
  expect(stats).toHaveTextContent("1 of 3repositories hold 80% of the risk");
  expect(stats).toHaveTextContent("1 switched off");

  const gaps = screen.getByRole("region", { name: "Coverage gaps" });
  expect(within(gaps).getByRole("button", { name: "Never scanned: 1 repository" })).toBeInTheDocument();
  expect(within(gaps).getByRole("button", { name: "Last scan failed: 1 repository" })).toBeInTheDocument();
  expect(within(gaps).queryByText(/Quiet for/)).toBeNull();

  const table = screen.getByRole("table", { name: "Monitored repositories" });
  const rows = within(table).getAllByRole("row").slice(1);
  expect(rows.map(r => within(r).getAllByRole("link")[0].textContent)).toEqual(["o/api", "o/web", "o/new"]);
  const api = rows[0];
  expect(within(api).getByRole("link", { name: "o/api" })).toHaveAttribute("href", "/repo/o/api");
  expect(within(api).getByRole("link", { name: "4" })).toHaveAttribute("href", "/fix-first?repo=o%2Fapi");
  expect(api).toHaveTextContent("7 open");
  expect(within(api).getByLabelText("up 2 in 30 days")).toBeInTheDocument();
  expect(api).toHaveTextContent("1 critical · 3 high · partial");
  expect(within(api).getByText("failed")).toBeInTheDocument();       // the scan status, not just the gap chip
  expect(within(rows[1]).queryByText("completed")).toBeNull();
  expect(api).toHaveTextContent("1/3");
  expect(api).toHaveTextContent("ana, bo");
  expect(within(rows[1]).getByLabelText("down 3 in 30 days")).toBeInTheDocument();
  expect(rows[1]).toHaveTextContent("2/2");
  expect(rows[2]).toHaveTextContent("Never");
  expect(rows[2]).toHaveTextContent("Not scanned");

  const off = screen.getByRole("region", { name: "Not monitored" });
  expect(within(off).getByRole("link", { name: "o/old" })).toHaveAttribute("href", "/repo/o/old");
});

it("a gap filters the table; 'only with gaps', search and sort", async () => {
  await show({ repos, summary: summary(), scope: "org", baselines: true });
  const names = () => within(screen.getByRole("table", { name: "Monitored repositories" })).getAllByRole("row").slice(1).map(r => within(r).getAllByRole("link")[0].textContent);
  fireEvent.click(screen.getByRole("button", { name: "Never scanned: 1 repository" }));
  expect(names()).toEqual(["o/new"]);
  fireEvent.click(screen.getByRole("button", { name: "Clear “Never scanned”" }));
  expect(names()).toEqual(["o/api", "o/web", "o/new"]);
  fireEvent.click(screen.getByRole("button", { name: "Last scan failed: 1 repository" }));
  expect(names()).toEqual(["o/api"]);
  fireEvent.click(screen.getByRole("button", { name: "Last scan failed: 1 repository" }));   // again: off
  expect(names()).toEqual(["o/api", "o/web", "o/new"]);
  fireEvent.click(screen.getByRole("checkbox", { name: "Only with gaps" }));
  expect(names()).toEqual(["o/api", "o/new"]);
  fireEvent.click(screen.getByRole("checkbox", { name: "Only with gaps" }));
  fireEvent.change(screen.getByLabelText("Sort by"), { target: { value: "name" } });
  expect(names()).toEqual(["o/api", "o/new", "o/web"]);
  fireEvent.change(screen.getByLabelText("Search repositories"), { target: { value: "WEB" } });
  expect(names()).toEqual(["o/web"]);
  fireEvent.change(screen.getByLabelText("Search repositories"), { target: { value: "nothing" } });
  expect(screen.getByText("No repositories match.")).toBeInTheDocument();
});

it("no gaps, no baselines, developer scope", async () => {
  await show({ repos: [row("o/api", { debt: { open: 2, critical: 0, high: 1, at: iso(1), complete: true, delta: 0 } })], summary: summary({ monitored: 1, off: 0, recent: 1, withGaps: 0, gapCounts: { never_scanned: 0, stale: 0, last_failed: 0, partial: 0, no_baseline: 0 }, concentration: null }), scope: "own", baselines: false });
  expect(screen.queryByRole("region", { name: "Coverage gaps" })).toBeNull();
  expect(screen.getByRole("region", { name: "Summary" })).toHaveTextContent("every repository is covered");
  expect(screen.getByText(/Scan figures are from your own pull requests\./)).toBeInTheDocument();
  expect(screen.getByText(/Default-branch scans aren.t set up on this database yet/)).toBeInTheDocument();
  expect(screen.getByRole("table", { name: "Monitored repositories" })).not.toHaveTextContent("Not scanned");
  expect(screen.queryByLabelText(/in 30 days/)).toBeNull();          // no change, no arrow
});

it("search ignores case", async () => {
  await show({ repos: [row("Acme/Portal"), row("o/api")], summary: summary(), scope: "org", baselines: true });
  fireEvent.change(screen.getByLabelText("Search repositories"), { target: { value: "portal" } });
  expect(within(screen.getByRole("table", { name: "Monitored repositories" })).getAllByRole("row")).toHaveLength(2);
});

it("empty and error states", async () => {
  await show({ repos: [], summary: summary({ monitored: 0, off: 0 }), scope: "org", baselines: true });
  expect(screen.getByText("No repositories connected")).toBeInTheDocument();
});

it("shows the error", async () => {
  fetchMock.mockRejectedValue(new Error("Server unavailable"));
  await act(async () => { render(<RepositoriesPage />); });
  expect(screen.getByRole("alert")).toHaveTextContent("Server unavailable");
});
