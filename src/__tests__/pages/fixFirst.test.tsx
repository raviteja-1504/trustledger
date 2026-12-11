/**
 * Fix First page: the headline share, the ranked list (linking to each file's review), findings in code nothing calls
 * set apart, filters, the checklist copy, and the empty and error states.
 */
import React from "react";
import { act, fireEvent, render, screen, within } from "@testing-library/react";
import type { FixItem } from "@/lib/fixFirst";

jest.mock("@/components/AuthGuard", () => ({ __esModule: true, default: ({ children }: { children: React.ReactNode }) => <>{children}</> }));
const fetchMock = jest.fn();
jest.mock("@/lib/useRealData", () => ({ authedFetch: (...a: unknown[]) => fetchMock(...a) }));

import FixFirstPage from "@/app/fix-first/page";

const item = (n: number, score: number, o: Partial<FixItem> = {}): FixItem => ({
  key: `k${n}`, repo: "o/api", file_path: `f${n}.py`, scan_id: `s${n}`, ruleId: `rule${n}`, label: `Finding ${n}`, severity: "high", cwe: "CWE-89",
  lines: [n], reachability: "reachable", reachReason: null, confidence: 90, introduced: false, score, why: ["High severity", "called from application code"], ...o,
});
const payload = (items: FixItem[], o: Record<string, unknown> = {}) => ({ items, total: items.length, repos: 2, scannedAt: {}, scope: "org", ...o });

async function show(p: unknown) {
  fetchMock.mockResolvedValue(p);
  await act(async () => { render(<FixFirstPage />); });
}

beforeEach(() => fetchMock.mockReset());
afterEach(() => window.history.pushState({}, "", "/"));

it("headline share, ranked list with links, and the can-wait findings apart", async () => {
  const many = Array.from({ length: 12 }, (_, k) => item(k + 1, 12 - k));             // scores 12..1, total 78
  await show(payload([...many, item(99, 30, { reachability: "unreachable", label: "Dead code finding", repo: "o/web" })]));
  expect(fetchMock).toHaveBeenCalledWith("/api/fix-first");
  // top 10 = 12+..+3 = 75 of 78
  expect(screen.getByTestId("headline")).toHaveTextContent("Fixing the top 10 removes 96% of your exploitable risk.");
  expect(screen.getByText(/Half of it sits in 4 findings of 12\. 1 more finding is in code nothing calls/)).toBeInTheDocument();
  const list = screen.getByRole("list", { name: "Fix first" });
  const rows = within(list).getAllByRole("listitem");
  expect(rows).toHaveLength(10);
  expect(rows[0]).toHaveTextContent("Finding 1");
  expect(within(rows[0]).getByRole("link")).toHaveAttribute("href", "/pr/s1?file=f1.py");
  expect(screen.queryByText("Dead code finding")).toBeNull();
  fireEvent.click(screen.getByRole("button", { name: /Can wait: 1 finding in code nothing calls/ }));
  expect(within(screen.getByRole("list", { name: "Can wait list" })).getByText("Dead code finding")).toBeInTheDocument();

  fireEvent.change(screen.getByLabelText("How many"), { target: { value: "25" } });
  expect(within(screen.getByRole("list", { name: "Fix first" })).getAllByRole("listitem")).toHaveLength(12);
  expect(screen.getByTestId("headline")).toHaveTextContent("Fixing the top 12 removes 100%");
});

it("filters by repository and severity", async () => {
  await show(payload([item(1, 9), item(2, 8, { repo: "o/web", severity: "critical" }), item(3, 7, { repo: "o/web" })]));
  fireEvent.change(screen.getByLabelText("Repository"), { target: { value: "o/web" } });
  expect(within(screen.getByRole("list", { name: "Fix first" })).getAllByRole("listitem").map(r => r.textContent)).toEqual([expect.stringContaining("Finding 2"), expect.stringContaining("Finding 3")]);
  fireEvent.change(screen.getByLabelText("Severity"), { target: { value: "critical" } });
  expect(within(screen.getByRole("list", { name: "Fix first" })).getAllByRole("listitem")).toHaveLength(1);
  fireEvent.change(screen.getByLabelText("Severity"), { target: { value: "low" } });
  expect(screen.getByText("No findings match these filters.")).toBeInTheDocument();
});

it("opens on the repository the link names (from the Repositories page)", async () => {
  window.history.pushState({}, "", "/fix-first?repo=o%2Fweb");
  await show(payload([item(1, 9), item(2, 8, { repo: "o/web" })]));
  expect(screen.getByLabelText("Repository")).toHaveValue("o/web");
  expect(within(screen.getByRole("list", { name: "Fix first" })).getAllByRole("listitem")).toHaveLength(1);
});

it("a linked repository with nothing to fix stays selected", async () => {
  window.history.pushState({}, "", "/fix-first?repo=o%2Fgone");
  await show(payload([item(1, 9)]));
  expect(screen.getByLabelText("Repository")).toHaveValue("o/gone");
  expect(screen.getByText("No findings match these filters.")).toBeInTheDocument();
});

it("copies the top findings as a checklist", async () => {
  const writeText = jest.fn().mockResolvedValue(undefined);
  Object.assign(navigator, { clipboard: { writeText } });
  await show(payload([item(1, 9), item(2, 8)]));
  await act(async () => { fireEvent.click(screen.getByRole("button", { name: "Copy top 2 as a checklist" })); });
  expect(writeText.mock.calls[0][0].split("\n")).toHaveLength(2);
  expect(writeText.mock.calls[0][0]).toMatch(/^- \[ \] \*\*Finding 1\*\* \(high, CWE-89\) in `o\/api\/f1\.py:1`/);
  expect(screen.getByRole("button", { name: "Copied" })).toBeInTheDocument();
  writeText.mockRejectedValueOnce(new Error("denied"));
  await act(async () => { fireEvent.click(screen.getByRole("button", { name: "Copied" })); });
  expect(screen.getByRole("button", { name: "Couldn't copy" })).toBeInTheDocument();
});

it("only unreachable findings: nothing urgent", async () => {
  await show(payload([item(1, 3, { reachability: "unreachable" })]));
  expect(screen.getByText("Every open finding here is in code nothing calls: nothing urgent.")).toBeInTheDocument();
  expect(screen.queryByRole("list", { name: "Fix first" })).toBeNull();
});

it("says when the list is capped, and when a developer sees only their own pull requests", async () => {
  await show(payload([item(1, 3)], { total: 1500, scope: "own" }));
  expect(screen.getByText("Showing the first 1 of 1500 findings. Pick a repository to focus.")).toBeInTheDocument();
  expect(screen.getByText(/You're seeing findings from your own pull requests\./)).toBeInTheDocument();
});

it("empty and error states", async () => {
  await show(payload([], { repos: 0 }));
  expect(screen.getByText("No repository has been scanned yet.")).toBeInTheDocument();
});

it("an empty org with scans says the code is clean", async () => {
  await show(payload([], { repos: 3 }));
  expect(screen.getByText("No open security findings in the latest scan of 3 repositories.")).toBeInTheDocument();
});

it("shows the error", async () => {
  fetchMock.mockRejectedValue(new Error("Server unavailable"));
  await act(async () => { render(<FixFirstPage />); });
  expect(screen.getByRole("alert")).toHaveTextContent("Server unavailable");
});
