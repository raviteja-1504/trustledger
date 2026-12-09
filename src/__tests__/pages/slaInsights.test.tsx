/**
 * SLA page (demo data, no org): what comes due next, and who owns what is overdue or due within a day -- a name
 * filters the list to that person's files.
 */
import React from "react";
import { fireEvent, render, screen, within } from "@testing-library/react";

jest.mock("@/components/AuthGuard", () => ({ __esModule: true, default: ({ children }: { children: React.ReactNode }) => <>{children}</> }));
jest.mock("@/components/PageSkeleton", () => ({ __esModule: true, default: ({ children }: { children?: React.ReactNode }) => <>{children}</> }));
jest.mock("@/components/SLATrendChart", () => ({ __esModule: true, default: () => null }));
jest.mock("@/lib/auth", () => ({ useAuth: () => ({ profile: null }) }));
jest.mock("@/lib/useRealData", () => ({ isSeedMode: () => true, authedFetch: jest.fn() }));

import SlaPage from "@/app/sla/page";

describe("SLA page insights", () => {
  it("forecasts the next breaches and ranks owners, unassigned included", async () => {
    render(<SlaPage />);
    const forecast = await screen.findByRole("region", { name: "Breach forecast" });
    // demo deadlines ahead: 3h, 20h, 48h
    expect(within(forecast).getByText("Next 6 hours").previousSibling).toHaveTextContent("1");
    expect(within(forecast).getByText("6–24 hours").previousSibling).toHaveTextContent("1");
    expect(within(forecast).getByText("24–48 hours").previousSibling).toHaveTextContent("0");

    const owners = screen.getByRole("region", { name: "By owner" });
    const rows = within(owners).getAllByRole("listitem");
    expect(rows.map(r => r.textContent)).toEqual([
      expect.stringMatching(/^alice@.*1 overdue · 1 due within a day$/),
      expect.stringMatching(/^carol@.*1 overdue$/),
      "Unassigned1 due within a day",
    ]);
    fireEvent.click(within(rows[1]).getByRole("button"));
    expect(screen.getByPlaceholderText("Search files, repos…")).toHaveValue(rows[1].querySelector("button")!.textContent);
    expect(screen.getByText("risk_scorer.ts")).toBeInTheDocument();
    expect(screen.queryByText("card_validator.py")).not.toBeInTheDocument();
  });
});
