import React from "react";
import { render, screen, waitFor, fireEvent } from "@testing-library/react";

const authedFetch = jest.fn();
jest.mock("@/lib/useRealData", () => ({ authedFetch: (...a: unknown[]) => authedFetch(...a), isSeedMode: () => false }));
jest.mock("next/link", () => ({ __esModule: true, default: ({ href, children, ...r }: { href: string; children: React.ReactNode }) => <a href={href} {...r}>{children}</a> }));

import PlanBanner, { dismissalKey } from "@/components/PlanBanner";

const usage = (used: number, limit = 3) => authedFetch.mockResolvedValue({ usage: { used, limit } });

beforeEach(() => { authedFetch.mockReset(); sessionStorage.clear(); });

describe("PlanBanner close button", () => {
  it("shows the usage and can be closed", async () => {
    usage(2);
    render(<PlanBanner />);
    expect(await screen.findByText(/2 of 3 scans used/)).toBeInTheDocument();
    fireEvent.click(screen.getByRole("button", { name: /close usage notice/i }));
    expect(screen.queryByText(/2 of 3 scans used/)).toBeNull();
  });

  it("stays closed for the session when the same usage is loaded again", async () => {
    usage(2);
    const first = render(<PlanBanner />);
    await screen.findByText(/2 of 3 scans used/);
    fireEvent.click(screen.getByRole("button", { name: /close usage notice/i }));
    first.unmount();
    render(<PlanBanner />);
    await waitFor(() => expect(authedFetch).toHaveBeenCalledTimes(2));
    expect(screen.queryByText(/scans used/)).toBeNull();
  });

  it("comes back when the usage changes, because that is new information", async () => {
    usage(2);
    const first = render(<PlanBanner />);
    await screen.findByText(/2 of 3 scans used/);
    fireEvent.click(screen.getByRole("button", { name: /close usage notice/i }));
    first.unmount();
    usage(3);
    render(<PlanBanner />);
    expect(await screen.findByText(/3 of 3 scans used/)).toBeInTheDocument();
  });

  it("still shows when storage is unavailable", async () => {
    usage(1);
    const spy = jest.spyOn(Storage.prototype, "getItem").mockImplementation(() => { throw new Error("blocked"); });
    render(<PlanBanner />);
    expect(await screen.findByText(/1 of 3 scans used/)).toBeInTheDocument();
    spy.mockRestore();
  });

  it("keys a dismissal on level and usage", () => {
    expect(dismissalKey("warn", 2, 3)).toBe("warn:2/3");
    expect(dismissalKey("warn", 2, 3)).not.toBe(dismissalKey("full", 3, 3));
  });
});
