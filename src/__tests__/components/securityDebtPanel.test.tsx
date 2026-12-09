import { render, screen, waitFor } from "@testing-library/react";

const authedFetch = jest.fn();
jest.mock("@/lib/useRealData", () => ({ authedFetch: (...a: unknown[]) => authedFetch(...a) }));

import SecurityDebtPanel, { trendLine } from "@/components/repo/SecurityDebtPanel";

const pt = (created_at: string, open: number) => ({ created_at, commit_sha: "a".repeat(40), open, total: open, critical: 0, high: 0 });

describe("trendLine", () => {
  const fmt = (iso: string) => iso.slice(0, 10);
  it("needs two points; says down / up / unchanged since the first", () => {
    expect(trendLine([pt("2026-12-01T00:00:00Z", 3)], fmt)).toBeNull();
    expect(trendLine([pt("2026-12-01T00:00:00Z", 9), pt("2026-12-05T00:00:00Z", 4)], fmt)).toBe("Down 5 since 2026-12-01");
    expect(trendLine([pt("2026-12-01T00:00:00Z", 1), pt("2026-12-05T00:00:00Z", 3)], fmt)).toBe("Up 2 since 2026-12-01");
    expect(trendLine([pt("2026-12-01T00:00:00Z", 2), pt("2026-12-05T00:00:00Z", 2)], fmt)).toBe("Unchanged since 2026-12-01");
  });
});

describe("SecurityDebtPanel", () => {
  beforeEach(() => authedFetch.mockReset());

  it("renders nothing while baselines are not set up", async () => {
    authedFetch.mockResolvedValue({ available: false, latest: null, trend: [], top_files: [] });
    const { container } = render(<SecurityDebtPanel repo="acme/app" tz="UTC" />);
    await waitFor(() => expect(authedFetch).toHaveBeenCalled());
    expect(container).toBeEmptyDOMElement();
  });

  it("not baselined yet: says what will happen", async () => {
    authedFetch.mockResolvedValue({ available: true, latest: null, trend: [], top_files: [] });
    render(<SecurityDebtPanel repo="acme/app" tz="UTC" />);
    expect(await screen.findByText(/Not baselined yet/)).toBeInTheDocument();
  });

  it("shows the counts, a partial marker and the worst files", async () => {
    authedFetch.mockResolvedValue({
      available: true,
      latest: { branch: "main", commit_sha: "b".repeat(40), created_at: "2026-12-05T00:00:00Z", complete: false, files_scanned: 3, files_inherited: 1,
        summary: { critical: 1, high: 2, medium: 0, low: 1, total: 4, open: 3, suppressed: 1, files: 2 } },
      trend: [pt("2026-12-01T00:00:00Z", 5), pt("2026-12-05T00:00:00Z", 3)],
      top_files: [{ path: "src/bad.ts", critical: 1, high: 0, medium: 0, low: 0 }],
    });
    render(<SecurityDebtPanel repo="acme/app" tz="UTC" />);
    expect(await screen.findByText("1 / 2")).toBeInTheDocument();
    expect(screen.getByText(/partial: some files could not be read/)).toBeInTheDocument();
    expect(screen.getByText(/Down 2 since/)).toBeInTheDocument();
    expect(screen.getByText("src/bad.ts")).toBeInTheDocument();
  });
});
