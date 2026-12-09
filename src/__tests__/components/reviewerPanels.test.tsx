import { fireEvent, render, screen, waitFor } from "@testing-library/react";

const authedFetch = jest.fn();
jest.mock("@/lib/useRealData", () => ({ authedFetch: (...a: unknown[]) => authedFetch(...a) }));

import SuggestedReviewersPanel from "@/components/SuggestedReviewersPanel";
import ReviewerWorkloadPanel from "@/components/ReviewerWorkloadPanel";

const suggestion = { email: "owner@acme.dev", name: "Owner", github_login: "owner", score: 100, codeowner: true, reviewed_file: 0, reviewed_dir: 0, open_items: 0, overdue_items: 0, reasons: ["CODEOWNER", "no open items"] };
const routing = (over: Record<string, unknown> = {}) => ({
  codeowners: { status: "found", path: ".github/CODEOWNERS" }, can_request: true, total_files: 1,
  files: [{ file_path: "src/pay/charge.ts", risk: "CRITICAL", owners: ["@owner"], teams: ["@acme/payments"], suggestions: [suggestion] }], ...over,
});

describe("SuggestedReviewersPanel", () => {
  beforeEach(() => authedFetch.mockReset());

  it("shows each blocking file's suggestions and requests a review on GitHub", async () => {
    authedFetch.mockResolvedValueOnce(routing()).mockResolvedValueOnce({ ok: true });
    render(<SuggestedReviewersPanel scanId="scan-1" />);
    expect(await screen.findByText("src/pay/charge.ts")).toBeInTheDocument();
    expect(screen.getByText("CODEOWNER · no open items")).toBeInTheDocument();
    expect(screen.getByText(/Owning team: @acme\/payments/)).toBeInTheDocument();
    fireEvent.click(screen.getByText("Request on GitHub"));
    expect(await screen.findByText("Requested on GitHub")).toBeInTheDocument();
    expect(authedFetch).toHaveBeenLastCalledWith("/api/scans/scan-1/reviewers", expect.objectContaining({ method: "POST" }));
    expect(JSON.parse(authedFetch.mock.calls[1][1].body)).toEqual({ github_login: "owner", file_path: "src/pay/charge.ts", reasons: ["CODEOWNER", "no open items"] });
  });

  it("no request button without permission; a GitHub refusal is shown", async () => {
    authedFetch.mockResolvedValueOnce(routing({ can_request: false }));
    const { unmount } = render(<SuggestedReviewersPanel scanId="scan-1" />);
    await screen.findByText("src/pay/charge.ts");
    expect(screen.queryByText("Request on GitHub")).toBeNull();
    unmount();
    authedFetch.mockResolvedValueOnce(routing()).mockRejectedValueOnce(new Error("GitHub refused"));
    render(<SuggestedReviewersPanel scanId="scan-1" />);
    fireEvent.click(await screen.findByText("Request on GitHub"));
    expect(await screen.findByRole("alert")).toHaveTextContent("GitHub refused");
  });

  it("nothing blocking: renders nothing", async () => {
    authedFetch.mockResolvedValueOnce(routing({ files: [], total_files: 0 }));
    const { container } = render(<SuggestedReviewersPanel scanId="scan-1" />);
    await waitFor(() => expect(authedFetch).toHaveBeenCalled());
    expect(container).toBeEmptyDOMElement();
  });
});

describe("ReviewerWorkloadPanel", () => {
  beforeEach(() => authedFetch.mockReset());

  it("lists reviewers and flags work assigned to someone who can't sign off", async () => {
    authedFetch.mockResolvedValueOnce({ reviewers: [{ email: "a@x", name: "Ann", github_login: "ann", open: 3, critical: 1, overdue: 2, debt: 1234, oldest_hours: 72, signed_off_30d: 5 }], unassignable: 1 });
    render(<ReviewerWorkloadPanel />);
    expect(await screen.findByText("Ann")).toBeInTheDocument();
    expect(screen.getByText("1,234")).toBeInTheDocument();
    expect(screen.getByText("3d")).toBeInTheDocument();
    expect(screen.getByTestId("reviewer-workload")).toHaveTextContent("1 open item is assigned to someone who can't sign off");
  });

  it("hidden for members who can't route reviews (403)", async () => {
    authedFetch.mockRejectedValueOnce(Object.assign(new Error("no"), { status: 403 }));
    const { container } = render(<ReviewerWorkloadPanel />);
    await waitFor(() => expect(authedFetch).toHaveBeenCalled());
    expect(container).toBeEmptyDOMElement();
  });
});
