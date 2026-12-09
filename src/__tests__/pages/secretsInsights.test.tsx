/**
 * Secrets page with real findings: each shows how long it has been exposed (or how fast it was rotated), the same
 * credential found elsewhere, and -- opened -- that provider's own rotation steps.
 */
import React from "react";
import { fireEvent, render, screen, within } from "@testing-library/react";

jest.mock("@/components/AuthGuard", () => ({ __esModule: true, default: ({ children }: { children: React.ReactNode }) => <>{children}</> }));
jest.mock("@/components/PageSkeleton", () => ({ __esModule: true, default: ({ children }: { children: React.ReactNode }) => <>{children}</> }));
jest.mock("@/lib/auth", () => ({ useAuth: () => ({ profile: { org_id: "org-1", email: "me@x" } }) }));

const ago = (h: number) => new Date(Date.now() - h * 3600_000).toISOString();
const finding = (o: Record<string, unknown>) => ({
  severity: "CRITICAL", type: "api_key", label: "Stripe API Key (live)", file_path: "src/pay/charge.ts", repo: "acme/api", line_number: 8,
  masked_value: "sk••A1", pr_number: 4, scan_id: "s1", detected_at: ago(72), status: "open", ...o,
});
jest.mock("@/lib/useRealData", () => ({
  authedFetch: jest.fn(async () => ({ findings: [
    finding({ id: "a" }),
    finding({ id: "b", file_path: "src/jobs/refund.ts", repo: "acme/jobs", detected_at: ago(5) }),
    finding({ id: "c", label: "Database Password", type: "db_password", masked_value: "pw••", file_path: "src/db.ts", status: "resolved", detected_at: ago(60), resolved_at: ago(26), resolved_by: "ana@x" }),
  ] })),
}));

import SecretsPage from "@/app/secrets/page";

describe("Secrets page insights", () => {
  it("exposure, rotation speed, the same credential elsewhere, and provider rotation steps", async () => {
    render(<SecretsPage />);
    expect(await screen.findByLabelText("Rotation speed")).toHaveTextContent("Typical time to rotate: 34h (over 1 resolved)");
    expect(screen.getByLabelText("Rotation speed")).toHaveTextContent("Oldest still open: 3d in the code");
    expect(screen.getByText("exposed 3d")).toHaveClass("text-rose-600");
    expect(screen.getByText("exposed 5h")).toBeInTheDocument();
    expect(screen.getByText("rotated in 34h")).not.toHaveClass("text-rose-600");
    expect(screen.getAllByText("+1 same credential")).toHaveLength(2);

    fireEvent.click(screen.getByText("charge.ts"));
    const steps = screen.getByLabelText("Rotation steps");
    expect(steps).toHaveTextContent("Rotate it · Stripe");
    expect(steps).toHaveTextContent("Stripe Dashboard");
    const same = screen.getByLabelText("Same credential elsewhere");
    expect(same).toHaveTextContent("same credential in 1 other place");
    expect(within(same).getByText(/jobs\/src\/jobs\/refund\.ts/)).toBeInTheDocument();

    fireEvent.click(screen.getByText("db.ts"));
    expect(screen.getByLabelText("Rotation steps")).toHaveTextContent("Rotate it · Database");
    expect(screen.queryByLabelText("Same credential elsewhere")).not.toBeInTheDocument();
  });
});
