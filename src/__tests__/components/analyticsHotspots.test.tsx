/**
 * Hotspots card: each repeat-offender file links to itself in the scan that last flagged it (never to its sign-off),
 * with its pull-request count and whether it is waiting now.
 */
import React from "react";
import { render, screen, within } from "@testing-library/react";
import Hotspots from "@/components/analytics/Hotspots";

describe("Hotspots", () => {
  it("lists each file with its count, repo and state, linking to the file", () => {
    render(<Hotspots hotspots={[
      { repo: "acme/api", file_path: "src/auth/login.ts", prs: 4, worst: "CRITICAL", last_flagged: "2026-10-18T10:00:00Z", scan_id: "s9", open: true },
      { repo: "acme/web", file_path: "pay.ts", prs: 2, worst: "HIGH", last_flagged: "2026-10-02T10:00:00Z", scan_id: "s3", open: false },
    ]} />);
    const rows = screen.getAllByRole("listitem");
    expect(within(rows[0]).getByRole("link", { name: "src/auth/login.ts" })).toHaveAttribute("href", "/pr/s9?file=src%2Fauth%2Flogin.ts");
    expect(rows[0]).toHaveTextContent("CRITICAL");
    expect(rows[0]).toHaveTextContent("4 pull requests · last Oct 18");
    expect(rows[0]).toHaveTextContent("waiting now");
    expect(rows[1]).toHaveTextContent("acme/web");
    expect(rows[1]).not.toHaveTextContent("waiting now");
  });

  it("nothing repeated → says so", () => {
    render(<Hotspots hotspots={[]} />);
    expect(screen.getByText(/No file was flagged high-risk by more than one pull request/)).toBeInTheDocument();
  });
});
