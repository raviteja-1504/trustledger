import React from "react";
import { render, screen, fireEvent, waitFor, within } from "@testing-library/react";
import ScanClient from "@/app/scan/ScanClient";
import type { PublicScanResponse } from "@/lib/publicRepoScan";

jest.mock("next/link", () => ({ __esModule: true, default: ({ href, children, ...r }: { href: string; children: React.ReactNode }) => <a href={href} {...r}>{children}</a> }));

const RESULT: PublicScanResponse = {
  repo: "acme/shop", sha: "0123456789abcdef0123456789abcdef01234567", scannedAt: "2026-12-03T00:00:00Z", durationMs: 2300,
  filesInRepo: 412, filesScanned: 80, truncated: true, languages: { typescript: 80 }, overallRisk: "CRITICAL", mergeBlocked: true, aiShare: 31,
  counts: { critical: 1, high: 1, medium: 0 },
  files: [{
    path: "src/routes/users.ts", language: "typescript", risk: "CRITICAL", aiPercentage: 30, aiModel: "unknown", aiConfidence: 0, contentHash: "h", lineCount: 40, blocksMerge: true,
    findings: [
      { id: "sql-injection", label: "SQL injection", severity: "critical", line: 7, cwe: "CWE-89", detail: "Query built from request data.", sourceExpr: "req.query.email", sinkExpr: "db.query",
        trace: [{ file: "src/routes/users.ts", line: 6, kind: "source", label: "src", snippet: "const email = req.query.email" }, { file: "src/db/users.ts", line: 3, kind: "sink", label: "sink", snippet: "db.query(`... ${email}`)" }] },
      { id: "xss", label: "Cross-site scripting", severity: "high", line: null, cwe: "CWE-79", detail: "", sourceExpr: null, sinkExpr: null, trace: [] },
    ],
  }],
};

const respond = (status: number, body: unknown) => Promise.resolve({ ok: status < 400, status, json: () => Promise.resolve(body) } as Response);
let fetchMock: jest.Mock;
beforeEach(() => { fetchMock = jest.fn(); global.fetch = fetchMock as unknown as typeof fetch; window.history.replaceState(null, "", "/scan"); });

const scan = (value: string) => {
  fireEvent.change(screen.getByLabelText("GitHub repository"), { target: { value } });
  fireEvent.click(screen.getByRole("button", { name: "Scan repository" }));
};

describe("the public scan page", () => {
  it("scans what was typed and shows the verdict, the counts and an honest scope line", async () => {
    fetchMock.mockReturnValue(respond(200, RESULT));
    render(<ScanClient />);
    scan("https://github.com/acme/shop");
    expect(await screen.findByText("A pull-request check would block a merge here")).toBeInTheDocument();
    expect(fetchMock).toHaveBeenCalledWith("/api/public-scan", expect.objectContaining({ method: "POST", body: JSON.stringify({ repo: "https://github.com/acme/shop" }) }));
    expect(screen.getByText("Scanned 80 of 412 files", { exact: false })).toHaveTextContent("This is a sample, not a full audit");
    expect(screen.getByText("~31%")).toBeInTheDocument();
    expect(screen.getByText("SQL injection")).toBeInTheDocument();
    expect(screen.getByText("CWE-89")).toBeInTheDocument();
  });

  it("links a finding to the exact line on GitHub, at the scanned commit", async () => {
    fetchMock.mockReturnValue(respond(200, RESULT));
    render(<ScanClient />);
    scan("acme/shop");
    const link = await screen.findByRole("link", { name: "src/routes/users.ts:7" });
    expect(link).toHaveAttribute("href", `https://github.com/acme/shop/blob/${RESULT.sha}/src/routes/users.ts#L7`);
    expect(link).toHaveAttribute("rel", expect.stringContaining("noopener"));
  });

  it("shows the source-to-sink path on demand, only where there is one", async () => {
    fetchMock.mockReturnValue(respond(200, RESULT));
    render(<ScanClient />);
    scan("acme/shop");
    await screen.findByText("SQL injection");
    expect(screen.getAllByText(/Show the path from input to sink/)).toHaveLength(1);
    expect(screen.getByText("const email = req.query.email", { exact: false })).toBeInTheDocument();
  });

  it.each([
    [404, "repo_not_found", /private, renamed or misspelled/],
    [400, "invalid_repo", /does not look like a GitHub repository/],
    [413, "repo_too_large", /too large/],
    [429, "too_many_requests", /scanned a lot in the last hour/],
    [502, "upstream_failed", /GitHub did not answer/],
  ])("explains a %s (%s) in plain words", async (status, code, message) => {
    fetchMock.mockReturnValue(respond(status, { error: code }));
    render(<ScanClient />);
    scan("acme/shop");
    expect(await screen.findByRole("alert")).toHaveTextContent(message);
    expect(screen.queryByText("A pull-request check would block a merge here")).toBeNull();
  });

  it("copes with a network failure", async () => {
    fetchMock.mockRejectedValue(new Error("offline"));
    render(<ScanClient />);
    scan("acme/shop");
    expect(await screen.findByRole("alert")).toHaveTextContent(/GitHub did not answer/);
  });

  it("scans on arrival from a shared link, and the address then carries the repository", async () => {
    window.history.replaceState(null, "", "/scan?repo=acme%2Fshop");
    fetchMock.mockReturnValue(respond(200, RESULT));
    render(<ScanClient />);
    await screen.findByText("SQL injection");
    expect(fetchMock).toHaveBeenCalledTimes(1);
    expect(screen.getByLabelText("GitHub repository")).toHaveValue("acme/shop");
    expect(window.location.search).toContain("repo=acme%2Fshop");
  });

  it("copies a link that re-runs this result", async () => {
    fetchMock.mockReturnValue(respond(200, RESULT));
    const writeText = jest.fn().mockResolvedValue(undefined);
    Object.assign(navigator, { clipboard: { writeText } });
    render(<ScanClient />);
    scan("acme/shop");
    fireEvent.click(await screen.findByRole("button", { name: "Copy link to this result" }));
    await waitFor(() => expect(writeText).toHaveBeenCalledWith(`${window.location.origin}/scan?repo=acme%2Fshop`));
    expect(await screen.findByRole("button", { name: "Link copied" })).toBeInTheDocument();
  });

  it("offers the practice apps as one-click examples, and the sign-up path after a result", async () => {
    fetchMock.mockReturnValue(respond(200, RESULT));
    render(<ScanClient />);
    fireEvent.click(screen.getByRole("button", { name: "OWASP/NodeGoat" }));
    await screen.findByText("SQL injection");
    expect(fetchMock.mock.calls[0][1].body).toBe(JSON.stringify({ repo: "OWASP/NodeGoat" }));
    expect(within(screen.getByText("Want this on every pull request?").parentElement as HTMLElement).getByRole("link", { name: "Connect your repositories" })).toHaveAttribute("href", "/login?mode=signup");
  });

  it("does not submit an empty box", () => {
    render(<ScanClient />);
    expect(screen.getByRole("button", { name: "Scan repository" })).toBeDisabled();
  });
});
