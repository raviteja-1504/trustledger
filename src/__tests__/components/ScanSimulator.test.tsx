/**
 * The scan simulator: it asks the real endpoint, shows only what comes back, reveals the trace step by step where motion is allowed and all at once
 * where it is not, and says so (with a way on) when the scanner cannot be reached.
 */
import { act, fireEvent, render, screen, within } from "@testing-library/react";
import "@testing-library/jest-dom";

jest.mock("next/navigation", () => ({ useRouter: () => ({ push: jest.fn() }), usePathname: () => "/", useSearchParams: () => new URLSearchParams() }));
jest.mock("@/lib/auth", () => ({ useAuth: () => ({ user: null, profile: null, loading: false }) }));

import ScanSimulator from "@/components/marketing/ScanSimulator";
import { DEMO_SAMPLES } from "@/lib/demoSamples";
import type { DemoScanResponse } from "@/lib/demoScan";

const S0 = DEMO_SAMPLES[0];                      // the cross-file TypeScript sample
const [ROUTE, REPO] = S0.files.map(f => f.path);

const step = (kind: string, file: string, line: number, label: string) => ({ file, line, kind, label, snippet: `${label} snippet` });
const vulnerable: DemoScanResponse = {
  sampleId: S0.id, variant: "vulnerable", scannedAt: "2026-11-29T00:00:00Z", durationMs: 87, overallRisk: "CRITICAL", mergeBlocked: true,
  files: [{ path: ROUTE, language: "typescript", risk: "CRITICAL", aiPercentage: 10, aiModel: "unknown", aiConfidence: 0, contentHash: "h", lineCount: 12, blocksMerge: true, findings: [{
    id: "sql-injection", label: "SQL Injection", severity: "critical", line: 9, cwe: "CWE-89", detail: "", sourceExpr: "req.query.email", sinkExpr: "db.query",
    trace: [step("source", ROUTE, 7, "req.query.email"), step("assignment", ROUTE, 7, "const email = …"), step("cross-file", REPO, 3, "crosses into the repository"), step("sink", REPO, 5, "db.query(sql)")],
  }] }],
};
const fixed: DemoScanResponse = { ...vulnerable, variant: "fixed", overallRisk: "LOW", mergeBlocked: false, files: [{ ...vulnerable.files[0], risk: "LOW", blocksMerge: false, findings: [] }] };

const realMatchMedia = window.matchMedia;
const realIO = (window as unknown as { IntersectionObserver?: unknown }).IntersectionObserver;
let fire: (e: Array<{ isIntersecting: boolean }>) => void = () => {};
let fetchMock: jest.Mock;

function motion(on: boolean) {
  window.matchMedia = ((q: string) => ({ matches: !on && /reduce/.test(q), media: q, addEventListener() {}, removeEventListener() {}, addListener() {}, removeListener() {}, onchange: null, dispatchEvent: () => false })) as unknown as typeof window.matchMedia;
}
const reply = (data: DemoScanResponse, status = 200) => ({ ok: status === 200, status, json: async () => data });

beforeEach(() => {
  jest.useFakeTimers();
  (window as unknown as { IntersectionObserver: unknown }).IntersectionObserver = class { constructor(cb: typeof fire) { fire = cb; } observe() {} unobserve() {} disconnect() {} };
  fetchMock = jest.fn(async (_url: string, init: { body: string }) => reply((JSON.parse(init.body) as { variant: string }).variant === "fixed" ? fixed : vulnerable));
  (global as unknown as { fetch: unknown }).fetch = fetchMock;
});
afterEach(() => {
  jest.useRealTimers();
  window.matchMedia = realMatchMedia;
  (window as unknown as { IntersectionObserver?: unknown }).IntersectionObserver = realIO;
});

/** Let the pending request settle, then advance the clock. */
async function advance(ms: number) { await act(async () => { await Promise.resolve(); jest.advanceTimersByTime(ms); await Promise.resolve(); }); }
/** The visitor chooses a sample: the scan starts then, and not before. */
async function pick(sample = S0) { fireEvent.click(screen.getByText(sample.title)); await act(async () => { await Promise.resolve(); }); }

describe("before a sample is chosen", () => {
  it("starts empty: no sample is selected, no code is shown, and nothing has been scanned", () => {
    motion(true);
    render(<ScanSimulator />);
    expect(screen.getByRole("heading", { name: /Watch it find the bug/ })).toBeInTheDocument();
    expect(screen.getByText("No sample chosen yet")).toBeInTheDocument();
    expect(screen.getByText(/Nothing is scanned until you choose/)).toBeInTheDocument();
    for (const b of within(screen.getByRole("group", { name: "Sample program" })).getAllByRole("button")) expect(b).toHaveAttribute("aria-pressed", "false");
    expect(screen.queryByText(/router.get\("\/users\/search"/)).toBeNull();                 // no sample's code is on show
    expect(screen.queryByRole("button", { name: /Scan this code/ })).toBeNull();               // and nothing to scan or switch yet
    expect(screen.queryByRole("group", { name: "Version" })).toBeNull();
    expect(fetchMock).not.toHaveBeenCalled();
  });
  it("scrolling to it, and waiting, never starts a scan", async () => {
    motion(true);
    render(<ScanSimulator />);
    await act(async () => { fire([{ isIntersecting: true }]); await Promise.resolve(); });
    await advance(10_000);
    expect(fetchMock).not.toHaveBeenCalled();
    expect(screen.getByText("No sample chosen yet")).toBeInTheDocument();
  });
  it("lists every demo sample to choose from", () => {
    motion(true);
    render(<ScanSimulator />);
    const picker = screen.getByRole("group", { name: "Sample program" });
    for (const s of DEMO_SAMPLES) expect(within(picker).getByText(s.title)).toBeInTheDocument();
  });
});

describe("a scan with motion", () => {
  it("choosing a sample starts one real scan for that sample, the vulnerable version; choosing it again does not scan again", async () => {
    motion(true);
    render(<ScanSimulator />);
    await pick();
    expect(fetchMock).toHaveBeenCalledTimes(1);
    const [url, init] = fetchMock.mock.calls[0];
    expect(url).toBe("/api/demo/scan");
    expect(JSON.parse(init.body)).toEqual({ sampleId: S0.id, variant: "vulnerable" });
    expect(screen.getByText(S0.files[0].path, { selector: "button" })).toBeInTheDocument();     // its code is now on show
    expect(screen.getByRole("button", { name: new RegExp(S0.title) })).toHaveAttribute("aria-pressed", "true");
    await pick();
    expect(fetchMock).toHaveBeenCalledTimes(1);
  });
  it("the sample that is scanned is the one chosen, whichever it is", async () => {
    motion(true);
    render(<ScanSimulator />);
    await pick(DEMO_SAMPLES[2]);
    expect(JSON.parse(fetchMock.mock.calls[0][1].body)).toEqual({ sampleId: DEMO_SAMPLES[2].id, variant: "vulnerable" });
  });
  it("sweeps a beam while scanning, then reveals the finding and the trace one step at a time, then lands the verdict", async () => {
    motion(true);
    const { container } = render(<ScanSimulator />);
    await pick();
    expect(screen.getByText("Scanning…", { selector: "span" })).toBeInTheDocument();
    expect(container.querySelector(".mk-scan")).not.toBeNull();
    expect(screen.queryByText("SQL Injection")).toBeNull();                  // nothing is shown before the engine has answered and the beam has been seen

    await advance(1200);                                                      // the beam has run its minimum; the answer is in
    expect(container.querySelector(".mk-scan")).toBeNull();
    expect(screen.getByText("SQL Injection")).toBeInTheDocument();
    expect(screen.getByText(/Scanned in/)).toHaveTextContent("87 ms");
    expect(screen.queryByText("Merge held")).toBeNull();                      // the verdict waits for the trace

    const trace = () => within(screen.getByRole("list", { name: "Trace" })).queryAllByRole("listitem");
    expect(trace()).toHaveLength(0);
    await advance(700);  expect(trace()).toHaveLength(1);
    await advance(700);  expect(trace()).toHaveLength(2);
    await advance(700);  expect(trace()).toHaveLength(3);
    // the cross-file hop moved the code panel to the repository file
    expect(screen.getByRole("tab", { name: REPO })).toHaveAttribute("aria-selected", "true");
    await advance(700);  expect(trace()).toHaveLength(4);
    await advance(800);
    expect(screen.getByText("Merge held")).toBeInTheDocument();
    expect(container.querySelector(".mk-line-active-sink")).not.toBeNull();   // the sink line is lit
  });
  it("Fixed rescans the corrected code: no findings, merge allowed", async () => {
    motion(true);
    render(<ScanSimulator />);
    await pick();
    await advance(1200 + 5 * 700);
    fireEvent.click(screen.getByRole("button", { name: "fixed" }));
    expect(JSON.parse(fetchMock.mock.calls[1][1].body)).toEqual({ sampleId: S0.id, variant: "fixed" });
    await advance(1300);
    expect(screen.getByText("No findings")).toBeInTheDocument();
    expect(screen.getByText(S0.fixNote)).toBeInTheDocument();
    expect(screen.getByText("Merge allowed")).toBeInTheDocument();
    expect(screen.queryByText("SQL Injection")).toBeNull();
  });
  it("switching back reuses the earlier answer instead of asking again", async () => {
    motion(true);
    render(<ScanSimulator />);
    await pick();
    await advance(1200 + 5 * 700);
    fireEvent.click(screen.getByRole("button", { name: "fixed" }));
    await advance(1300);
    fireEvent.click(screen.getByRole("button", { name: "vulnerable" }));
    await advance(1300);
    expect(fetchMock).toHaveBeenCalledTimes(2);                               // vulnerable once, fixed once
    expect(screen.getByText("SQL Injection")).toBeInTheDocument();
  });
  it("choosing another sample scans that one", async () => {
    motion(true);
    render(<ScanSimulator />);
    await pick();
    await advance(1200);
    fireEvent.click(screen.getByText(DEMO_SAMPLES[1].title));
    expect(JSON.parse(fetchMock.mock.calls[1][1].body)).toEqual({ sampleId: DEMO_SAMPLES[1].id, variant: "vulnerable" });
  });
  it("a newer scan wins: an answer that arrives late for an abandoned scan is ignored", async () => {
    motion(true);
    let release: (r: unknown) => void = () => {};
    fetchMock.mockImplementationOnce(() => new Promise(res => { release = res; }));
    render(<ScanSimulator />);
    await pick();                                                        // first scan is held open
    fetchMock.mockImplementation(async (_u: string, init: { body: string }) => reply((JSON.parse(init.body) as { variant: string }).variant === "fixed" ? fixed : vulnerable));
    fireEvent.click(screen.getByRole("button", { name: "fixed" }));           // the visitor moves on
    await advance(1300);
    expect(screen.getByText("No findings")).toBeInTheDocument();
    await act(async () => { release(reply(vulnerable)); await Promise.resolve(); });
    await advance(3000);
    expect(screen.getByText("No findings")).toBeInTheDocument();              // the abandoned scan did not overwrite it
    expect(screen.queryByText("SQL Injection")).toBeNull();
  });
});

describe("without motion", () => {
  it("shows the whole result at once, verdict included, with no beam", async () => {
    motion(false);
    const { container } = render(<ScanSimulator />);
    await pick();
    await advance(0);
    expect(container.querySelector(".mk-scan")).toBeNull();
    expect(screen.getByText("SQL Injection")).toBeInTheDocument();
    expect(within(screen.getByRole("list", { name: "Trace" })).getAllByRole("listitem")).toHaveLength(4);
    expect(screen.getByText("Merge held")).toBeInTheDocument();
  });
});

describe("when the scanner cannot be reached", () => {
  it("says so and offers the full demo (a failed request)", async () => {
    motion(true);
    fetchMock.mockRejectedValueOnce(new Error("network"));
    render(<ScanSimulator />);
    await pick();
    expect(screen.getByRole("alert")).toHaveTextContent("could not be reached");
    expect(within(screen.getByRole("alert")).getByRole("link", { name: /Open the full demo/ })).toHaveAttribute("href", "/demo");
    expect(screen.queryByText("SQL Injection")).toBeNull();                   // nothing is invented in its place
  });
  it("says so plainly when the visitor is rate limited", async () => {
    motion(true);
    fetchMock.mockResolvedValueOnce(reply(vulnerable, 429));
    render(<ScanSimulator />);
    await pick();
    expect(screen.getByRole("alert")).toHaveTextContent("scanned a lot in the last minute");
  });
  it("the scan button tries again after a failure", async () => {
    motion(true);
    fetchMock.mockRejectedValueOnce(new Error("network"));
    render(<ScanSimulator />);
    await pick();
    fireEvent.click(screen.getByRole("button", { name: /Scan again/ }));
    await advance(1300);
    expect(screen.getByText("SQL Injection")).toBeInTheDocument();
  });
});
