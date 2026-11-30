/**
 * The public site's motion layer: the redesign adds movement, never changes what the page says or does, and every `mk-*` class the components
 * use is really defined (a typo would silently do nothing), unsupported browsers see everything, and reduced-motion turns it all off.
 */
import fs from "fs";
import path from "path";
import { fireEvent, render, screen, within } from "@testing-library/react";
import "@testing-library/jest-dom";

jest.mock("next/navigation", () => ({ useRouter: () => ({ push: jest.fn() }), usePathname: () => "/", useSearchParams: () => new URLSearchParams() }));
jest.mock("@/lib/auth", () => ({ useAuth: () => ({ user: null, profile: null, loading: false }) }));

import LandingClient, { type LandingEvidence } from "@/app/LandingClient";
import { SitePage, Section, Card } from "@/components/marketing/Site";
import { LANGUAGE_ENGINES } from "@/lib/publicCoverage";

const ROOT = path.join(__dirname, "../../..");
const CSS = fs.readFileSync(path.join(ROOT, "src/app/globals.css"), "utf8");

const evidence: LandingEvidence = {
  engineCommit: "abc1234", measuredAt: "2026-11-03", pooledTpr: 0.568, pooledFpr: 0.012, labelledCases: 5000,
  corpora: [{ name: "Corpus A", languages: ["Go"], score: 70 }], juiceDetected: 10, juiceTotal: 20, ruleCount: 100, cweCount: 50,
};

beforeAll(() => {
  window.matchMedia = window.matchMedia || ((q: string) => ({ matches: false, media: q, addEventListener: () => {}, removeEventListener: () => {}, addListener: () => {}, removeListener: () => {}, onchange: null, dispatchEvent: () => false })) as unknown as typeof window.matchMedia;
  (window as unknown as { IntersectionObserver: unknown }).IntersectionObserver = class { observe() {} unobserve() {} disconnect() {} };
});

describe("home page: the same words and links, now moving", () => {
  it("the headline still reads normally, word by word", () => {
    render(<LandingClient evidence={evidence} />);
    const h1 = screen.getByRole("heading", { level: 1 });
    expect(h1).toHaveTextContent("Secure Every Pull Request.");
    expect(h1).toHaveTextContent("Establish Trust in Every Release.");
    // the first line is split into words, in order, with ordinary spaces between them
    const words = Array.from(h1.querySelectorAll(".mk-word")).map(w => w.textContent);
    expect(words).toEqual(["Secure", "Every", "Pull", "Request."]);
    expect(h1.textContent).toContain("Secure Every Pull Request.");
  });
  it("the primary buttons keep their destinations and gain the sweep", () => {
    render(<LandingClient evidence={evidence} />);
    const free = screen.getAllByRole("link", { name: /Try TrustLedger Free/ })[0];
    expect(free).toHaveAttribute("href", "/login?mode=signup");
    expect(free.className).toContain("mk-btn");
    expect(screen.getAllByRole("link", { name: /Watch Product Demo/ })[0]).toHaveAttribute("href", "/demo");
  });
  it("shows every language engine once to assistive technology, and the repeat is hidden from it", () => {
    render(<LandingClient evidence={evidence} />);
    const marquee = screen.getByRole("group", { name: /Languages with their own AST parser and taint engine/ });
    const all = Array.from(marquee.querySelectorAll("span.inline-flex"));
    const hidden = all.filter(e => e.getAttribute("aria-hidden") === "true");
    expect(all).toHaveLength(LANGUAGE_ENGINES.length * 2);
    expect(hidden).toHaveLength(LANGUAGE_ENGINES.length);
    // each short name appears twice (the visible row and its hidden repeat) for every engine that carries it
    const names = Array.from(marquee.querySelectorAll("span.font-semibold")).map(n => n.textContent);   // the name, not the mono badge (which can read the same, as "Go" does)
    for (const short of new Set(LANGUAGE_ENGINES.map(l => l.short))) {
      expect(names.filter(n => n === short).length).toBe(2 * LANGUAGE_ENGINES.filter(l => l.short === short).length);
    }
  });
  it("has no FAQ and no 'Why TrustLedger' section", () => {
    const { container } = render(<LandingClient evidence={evidence} />);
    expect(container.querySelector("#faq")).toBeNull();
    expect(container.querySelector("#why")).toBeNull();
    expect(screen.queryByText("Questions teams ask first")).toBeNull();
    expect(screen.queryByText("Why TrustLedger")).toBeNull();
    expect(container.querySelector("details")).toBeNull();
  });
  it("keeps the sections it still has, in order", () => {
    const { container } = render(<LandingClient evidence={evidence} />);
    const ids = Array.from(container.querySelectorAll("section[id]")).map(e => e.id);
    for (const id of ["simulator", "platform", "dashboard", "explore"]) expect(ids).toContain(id);
    expect(ids.indexOf("simulator")).toBeLessThan(ids.indexOf("platform"));
    expect(ids.indexOf("platform")).toBeLessThan(ids.indexOf("dashboard"));
    expect(ids.indexOf("dashboard")).toBeLessThan(ids.indexOf("explore"));
  });
  it("the Release Path's first stage is GitHub only", () => {
    const { container } = render(<LandingClient evidence={evidence} />);
    const open = container.querySelector('li[data-stage="open"]') as HTMLElement;
    expect(open.textContent).toContain("Opened on GitHub");
    expect(open.textContent).not.toMatch(/GitLab|Bitbucket/);
  });
  it("the hero card is decorative motion over real content: chips are hidden from assistive technology", () => {
    const { container } = render(<LandingClient evidence={evidence} />);
    const chips = container.querySelectorAll(".mk-chip");
    expect(chips.length).toBeGreaterThanOrEqual(3);
    chips.forEach(c => expect(c).toHaveAttribute("aria-hidden", "true"));
    expect(container.querySelector(".mk-scan")).toHaveAttribute("aria-hidden", "true");
  });
  it("the pull-request check card sits beside the headline, with the Release Path below it", () => {
    const { container } = render(<LandingClient evidence={evidence} />);
    const card = container.querySelector(".tl-tilt") as HTMLElement;
    const path = container.querySelector('ol[aria-label="The stages one pull request passes through"]')!;
    expect(card).not.toBeNull();
    expect(within(card).getByText("TrustLedger check · pull request")).toBeInTheDocument();
    expect(within(card).getByText("Add CSV export to billing")).toBeInTheDocument();
    expect(within(card).getByText(/Merge held/)).toBeInTheDocument();
    // the card comes first in the page, the stages after it
    expect(card.compareDocumentPosition(path) & Node.DOCUMENT_POSITION_FOLLOWING).toBeTruthy();
  });
  it("the hero tells its story as six stages, in order, and says it is an illustration", () => {
    const { container } = render(<LandingClient evidence={evidence} />);
    const stages = Array.from(container.querySelectorAll('ol[aria-label="The stages one pull request passes through"] > li')).map(li => li.getAttribute("data-stage"));
    expect(stages).toEqual(["open", "trace", "secrets", "ai", "review", "seal"]);
    expect(screen.getAllByText(/illustrative example/).length).toBeGreaterThan(0);
    expect(screen.getByRole("link", { name: /watch the real engine scan code/ })).toHaveAttribute("href", "#simulator");
  });
  it("the terminal repeats what the stages already say, so it is hidden from assistive technology", () => {
    const { container } = render(<LandingClient evidence={evidence} />);
    const terminal = Array.from(container.querySelectorAll('[aria-hidden="true"]')).find(e => e.textContent?.includes("trustledger check #482"));
    expect(terminal).toBeDefined();
  });
  it("the second headline line carries the drawn underline", () => {
    render(<LandingClient evidence={evidence} />);
    const line = screen.getByText("Establish Trust in Every Release.");
    expect(line.className).toContain("mk-underline");
  });
  it("the closing call to action and the explore tiles still link where they did", () => {
    render(<LandingClient evidence={evidence} />);
    expect(screen.getAllByRole("link", { name: /Try the live demo/ })[0]).toHaveAttribute("href", "/demo");
  });
});

describe("Inside the dashboard: one card per sidebar group", () => {
  const nav = () => screen.getByRole("navigation", { name: "Dashboard pages" });
  const card = (name: string) => within(nav()).getByText(name, { selector: "p" }).closest(".mk-spot") as HTMLElement;
  it("shows all six groups at once and lists every page of the dashboard, the first of each open", () => {
    render(<LandingClient evidence={evidence} />);
    const pages = within(nav()).getAllByRole("button").map(b => b.textContent);
    expect(pages).toEqual(["Overview", "Analytics", "TrustScore™", "Threats", "Scan History", "Secrets", "Dependencies", "API Security", "Compliance", "SLA Dashboard", "Risk Register", "Audit Trail", "Reports", "Trace", "Rule Catalog", "Shadow AI"]);
    for (const g of ["Overview", "Threats", "Code Risk", "Compliance", "Audit", "AI Intel"]) expect(card(g)).toBeInTheDocument();
    expect(within(nav()).getAllByRole("button").filter(b => b.getAttribute("aria-current") === "page")).toHaveLength(6);
    expect(card("Overview")).toHaveTextContent("Org health score, per-repo breakdown and what needs attention now.");
  });
  it("choosing a page changes only its own card, and shows that page's description", () => {
    render(<LandingClient evidence={evidence} />);
    fireEvent.click(within(nav()).getByRole("button", { name: "Audit Trail" }));
    expect(within(nav()).getByRole("button", { name: "Audit Trail" })).toHaveAttribute("aria-current", "page");
    expect(within(nav()).getByRole("button", { name: "Reports" })).not.toHaveAttribute("aria-current");
    expect(card("Audit")).toHaveTextContent("An immutable record of every attestation, scan and override.");
    expect(card("Overview")).toHaveTextContent("Org health score");   // the other cards are untouched
    expect(within(nav()).getAllByRole("button").filter(b => b.getAttribute("aria-current") === "page")).toHaveLength(6);
  });
  it("every page can be opened and describes itself; the previews are marked as examples", () => {
    const { container } = render(<LandingClient evidence={evidence} />);
    for (const b of within(nav()).getAllByRole("button")) {
      fireEvent.click(b);
      expect(b.closest(".mk-spot")!.querySelector("[aria-live=polite]")).toHaveTextContent(b.textContent!);
    }
    expect(container.querySelector("#dashboard")).toHaveTextContent("Illustrative previews");
  });
  it("each group draws its own sketch", () => {
    render(<LandingClient evidence={evidence} />);
    const sketches = new Set(["Overview", "Threats", "Code Risk", "Compliance", "Audit", "AI Intel"].map(g => card(g).querySelectorAll("svg, li").length + ":" + (card(g).textContent ?? "").length));
    expect(sketches.size).toBeGreaterThan(4);
  });
});

describe("shared site chrome", () => {
  const renderPage = () => render(
    <SitePage active="/benchmarks" eyebrow="Evidence" title="Benchmarks" lede="Measured results">
      <Section title="One"><Card>content</Card></Section>
    </SitePage>,
  );
  it("the header gets an aurora and a staggered entrance, with the same text", () => {
    const { container } = renderPage();
    expect(container.querySelector(".mk-aurora")).toHaveAttribute("aria-hidden", "true");
    expect(container.querySelector(".mk-aurora")!.querySelectorAll("i")).toHaveLength(3);
    expect(screen.getByRole("heading", { level: 1 })).toHaveTextContent("Benchmarks");
    expect(screen.getByRole("heading", { level: 1 }).className).toContain("mk-rise");
    expect(screen.getByText("Measured results")).toBeInTheDocument();
    expect(within(container.querySelector("header.relative") as HTMLElement).getByText("Evidence")).toBeInTheDocument();
  });
  it("sections rise on scroll and cards lift on hover", () => {
    const { container } = renderPage();
    expect(container.querySelector("section")!.className).toContain("mk-reveal");
    expect(screen.getByText("content").closest(".mk-card")).not.toBeNull();
  });
  it("the nav shows reading progress, underlines its links, and keeps the current page marked", () => {
    const { container } = renderPage();
    expect(container.querySelector(".mk-progress")).toHaveAttribute("aria-hidden", "true");
    const current = container.querySelector('nav[aria-label="Main"] a[aria-current="page"]')!;
    expect(current).toHaveTextContent("Benchmarks");
    expect(current.className).toContain("mk-navlink");
    expect(screen.getAllByRole("link", { name: "Try the demo" })[0].className).toContain("mk-btn");
  });
  it("the footer carries its line of light", () => {
    const { container } = renderPage();
    expect(container.querySelector("footer")!.className).toContain("mk-footline");
  });
});

describe("the motion stylesheet", () => {
  const used = new Set<string>();
  for (const f of ["src/app/LandingClient.tsx", "src/components/marketing/Site.tsx", "src/components/marketing/ScanSimulator.tsx", "src/components/marketing/ReleasePath.tsx"]) {
    for (const m of fs.readFileSync(path.join(ROOT, f), "utf8").matchAll(/\bmk-[a-z0-9-]+/g)) used.add(m[0]);
  }
  it("defines every mk- class the components use", () => {
    expect(used.size).toBeGreaterThan(15);
    for (const cls of used) expect(CSS).toContain(`.${cls}`);
  });
  it("the scroll reveal only applies where scroll-driven animation is supported, so nothing is hidden elsewhere", () => {
    const supports = CSS.indexOf("@supports (animation-timeline: view())");
    expect(supports).toBeGreaterThan(-1);
    const firstRule = CSS.indexOf(".mk-reveal {");
    expect(firstRule).toBeGreaterThan(supports);
    // the only other mention before it is the keyframes (no rule applies the animation outside @supports)
    expect(CSS.slice(0, supports)).not.toMatch(/\.mk-reveal\s*\{/);
  });
  it("a revealed section keeps no filter behind (it would trap fixed-position menus)", () => {
    expect(CSS).toMatch(/@keyframes mk-reveal-in \{[\s\S]*?to \{[^}]*filter: none;/);
  });
  it("reduced motion switches off every animation and shows the marquee as a still, wrapped list", () => {
    const block = CSS.slice(CSS.indexOf("@media (prefers-reduced-motion: reduce) {\n  .mk-rise"));
    for (const cls of [".mk-rise", ".mk-word", ".mk-sheen", ".mk-btn", ".mk-aurora i", ".mk-float", ".mk-scan", ".mk-conic", ".mk-chip", ".mk-marquee-track", ".mk-divider::after", ".mk-progress", ".mk-reveal"]) {
      expect(block).toContain(cls);
    }
    expect(block).toContain("animation: none !important");
    expect(block).toMatch(/\.mk-marquee-dup \{ display: none; \}/);
    expect(block).toMatch(/\.mk-marquee-track \{[^}]*flex-wrap: wrap/);
  });
});
