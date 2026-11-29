/**
 * Dashboard motion: numbers count up and cards reveal only where the browser allows motion, and always end on (or never leave) the real,
 * final content. Nothing is hidden or altered where motion is off: server render, tests, reduced-motion.
 */
import { act, render, screen } from "@testing-library/react";
import CountUp, { parseCountable } from "@/components/motion/CountUp";
import Reveal from "@/components/motion/Reveal";
import { canAnimate } from "@/components/motion/useMotion";
import { spotlightLeave, spotlightMove } from "@/components/motion/spotlight";
import KpiStrip, { type Kpi } from "@/components/dashboard/KpiStrip";

const realMatchMedia = window.matchMedia;
const realRaf = window.requestAnimationFrame;
const realCancel = window.cancelAnimationFrame;
const realIO = (window as unknown as { IntersectionObserver?: unknown }).IntersectionObserver;

afterEach(() => {
  window.matchMedia = realMatchMedia;
  window.requestAnimationFrame = realRaf;
  window.cancelAnimationFrame = realCancel;
  (window as unknown as { IntersectionObserver?: unknown }).IntersectionObserver = realIO;
  jest.restoreAllMocks();
});

/** Allow motion, with a manual frame loop: `step(ms)` runs the pending frame at that time. */
function motionOn(reduced = false) {
  window.matchMedia = ((q: string) => ({ matches: reduced && /reduce/.test(q), media: q, addEventListener() {}, removeEventListener() {}, addListener() {}, removeListener() {}, onchange: null, dispatchEvent: () => false })) as unknown as typeof window.matchMedia;
  let queue = new Map<number, FrameRequestCallback>();
  let id = 0;
  window.requestAnimationFrame = (f: FrameRequestCallback) => { queue.set(++id, f); return id; };
  window.cancelAnimationFrame = (n: number) => { queue.delete(n); };
  let now = 1000;
  jest.spyOn(performance, "now").mockImplementation(() => now);
  return { step(ms: number) { now += ms; const run = [...queue.values()]; queue = new Map(); act(() => { run.forEach(f => f(now)); }); } };
}

describe("parseCountable", () => {
  it("reads a number with a prefix, suffix, grouping or decimals", () => {
    expect(parseCountable("12")).toMatchObject({ n: 12, decimals: 0, prefix: "", suffix: "" });
    expect(parseCountable("80%")).toMatchObject({ n: 80, suffix: "%" });
    expect(parseCountable("1,204")).toMatchObject({ n: 1204, grouped: true });
    expect(parseCountable("4.5 days")).toMatchObject({ n: 4.5, decimals: 1, suffix: " days" });
    expect(parseCountable("$30")).toMatchObject({ prefix: "$", n: 30 });
  });
  it("is null for anything that is not number-shaped", () => {
    for (const t of ["—", "Loading…", "", "n/a"]) expect(parseCountable(t)).toBeNull();
  });
});

describe("canAnimate", () => {
  it("is false without matchMedia (server render, tests)", () => {
    (window as unknown as { matchMedia?: unknown }).matchMedia = undefined;
    expect(canAnimate()).toBe(false);
  });
  it("is true when motion is allowed and false for reduced-motion", () => {
    motionOn(false); expect(canAnimate()).toBe(true);
    motionOn(true);  expect(canAnimate()).toBe(false);
  });
});

describe("CountUp", () => {
  it("shows the real value straight away where motion is off", () => {
    (window as unknown as { matchMedia?: unknown }).matchMedia = undefined;
    render(<CountUp value="1,204" />);
    expect(screen.getByText("1,204")).toBeTruthy();
  });
  it("shows the real value straight away under reduced-motion", () => {
    motionOn(true);
    render(<CountUp value="80%" />);
    expect(screen.getByText("80%")).toBeTruthy();
  });
  it("counts up from zero and ends on the exact text", () => {
    const m = motionOn(false);
    render(<CountUp value="80%" duration={1000} />);
    expect(screen.getByText("0%")).toBeTruthy();                        // starts at zero, before the first frame
    m.step(500);
    const mid = Number(/(\d+)%/.exec(document.body.textContent ?? "")![1]);
    expect(mid).toBeGreaterThan(0); expect(mid).toBeLessThan(80);
    m.step(600);                                                        // past the end
    expect(screen.getByText("80%")).toBeTruthy();
  });
  it("keeps the thousands grouping while counting and in the end", () => {
    const m = motionOn(false);
    render(<CountUp value="1,204" duration={1000} />);
    m.step(400);
    expect(document.body.textContent).toMatch(/^\d{1,3}(,\d{3})*$/);
    m.step(700);
    expect(screen.getByText("1,204")).toBeTruthy();
  });
  it("never animates something that is not a number", () => {
    motionOn(false);
    render(<CountUp value="—" />);
    expect(screen.getByText("—")).toBeTruthy();
  });
  it("counts from the previous value to the new one, not from zero, when the value changes", () => {
    const m = motionOn(false);
    const { rerender } = render(<CountUp value="10" duration={1000} />);
    m.step(2000);
    expect(screen.getByText("10")).toBeTruthy();
    rerender(<CountUp value="20" duration={1000} />);
    expect(Number(document.body.textContent)).toBe(10);
    m.step(2000);
    expect(screen.getByText("20")).toBeTruthy();
  });
});

describe("Reveal", () => {
  it("leaves its content visible and untouched where motion is off", () => {
    (window as unknown as { matchMedia?: unknown }).matchMedia = undefined;
    const { container } = render(<Reveal>content</Reveal>);
    expect(screen.getByText("content")).toBeTruthy();
    expect((container.firstChild as HTMLElement).dataset.reveal).toBeUndefined();
  });
  it("waits, then shows when it scrolls into view", () => {
    motionOn(false);
    let fire: (entries: Array<{ isIntersecting: boolean }>) => void = () => {};
    (window as unknown as { IntersectionObserver: unknown }).IntersectionObserver = class {
      constructor(cb: (e: Array<{ isIntersecting: boolean }>) => void) { fire = cb; }
      observe() {} disconnect() {} unobserve() {}
    };
    const { container } = render(<Reveal index={2}>content</Reveal>);
    const el = container.firstChild as HTMLElement;
    expect(el.dataset.reveal).toBe("pending");
    expect(el.style.getPropertyValue("--i")).toBe("2");
    act(() => fire([{ isIntersecting: false }]));
    expect(el.dataset.reveal).toBe("pending");
    act(() => fire([{ isIntersecting: true }]));
    expect(el.dataset.reveal).toBe("in");
  });
  it("re-arms when it leaves the screen, so it plays again on the way back", () => {
    motionOn(false);
    let fire: (entries: Array<{ isIntersecting: boolean }>) => void = () => {};
    (window as unknown as { IntersectionObserver: unknown }).IntersectionObserver = class {
      constructor(cb: (e: Array<{ isIntersecting: boolean }>) => void) { fire = cb; }
      observe() {} disconnect() {} unobserve() {}
    };
    const { container } = render(<Reveal>content</Reveal>);
    const el = container.firstChild as HTMLElement;
    act(() => fire([{ isIntersecting: true }]));
    expect(el.dataset.reveal).toBe("in");
    act(() => fire([{ isIntersecting: false }]));
    expect(el.dataset.reveal).toBe("pending");
    act(() => fire([{ isIntersecting: true }]));
    expect(el.dataset.reveal).toBe("in");
  });
  it("with once, plays the first time only and stays shown", () => {
    motionOn(false);
    let fire: (entries: Array<{ isIntersecting: boolean }>) => void = () => {};
    const disconnect = jest.fn();
    (window as unknown as { IntersectionObserver: unknown }).IntersectionObserver = class {
      constructor(cb: (e: Array<{ isIntersecting: boolean }>) => void) { fire = cb; }
      observe() {} disconnect = disconnect; unobserve() {}
    };
    const { container } = render(<Reveal once>content</Reveal>);
    const el = container.firstChild as HTMLElement;
    act(() => fire([{ isIntersecting: true }]));
    expect(el.dataset.reveal).toBe("in");
    expect(disconnect).toHaveBeenCalled();
    act(() => fire([{ isIntersecting: false }]));
    expect(el.dataset.reveal).toBe("in");
  });
  it("is never hidden under reduced-motion", () => {
    motionOn(true);
    const { container } = render(<Reveal>content</Reveal>);
    expect((container.firstChild as HTMLElement).dataset.reveal).toBeUndefined();
  });
});

describe("spotlightMove", () => {
  const evt = (pointerType: string) => {
    const el = document.createElement("div");
    el.getBoundingClientRect = () => ({ left: 10, top: 20, width: 100, height: 50, right: 110, bottom: 70, x: 10, y: 20, toJSON() {} }) as DOMRect;
    return { currentTarget: el, clientX: 60, clientY: 45, pointerType } as unknown as React.PointerEvent<HTMLElement>;
  };
  it("hands the cursor position inside the card to the CSS", () => {
    const e = evt("mouse");
    spotlightMove(e);
    expect(e.currentTarget.style.getPropertyValue("--mx")).toBe("50px");
    expect(e.currentTarget.style.getPropertyValue("--my")).toBe("25px");
  });
  it("tips a data-tilt card toward the cursor, and flat again when the pointer leaves", () => {
    motionOn(false);
    const e = evt("mouse");
    e.currentTarget.dataset.tilt = "";
    (e as unknown as { clientX: number }).clientX = 10 + 100;       // the right edge
    (e as unknown as { clientY: number }).clientY = 20;             // the top edge
    spotlightMove(e);
    expect(e.currentTarget.style.getPropertyValue("--ry")).toBe("9.00deg");    // turned toward the right
    expect(e.currentTarget.style.getPropertyValue("--rx")).toBe("9.00deg");    // tipped toward the top
    spotlightLeave(e);
    expect(e.currentTarget.style.getPropertyValue("--rx")).toBe("0deg");
    expect(e.currentTarget.style.getPropertyValue("--ry")).toBe("0deg");
  });
  it("does not tilt a card that did not ask for it, or where motion is off", () => {
    motionOn(false);
    const plain = evt("mouse");
    spotlightMove(plain);
    expect(plain.currentTarget.style.getPropertyValue("--ry")).toBe("");
    motionOn(true);
    const reduced = evt("mouse");
    reduced.currentTarget.dataset.tilt = "";
    spotlightMove(reduced);
    expect(reduced.currentTarget.style.getPropertyValue("--ry")).toBe("");
  });
  it("ignores touch", () => {
    const e = evt("touch");
    spotlightMove(e);
    expect(e.currentTarget.style.getPropertyValue("--mx")).toBe("");
  });
});

describe("KpiStrip with motion", () => {
  const kpis: Kpi[] = [
    { key: "unreviewed", label: "Unreviewed high-risk", value: "7", sub: "3 critical", href: "#q", tone: "bad" },
    { key: "review", label: "High-risk reviewed", value: "62%", sub: "5 of 8 files", href: "#q", tone: "warn", progress: 0.62 },
    { key: "secrets", label: "Open secrets", value: "—", sub: "Loading…", href: "/secrets", tone: "neutral" },
  ];
  it("renders every real value and link where motion is off", () => {
    (window as unknown as { matchMedia?: unknown }).matchMedia = undefined;
    render(<KpiStrip kpis={kpis} />);
    expect(screen.getByText("7")).toBeTruthy();
    expect(screen.getByText("62%")).toBeTruthy();
    expect(screen.getByText("—")).toBeTruthy();
    expect(screen.getAllByRole("link")).toHaveLength(3);
  });
  it("ends on the real values after the count-up", () => {
    const m = motionOn(false);
    render(<KpiStrip kpis={kpis} />);
    m.step(2000);
    expect(screen.getByText("7")).toBeTruthy();
    expect(screen.getByText("62%")).toBeTruthy();
  });
  it("marks each card as a spotlight card and gives it its stagger position", () => {
    (window as unknown as { matchMedia?: unknown }).matchMedia = undefined;
    render(<KpiStrip kpis={kpis} />);
    const links = screen.getAllByRole("link");
    links.forEach((a, i) => {
      expect(a.className).toContain("tl-spot"); expect(a.className).toContain("tl-tilt");
      expect(a.dataset.tilt).toBe("");
      expect(a.style.getPropertyValue("--i")).toBe(String(i));
      expect(a.querySelector(".tl-shine")).not.toBeNull();
    });
  });
});
