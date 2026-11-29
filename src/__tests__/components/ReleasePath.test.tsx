/**
 * The Release Path (home hero): six stages play in order and loop while on screen, rest while off screen, and show the finished path at once
 * where there is no motion. It is an illustration and never invents anything beyond its own labelled example.
 */
import { act, fireEvent, render, screen, within } from "@testing-library/react";
import "@testing-library/jest-dom";

import ReleasePath, { STAGES } from "@/components/marketing/ReleasePath";

const realMatchMedia = window.matchMedia;
const realIO = (window as unknown as { IntersectionObserver?: unknown }).IntersectionObserver;
let fire: (e: Array<{ isIntersecting: boolean }>) => void = () => {};

function motion(on: boolean) {
  window.matchMedia = ((q: string) => ({ matches: !on && /reduce/.test(q), media: q, addEventListener() {}, removeEventListener() {}, addListener() {}, removeListener() {}, onchange: null, dispatchEvent: () => false })) as unknown as typeof window.matchMedia;
}

beforeEach(() => {
  jest.useFakeTimers();
  (window as unknown as { IntersectionObserver: unknown }).IntersectionObserver = class { constructor(cb: typeof fire) { fire = cb; } observe() {} unobserve() {} disconnect() {} };
});
afterEach(() => {
  jest.useRealTimers();
  window.matchMedia = realMatchMedia;
  (window as unknown as { IntersectionObserver?: unknown }).IntersectionObserver = realIO;
});

const stage = (container: HTMLElement, key: string) => container.querySelector(`li[data-stage="${key}"]`) as HTMLElement;
const state = (container: HTMLElement, key: string) => stage(container, key).getAttribute("data-state");
const advance = (ms: number) => act(() => { jest.advanceTimersByTime(ms); });
/** n stages' worth of time, one stage at a time: the next step is scheduled only after the render that follows the last one. */
const stages = (n: number) => { for (let i = 0; i < n; i++) advance(1500); };
/** The terminal's lines. */
const lines = (container: HTMLElement) => Array.from(container.querySelectorAll("p.truncate")).map(p => p.textContent);

describe("the stages", () => {
  it("are the six of one pull request's path, each saying what it checks and what it found", () => {
    motion(false);
    render(<ReleasePath />);
    expect(STAGES.map(s => s.key)).toEqual(["open", "trace", "secrets", "ai", "review", "seal"]);
    const list = screen.getByRole("list", { name: "The stages one pull request passes through" });
    for (const st of STAGES) {
      const li = within(list).getByText(st.title).closest("li")!;
      expect(within(li).getByText(st.what)).toBeInTheDocument();
      expect(within(li).getByText(st.result)).toBeInTheDocument();
    }
  });
  it("says it is an illustration, and points to the real engine", () => {
    motion(false);
    render(<ReleasePath />);
    expect(screen.getByText(/illustrative example/)).toBeInTheDocument();
    expect(screen.getByRole("link", { name: /watch the real engine scan code/ })).toHaveAttribute("href", "#simulator");
  });
});

describe("without motion", () => {
  it("shows the finished path at once: every stage done, every connector filled, the seal stamped, no replay", () => {
    motion(false);
    const { container } = render(<ReleasePath />);
    for (const st of STAGES) expect(state(container, st.key)).toBe("done");
    expect(container.querySelector(".mk-stamp")).not.toBeNull();
    expect(container.querySelector(".mk-stage-active")).toBeNull();
    expect(screen.queryByRole("button", { name: "replay" })).toBeNull();
    expect(lines(container)).toHaveLength(STAGES.flatMap(s => s.log).length);        // the whole terminal log
    jest.advanceTimersByTime(60_000);                                                // and it stays that way
    for (const st of STAGES) expect(state(container, st.key)).toBe("done");
  });
});

describe("with motion", () => {
  it("starts from the first stage, with nothing found yet", () => {
    motion(true);
    const { container } = render(<ReleasePath />);
    expect(state(container, "open")).toBe("active");
    for (const k of ["trace", "secrets", "ai", "review", "seal"]) expect(state(container, k)).toBe("idle");
    expect(container.querySelector(".mk-stamp")).toBeNull();
    expect(lines(container)).toEqual([]);
  });
  it("moves through the stages one after another, printing each one's lines", () => {
    motion(true);
    const { container } = render(<ReleasePath />);
    advance(1500);
    expect(state(container, "open")).toBe("done");
    expect(state(container, "trace")).toBe("active");
    expect(lines(container)).toEqual(STAGES[0].log);
    advance(1500);
    expect(state(container, "secrets")).toBe("active");
    expect(lines(container)).toEqual([...STAGES[0].log, ...STAGES[1].log]);
    stages(3);
    expect(state(container, "seal")).toBe("active");
    expect(lines(container)).toEqual(STAGES.slice(0, 5).flatMap(s => s.log));         // the review stage prints its two lines
  });
  it("fills the connector behind a stage once that stage is done", () => {
    motion(true);
    const { container } = render(<ReleasePath />);
    const fill = (key: string) => (stage(container, key).querySelector("span.hidden > span") as HTMLElement).style.transform;
    expect(fill("open")).toBe("scaleX(0)");
    advance(1500);
    expect(fill("open")).toBe("scaleX(1)");
    expect(fill("trace")).toBe("scaleX(0)");
  });
  it("ends with the seal stamping down, rests, then plays again from the start", () => {
    motion(true);
    const { container } = render(<ReleasePath />);
    stages(6);
    expect(STAGES.every(s => state(container, s.key) === "done")).toBe(true);
    expect(container.querySelector(".mk-stamp")).not.toBeNull();
    expect(container.querySelector('[data-stage="seal"] svg')).not.toBeNull();
    advance(4000);
    expect(STAGES.every(s => state(container, s.key) === "done")).toBe(true);          // still resting
    advance(1000);
    expect(state(container, "open")).toBe("active");                                    // looped
    expect(container.querySelector(".mk-stamp")).toBeNull();
    expect(lines(container)).toEqual([]);
  });
  it("rests while it is off screen, and carries on when it comes back", () => {
    motion(true);
    const { container } = render(<ReleasePath />);
    advance(1500);
    expect(state(container, "trace")).toBe("active");
    act(() => fire([{ isIntersecting: false }]));
    advance(20_000);
    expect(state(container, "trace")).toBe("active");                                   // nothing moved
    act(() => fire([{ isIntersecting: true }]));
    advance(1500);
    expect(state(container, "trace")).toBe("done");
  });
  it("replay starts the path over", () => {
    motion(true);
    const { container } = render(<ReleasePath />);
    stages(6);
    fireEvent.click(screen.getByRole("button", { name: "replay" }));
    expect(state(container, "open")).toBe("active");
    expect(lines(container)).toEqual([]);
  });
});
