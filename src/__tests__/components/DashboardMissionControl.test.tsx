/**
 * The dashboard page on the dark canvas. The dark look itself (the canvas, and the remap of every light class) is generated and tested in
 * lib/appDark.test.ts; this covers what is specific to the dashboard page.
 */
import fs from "fs";
import path from "path";

const ROOT = path.join(__dirname, "../../..");
const read = (p: string) => fs.readFileSync(path.join(ROOT, p), "utf8").replace(/\r\n/g, "\n");
const CSS = read("src/app/globals.css");
const page = read("src/app/dashboard/page.tsx");

describe("the dashboard page", () => {
  it("has the glowing title, defined in the global stylesheet", () => {
    expect(page).toContain("mc-title");
    expect(CSS).toContain(".mc-title");
  });
  it("pairs the lower sections side by side only on very wide screens, stacked otherwise", () => {
    expect(page).toContain("2xl:col-span-8");
    expect(page).toContain("2xl:col-span-4");
    expect(page).not.toMatch(/\blg:col-span-8\b|\bxl:col-span-8\b/);
  });
  it("does not touch the theme itself: the canvas comes from the shell", () => {
    expect(page).not.toMatch(/data-theme|tl_theme|data-canvas/);
  });
  it("keeps the section order the page has always had: needs attention, the numbers, then the score", () => {
    const at = (s: string) => page.indexOf(s);
    expect(at("<NeedsAttention")).toBeGreaterThan(-1);
    expect(at("<NeedsAttention")).toBeLessThan(at("<KpiStrip"));
    expect(at("<KpiStrip")).toBeLessThan(at("<TrustHero"));
  });
});

describe("the hero has no floating capsules", () => {
  it("neither the markup nor the styles for them remain", () => {
    expect(read("src/components/dashboard/TrustHero.tsx")).not.toContain("tl-pills");
    expect(CSS).not.toContain("tl-pills");
    expect(CSS).not.toContain("@keyframes tl-pill");
  });
});
