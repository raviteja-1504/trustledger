/**
 * Mission control: the signed-in dashboard is a dark canvas. Its components are written with light utility classes and remapped to dark glass in
 * one place (globals.css, inside .mc), so the guard here is about completeness: every light-palette class a dashboard component uses must have a
 * dark mapping (otherwise something would be dark-on-dark or white-on-white), and the canvas must switch on for the dashboard route only.
 */
import fs from "fs";
import path from "path";

const ROOT = path.join(__dirname, "../../..");
const read = (p: string) => fs.readFileSync(path.join(ROOT, p), "utf8");
const CSS = read("src/app/globals.css");
const BLOCK = CSS.slice(CSS.indexOf("Mission control: the signed-in dashboard"));

/** The CSS selector text a Tailwind class is written as (`hover:bg-gray-50` -> `.hover\:bg-gray-50:hover`). */
const esc = (c: string) => c.replace(/([:/.\[\]%])/g, "\\$1");
const selectorFor = (cls: string) => (cls.startsWith("hover:") ? `.${esc(cls)}:hover` : cls.startsWith("group-hover:") ? `.${esc(cls)}` : `.${esc(cls)}`);

const FILES = [
  "src/app/dashboard/page.tsx",
  "src/components/dashboard/ActivityList.tsx", "src/components/dashboard/GovernancePanels.tsx", "src/components/dashboard/KpiStrip.tsx",
  "src/components/dashboard/NeedsAttention.tsx", "src/components/dashboard/RepoTable.tsx", "src/components/dashboard/ReviewQueue.tsx",
  "src/components/dashboard/RiskPanel.tsx", "src/components/dashboard/TrustHero.tsx",
  "src/components/PlanBanner.tsx", "src/components/setup/SetupBanner.tsx",
];

/** Classes that put a LIGHT colour on a dark canvas: white / gray / slate surfaces, borders and text, and the pastel accent tints. */
const LIGHT = [
  /^(?:hover:|group-hover:)?(?:bg|border|ring|divide)-(?:white|gray|slate)-(?:50|100|200|300|400)(?:\/\d+)?$/,
  /^(?:hover:|group-hover:)?bg-white$/,
  /^(?:hover:)?text-gray-(?:300|400|500|600|700|800|900)$/,
  // slate 300-500 are mid-tones that read on a dark canvas (the new header uses them directly); only the dark shades are light-theme text
  /^(?:hover:)?text-slate-(?:600|700|800|900)$/,
  /^(?:hover:)?(?:bg|border|ring)-(?:rose|amber|emerald|indigo|violet|orange|sky|cyan)-(?:50|100|200)(?:\/\d+)?$/,
  /^(?:hover:|group-hover:)?text-(?:rose|amber|emerald|indigo|violet|orange)-(?:500|600|700|800|900)$/,
];

function classesIn(src: string): Set<string> {
  const out = new Set<string>();
  for (const m of src.matchAll(/(?<![\w-])((?:hover:|group-hover:|focus:|open:)?(?:bg|text|border|ring|divide)-[a-z]+(?:-\d{2,3})?(?:\/\d+)?)(?![\w-])/g)) out.add(m[1]);
  return out;
}

describe("the dark remap covers every light class the dashboard uses", () => {
  // translucent white (bg-white/10, border-white/10, text-white/55) and white text are already dark-canvas colours: not remapped on purpose
  const used = new Set<string>();
  for (const f of FILES) for (const c of classesIn(read(f))) if (LIGHT.some(re => re.test(c))) used.add(c);

  it("finds the classes it is meant to check", () => {
    expect(used.size).toBeGreaterThan(30);
    expect(used.has("bg-white")).toBe(true);
    expect(used.has("text-gray-500")).toBe(true);
  });
  it("every one of them has a dark mapping inside .mc", () => {
    const unmapped = [...used].filter(c => !BLOCK.includes(selectorFor(c)) && !BLOCK.includes(`${selectorFor(c)} {`)).sort();
    expect(unmapped).toEqual([]);
  });
  it("the mappings are scoped: nothing outside .mc and the dashboard's top bar is restyled", () => {
    const rules = BLOCK.split("\n").filter(l => /^:is\(/.test(l));
    expect(rules.length).toBeGreaterThan(60);
    for (const r of rules) expect(r.startsWith(':is(.mc, body:has(#main-content[data-canvas="dark"]) header.h-14) ')).toBe(true);
  });
});

describe("the dark canvas", () => {
  it("is switched on by the shell for /dashboard only", () => {
    const shell = read("src/components/AppShell.tsx");
    expect(shell).toContain('data-canvas={pathname === "/dashboard" ? "dark" : undefined}');
    expect(shell).toContain('id="main-content"');
  });
  it("is styled on #main-content, and the top bar follows it", () => {
    expect(BLOCK).toMatch(/#main-content\[data-canvas="dark"\] \{[^}]*#060b18/);
    expect(BLOCK).toMatch(/body:has\(#main-content\[data-canvas="dark"\]\) header\.h-14 \{[^}]*rgba\(6, 11, 24/);
  });
  it("does not touch the app-wide light/dark toggle", () => {
    expect(read("src/app/dashboard/page.tsx")).not.toMatch(/data-theme|tl_theme/);
    expect(BLOCK).not.toMatch(/\[data-theme/);
  });
});

describe("the dashboard page", () => {
  const page = read("src/app/dashboard/page.tsx");
  it("is wrapped in .mc so the remap applies, and keeps its title style", () => {
    expect(page).toContain('className="mc max-w-[1500px]');
    expect(page).toContain("mc-title");
    expect(CSS).toContain(".mc-title");
  });
  it("pairs the lower sections side by side only on very wide screens, stacked otherwise", () => {
    expect(page).toContain("2xl:col-span-8");
    expect(page).toContain("2xl:col-span-4");
    expect(page).not.toMatch(/\blg:col-span-8\b|\bxl:col-span-8\b/);
  });
});
