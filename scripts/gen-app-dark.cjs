#!/usr/bin/env node
/**
 * Generates src/app/appDark.generated.css: the dark look of the signed-in app.
 *
 * The app's pages are written with light Tailwind utilities (bg-white, text-gray-900, border-rose-200 ...). Rather than touch every page, the dark
 * look is derived from what the source actually uses: this script scans the app's files, finds every colour utility (with its variants), and emits one
 * dark mapping per class, using Tailwind's own palette. The result is scoped to the signed-in app (the shell sets data-canvas="dark" on #main-content), covers
 * portaled popups (the scope is the body), skips anything marked data-paper (a document preview that must stay white), and applies on screen only, so
 * printing and PDF export are unchanged.
 *
 * Run `npm run gen:dark` after adding colour classes. A test fails when the committed file is stale, or when a class cannot be mapped.
 */
const fs = require("fs");
const path = require("path");

const ROOT = path.join(__dirname, "..");
const OUT = path.join(ROOT, "src/app/appDark.generated.css");

const SCOPE = 'body:has(#main-content[data-canvas="dark"])';
const NOT_PAPER = ":not([data-paper]):not([data-paper] *):not([data-dark]):not([data-dark] *)";   // documents stay white; panels that are dark by design (code viewers, the review dialog) keep their own colours
const CANVAS = "#060b18";

const NEUTRALS = ["gray", "slate", "zinc", "neutral", "stone"];
const CHROMA = ["red", "orange", "amber", "yellow", "lime", "green", "emerald", "teal", "cyan", "sky", "blue", "indigo", "violet", "purple", "fuchsia", "pink", "rose"];
const SHADES = [50, 100, 200, 300, 400, 500, 600, 700, 800, 900, 950];

// ── which files are the signed-in app ───────────────────────────────────────────────────────────────────────────────
// Public pages that are already dark by their own design are left out; the light ones (see DARK_PUBLIC in AppShell) are included, so their classes are remapped.
const PUBLIC_DIRS = ["login", "demo", "scan", "benchmarks", "trust", "roadmap", "blog", "docs", "verify", "contact"];
function walk(dir, out = []) {
  for (const e of fs.readdirSync(dir, { withFileTypes: true })) {
    const p = path.join(dir, e.name);
    if (e.isDirectory()) walk(p, out); else if (/\.(tsx|ts)$/.test(e.name)) out.push(p);
  }
  return out;
}
function appFiles() {
  return [...walk(path.join(ROOT, "src/app")), ...walk(path.join(ROOT, "src/components"))].filter(f => {
    const n = path.relative(ROOT, f).replace(/\\/g, "/");
    if (n.startsWith("src/app/api/")) return false;
    if (n.startsWith("src/components/marketing/") || n === "src/components/BrandLogo.tsx") return false;
    if (n === "src/app/LandingClient.tsx" || n === "src/app/page.tsx") return false;
    const m = /^src\/app\/([^/]+)/.exec(n);
    return !(m && PUBLIC_DIRS.includes(m[1]));
  });
}

// ── palette helpers (Tailwind's real colours) ───────────────────────────────────────────────────────────────────────
const palette = (() => {
  const c = require("tailwindcss/colors");
  const out = {};
  for (const f of [...NEUTRALS, ...CHROMA]) out[f] = c[f];
  return out;
})();
const hexToRgb = h => { const x = h.replace("#", ""); return [0, 2, 4].map(i => parseInt(x.slice(i, i + 2), 16)); };
const rgba = (rgb, a) => `rgba(${rgb[0]},${rgb[1]},${rgb[2]},${+a.toFixed(3)})`;
const rgbOf = fam => hexToRgb(palette[fam][500]);
const withOpacity = (hex, op) => (op == null ? hex : rgba(hexToRgb(hex), op / 100));

// ── the mapping tables ──────────────────────────────────────────────────────────────────────────────────────────────
const NEUTRAL_BG = { 50: 0.03, 100: 0.06, 200: 0.1, 300: 0.17, 400: 0.26, 700: 0.12, 800: 0.09, 900: 0.07, 950: 0.05 };
const NEUTRAL_TEXT = { 300: "#5f6c84", 400: "#7a869b", 500: "#8e9ab0", 600: "#a7b1c4", 700: "#c3cbd9", 800: "#dde3ec", 900: "#f1f5f9", 950: "#f8fafc" };
const NEUTRAL_LINE = { 50: 0.05, 100: 0.08, 200: 0.11, 300: 0.17, 400: 0.24, 600: 0.14, 700: 0.12, 800: 0.1, 900: 0.09 };
const CHROMA_BG = { 50: 0.12, 100: 0.17, 200: 0.24 };
const CHROMA_LINE = { 50: 0.18, 100: 0.24, 200: 0.32, 300: 0.42 };
const CHROMA_TEXT = { 500: 400, 600: 300, 700: 300, 800: 200, 900: 100 };

/** A background colour for a light utility, or null to leave it (a saturated fill, or already a dark-canvas colour). */
function bgColor(name, shade, op) {
  if (name === "black") return null;
  if (name === "white") {
    if (op == null) return "rgba(255,255,255,0.045)";
    return op / 100 > 0.2 ? "rgba(255,255,255,0.05)" : null;
  }
  const a = op == null ? 1 : op / 100;
  if (NEUTRALS.includes(name)) { const base = NEUTRAL_BG[shade]; return base == null ? null : rgba([255, 255, 255], Math.max(0.015, base * a)); }
  const base = CHROMA_BG[shade];
  return base == null ? null : rgba(rgbOf(name), Math.max(0.03, base * a));
}
function textColor(name, shade, op) {
  if (name === "white" || name === "black") return null;
  if (NEUTRALS.includes(name)) { const h = NEUTRAL_TEXT[shade]; return h ? withOpacity(h, op) : null; }
  const to = CHROMA_TEXT[shade];
  return to ? withOpacity(palette[name][to], op) : null;
}
function lineColor(name, shade, op) {
  if (name === "black") return null;
  if (name === "white") return op == null ? "#0a1020" : (op / 100 > 0.3 ? "rgba(255,255,255,0.14)" : null);
  const a = op == null ? 1 : op / 100;
  if (NEUTRALS.includes(name)) { const base = NEUTRAL_LINE[shade]; return base == null ? null : rgba([255, 255, 255], base * a); }
  const base = CHROMA_LINE[shade];
  return base == null ? null : rgba(rgbOf(name), base * a);
}
const originalHex = (name, shade) => palette[name]?.[shade];

// ── variants ────────────────────────────────────────────────────────────────────────────────────────────────────────
const BREAKPOINTS = { sm: 640, md: 768, lg: 1024, xl: 1280, "2xl": 1536 };
const PSEUDO = { hover: ":hover", focus: ":focus", active: ":active", disabled: ":disabled", "focus-visible": ":focus-visible", "focus-within": ":focus-within", first: ":first-child", last: ":last-child", odd: ":nth-child(odd)", even: ":nth-child(even)", open: "[open]" };
const GROUP = { "group-hover": ".group:hover", "group-focus": ".group:focus", "group-open": ".group[open]" };

function parseVariants(list) {
  const out = { media: null, pseudo: "", group: "", placeholder: false, marker: false, unsupported: null };
  for (const v of list) {
    if (BREAKPOINTS[v]) out.media = BREAKPOINTS[v];
    else if (PSEUDO[v]) out.pseudo += PSEUDO[v];
    else if (GROUP[v]) out.group = GROUP[v];
    else if (v === "placeholder") out.placeholder = true;
    else if (v === "marker") out.marker = true;
    else out.unsupported = v;
  }
  return out;
}

const escClass = c => c.replace(/([:/.\[\]%!])/g, "\\$1");

// ── scanning the source ─────────────────────────────────────────────────────────────────────────────────────────────
const UTIL = "bg|text|border(?:-[xytblr])?|ring|ring-offset|divide|from|via|to|shadow|fill|stroke|placeholder|outline";
const COLOR = `(white|black|(?:${[...NEUTRALS, ...CHROMA].join("|")})-(?:${SHADES.join("|")}))`;
const TOKEN_RE = new RegExp("(?<=^|[\\s\"'`{(,\\[])((?:[a-z0-9-]+:)*)(" + UTIL + ")-" + COLOR + "(?:\\/(\\d{1,3}))?(?![\\w-])", "g");
const STRING_RE = /"([^"\n]*)"|'([^'\n]*)'|`([^`]*)`/g;

function parseColor(c) {
  if (c === "white" || c === "black") return { name: c, shade: null };
  const i = c.lastIndexOf("-");
  return { name: c.slice(0, i), shade: +c.slice(i + 1) };
}

function collect() {
  const tokens = new Map();        // full token text -> parsed
  const cooccur = new Set();       // "bgToken|textToken" pairs seen in one class string
  const knobs = new Set();         // bg-white + a small round box
  const dynamic = [];              // colour classes built at run time: they cannot be scanned
  for (const f of appFiles()) {
    const src = fs.readFileSync(f, "utf8");
    for (const m of src.matchAll(TOKEN_RE)) {
      const [full, variants, util, color, op] = m;
      tokens.set(full, { full, variants: variants.split(":").filter(Boolean), util, ...parseColor(color), op: op == null ? null : +op });
    }
    for (const m of src.matchAll(/(?:bg|text|border|ring|from|to|via|fill|stroke)-\$\{/g)) dynamic.push(path.relative(ROOT, f).replace(/\\/g, "/") + ": " + m[0]);
    for (const sm of src.matchAll(STRING_RE)) {
      const text = sm[1] ?? sm[2] ?? sm[3] ?? "";
      if (!/\s/.test(text.trim())) continue;
      const list = text.split(/\s+/);
      const bgs = list.filter(t => /^bg-/.test(t)), texts = list.filter(t => /^text-/.test(t));
      for (const b of bgs) for (const t of texts) cooccur.add(`${b}|${t}`);
      if (list.includes("bg-white") && list.includes("rounded-full")) {
        const w = list.find(t => /^w-\d+$/.test(t)), h = list.find(t => /^h-\d+$/.test(t));
        if (w && h && +w.slice(2) <= 8 && +h.slice(2) <= 8) knobs.add(`${w}|${h}`);
      }
    }
  }
  return { tokens, cooccur, knobs, dynamic };
}

// ── the rules ───────────────────────────────────────────────────────────────────────────────────────────────────────
/** The declarations that remap a token, or null when it is left as it is. */
function declarations(t) {
  const { util, name, shade, op } = t;
  const u = util.replace(/^border-[xytblr]$/, "border");
  let c = null;
  switch (u) {
    case "bg": c = bgColor(name, shade, op); return c && [`background-color: ${c} !important;`];
    case "text": c = textColor(name, shade, op); return c && [`color: ${c} !important;`];
    case "fill": c = textColor(name, shade, op); return c && [`fill: ${c} !important;`];
    case "stroke": c = textColor(name, shade, op); return c && [`stroke: ${c} !important;`];
    case "placeholder": c = textColor(name, shade, op); return c && [`color: ${c} !important;`];
    case "border": c = lineColor(name, shade, op); return c && [`border-color: ${c} !important;`];
    case "divide": c = lineColor(name, shade, op); return c && [`border-color: ${c} !important;`];
    case "outline": c = lineColor(name, shade, op); return c && [`outline-color: ${c} !important;`];
    case "ring": c = lineColor(name, shade, op); return c && [`--tw-ring-color: ${c} !important;`];
    case "ring-offset": return name === "white" && op == null ? [`--tw-ring-offset-color: ${CANVAS} !important;`] : null;
    case "shadow": {
      if (name === "white" || name === "black" || NEUTRALS.includes(name)) return null;
      const base = { 100: 0.3, 200: 0.32, 300: 0.38 }[shade];
      return base ? [`--tw-shadow-color: ${rgba(rgbOf(name), base)} !important;`, "--tw-shadow: var(--tw-shadow-colored) !important;"] : null;
    }
    case "from": case "via": case "to": {
      const c2 = bgColor(name, shade, op);
      if (!c2) return null;
      const m = /rgba\((\d+),(\d+),(\d+),/.exec(c2);
      const clear = m ? `rgba(${m[1]},${m[2]},${m[3]},0)` : "transparent";
      if (u === "from") return [`--tw-gradient-from: ${c2} var(--tw-gradient-from-position) !important;`, `--tw-gradient-to: ${clear} var(--tw-gradient-to-position) !important;`, "--tw-gradient-stops: var(--tw-gradient-from), var(--tw-gradient-to) !important;"];
      if (u === "via") return [`--tw-gradient-to: ${clear} var(--tw-gradient-to-position) !important;`, `--tw-gradient-stops: var(--tw-gradient-from), ${c2} var(--tw-gradient-via-position), var(--tw-gradient-to) !important;`];
      return [`--tw-gradient-to: ${c2} var(--tw-gradient-to-position) !important;`];
    }
    default: return null;
  }
}

function selectorFor(t, v) {
  const cls = "." + escClass(t.full) + NOT_PAPER;
  let subject = cls;
  if (v.group) subject = `${v.group} ${cls}`;
  subject += v.pseudo;
  if (v.placeholder) subject += "::placeholder";
  if (v.marker) return `${SCOPE} ${subject}::marker, ${SCOPE} ${subject} *::marker`;
  if (/^divide$/.test(t.util)) subject = `${v.group ? v.group + " " : ""}${cls}${v.pseudo} > :not([hidden]) ~ :not([hidden])`;
  return `${SCOPE} ${subject}`;
}

const pseudoWeight = v => (v.group ? 1 : 0) + (v.pseudo ? 2 : 0) + (v.pseudo.includes(":disabled") ? 1 : 0) + (v.placeholder ? 1 : 0);

function build() {
  const { tokens, cooccur, knobs, dynamic } = collect();
  const rules = [];            // { media, weight, selector, decls }
  const unsupported = [];
  const unmapped = [];
  for (const t of [...tokens.values()].sort((a, b) => a.full.localeCompare(b.full))) {
    const v = parseVariants(t.variants);
    if (v.unsupported) { unsupported.push(`${t.full} (variant ${v.unsupported})`); continue; }
    const d = declarations(t);
    if (!d) { unmapped.push(t.full); continue; }
    rules.push({ media: v.media, weight: pseudoWeight(v), selector: selectorFor(t, v), decls: d });
  }

  // dark text on a bright solid fill keeps its original colour (a yellow chip with amber-900 text, an amber badge with gray-900 text ...)
  const keep = [];
  for (const pair of [...cooccur].sort()) {
    const [b, tx] = pair.split("|");
    if (/:/.test(b) || /:/.test(tx)) continue;
    const bm = /^bg-([a-z]+)-(\d+)$/.exec(b), tm = /^text-([a-z]+)-(\d+)$/.exec(tx);
    if (!bm || !tm) continue;
    if (!CHROMA.includes(bm[1]) || !(+bm[2] >= 300 && +bm[2] <= 600)) continue;
    const tt = tokens.get(tx);
    if (!tt || !declarations(tt)) continue;
    const hex = originalHex(tm[1], +tm[2]);
    if (hex) keep.push(`${SCOPE} .${escClass(b)}.${escClass(tx)}${NOT_PAPER} { color: ${hex} !important; }`);
  }
  // a white knob or dot stays white
  const knobRules = [...knobs].sort().map(k => { const [w, h] = k.split("|"); return `${SCOPE} .bg-white.${w}.${h}.rounded-full${NOT_PAPER} { background-color: #fff !important; }`; });

  const order = [null, 640, 768, 1024, 1280, 1536];
  const out = [];
  for (const mq of order) {
    const part = rules.filter(r => r.media === mq).sort((a, b) => a.weight - b.weight || a.selector.localeCompare(b.selector));
    if (!part.length) continue;
    const body = part.map(r => `${r.selector} { ${r.decls.join(" ")} }`).join("\n");
    out.push(mq ? `@media (min-width: ${mq}px) {\n${body.split("\n").map(l => "  " + l).join("\n")}\n}` : body);
  }
  return { css: out.join("\n"), keep, knobRules, unsupported, unmapped, dynamic, count: rules.length };
}

// ── static parts: canvas, chrome, form controls, charts ─────────────────────────────────────────────────────────────
const HEADER = `/* GENERATED by scripts/gen-app-dark.cjs: do not edit by hand (run \`npm run gen:dark\`).
 *
 * The dark look of the signed-in app. The shell sets data-canvas="dark" on #main-content for every page that has the app chrome; everything below is scoped to
 * that, so the public site and the sign-in screens are untouched. Elements inside [data-paper] (a document preview) stay as they are, and nothing here applies
 * when printing. */
@media screen {
#main-content[data-canvas="dark"] {
  background:
    radial-gradient(900px 520px at 10% -6%, rgba(34, 211, 238, 0.11), transparent 62%),
    radial-gradient(820px 500px at 96% 0%, rgba(167, 139, 250, 0.11), transparent 62%),
    radial-gradient(700px 500px at 50% 112%, rgba(251, 113, 133, 0.06), transparent 60%),
    linear-gradient(rgba(255, 255, 255, 0.026) 1px, transparent 1px) 0 0 / 44px 44px,
    linear-gradient(90deg, rgba(255, 255, 255, 0.026) 1px, transparent 1px) 0 0 / 44px 44px,
    ${CANVAS};
  background-attachment: fixed, fixed, fixed, fixed, fixed, scroll;
  color: #e2e8f0;
  color-scheme: dark;
}
${SCOPE} { background-color: #060b18; }   /* anything not covered by the canvas (behind the top bar, overscroll) is dark, never the page white */
${SCOPE} header.h-14 { background: rgba(8, 13, 28, 0.96) !important; border-bottom: 1px solid rgba(255, 255, 255, 0.08) !important; color: #e2e8f0; }
${SCOPE} ::selection { background: rgba(34, 211, 238, 0.28); color: #fff; }
/* Floating surfaces (menus, popovers, dropdowns, modals) were white cards. A translucent fill would let the page show through, so they are solid. */
${SCOPE} :is(.absolute, .fixed):is(.bg-white, .bg-gray-50, .bg-slate-50):not(.inset-0)${NOT_PAPER} { background-color: #0d1429 !important; border-color: rgba(255, 255, 255, 0.12) !important; }
${SCOPE} .section-card, ${SCOPE} .stat-card, ${SCOPE} .glass { background: rgba(255, 255, 255, 0.04) !important; border: 1px solid rgba(255, 255, 255, 0.09) !important; border-radius: 1.25rem; box-shadow: 0 1px 0 rgba(255, 255, 255, 0.05) inset, 0 18px 40px rgba(0, 0, 0, 0.28); }
${SCOPE} #main-content input:not([type="checkbox"]):not([type="radio"]):not([type="range"]):not([type="color"]),
${SCOPE} #main-content select, ${SCOPE} #main-content textarea { background-color: rgba(255, 255, 255, 0.06) !important; border-color: rgba(255, 255, 255, 0.14) !important; color: #e2e8f0 !important; color-scheme: dark; }
${SCOPE} #main-content input::placeholder, ${SCOPE} #main-content textarea::placeholder { color: #6b7790 !important; }
${SCOPE} #main-content select option { background: #0c1226; color: #e2e8f0; }
${SCOPE} #main-content ::-webkit-scrollbar-thumb { background: rgba(255, 255, 255, 0.16); }
${SCOPE} #main-content ::-webkit-scrollbar-thumb:hover { background: rgba(255, 255, 255, 0.26); }
${SCOPE} #main-content a:not([class]) { color: #7dd3fc; }
${SCOPE} #main-content hr { border-color: rgba(255, 255, 255, 0.09); }
${SCOPE} #main-content code:not([class]), ${SCOPE} #main-content kbd { background: rgba(255, 255, 255, 0.08); color: #e2e8f0; }
/* Recharts */
${SCOPE} .recharts-cartesian-grid line { stroke: rgba(255, 255, 255, 0.08) !important; }
${SCOPE} .recharts-cartesian-axis-tick-value { fill: #8e9ab0 !important; }
${SCOPE} .recharts-cartesian-axis-line, ${SCOPE} .recharts-cartesian-axis-tick-line { stroke: rgba(255, 255, 255, 0.14) !important; }
${SCOPE} .recharts-default-tooltip { background-color: rgba(8, 13, 28, 0.94) !important; border-color: rgba(255, 255, 255, 0.14) !important; }
${SCOPE} .recharts-tooltip-label, ${SCOPE} .recharts-tooltip-item { color: #e2e8f0 !important; }
${SCOPE} .recharts-legend-item-text { color: #cbd5e1 !important; }
${SCOPE} .recharts-reference-line line { stroke: rgba(255, 255, 255, 0.18) !important; }
`;

function generate() {
  const b = build();
  const css = [
    HEADER,
    "/* ── per-class mappings (derived from the source) ── */",
    b.css,
    "/* ── dark text on a bright solid fill keeps its colour ── */",
    b.keep.join("\n"),
    "/* ── a white knob or dot stays white ── */",
    b.knobRules.join("\n"),
    "}",
    "",
  ].join("\n");
  return { ...b, css };
}

module.exports = { generate, appFiles, SCOPE, NOT_PAPER, CANVAS };

if (require.main === module) {
  const g = generate();
  fs.writeFileSync(OUT, g.css);
  console.log(`wrote ${path.relative(ROOT, OUT)}: ${g.count} class mappings, ${g.keep.length} keep-colour rules, ${g.knobRules.length} knob rules`);
  if (g.unsupported.length) console.log("UNSUPPORTED variants:\n  " + g.unsupported.join("\n  "));
  if (g.dynamic.length) console.log("DYNAMIC colour classes (cannot be scanned):\n  " + g.dynamic.join("\n  "));
  console.log(`classes left as they are (already dark-canvas colours or saturated fills): ${g.unmapped.length}`);
}
