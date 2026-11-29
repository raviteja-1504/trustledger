"use client";

/**
 * "Watch it find the bug": pick one of the live demo's real sample programs and watch TrustLedger's actual engine scan it. The scan is a real
 * request to /api/demo/scan (the same endpoint the live demo uses), so every finding, trace step, timing and merge decision shown is what the
 * engine returned: nothing here is scripted or made up. While it waits a beam sweeps the code; then the finding drops in, the trace is revealed one
 * step at a time with the code lighting up (switching file at a cross-file hop), and the merge gate lands. "Fixed" rescans the corrected code.
 *
 * Without motion (reduced-motion, tests) the same result appears at once. If the scanner cannot be reached the section says so and links to the demo.
 */
import Link from "next/link";
import { useCallback, useEffect, useMemo, useRef, useState } from "react";
import { DEMO_SAMPLES } from "@/lib/demoSamples";
import type { DemoFinding, DemoScanResponse } from "@/lib/demoScan";
import { canAnimate } from "@/components/motion/useMotion";
import Reveal from "@/components/motion/Reveal";
import { AMBER, CYAN, EMERALD, Eyebrow, INK, ROSE, SKY, VIOLET } from "@/components/marketing/Site";

type Phase = "idle" | "scanning" | "revealing" | "done" | "error";
type Variant = "vulnerable" | "fixed";
type Row = DemoFinding & { file: string };

const STEP_MS = 700;        // one trace step every 700 ms
const MIN_SCAN_MS = 1100;   // the beam is on screen at least this long, so the scan reads as a scan
const SEV_RANK: Record<string, number> = { critical: 0, high: 1, medium: 2 };
const SEV_COLOR: Record<string, string> = { critical: ROSE, high: "#fb923c", medium: AMBER };
const KIND: Record<string, { label: string; color: string }> = {
  source: { label: "SOURCE", color: CYAN }, assignment: { label: "ASSIGNMENT", color: "#94a3b8" }, call: { label: "CALL", color: SKY },
  "cross-file": { label: "CROSS-FILE", color: AMBER }, parameter: { label: "PARAMETER", color: VIOLET }, sanitizer: { label: "SANITIZER", color: EMERALD }, sink: { label: "SINK", color: ROSE },
};

/** Every finding of the scan, worst first (and, among equals, the one with the longest trace). */
export function findingsOf(data: DemoScanResponse): Row[] {
  return data.files.flatMap(f => f.findings.map(fi => ({ ...fi, file: f.path })))
    .sort((a, b) => (SEV_RANK[a.severity] ?? 9) - (SEV_RANK[b.severity] ?? 9) || b.trace.length - a.trace.length);
}

/** The sample file a trace step belongs to: an exact path, else the one whose path ends the other's (a step may name a file relative to the project). */
export function matchSamplePath(paths: readonly string[], p: string | undefined): string | undefined {
  if (!p) return undefined;
  return paths.find(x => x === p) ?? paths.find(x => p.endsWith(x) || x.endsWith(p));
}

export default function ScanSimulator() {
  const [sampleId, setSampleId] = useState<string | null>(null);   // nothing is chosen, so nothing is scanned, until the visitor picks
  const [variant, setVariant] = useState<Variant>("vulnerable");
  const [phase, setPhase] = useState<Phase>("idle");
  const [result, setResult] = useState<DemoScanResponse | null>(null);
  const [shown, setShown] = useState(0);            // trace steps revealed so far
  const [selected, setSelected] = useState(0);      // which finding's trace is on show
  const [pinFile, setPinFile] = useState<string | null>(null);   // a file tab the visitor picked
  const [error, setError] = useState<"rate" | "down" | null>(null);

  const cache = useRef(new Map<string, DemoScanResponse>());
  const runId = useRef(0);
  const timers = useRef<number[]>([]);
  const codeRef = useRef<HTMLDivElement>(null);

  const sample = useMemo(() => DEMO_SAMPLES.find(s => s.id === sampleId) ?? null, [sampleId]);

  const clearTimers = useCallback(() => { timers.current.forEach(t => window.clearTimeout(t)); timers.current = []; }, []);
  useEffect(() => () => { runId.current++; clearTimers(); }, [clearTimers]);

  const run = useCallback(async (id: string, v: Variant) => {
    const me = ++runId.current;
    clearTimers();
    setPhase("scanning"); setResult(null); setShown(0); setSelected(0); setPinFile(null); setError(null);
    const key = `${id}:${v}`;
    const t0 = Date.now();
    let data = cache.current.get(key);
    if (!data) {
      try {
        const res = await fetch("/api/demo/scan", { method: "POST", headers: { "Content-Type": "application/json" }, body: JSON.stringify({ sampleId: id, variant: v }) });
        if (!res.ok) throw new Error(res.status === 429 ? "rate" : "down");
        data = await res.json() as DemoScanResponse;
        cache.current.set(key, data);
      } catch (e) {
        if (runId.current === me) { setError((e as Error).message === "rate" ? "rate" : "down"); setPhase("error"); }
        return;
      }
    }
    if (runId.current !== me) return;
    const done = data;
    const animate = canAnimate();
    const steps = findingsOf(done)[0]?.trace.length ?? 0;
    const reveal = () => {
      if (runId.current !== me) return;
      setResult(done);
      if (!animate || steps === 0) { setShown(steps); setPhase("done"); return; }
      setPhase("revealing");
      for (let i = 1; i <= steps; i++) timers.current.push(window.setTimeout(() => { if (runId.current === me) setShown(i); }, i * STEP_MS));
      timers.current.push(window.setTimeout(() => { if (runId.current === me) setPhase("done"); }, (steps + 1) * STEP_MS));
    };
    const wait = animate ? Math.max(0, MIN_SCAN_MS - (Date.now() - t0)) : 0;
    if (wait === 0) reveal(); else timers.current.push(window.setTimeout(reveal, wait));
  }, [clearTimers]);

  const rows = useMemo(() => (result ? findingsOf(result) : []), [result]);
  const steps = rows[selected]?.trace ?? [];
  const visible = steps.slice(0, shown);
  const active = visible[visible.length - 1];
  const paths = sample ? sample.files.map(f => f.path) : [];
  const matchPath = (p: string | undefined) => matchSamplePath(paths, p);
  const viewPath = pinFile ?? matchPath(active?.file) ?? matchPath(rows[selected]?.file) ?? paths[0];
  const file = sample ? (sample.files.find(f => f.path === viewPath) ?? sample.files[0]) : undefined;
  const code = file ? (variant === "fixed" ? file.fixed : file.vulnerable).replace(/\n$/, "") : "";
  const lines = code.split("\n");
  const lit = new Map<number, string>();
  for (const st of visible) if (matchPath(st.file) === file?.path) lit.set(st.line, st.kind);
  const activeHere = active && matchPath(active.file) === file?.path ? active : undefined;

  // keep the line the trace has just reached in view
  useEffect(() => {
    const box = codeRef.current;
    if (!box || !activeHere || typeof box.scrollTo !== "function") return;
    const el = box.querySelector<HTMLElement>(`[data-line="${activeHere.line}"]`);
    if (el) box.scrollTo({ top: Math.max(0, el.offsetTop - 72), behavior: canAnimate() ? "smooth" : "auto" });
  }, [activeHere?.line, activeHere?.file, file?.path]); // eslint-disable-line react-hooks/exhaustive-deps

  const pickSample = (id: string) => { if (id === sampleId) return; setSampleId(id); setVariant("vulnerable"); void run(id, "vulnerable"); };
  const pickVariant = (v: Variant) => { if (!sampleId || v === variant) return; setVariant(v); void run(sampleId, v); };
  const pickFinding = (i: number) => { setSelected(i); setShown(rows[i]?.trace.length ?? 0); setPinFile(null); setPhase("done"); clearTimers(); };

  const gate = result ? (result.mergeBlocked ? { text: "Merge held", color: ROSE } : { text: "Merge allowed", color: EMERALD }) : null;
  const busy = phase === "scanning" || phase === "revealing";

  return (
    <section id="simulator" aria-label="Live scan simulator" className="relative py-24 px-5 overflow-hidden"
      style={{ background: `radial-gradient(ellipse 70% 50% at 50% 0%, ${CYAN}10, transparent 62%), ${INK}` }}>
      <div className="max-w-6xl mx-auto">
        <Reveal once className="text-center mb-8">
          <Eyebrow>Live scan</Eyebrow>
          <h2 className="text-4xl font-black text-white mt-4 tracking-tight">Watch it find the bug</h2>
          <p className="text-white/60 mt-3 max-w-2xl mx-auto text-lg">
            Pick a real sample and the scan runs right then. This is TrustLedger&apos;s actual engine, not a recording: every finding, step and timing below is what it returned.
          </p>
        </Reveal>

        {/* sample picker */}
        <div className="flex flex-wrap justify-center gap-2 mb-6" role="group" aria-label="Sample program">
          {DEMO_SAMPLES.map(s => (
            <button key={s.id} type="button" aria-pressed={s.id === sampleId} onClick={() => pickSample(s.id)}
              className="text-left rounded-xl border px-4 py-2.5 transition-all hover:-translate-y-0.5"
              style={{ borderColor: s.id === sampleId ? `${CYAN}77` : "rgba(255,255,255,0.12)", background: s.id === sampleId ? `${CYAN}14` : "rgba(255,255,255,0.03)", boxShadow: s.id === sampleId ? `0 0 28px ${CYAN}22` : undefined }}>
              <span className="block text-[13px] font-semibold text-white/90">{s.title}</span>
              <span className="block text-[11px] font-mono text-white/45 mt-0.5">{s.language} · {s.cwe}</span>
            </button>
          ))}
        </div>

        <div className="grid lg:grid-cols-[1.1fr_1fr] gap-5 items-start">
          {/* code */}
          {!sample || !file ? (
            <div className="rounded-2xl border border-dashed flex flex-col items-center justify-center text-center px-6 py-16 min-h-[22rem]" style={{ borderColor: "rgba(255,255,255,0.18)", background: "rgba(255,255,255,0.025)" }}>
              <span className="w-12 h-12 rounded-2xl flex items-center justify-center mb-4" style={{ color: CYAN, background: `${CYAN}14`, border: `1px solid ${CYAN}44` }} aria-hidden="true">
                <svg width="22" height="22" viewBox="0 0 24 24" fill="none" stroke="currentColor" strokeWidth="2" strokeLinecap="round" strokeLinejoin="round"><polyline points="16 18 22 12 16 6" /><polyline points="8 6 2 12 8 18" /></svg>
              </span>
              <p className="text-white/85 font-semibold">No sample chosen yet</p>
              <p className="text-sm text-white/50 mt-1 max-w-xs">Pick one above to load its code. Nothing is scanned until you do.</p>
            </div>
          ) : (
          <div className="relative rounded-2xl overflow-hidden border text-left" style={{ borderColor: "rgba(255,255,255,0.13)", background: "linear-gradient(180deg, rgba(10,15,28,0.96), rgba(6,10,18,0.98))", boxShadow: "0 30px 80px rgba(0,0,0,0.5)" }}>
            <div className="flex items-center gap-1 px-3 pt-2 border-b overflow-x-auto" style={{ borderColor: "rgba(255,255,255,0.09)", background: "rgba(255,255,255,0.035)" }} role="tablist" aria-label="Files">
              {sample.files.map(f => (
                <button key={f.path} type="button" role="tab" aria-selected={f.path === file.path} onClick={() => setPinFile(f.path)}
                  className="px-3 py-2 text-[11.5px] font-mono whitespace-nowrap border-b-2 transition-colors"
                  style={{ color: f.path === file.path ? "#fff" : "rgba(255,255,255,0.5)", borderColor: f.path === file.path ? CYAN : "transparent" }}>{f.path}</button>
              ))}
            </div>
            <div ref={codeRef} className="relative max-h-[24rem] overflow-auto py-3 font-mono text-[12.5px] leading-[1.7]" tabIndex={0} aria-label={`Source of ${file.path}, ${variant} version`}>
              {phase === "scanning" && <span className="mk-scan" aria-hidden="true" />}
              {lines.map((ln, i) => {
                const n = i + 1, kind = lit.get(n);
                const isActive = activeHere?.line === n;
                const sink = kind === "sink";
                return (
                  <div key={`${variant}-${file.path}-${n}`} data-line={n} className={`grid grid-cols-[3rem_1fr] pr-4 ${isActive ? (sink ? "mk-line-active-sink" : "mk-line-active") : ""}`}
                    style={{ background: !isActive && kind ? (sink ? "rgba(251,113,133,0.16)" : "rgba(34,211,238,0.13)") : undefined, boxShadow: kind ? `inset 2px 0 0 ${sink ? ROSE : CYAN}` : undefined }}>
                    <span className="text-right pr-3 select-none text-white/25">{n}</span>
                    <span className="whitespace-pre text-white/80">{ln || " "}</span>
                  </div>
                );
              })}
            </div>
            <div className="flex flex-wrap items-center justify-between gap-3 px-4 py-3 border-t" style={{ borderColor: "rgba(255,255,255,0.09)", background: "rgba(255,255,255,0.03)" }}>
              <div className="inline-flex rounded-lg border overflow-hidden" style={{ borderColor: "rgba(255,255,255,0.14)" }} role="group" aria-label="Version">
                {(["vulnerable", "fixed"] as const).map(v => (
                  <button key={v} type="button" aria-pressed={variant === v} onClick={() => pickVariant(v)}
                    className="px-3.5 py-1.5 text-[12px] font-semibold capitalize transition-colors"
                    style={{ background: variant === v ? (v === "fixed" ? `${EMERALD}26` : `${ROSE}26`) : "transparent", color: variant === v ? (v === "fixed" ? EMERALD : ROSE) : "rgba(255,255,255,0.55)" }}>{v}</button>
                ))}
              </div>
              <button type="button" onClick={() => { if (sampleId) void run(sampleId, variant); }} disabled={busy}
                className="mk-btn text-[13px] font-bold px-4 py-2 rounded-lg text-[#050810] disabled:opacity-60" style={{ background: `linear-gradient(135deg, #67e8f9, ${CYAN})` }}>
                {phase === "idle" ? "Scan this code" : busy ? "Scanning…" : "Scan again"}
              </button>
            </div>
          </div>
          )}

          {/* result */}
          <div className="rounded-2xl border text-left overflow-hidden" style={{ borderColor: "rgba(255,255,255,0.13)", background: "linear-gradient(180deg, rgba(10,15,28,0.94), rgba(6,10,18,0.97))", boxShadow: "0 30px 80px rgba(0,0,0,0.5)" }}>
            <div className="px-4 py-3 border-b flex items-center gap-2" style={{ borderColor: "rgba(255,255,255,0.09)", background: "rgba(255,255,255,0.035)" }}>
              <span className="text-[11.5px] font-mono font-semibold text-white/70">TrustLedger check · pull request</span>
              <span className="ml-auto" aria-live="polite">
                {busy && <span className="inline-flex items-center gap-2 text-[11px] font-mono" style={{ color: CYAN }}><span className="mk-live w-2 h-2 rounded-full" style={{ background: CYAN }} />{phase === "scanning" ? "Scanning…" : "Tracing…"}</span>}
                {phase === "done" && gate && <span key={`${sampleId}-${variant}`} className="mk-stamp inline-block text-[11px] font-black font-mono uppercase tracking-wider px-2.5 py-1 rounded-md border" style={{ color: gate.color, borderColor: `${gate.color}77`, background: `${gate.color}1a` }}>{gate.text}</span>}
              </span>
            </div>

            <div className="p-4 space-y-4 min-h-[16rem]">
              {phase === "idle" && <p className="text-sm text-white/55 leading-relaxed">Nothing is scanned until you choose. Pick a sample above and the real engine scans it right here.</p>}
              {phase === "scanning" && <p className="text-sm text-white/55">Parsing, building the data-flow graph and tracing every value from input to sink…</p>}
              {phase === "error" && (
                <div role="alert" className="rounded-xl border px-4 py-3 text-sm" style={{ borderColor: `${AMBER}55`, background: `${AMBER}12`, color: "rgba(255,255,255,0.8)" }}>
                  {error === "rate" ? "You have scanned a lot in the last minute: give it a moment." : "The demo scanner could not be reached right now."}{" "}
                  <Link href="/demo" className="underline underline-offset-2 font-semibold text-white">Open the full demo →</Link>
                </div>
              )}

              {result && phase !== "scanning" && (
                <>
                  <p className="text-[11px] font-mono text-white/45">Scanned in <strong className="text-white/75">{result.durationMs} ms</strong> · risk <strong className="text-white/75">{result.overallRisk}</strong> · real engine, same endpoint as the live demo</p>

                  {rows.length === 0 ? (
                    <div className="mk-drop rounded-xl border px-4 py-3.5" style={{ borderColor: `${EMERALD}55`, background: `${EMERALD}12` }}>
                      <p className="font-bold text-white flex items-center gap-2"><span style={{ color: EMERALD }}>✓</span> No findings</p>
                      <p className="text-[13px] text-white/70 mt-1 leading-relaxed">{sample?.fixNote}</p>
                    </div>
                  ) : (
                    <ul className="space-y-2" aria-label="Findings">
                      {rows.map((r, i) => {
                        const c = SEV_COLOR[r.severity] ?? AMBER;
                        return (
                          <li key={`${r.file}:${r.line}:${r.id}`} className="mk-drop" style={{ animationDelay: `${i * 130}ms` }}>
                            <button type="button" onClick={() => pickFinding(i)} aria-pressed={i === selected}
                              className="w-full text-left rounded-xl border px-3.5 py-3 transition-colors"
                              style={{ borderColor: i === selected ? `${c}88` : "rgba(255,255,255,0.1)", background: i === selected ? `${c}14` : "rgba(255,255,255,0.025)" }}>
                              <span className="flex items-center gap-2 flex-wrap">
                                <span className="text-[9.5px] font-bold uppercase tracking-wider px-1.5 py-0.5 rounded font-mono" style={{ color: c, background: `${c}1f` }}>{r.severity}</span>
                                <span className="font-bold text-white text-[14px]">{r.label}</span>
                                {r.cwe && <span className="text-[10.5px] font-mono text-white/40">{r.cwe}</span>}
                              </span>
                              <span className="block text-[11.5px] font-mono text-white/45 mt-1">{r.file}{r.line ? `:${r.line}` : ""}</span>
                            </button>
                          </li>
                        );
                      })}
                    </ul>
                  )}

                  {rows.length > 0 && (
                    <div>
                      <p className="text-[10.5px] font-bold uppercase tracking-[0.14em] font-mono text-white/40 mb-3">Source → sink trace</p>
                      <ol className="space-y-0" aria-label="Trace">
                        {visible.map((st, i) => {
                          const k = KIND[st.kind] ?? { label: st.kind.toUpperCase(), color: "#94a3b8" };
                          const last = i === visible.length - 1 && i === steps.length - 1;
                          return (
                            <li key={`${selected}-${i}`} className="mk-step relative pl-7 pb-3.5">
                              {!last && <span className="mk-trace-line absolute left-[7px] top-4 bottom-0 w-px" style={{ background: `linear-gradient(${k.color}, rgba(255,255,255,0.12))` }} aria-hidden="true" />}
                              <span className="absolute left-0 top-1 w-[15px] h-[15px] rounded-full border-2 flex items-center justify-center" style={{ borderColor: k.color, background: INK, boxShadow: `0 0 10px ${k.color}66` }} aria-hidden="true" />
                              <span className="flex items-center gap-2 flex-wrap">
                                <span className="text-[9.5px] font-bold tracking-wider font-mono" style={{ color: k.color }}>{k.label}</span>
                                <span className="text-[11px] font-mono text-white/40">{st.file}:{st.line}</span>
                              </span>
                              <span className="block text-[13px] text-white/85 mt-0.5 leading-snug">{st.label}</span>
                              {st.snippet && <code className="block text-[11.5px] font-mono text-white/45 mt-0.5 truncate">{st.snippet}</code>}
                            </li>
                          );
                        })}
                      </ol>
                    </div>
                  )}
                  {variant === "vulnerable" && phase === "done" && rows.length > 0 && (
                    <p className="text-[12.5px] text-white/55 leading-relaxed">{sample?.summary}</p>
                  )}
                </>
              )}
            </div>
          </div>
        </div>

        <p className="text-center mt-6 text-[13px] text-white/50">
          Want to edit the code and see what changes? <Link href="/demo" className="font-semibold underline underline-offset-2 text-white/75 hover:text-white">Open the full live demo →</Link>
        </p>
      </div>
    </section>
  );
}
