"use client";

/**
 * The Release Path: the home page's hero visual. One pull request travels through six stages (opened, traced, secrets, AI provenance, human review,
 * sealed release record); each stage lights up in turn, fills the connector behind it, and prints to the terminal beside it, and the release record ends
 * in an attestation seal that stamps down. It is an ILLUSTRATION of one pull request's path and says so; the live scan below is the real engine.
 *
 * It loops while on screen and rests while off screen. Without motion (reduced-motion, tests, the server render) it shows the finished path at once.
 * On a narrow screen the stages stack as a vertical timeline.
 */
import Link from "next/link";
import { useEffect, useRef, useState, type ReactNode } from "react";
import { canAnimate, useIsoLayoutEffect } from "@/components/motion/useMotion";
import { AMBER, CYAN, EMERALD, ROSE, SKY, VIOLET } from "@/components/marketing/Site";

interface Stage {
  key: string; title: string;
  /** What this stage checks (always shown, quietly). */
  what: string;
  /** What it found in this example (shown once the stage has run). */
  result: string;
  tone: string;
  /** A finding, or a hold: shown in the colour of the problem. */
  bad?: boolean;
  /** Terminal lines this stage prints. */
  log: string[];
  icon: ReactNode;
}

const svg = (children: ReactNode) => (
  <svg width="22" height="22" viewBox="0 0 24 24" fill="none" stroke="currentColor" strokeWidth="2" strokeLinecap="round" strokeLinejoin="round" aria-hidden="true">{children}</svg>
);

export const STAGES: Stage[] = [
  { key: "open", title: "Pull request", what: "Opened on GitHub, GitLab or Bitbucket", result: "#482 · 14 files changed", tone: SKY,
    log: ["▸ PR #482 opened · feature/billing-export · 14 files"],
    icon: svg(<><circle cx="6" cy="6" r="2.5" /><circle cx="6" cy="18" r="2.5" /><circle cx="18" cy="18" r="2.5" /><path d="M6 8.5v7M18 15.5V9a3 3 0 0 0-3-3h-3" /><path d="m13 3-3 3 3 3" /></>) },
  { key: "trace", title: "Trace", what: "Source-to-sink data flow, across files", result: "SQL injection traced across 2 files", tone: ROSE, bad: true,
    log: ["✗ sql-injection  src/billing/export.ts:42  ← req.query.range  (2 files)"],
    icon: svg(<><circle cx="5" cy="6" r="2.5" /><circle cx="19" cy="6" r="2.5" /><circle cx="12" cy="18" r="2.5" /><path d="M7.5 6h9M6.5 8l4.5 8M17.5 8l-4.5 8" /></>) },
  { key: "secrets", title: "Secrets", what: "Keys and tokens before they reach history", result: "1 live API key caught", tone: AMBER, bad: true,
    log: ["✗ secret  src/config/mail.ts:9  (email provider key)"],
    icon: svg(<><circle cx="8" cy="15" r="4" /><path d="M10.85 12.15 19 4" /><path d="m18 5 2 2" /><path d="m15 8 2 2" /></>) },
  { key: "ai", title: "AI provenance", what: "How much was written by an AI, and which tool", result: "62% AI-generated · Cursor", tone: VIOLET,
    log: ["! provenance  src/auth/session.ts  62% AI-generated · cursor"],
    icon: svg(<><rect x="4" y="4" width="16" height="16" rx="3" /><path d="M9 9h6v6H9z" /><path d="M9 1v3M15 1v3M9 20v3M15 20v3M1 9h3M1 15h3M20 9h3M20 15h3" /></>) },
  { key: "review", title: "Human review", what: "The merge waits for a named reviewer", result: "Held, then signed off by a named reviewer", tone: EMERALD,
    log: ["■ merge held: 2 files need a named reviewer", "✓ attested by a.kim · signature recorded"],
    icon: svg(<><circle cx="9" cy="8" r="3.5" /><path d="M3 20a6 6 0 0 1 12 0" /><path d="m16 11 2 2 4-4" /></>) },
  { key: "seal", title: "Release record", what: "Signed, hash-chained, exportable evidence", result: "Sealed · sha256 7b1e…c9d2", tone: CYAN,
    log: ["✓ release record sealed · sha256 7b1e…c9d2"],
    icon: null },
];

const N = STAGES.length;
const STEP_MS = 1500;     // each stage runs for this long
const HOLD_MS = 4800;     // the finished path rests this long before it plays again
const LINE_TONE: Record<string, string> = { "▸": SKY, "✗": ROSE, "!": VIOLET, "■": ROSE, "✓": EMERALD };

/** The attestation seal: a ring of lettering turning slowly around a check mark. */
function Seal({ size = 64 }: { size?: number }) {
  return (
    <svg width={size} height={size} viewBox="0 0 100 100" aria-hidden="true">
      <defs>
        <path id="tl-seal-ring" d="M50 50 m-39 0 a39 39 0 1 1 78 0 a39 39 0 1 1 -78 0" />
        <radialGradient id="tl-seal-fill" cx="50%" cy="40%" r="65%"><stop offset="0" stopColor={CYAN} stopOpacity="0.4" /><stop offset="1" stopColor={VIOLET} stopOpacity="0.12" /></radialGradient>
      </defs>
      <circle cx="50" cy="50" r="47" fill="url(#tl-seal-fill)" stroke={CYAN} strokeWidth="1.5" />
      <g className="mk-seal-ring">
        <text fontSize="8.4" fontWeight="800" fill={CYAN} letterSpacing="2.6" fontFamily="ui-monospace, monospace"><textPath href="#tl-seal-ring">TRUSTLEDGER · ATTESTED · SIGNED · </textPath></text>
      </g>
      <circle cx="50" cy="50" r="27" fill="rgba(5,8,16,0.85)" stroke="rgba(255,255,255,0.18)" />
      <path d="m37 51 9 9 18-20" fill="none" stroke={EMERALD} strokeWidth="6" strokeLinecap="round" strokeLinejoin="round" />
    </svg>
  );
}

export default function ReleasePath() {
  const [step, setStep] = useState(N);           // N = the finished path (also what the server render and a no-motion browser show)
  const [animate, setAnimate] = useState(false);
  const [inView, setInView] = useState(true);
  const [loop, setLoop] = useState(0);           // counts plays, so the seal stamps afresh each time
  const rootRef = useRef<HTMLDivElement>(null);

  // in a browser that allows motion, start from the beginning before first paint (no flash of the finished state)
  useIsoLayoutEffect(() => {
    if (!canAnimate()) return;
    setAnimate(true);
    setStep(0);
  }, []);

  // rest while off screen
  useEffect(() => {
    const el = rootRef.current;
    if (!el || typeof IntersectionObserver === "undefined") return;
    const io = new IntersectionObserver(entries => { for (const e of entries) setInView(e.isIntersecting); }, { threshold: 0.15 });
    io.observe(el);
    return () => io.disconnect();
  }, []);

  useEffect(() => {
    if (!animate || !inView) return;
    const id = window.setTimeout(() => {
      if (step >= N) { setStep(0); setLoop(l => l + 1); } else setStep(step + 1);
    }, step >= N ? HOLD_MS : STEP_MS);
    return () => window.clearTimeout(id);
  }, [animate, inView, step]);

  const replay = () => { setAnimate(true); setStep(0); setLoop(l => l + 1); };
  const lines = STAGES.slice(0, step).flatMap(s => s.log);
  const active = step < N ? STAGES[step] : undefined;

  return (
    <div ref={rootRef} className="relative w-full max-w-6xl mx-auto text-left">
      <div className="absolute -inset-4 rounded-[2.2rem] blur-3xl pointer-events-none" style={{ background: `linear-gradient(120deg, ${CYAN}1f, ${VIOLET}1a, ${ROSE}14)` }} aria-hidden="true" />
      <div className="relative rounded-3xl border p-5 sm:p-7" style={{ borderColor: "rgba(255,255,255,0.13)", background: "linear-gradient(180deg, rgba(10,15,28,0.92), rgba(6,10,18,0.96))", boxShadow: "0 40px 100px rgba(0,0,0,0.55)" }}>

        <div className="flex flex-wrap items-center justify-between gap-2 mb-6">
          <p className="text-[11px] font-mono font-bold uppercase tracking-[0.16em] text-white/55">The release path · one pull request, start to sealed record</p>
          <p className="text-[11px] font-mono text-white/40">
            illustrative example ·{" "}
            <a href="#simulator" className="underline underline-offset-2 text-white/65 hover:text-white">watch the real engine scan code</a>
            {animate && <button type="button" onClick={replay} className="ml-3 underline underline-offset-2 text-white/65 hover:text-white">replay</button>}
          </p>
        </div>

        <ol className="grid gap-5 md:grid-cols-6 md:gap-1" aria-label="The stages one pull request passes through">
          {STAGES.map((st, i) => {
            const done = i < step, isActive = i === step && step < N;
            const isSeal = st.key === "seal";
            const lit = done || isActive;
            return (
              <li key={st.key} className="relative flex md:flex-col items-start md:items-center gap-4 md:gap-3 md:text-center" data-stage={st.key} data-state={done ? "done" : isActive ? "active" : "idle"}>
                {/* connector to the next stage: fills as the stage completes (across on wide screens, down on narrow) */}
                {i < N - 1 && (
                  <>
                    <span className="hidden md:block absolute top-7 h-px left-[calc(50%+34px)] w-[calc(100%-68px+0.25rem)]" style={{ background: "rgba(255,255,255,0.12)" }} aria-hidden="true">
                      <span className="absolute inset-0 origin-left" style={{ background: `linear-gradient(90deg, ${st.tone}, ${STAGES[i + 1].tone})`, transform: `scaleX(${done ? 1 : 0})`, transition: "transform 0.9s cubic-bezier(0.16,1,0.3,1)", boxShadow: done ? `0 0 8px ${st.tone}` : undefined }} />
                    </span>
                    <span className="md:hidden absolute left-[27px] top-[60px] bottom-[-1.25rem] w-px" style={{ background: "rgba(255,255,255,0.12)" }} aria-hidden="true">
                      <span className="absolute inset-0 origin-top" style={{ background: `linear-gradient(${st.tone}, ${STAGES[i + 1].tone})`, transform: `scaleY(${done ? 1 : 0})`, transition: "transform 0.9s cubic-bezier(0.16,1,0.3,1)" }} />
                    </span>
                  </>
                )}

                {/* the stage's mark */}
                {isSeal && step >= N ? (
                  <span key={`seal-${loop}`} className="mk-stamp shrink-0 relative z-[1]" style={{ width: 56, height: 56 }}><Seal size={56} /></span>
                ) : (
                  <span className={`relative z-[1] shrink-0 w-14 h-14 rounded-2xl border flex items-center justify-center transition-colors duration-500 ${isActive ? "mk-stage-active" : ""}`}
                    style={{ "--tone": `${st.tone}88`, color: lit ? st.tone : "rgba(255,255,255,0.35)", borderColor: lit ? `${st.tone}88` : "rgba(255,255,255,0.14)", background: lit ? `${st.tone}18` : "rgba(255,255,255,0.03)" } as React.CSSProperties}>
                    {st.icon ?? <Seal size={36} />}
                    {done && <span className="absolute -top-1.5 -right-1.5 w-5 h-5 rounded-full flex items-center justify-center text-[11px] font-black" style={{ background: st.bad ? ROSE : EMERALD, color: "#050810" }} aria-hidden="true">{st.bad ? "!" : "✓"}</span>}
                  </span>
                )}

                <div className="min-w-0 md:px-1">
                  <p className="text-[13.5px] font-bold" style={{ color: lit ? "#fff" : "rgba(255,255,255,0.55)" }}>{st.title}</p>
                  <p className="text-[11.5px] leading-snug text-white/40 mt-0.5">{st.what}</p>
                  <p className="text-[12px] font-semibold leading-snug mt-1.5 transition-all duration-500" style={{ color: st.bad ? (st.key === "review" ? EMERALD : st.tone) : st.tone, opacity: done || step >= N ? 1 : 0, transform: done || step >= N ? "none" : "translateY(6px)" }}>{st.result}</p>
                  {isActive && <span className="mk-stage-fill block h-0.5 rounded-full mt-2 md:mx-auto md:w-16 w-16" style={{ background: st.tone, "--dur": `${STEP_MS}ms` } as React.CSSProperties} aria-hidden="true" />}
                </div>
              </li>
            );
          })}
        </ol>

        {/* the terminal */}
        <div className="mt-7 rounded-xl border overflow-hidden" style={{ borderColor: "rgba(255,255,255,0.1)", background: "rgba(0,0,0,0.35)" }} aria-hidden="true">
          <div className="flex items-center gap-2 px-3.5 py-2 border-b" style={{ borderColor: "rgba(255,255,255,0.08)", background: "rgba(255,255,255,0.03)" }}>
            <span className="flex gap-1.5"><i className="w-2 h-2 rounded-full" style={{ background: `${ROSE}80` }} /><i className="w-2 h-2 rounded-full" style={{ background: `${AMBER}80` }} /><i className="w-2 h-2 rounded-full" style={{ background: `${EMERALD}80` }} /></span>
            <span className="text-[11px] font-mono text-white/50">trustledger check #482</span>
            {active && <span className="ml-auto text-[10.5px] font-mono" style={{ color: active.tone }}>{active.title.toLowerCase()}…</span>}
            {step >= N && <span className="ml-auto text-[10.5px] font-mono" style={{ color: EMERALD }}>done</span>}
          </div>
          <div className="px-4 py-3 font-mono text-[12px] leading-[1.75] min-h-[9.5rem]">
            {lines.map((ln, i) => (
              <p key={`${loop}-${i}`} className={`${animate ? "mk-step" : ""} truncate`} style={{ color: LINE_TONE[ln[0]] ?? "rgba(255,255,255,0.7)" }}>{ln}</p>
            ))}
            {animate && step < N && <span className="mk-caret inline-block w-2 h-3.5 align-middle" style={{ background: CYAN }} />}
          </div>
        </div>

        <p className="mt-4 text-center text-[12px] text-white/45">
          Every merge decision leaves a signed record: who reviewed it, what they saw, and when.{" "}
          <Link href="/trust" className="underline underline-offset-2 text-white/65 hover:text-white">See how the evidence is kept</Link>
        </p>
      </div>
    </div>
  );
}
