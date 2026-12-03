"use client";

/**
 * Scan a public GitHub repository with no account (POST /api/public-scan). Paste "owner/repo" or a link and get what a pull-request
 * check would report: findings with their source-to-sink traces, the merge decision, and an estimate of how much of the code looks AI-generated.
 * The address carries the repository (/scan?repo=owner/repo), so a result is one link to share.
 */
import { useCallback, useEffect, useRef, useState } from "react";
import Link from "next/link";
import type { PublicScanResponse } from "@/lib/publicRepoScan";
import type { DemoFinding } from "@/lib/demoScan";
import { AMBER, BORDER, CYAN, EMERALD, ROSE, SKY, VIOLET } from "@/components/marketing/Site";

const SEV_COLOR: Record<string, string> = { critical: ROSE, high: AMBER, medium: SKY };
const EXAMPLES = ["OWASP/NodeGoat", "appsecco/dvna", "digininja/DVWA"];   // deliberately vulnerable practice applications
const ERRORS: Record<string, string> = {
  invalid_repo: "That does not look like a GitHub repository. Use owner/repo or a github.com link.",
  repo_not_found: "We could not find that repository. It may be private, renamed or misspelled: only public repositories can be scanned here.",
  repo_too_large: "That repository is too large for a quick scan here. The full product has no such limit.",
  no_supported_source: "No source files in a supported language were found (JavaScript/TypeScript, Python, Go, Java, Kotlin, Ruby, PHP, Rust, C/C++, C#).",
  upstream_failed: "GitHub did not answer. Try again in a moment.",
  upstream_timeout: "GitHub took too long to respond. Try again in a moment.",
  too_many_requests: "You have scanned a lot in the last hour. Please try again later, or sign up to scan without limits.",
  busy: "Many people are scanning right now. Please try again in a few minutes.",
};

function FindingRow({ f, repo, sha, path }: { f: DemoFinding; repo: string; sha: string | null; path: string }) {
  const color = SEV_COLOR[f.severity] ?? SKY;
  const href = f.line ? `https://github.com/${repo}/blob/${sha ?? "HEAD"}/${path.split("/").map(encodeURIComponent).join("/")}#L${f.line}` : undefined;
  return (
    <li className="rounded-xl border p-4" style={{ borderColor: BORDER, background: "rgba(255,255,255,0.025)" }}>
      <div className="flex flex-wrap items-center gap-2">
        <span className="text-[10px] font-black uppercase tracking-wider px-2 py-0.5 rounded-full" style={{ color, background: `${color}22` }}>{f.severity}</span>
        <span className="font-semibold text-white">{f.label}</span>
        {f.cwe && <span className="text-[11px] font-mono text-white/45">{f.cwe}</span>}
        {href
          ? <a href={href} target="_blank" rel="noopener noreferrer" className="ml-auto text-[11.5px] font-mono text-cyan-300 hover:underline break-all">{path}:{f.line}</a>
          : <span className="ml-auto text-[11.5px] font-mono text-white/45 break-all">{path}</span>}
      </div>
      {f.detail && <p className="text-sm text-white/65 mt-2 leading-relaxed">{f.detail}</p>}
      {f.trace.length > 1 && (
        <details className="mt-3">
          <summary className="cursor-pointer text-xs font-semibold text-white/70 hover:text-white">Show the path from input to sink ({f.trace.length} steps)</summary>
          <ol className="mt-2 space-y-1.5">
            {f.trace.map((s, i) => (
              <li key={i} className="flex gap-3 text-[12px] font-mono">
                <span className="shrink-0 w-14 text-white/35">{s.kind}</span>
                <span className="min-w-0 text-white/80 break-all"><span className="text-white/40">{s.file}:{s.line}</span>  {s.snippet}</span>
              </li>
            ))}
          </ol>
        </details>
      )}
    </li>
  );
}

export default function ScanClient() {
  const [input, setInput] = useState("");
  const [busy, setBusy] = useState(false);
  const [error, setError] = useState<string | null>(null);
  const [result, setResult] = useState<PublicScanResponse | null>(null);
  const [shown, setShown] = useState(8);
  const [copied, setCopied] = useState(false);
  const ran = useRef(false);

  const run = useCallback(async (value: string) => {
    const repo = value.trim();
    if (!repo || busy) return;
    setBusy(true); setError(null); setResult(null); setShown(8);
    try {
      const res = await fetch("/api/public-scan", { method: "POST", headers: { "Content-Type": "application/json" }, body: JSON.stringify({ repo }) });
      const json = await res.json().catch(() => ({}));
      if (!res.ok) { setError(ERRORS[json?.error as string] ?? "Something went wrong. Please try again."); return; }
      setResult(json as PublicScanResponse);
      try { const u = new URL(window.location.href); u.searchParams.set("repo", (json as PublicScanResponse).repo); window.history.replaceState(null, "", u.toString()); } catch { /* the address is a convenience */ }
    } catch { setError(ERRORS.upstream_failed); }
    finally { setBusy(false); }
  }, [busy]);

  // a shared link (/scan?repo=owner/repo) scans on arrival
  useEffect(() => {
    if (ran.current) return;
    ran.current = true;
    try {
      const repo = new URLSearchParams(window.location.search).get("repo");
      if (repo) { setInput(repo); void run(repo); }
    } catch { /* no address to read */ }
  }, [run]);

  const share = async () => {
    if (!result) return;
    const url = `${window.location.origin}/scan?repo=${encodeURIComponent(result.repo)}`;
    try { await navigator.clipboard.writeText(url); setCopied(true); setTimeout(() => setCopied(false), 2000); } catch { window.prompt?.("Copy this link", url); }
  };

  const total = result ? result.counts.critical + result.counts.high + result.counts.medium : 0;
  return (
    <div>
      <form onSubmit={e => { e.preventDefault(); void run(input); }} className="flex flex-col sm:flex-row gap-3" aria-label="Scan a public repository">
        <input value={input} onChange={e => setInput(e.target.value)} disabled={busy} spellCheck={false} autoComplete="off" maxLength={200}
          aria-label="GitHub repository" placeholder="owner/repo or https://github.com/owner/repo"
          className="flex-1 min-w-0 rounded-xl border px-4 py-3.5 text-base font-mono text-white placeholder-white/35 outline-none focus:border-cyan-400/60"
          style={{ borderColor: "rgba(255,255,255,0.18)", background: "rgba(255,255,255,0.05)" }} />
        <button type="submit" disabled={busy || !input.trim()}
          className="rounded-xl px-6 py-3.5 font-bold text-sm text-[#050810] disabled:opacity-50"
          style={{ background: `linear-gradient(135deg, #67e8f9, ${CYAN})`, boxShadow: `0 6px 32px ${CYAN}55` }}>
          {busy ? "Scanning…" : "Scan repository"}
        </button>
      </form>
      <p className="mt-3 text-[12.5px] text-white/50">
        Try a practice app that is vulnerable on purpose:{" "}
        {EXAMPLES.map((x, i) => (
          <span key={x}>{i > 0 && " · "}<button type="button" onClick={() => { setInput(x); void run(x); }} disabled={busy} className="font-mono text-cyan-300 hover:underline disabled:opacity-50">{x}</button></span>
        ))}
      </p>

      <div aria-live="polite" className="mt-8">
        {busy && (
          <div role="status" className="rounded-2xl border p-6 text-white/75" style={{ borderColor: BORDER, background: "rgba(255,255,255,0.03)" }}>
            <p className="font-semibold text-white">Downloading and scanning…</p>
            <p className="text-sm mt-1 text-white/55">This usually takes 10 to 40 seconds. We read the repository as text and never run it.</p>
          </div>
        )}
        {error && <div role="alert" className="rounded-2xl border p-5 text-sm" style={{ borderColor: `${ROSE}55`, background: `${ROSE}12`, color: "#fecdd3" }}>{error}</div>}

        {result && (
          <div className="space-y-6">
            <div className="rounded-2xl border p-5 sm:p-6" style={{ borderColor: `${result.mergeBlocked ? ROSE : EMERALD}44`, background: `${result.mergeBlocked ? ROSE : EMERALD}0f` }}>
              <div className="flex flex-wrap items-center gap-3">
                <a href={`https://github.com/${result.repo}`} target="_blank" rel="noopener noreferrer" className="text-xl font-black text-white hover:underline break-all">{result.repo}</a>
                {result.sha && <span className="text-[11px] font-mono text-white/45">@{result.sha.slice(0, 7)}</span>}
                <button type="button" onClick={share} className="ml-auto rounded-lg border px-3 py-1.5 text-xs font-semibold text-white/80 hover:text-white" style={{ borderColor: "rgba(255,255,255,0.2)" }}>{copied ? "Link copied" : "Copy link to this result"}</button>
              </div>
              <p className="mt-3 text-lg font-bold" style={{ color: result.mergeBlocked ? "#fda4af" : "#6ee7b7" }}>
                {result.mergeBlocked ? "A pull-request check would block a merge here" : total ? "Findings to review, none severe enough to block a merge" : "No security findings in the files we scanned"}
              </p>
              <dl className="mt-4 grid grid-cols-2 sm:grid-cols-4 gap-3 text-sm">
                {([["Critical", result.counts.critical, ROSE], ["High", result.counts.high, AMBER], ["Medium", result.counts.medium, SKY]] as const).map(([l, n, c]) => (
                  <div key={l} className="rounded-xl border px-3 py-2.5" style={{ borderColor: BORDER, background: "rgba(255,255,255,0.03)" }}>
                    <dt className="text-[11px] uppercase tracking-wider text-white/45">{l}</dt><dd className="text-2xl font-black font-mono" style={{ color: n ? c : "rgba(255,255,255,0.4)" }}>{n}</dd>
                  </div>
                ))}
                <div className="rounded-xl border px-3 py-2.5" style={{ borderColor: BORDER, background: "rgba(255,255,255,0.03)" }}>
                  <dt className="text-[11px] uppercase tracking-wider text-white/45">Looks AI-written</dt><dd className="text-2xl font-black font-mono text-white">~{result.aiShare}%</dd>
                </div>
              </dl>
              <p className="mt-4 text-[12.5px] text-white/55 leading-relaxed">
                Scanned {result.filesScanned} of {result.filesInRepo.toLocaleString()} files
                {result.truncated ? ": the most security-relevant source files first (routes, auth, data access). This is a sample, not a full audit" : ""}
                {" "}in {(result.durationMs / 1000).toFixed(1)} s. Tests, dependencies and generated files are skipped. The AI figure is an estimate from style signals, not proof of authorship.
              </p>
            </div>

            {result.files.length > 0 && (
              <div className="space-y-5">
                {result.files.slice(0, shown).map(file => (
                  <div key={file.path}>
                    <p className="mb-2 text-[12px] font-mono text-white/55 break-all">{file.path} <span className="text-white/30">· {file.language}</span></p>
                    <ul className="space-y-3">{file.findings.map((f, i) => <FindingRow key={i} f={f} repo={result.repo} sha={result.sha} path={file.path} />)}</ul>
                  </div>
                ))}
                {shown < result.files.length && (
                  <button type="button" onClick={() => setShown(s => s + 8)} className="rounded-lg border px-4 py-2 text-sm font-semibold text-white/80 hover:text-white" style={{ borderColor: "rgba(255,255,255,0.2)" }}>
                    Show more files ({result.files.length - shown} more)
                  </button>
                )}
              </div>
            )}

            <div className="rounded-2xl border p-6 sm:p-7" style={{ borderColor: `${VIOLET}44`, background: `linear-gradient(135deg, ${VIOLET}14, ${CYAN}0d)` }}>
              <p className="text-xl font-black text-white">Want this on every pull request?</p>
              <p className="mt-2 text-white/70 max-w-2xl leading-relaxed">
                This was a quick look at public code. TrustLedger checks every changed file in each pull request, blocks risky merges until a reviewer signs off, and keeps an audit trail of who approved what, including which code AI wrote.
              </p>
              <div className="mt-5 flex flex-wrap gap-3">
                <Link href="/login?mode=signup" className="rounded-xl px-5 py-3 font-bold text-sm text-[#050810]" style={{ background: `linear-gradient(135deg, #67e8f9, ${CYAN})` }}>Connect your repositories</Link>
                <Link href="/demo" className="rounded-xl border px-5 py-3 font-semibold text-sm text-white/80 hover:text-white" style={{ borderColor: "rgba(255,255,255,0.2)" }}>See the full demo</Link>
              </div>
            </div>
          </div>
        )}
      </div>
    </div>
  );
}
