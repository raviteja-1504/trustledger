"use client";

import { useState, useEffect, useCallback, useMemo } from "react";
import InfoTooltip from "@/components/InfoTooltip";
import AuthGuard from "@/components/AuthGuard";
import PageSkeleton from "@/components/PageSkeleton";
import { isSeedMode, authedFetch } from "@/lib/useRealData";
import { useAuth } from "@/lib/auth";
import type { ManifestPackage } from "@/lib/manifestPackages";
import {
  NON_CVE_RISK_DB, buildFinding,
  type DepFinding, type DepRisk, type DepType, type LangEcosystem, type LicenseRisk,
} from "@/lib/dependencyScan";
import { REACHABILITY_LABEL, REACHABILITY_RANK, REACHABILITY_DESC, type DepReachabilityTier } from "@/lib/depReachability";

// ── Presentational styles (data/logic lives in lib/dependencyScan.ts) ─────────

const LICENSE_STYLE: Record<LicenseRisk, { bg:string; text:string; border:string }> = {
  safe:    { bg:"rgba(34,197,94,0.12)", text:"#86efac", border:"rgba(34,197,94,0.38)" },
  review:  { bg:"rgba(234,179,8,0.12)", text:"#fdba74", border:"rgba(234,179,8,0.38)" },
  block:   { bg:"rgba(239,68,68,0.12)", text:"#fda4af", border:"rgba(244,63,94,0.38)" },
  unknown: { bg:"rgba(59,130,246,0.12)", text:"#93c5fd", border:"rgba(59,130,246,0.38)" },
};

const ECO_COLOR: Record<LangEcosystem, { bg:string; text:string }> = {
  python:     { bg:"rgba(59,130,246,0.17)", text:"#93c5fd" },
  typescript: { bg:"rgba(59,130,246,0.17)", text:"#a5b4fc" },
  javascript: { bg:"rgba(234,179,8,0.24)", text:"#fdba74" },
  go:         { bg:"rgba(6,182,212,0.17)", text:"#67e8f9" },
  java:       { bg:"rgba(245,158,11,0.17)", text:"#fdba74" },
  rust:       { bg:"rgba(236,72,153,0.17)", text:"#f9a8d4" },
  ruby:       { bg:"rgba(239,68,68,0.17)", text:"#fca5a5" },
  csharp:     { bg:"rgba(139,92,246,0.12)", text:"#c4b5fd" },
  php:        { bg:"rgba(34,197,94,0.12)", text:"#86efac" },
  docker:     { bg:"rgba(14,165,233,0.17)", text:"#7dd3fc" },
  unknown:    { bg:"rgba(59,130,246,0.12)", text:"#93c5fd" },
};

const RISK_RANK: Record<DepRisk, number> = { CRITICAL: 0, HIGH: 1, MEDIUM: 2, LOW: 3, SAFE: 4 };
const reachRank = (f: DepFinding) => f.reachability ? REACHABILITY_RANK[f.reachability.tier] : REACHABILITY_RANK.unknown;

// Reachability of a vulnerable package (lib/depReachability.ts): urgent tiers are warm, de-prioritising ones grey.
const REACH_STYLE: Record<DepReachabilityTier, { bg:string; text:string; border:string; icon:string }> = {
  called:         { bg:"rgba(239,68,68,0.12)", text:"#fda4af", border:"rgba(244,63,94,0.38)", icon:"◉" },
  reachable:      { bg:"rgba(245,158,11,0.12)", text:"#fdba74", border:"rgba(245,158,11,0.38)", icon:"◎" },
  imported:       { bg:"rgba(234,179,8,0.12)", text:"#fcd34d", border:"rgba(234,179,8,0.38)", icon:"○" },
  unknown:        { bg:"rgba(59,130,246,0.12)", text:"#93c5fd", border:"rgba(59,130,246,0.38)", icon:"?" },
  "not-called":   { bg:"rgba(34,197,94,0.12)", text:"#86efac", border:"rgba(34,197,94,0.38)", icon:"◌" },
  "test-only":    { bg:"rgba(59,130,246,0.12)", text:"#93c5fd", border:"rgba(59,130,246,0.38)", icon:"◌" },
  "not-imported": { bg:"rgba(59,130,246,0.12)", text:"#93c5fd", border:"rgba(59,130,246,0.38)", icon:"◌" },
};

const ORG = process.env.NEXT_PUBLIC_ORG ?? "acme";

// ── Offline fallback ───────────────────────────────────────────────────────────

// Offline demo can only show NON_CVE_RISK_DB entries (hallucinated/typosquat/
// unmaintained/outdated-with-no-CVE) -- it has no network path to reach the
// live OSV.dev lookup the real /dependencies data goes through.
function makeOffline(): DepFinding[] {
  const o = ORG;
  const spec = [
    { pkg:"ml-utils-fast",  eco:"python"     as LangEcosystem, repo:`${o}/fraud-detection`, fp:"models/risk_scorer.py",             pr:219, sid:"sc_mock_003", ai:0.83 },
    { pkg:"stripe-client",  eco:"python"     as LangEcosystem, repo:`${o}/payments-api`,    fp:"src/gateway/stripe_client.py",      pr:479, sid:"sc_mock_001", ai:0.76 },
    { pkg:"moment",         eco:"javascript" as LangEcosystem, repo:`${o}/data-platform`,   fp:"src/utils/date_helper.js",          pr:102, sid:"sc_mock_005", ai:0.60 },
    { pkg:"colors",         eco:"javascript" as LangEcosystem, repo:`${o}/auth-service`,    fp:"src/notifications/email_client.js", pr:338, sid:"sc_mock_002", ai:0.49 },
    { pkg:"numpy",          eco:"python"     as LangEcosystem, repo:`${o}/fraud-detection`, fp:"src/utils/feature_extractor.py",    pr:218, sid:"sc_mock_003", ai:0.38 },
    { pkg:"psycopg2",       eco:"python"     as LangEcosystem, repo:`${o}/payments-api`,    fp:"src/db/connection.py",              pr:477, sid:"sc_mock_001", ai:0.55 },
    { pkg:"Newtonsoft.Json",eco:"csharp"     as LangEcosystem, repo:`${o}/risk-engine`,     fp:"src/Serialization/JsonHelper.cs",   pr:90,  sid:"sc_mock_004", ai:0.45 },
  ];
  const seen = new Set<string>();
  return spec.flatMap(s => {
    const f = buildFinding(s.pkg, s.eco, s.repo, s.fp, s.pr, s.sid, s.ai);
    if (!f || seen.has(f.id)) return [];
    seen.add(f.id);
    return [f];
  });
}

// ── SBOM generators ────────────────────────────────────────────────────────────

function generateSPDX(findings: DepFinding[], org: string): string {
  const doc = {
    SPDXID: "SPDXRef-DOCUMENT",
    spdxVersion: "SPDX-2.3",
    creationInfo: { created: new Date().toISOString(), creators: [`Tool: TrustLedger v1.0`, `Organization: ${org}`] },
    name: `TrustLedger-SBOM-${org}`,
    dataLicense: "CC0-1.0",
    documentNamespace: `https://trustledger.dev/sbom/${org}/${Date.now()}`,
    packages: findings.map((f, i) => ({
      SPDXID:           `SPDXRef-Package-${i + 1}`,
      name:             f.package_name,
      versionInfo:      f.version_used,
      downloadLocation: "NOASSERTION",
      filesAnalyzed:    false,
      licenseConcluded: f.license_spdx ?? "NOASSERTION",
      licenseDeclared:  f.license_spdx ?? "NOASSERTION",
      copyrightText:    "NOASSERTION",
      comment:          f.description,
      externalRefs: f.cve ? [{ referenceCategory:"SECURITY", referenceType:"cve", referenceLocator: f.cve }] : [],
      annotations: [{
        annotationType: "REVIEW",
        annotator:      "Tool: TrustLedger",
        annotationDate: new Date().toISOString(),
        comment:        `Risk: ${f.risk} | Type: ${f.type} | AI-introduced: ${f.ai_introduced}`,
      }],
    })),
  };
  return JSON.stringify(doc, null, 2);
}

function generateCycloneDX(findings: DepFinding[], org: string): string {
  const doc = {
    bomFormat: "CycloneDX",
    specVersion: "1.5",
    serialNumber: `urn:uuid:tl-${Date.now()}`,
    version: 1,
    metadata: {
      timestamp: new Date().toISOString(),
      tools: [{ vendor: "TrustLedger", name: "Dependency Scanner", version: "1.0" }],
      component: { type: "application", name: org },
    },
    components: findings.map(f => ({
      type:    "library",
      name:    f.package_name,
      version: f.version_used,
      purl:    `pkg:${f.ecosystem}/${f.package_name}@${f.version_used}`,
      licenses: f.license_spdx ? [{ license: { id: f.license_spdx } }] : [],
      properties: [
        { name:"trustledger:risk",          value:f.risk         },
        { name:"trustledger:type",          value:f.type         },
        { name:"trustledger:ai_introduced", value:String(f.ai_introduced) },
        { name:"trustledger:repo",          value:f.repo         },
        { name:"trustledger:health_score",  value:String(f.health_score) },
      ],
      vulnerabilities: f.cve ? [{ id:f.cve, ratings:[{ score:f.cvss, severity:f.risk.toLowerCase() }] }] : [],
    })),
  };
  return JSON.stringify(doc, null, 2);
}

// ── Styles ─────────────────────────────────────────────────────────────────────

const RISK_STYLE: Record<DepRisk, { bg:string; text:string; border:string }> = {
  CRITICAL: { bg:"rgba(139,92,246,0.12)", text:"#c4b5fd", border:"rgba(139,92,246,0.38)" },
  HIGH:     { bg:"rgba(245,158,11,0.17)", text:"#fdba74", border:"rgba(245,158,11,0.38)" },
  MEDIUM:   { bg:"rgba(234,179,8,0.24)", text:"#fdba74", border:"rgba(234,179,8,0.38)" },
  LOW:      { bg:"rgba(59,130,246,0.12)", text:"#93c5fd", border:"rgba(59,130,246,0.38)" },
  SAFE:     { bg:"rgba(34,197,94,0.12)", text:"#86efac", border:"rgba(34,197,94,0.38)" },
};

const TYPE_LABELS: Record<DepType, string> = {
  vulnerable:"Vulnerable", unmaintained:"Unmaintained", hallucinated:"Hallucinated",
  typosquatting:"Typosquatting", outdated:"Outdated", transitive:"Transitive", safe:"Safe",
};

function cvssColor(s: number) { return s>=9?"#7c3aed":s>=7?"#f97316":s>=4?"#f59e0b":"#22c55e"; }

function healthBar(score: number) {
  const color = score>=80?"#10b981":score>=50?"#f59e0b":"#ef4444";
  return (
    <div className="flex items-center gap-1.5">
      <div className="w-12 h-1.5 rounded-full overflow-hidden bg-gray-100">
        <div className="h-full rounded-full" style={{ width:`${score}%`, background:color }} />
      </div>
      <span className="text-[9px] font-bold tabular-nums" style={{ color }}>{score}</span>
    </div>
  );
}

/** How sure the version is: exactly what's installed, the lowest a range allows, or not known at all. */
function versionSourceText(dep: DepFinding): string {
  if (dep.version_source === "lockfile") return `Version ${dep.version_used} is what's installed, from the lockfile${dep.version_range ? ` (the manifest asks for ${dep.version_range})` : ""}.`;
  if (dep.version_source === "manifest") return `No lockfile found: checked the lowest version ${dep.version_range ?? dep.version_used} allows. Add a lockfile for an exact result.`;
  return "No version declared, so every published version was checked — some advisories may not apply to the version you use.";
}

// ── Page ───────────────────────────────────────────────────────────────────────

export default function DependencyInventory() {
  const { profile } = useAuth();
  const [findings,    setFindings]    = useState<DepFinding[]>([]);
  const [loading,     setLoading]     = useState(true);
  const [refreshing,  setRefreshing]  = useState(false);
  const [lastRefreshed, setLastRefreshed] = useState<Date | null>(null);
  const [expanded,    setExpanded]    = useState<string | null>(null);
  const [filterRisk,  setFilterRisk]  = useState<DepRisk | "all">("all");
  const [filterType,  setFilterType]  = useState<DepType | "all">("all");
  const [filterEco,   setFilterEco]   = useState<LangEcosystem | "all">("all");
  const [filterRepo,  setFilterRepo]  = useState("all");
  const [filterLicense, setFilterLicense] = useState<LicenseRisk | "all">("all");
  const [filterScope, setFilterScope] = useState<"all" | "runtime" | "dev">("all");
  const [search,      setSearch]      = useState("");
  const [showFixAll,  setShowFixAll]  = useState(false);
  const [showSbom,    setShowSbom]    = useState(false);
  const [sbomFormat,  setSbomFormat]  = useState<"spdx"|"cyclonedx">("spdx");
  const [copied,      setCopied]      = useState<string | null>(null);

  // Findings are now computed server-side (api/dependencies/route.ts) from
  // every repo's latest scan, cached there so repeated loads don't re-fetch
  // and re-parse every repo's file content in the browser on every visit --
  // that per-repo scan re-derivation was also why the Sidebar badge could
  // only ever show a stale, session-cached number.
  const fetchFindings = useCallback(async (spinner = false) => {
    if (spinner) setRefreshing(true);
    try {
      const res = await authedFetch<{ findings: DepFinding[]; manifestPackages: ManifestPackage[] }>("/api/dependencies");
      setFindings(res.findings ?? []);
      // Publish every package declared in a manifest file (package.json,
      // requirements.txt, go.mod) so /phantom-deps can check each one against
      // the live npm/PyPI registry, regardless of whether it's in VULN_DB.
      try { localStorage.setItem("tl_phantom_packages", JSON.stringify(res.manifestPackages ?? [])); } catch {}
      setLastRefreshed(new Date());
    } catch { setLastRefreshed(new Date()); if (isSeedMode() && !profile?.org_id) setFindings(makeOffline()); }
    finally { setLoading(false); if (spinner) setRefreshing(false); }
  }, [profile?.org_id]);

  useEffect(() => {
    fetchFindings();
    const id = setInterval(() => { if (!document.hidden) fetchFindings(); }, 180_000);
    const onFocus = () => fetchFindings();
    window.addEventListener("focus", onFocus);
    return () => { clearInterval(id); window.removeEventListener("focus", onFocus); };
  // eslint-disable-next-line react-hooks/exhaustive-deps
  }, []);

  const repos      = useMemo(() => Array.from(new Set(findings.map(f => f.repo))), [findings]);
  const ecosystems = useMemo(() => Array.from(new Set(findings.map(f => f.ecosystem))).filter(e => e !== "unknown") as LangEcosystem[], [findings]);

  const filtered = useMemo(() => findings.filter(f => {
    if (filterRisk    !== "all" && f.risk          !== filterRisk)    return false;
    if (filterType    !== "all" && f.type          !== filterType)    return false;
    if (filterEco     !== "all" && f.ecosystem     !== filterEco)     return false;
    if (filterRepo    !== "all" && f.repo          !== filterRepo)    return false;
    if (filterLicense !== "all" && f.license_risk  !== filterLicense) return false;
    if (filterScope   !== "all" && (f.scope ?? "runtime") !== filterScope) return false;
    if (search) { const q = search.toLowerCase(); const h = [f.package_name, f.description, f.cve??"", f.repo].join(" ").toLowerCase(); if (!h.includes(q)) return false; }
    return true;
  // Most severe first; within a severity, what the code actually uses first (vulnerable function called,
  // then reachable, ...). Stable, so the server's order is kept otherwise.
  }).sort((a, b) => RISK_RANK[a.risk] - RISK_RANK[b.risk] || reachRank(a) - reachRank(b)),
  [findings, filterRisk, filterType, filterEco, filterRepo, filterLicense, filterScope, search]);

  // Fix-all commands grouped by package manager
  const fixAll = useMemo(() => {
    const groups: Record<string, string[]> = {};
    filtered.filter(f => f.fix && f.risk !== "SAFE" && f.type !== "safe").forEach(f => {
      if (!groups[f.manager]) groups[f.manager] = [];
      groups[f.manager].push(f.fix!);
    });
    return groups;
  }, [filtered]);

  // License issues
  const licenseIssues = useMemo(() => findings.filter(f => f.license_risk === "block" || f.license_risk === "review"), [findings]);

  // SBOM content
  const sbomContent = useMemo(() =>
    sbomFormat === "spdx" ? generateSPDX(findings, ORG) : generateCycloneDX(findings, ORG),
  [findings, sbomFormat]);

  function copy(text: string, key: string) {
    navigator.clipboard.writeText(text).catch(() => {});
    setCopied(key);
    setTimeout(() => setCopied(null), 2000);
  }

  function downloadSbom() {
    const ext = sbomFormat === "spdx" ? "spdx.json" : "cdx.json";
    const a = Object.assign(document.createElement("a"), {
      href: URL.createObjectURL(new Blob([sbomContent], { type:"application/json" })),
      download: `trustledger-sbom-${ORG}.${ext}`,
    });
    a.click();
  }

  const vuln    = findings.filter(f => f.type === "vulnerable").length;
  const halluc  = findings.filter(f => f.type === "hallucinated").length;
  const typosq  = findings.filter(f => f.type === "typosquatting").length;
  const crit    = findings.filter(f => f.risk === "CRITICAL").length;
  const exploits= findings.filter(f => f.exploit_public).length;

  // Publish the exact "Vulnerable" count shown above so the Sidebar badge
  // matches this page precisely instead of showing an unrelated number.
  useEffect(() => {
    try { localStorage.setItem("tl_dep_badge_count", String(vuln)); } catch {}
  }, [vuln]);

  const refreshAgo = lastRefreshed ? (() => { const s = Math.floor((Date.now()-lastRefreshed.getTime())/1000); return s<10?"just now":s<60?`${s}s ago`:`${Math.floor(s/60)}m ago`; })() : "";

  return (
    <AuthGuard>
      <PageSkeleton loading={loading} label="dependencies" rows={6} cards={4}>
      <div className="max-w-7xl mx-auto space-y-5 pb-10">

        {/* Header */}
        <div className="animate-fade-up flex items-start justify-between gap-4 flex-wrap">
          <div>
            <div className="flex items-center gap-2.5 mb-1">
              <div className="w-8 h-8 rounded-xl flex items-center justify-center" style={{ background:"rgba(124,58,237,0.1)", border:"1px solid rgba(124,58,237,0.2)" }}>
                <svg width="16" height="16" viewBox="0 0 24 24" fill="none" stroke="#7c3aed" strokeWidth="2" strokeLinecap="round" strokeLinejoin="round">
                  <path d="M21 16V8a2 2 0 0 0-1-1.73l-7-4a2 2 0 0 0-2 0l-7 4A2 2 0 0 0 3 8v8a2 2 0 0 0 1 1.73l7 4a2 2 0 0 0 2 0l7-4A2 2 0 0 0 21 16z"/>
                  <polyline points="3.27 6.96 12 12.01 20.73 6.96"/><line x1="12" y1="22.08" x2="12" y2="12"/>
                </svg>
              </div>
              <h1 className="text-xl font-black text-gray-900 tracking-tight">Dependency Scanner</h1>
              {crit > 0 && <span className="text-xs font-black text-white bg-violet-600 px-2 py-0.5 rounded-full">{crit} critical</span>}
              {exploits > 0 && <span className="text-[10px] font-black text-white bg-rose-600 px-2 py-0.5 rounded-full animate-pulse">⚡ {exploits} exploits public</span>}
            </div>
            <p className="text-sm text-gray-400">
              Parses real imports across {ecosystems.length} ecosystems · live OSV.dev vulnerability lookup · license + health checks · transitive deps
            </p>
            <details className="mt-2 max-w-2xl group">
              <summary className="text-xs font-semibold text-indigo-600 cursor-pointer select-none">How to read reachability</summary>
              <div className="mt-2 rounded-xl border border-gray-100 bg-white px-3.5 py-3 space-y-1.5">
                <p className="text-[11px] text-gray-500">Each vulnerable package is ranked by how your code uses it, based on the files in each repo&apos;s latest scan. The list is ordered by severity, then by this ranking.</p>
                {(Object.keys(REACHABILITY_RANK) as DepReachabilityTier[]).sort((a, b) => REACHABILITY_RANK[a] - REACHABILITY_RANK[b]).map(t => (
                  <div key={t} className="flex items-start gap-2">
                    <span className="text-[9px] font-bold px-1.5 py-0.5 rounded border whitespace-nowrap shrink-0 mt-0.5"
                      style={{ background: REACH_STYLE[t].bg, color: REACH_STYLE[t].text, borderColor: REACH_STYLE[t].border }}>
                      {REACH_STYLE[t].icon} {REACHABILITY_LABEL[t]}
                    </span>
                    <span className="text-[11px] text-gray-600 leading-snug">{REACHABILITY_DESC[t]}</span>
                  </div>
                ))}
              </div>
            </details>
          </div>
          <div className="flex flex-col items-end gap-0.5">
            <div className="flex items-center gap-2">
              {/* Fix All */}
              <button onClick={() => setShowFixAll(v => !v)}
                className={`flex items-center gap-1.5 px-3 py-2 text-xs font-bold rounded-xl border transition-all shadow-sm ${showFixAll?"text-emerald-800 bg-emerald-100 border-emerald-300":"text-emerald-700 bg-emerald-50 border-emerald-200 hover:bg-emerald-100"}`}>
                <svg width="12" height="12" viewBox="0 0 24 24" fill="none" stroke="currentColor" strokeWidth="2.5" strokeLinecap="round" strokeLinejoin="round"><polyline points="20 6 9 17 4 12"/></svg>
                Fix All
              </button>
              {/* SBOM */}
              <button onClick={() => setShowSbom(v => !v)}
                className={`flex items-center gap-1.5 px-3 py-2 text-xs font-bold rounded-xl border transition-all shadow-sm ${showSbom?"text-indigo-800 bg-indigo-100 border-indigo-300":"text-indigo-700 bg-indigo-50 border-indigo-200 hover:bg-indigo-100"}`}>
                <svg width="12" height="12" viewBox="0 0 24 24" fill="none" stroke="currentColor" strokeWidth="2.5" strokeLinecap="round" strokeLinejoin="round"><path d="M14 2H6a2 2 0 0 0-2 2v16a2 2 0 0 0 2 2h12a2 2 0 0 0 2-2V8z"/><polyline points="14 2 14 8 20 8"/></svg>
                SBOM
              </button>
              {/* Refresh */}
              <button onClick={() => fetchFindings(true)} disabled={refreshing}
                className="flex items-center gap-1.5 px-3 py-2 text-xs font-semibold text-gray-600 bg-white border border-gray-200 rounded-xl hover:bg-gray-50 disabled:opacity-50 transition-all shadow-sm">
                <svg className={refreshing?"animate-spin":""} width="12" height="12" viewBox="0 0 24 24" fill="none" stroke="currentColor" strokeWidth="2.5" strokeLinecap="round" strokeLinejoin="round">
                  <polyline points="23 4 23 10 17 10"/><path d="M20.49 15a9 9 0 1 1-2.12-9.36L23 10"/>
                </svg>
                {refreshing?"Refreshing…":"Refresh"}
              </button>
            </div>
            {refreshAgo && <span className="text-[9px] text-gray-400">Updated {refreshAgo}</span>}
          </div>
        </div>

        {/* Fix All panel */}
        {showFixAll && (
          <div className="animate-fade-up section-card overflow-hidden">
            <div className="flex items-center justify-between px-5 py-3.5 border-b border-gray-100" style={{ background:"rgba(34,197,94,0.14)" }}>
              <div>
                <p className="text-sm font-bold text-emerald-800">Fix All Commands</p>
                <p className="text-xs text-emerald-600 mt-0.5">Upgrade all vulnerable packages matching current filters — grouped by package manager</p>
              </div>
              <button onClick={() => setShowFixAll(false)} className="text-gray-400 hover:text-gray-600">
                <svg width="14" height="14" viewBox="0 0 24 24" fill="none" stroke="currentColor" strokeWidth="2.5"><line x1="18" y1="6" x2="6" y2="18"/><line x1="6" y1="6" x2="18" y2="18"/></svg>
              </button>
            </div>
            {Object.keys(fixAll).length === 0 ? (
              <p className="px-5 py-4 text-xs text-gray-400">No fixable packages in current filter.</p>
            ) : (
              <div className="divide-y divide-gray-50">
                {Object.entries(fixAll).map(([mgr, cmds]) => {
                  const combined = mgr === "pip"
                    ? `pip install ${cmds.map(c => `'${c.replace("pip install ","")}'`).join(" ")}`
                    : mgr === "npm"
                    ? `npm install ${cmds.map(c => c.replace("npm install ","")).join(" ")}`
                    : cmds.join("\n");
                  return (
                    <div key={mgr} className="px-5 py-4">
                      <div className="flex items-center justify-between mb-2">
                        <span className="text-[10px] font-black uppercase tracking-wider text-gray-400">{mgr}</span>
                        <button onClick={() => copy(combined, mgr)}
                          className="text-[10px] font-bold text-indigo-600 bg-indigo-50 px-2 py-0.5 rounded border border-indigo-100 hover:bg-indigo-100 transition-colors">
                          {copied === mgr ? "Copied ✓" : "Copy"}
                        </button>
                      </div>
                      <pre data-dark="" className="bg-gray-900 rounded-xl px-4 py-3 text-xs text-emerald-400 font-mono overflow-x-auto whitespace-pre-wrap">{combined}</pre>
                    </div>
                  );
                })}
              </div>
            )}
          </div>
        )}

        {/* SBOM panel */}
        {showSbom && (
          <div className="animate-fade-up section-card overflow-hidden">
            <div className="flex items-center justify-between px-5 py-3.5 border-b border-gray-100" style={{ background:"rgba(59,130,246,0.14)" }}>
              <div>
                <p className="text-sm font-bold text-indigo-800">SBOM Export</p>
                <p className="text-xs text-indigo-600 mt-0.5">Machine-readable Software Bill of Materials — compatible with SLSA, Sigstore, GitHub Dependency Graph</p>
              </div>
              <div className="flex items-center gap-2">
                <div className="flex gap-0.5 bg-gray-100 p-0.5 rounded-lg">
                  {(["spdx","cyclonedx"] as const).map(f => (
                    <button key={f} onClick={() => setSbomFormat(f)}
                      className={`px-2.5 py-1 text-[10px] font-bold rounded-md transition-all ${sbomFormat===f?"bg-white text-gray-900 shadow-sm":"text-gray-500 hover:text-gray-700"}`}>
                      {f === "spdx" ? "SPDX 2.3" : "CycloneDX 1.5"}
                    </button>
                  ))}
                </div>
                <button onClick={() => copy(sbomContent, "sbom")}
                  className="text-[10px] font-bold text-indigo-600 bg-indigo-50 border border-indigo-100 px-2.5 py-1.5 rounded-lg hover:bg-indigo-100 transition-colors">
                  {copied === "sbom" ? "Copied ✓" : "Copy JSON"}
                </button>
                <button onClick={downloadSbom}
                  className="text-[10px] font-bold text-white px-2.5 py-1.5 rounded-lg transition-colors"
                  style={{ background:"linear-gradient(135deg,#6366f1,#7c3aed)" }}>
                  Download ↓
                </button>
                <button onClick={() => setShowSbom(false)} className="text-gray-400 hover:text-gray-600">
                  <svg width="14" height="14" viewBox="0 0 24 24" fill="none" stroke="currentColor" strokeWidth="2.5"><line x1="18" y1="6" x2="6" y2="18"/><line x1="6" y1="6" x2="18" y2="18"/></svg>
                </button>
              </div>
            </div>
            <pre className="px-5 py-4 text-[10px] font-mono text-gray-600 overflow-auto max-h-64 leading-relaxed">
              {sbomContent.slice(0, 1200)}…
            </pre>
          </div>
        )}

        {/* Summary cards */}
        <div className="animate-fade-up grid grid-cols-2 sm:grid-cols-4 gap-3">
          {[
            { label:"Vulnerable",      value:vuln,                color:"#ef4444", bg:"rgba(239,68,68,0.12)", info:{ title:"Vulnerable Packages",  description:"Packages with a known CVE and a confirmed CVSS score. These have public vulnerability reports — upgrade to the safe version listed in the remediation command." } },
            { label:"Exploits Public", value:exploits,            color:"#7c3aed", bg:"rgba(139,92,246,0.12)", info:{ title:"Exploits Public",       description:"Packages where working exploit code is publicly available. These are the most urgent — attackers can immediately use the exploit without building their own." } },
            { label:"License Issues",  value:licenseIssues.length,color:"#b45309", bg:"rgba(234,179,8,0.12)", info:{ title:"License Issues",        description:"Packages with GPL, AGPL, or unknown licenses that may be legally incompatible with a proprietary product. Review = LGPL (linking concern). Block = GPL/AGPL (copyleft)." } },
            { label:"Hallucinated",    value:halluc + typosq,     color:"#fecdd3", bg:"rgba(239,68,68,0.12)", info:{ title:"Hallucinated / Typosq.", description:"Hallucinated = AI invented a package name that doesn't exist (any future publisher is a supply-chain attacker). Typosquatting = the published package is malicious." } },
          ].map(s => (
            <div key={s.label} className="rounded-2xl p-4 border" style={{ background:s.bg, borderColor:s.color+"30" }}>
              <p className="text-2xl font-black tabular-nums" style={{ color:s.color }}>{s.value}</p>
              <div className="flex items-center gap-1.5 mt-1">
                <p className="text-xs font-semibold text-gray-500">{s.label}</p>
                <InfoTooltip title={s.info.title} description={s.info.description} position="top" />
              </div>
            </div>
          ))}
        </div>

        {/* Ecosystem chips */}
        {ecosystems.length > 0 && (
          <div className="animate-fade-up flex items-center gap-2 flex-wrap">
            <span className="text-[9px] font-black uppercase tracking-widest text-gray-400 shrink-0">Ecosystems:</span>
            {ecosystems.map(eco => {
              const { bg, text } = ECO_COLOR[eco];
              const count = findings.filter(f => f.ecosystem === eco).length;
              return (
                <button key={eco} onClick={() => setFilterEco(filterEco === eco ? "all" : eco)}
                  className="flex items-center gap-1 text-[10px] font-bold px-2.5 py-1 rounded-lg border transition-all"
                  style={{ background: filterEco===eco ? text+"20" : bg, color:text, borderColor:text+"40" }}>
                  {eco} <span className="opacity-60">·</span> {count}
                </button>
              );
            })}
          </div>
        )}

        {/* Filters */}
        <div className="animate-fade-up flex flex-wrap items-center gap-2">
          <div className="flex items-center rounded-xl border border-gray-200 bg-white overflow-hidden">
            <svg className="ml-3 text-gray-400 shrink-0" width="13" height="13" viewBox="0 0 24 24" fill="none" stroke="currentColor" strokeWidth="2.5"><circle cx="11" cy="11" r="8"/><line x1="21" y1="21" x2="16.65" y2="16.65"/></svg>
            <input value={search} onChange={e => setSearch(e.target.value)} placeholder="Search packages, CVEs…"
              onKeyDown={e => e.key === "Escape" && setSearch("")}
              className="px-3 py-2 text-xs text-gray-700 bg-transparent outline-none w-44" />
            {search && <button onClick={() => setSearch("")} className="pr-2 text-gray-400 hover:text-gray-600 text-xs">✕</button>}
          </div>
          <div className="flex items-center gap-0.5 bg-gray-100 p-0.5 rounded-xl">
            {(["all","CRITICAL","HIGH","MEDIUM","LOW","SAFE"] as const).map(r => (
              <button key={r} onClick={() => setFilterRisk(r)}
                className={`px-2.5 py-1.5 text-xs font-semibold rounded-lg transition-all ${filterRisk===r?"bg-white text-gray-900 shadow-sm":"text-gray-500 hover:text-gray-700"}`}>
                {r==="all"?"All":r}
              </button>
            ))}
          </div>
          <select value={filterType} onChange={e => setFilterType(e.target.value as DepType | "all")}
            className="text-xs font-semibold text-gray-600 bg-white border border-gray-200 rounded-xl px-3 py-2 focus:outline-none">
            <option value="all">All Types</option>
            {(Object.keys(TYPE_LABELS) as DepType[]).map(t => <option key={t} value={t}>{TYPE_LABELS[t]}</option>)}
          </select>
          <select value={filterLicense} onChange={e => setFilterLicense(e.target.value as LicenseRisk | "all")}
            className="text-xs font-semibold text-gray-600 bg-white border border-gray-200 rounded-xl px-3 py-2 focus:outline-none">
            <option value="all">All Licenses</option>
            <option value="block">⛔ Block (GPL/AGPL)</option>
            <option value="review">⚠ Review (LGPL)</option>
            <option value="safe">✓ Safe (MIT/Apache)</option>
            <option value="unknown">? Unknown</option>
          </select>
          <select aria-label="Scope" value={filterScope} onChange={e => setFilterScope(e.target.value as "all" | "runtime" | "dev")}
            className="text-xs font-semibold text-gray-600 bg-white border border-gray-200 rounded-xl px-3 py-2 focus:outline-none">
            <option value="all">Runtime and dev</option>
            <option value="runtime">Runtime only</option>
            <option value="dev">Dev only</option>
          </select>
          {repos.length > 1 && (
            <select value={filterRepo} onChange={e => setFilterRepo(e.target.value)}
              className="text-xs font-semibold text-gray-600 bg-white border border-gray-200 rounded-xl px-3 py-2 focus:outline-none">
              <option value="all">All Repos</option>
              {repos.map(r => <option key={r} value={r}>{r.split("/").pop()}</option>)}
            </select>
          )}
          {(search || filterRisk!=="all" || filterType!=="all" || filterEco!=="all" || filterRepo!=="all" || filterLicense!=="all") && (
            <button onClick={() => { setSearch(""); setFilterRisk("all"); setFilterType("all"); setFilterEco("all"); setFilterRepo("all"); setFilterLicense("all"); }}
              className="text-xs font-bold text-rose-600 hover:text-rose-800 px-2 py-1 rounded-lg hover:bg-rose-50 transition-colors">
              Clear filters
            </button>
          )}
          <span className="text-xs text-gray-400 ml-auto">{filtered.length} packages</span>
        </div>

        {/* Findings table */}
        <div className="animate-fade-up section-card overflow-hidden">
          <div className="grid px-5 py-2.5 border-b border-gray-100 text-[10px] font-black uppercase tracking-widest text-gray-400"
            style={{ gridTemplateColumns:"140px 90px 80px 80px 1fr 120px" }}>
            <span>Package</span><span>Ecosystem</span><span>Risk</span><span>Health</span><span>Issue</span><span>License</span>
          </div>

          {filtered.length === 0 ? (
            <div className="py-14 text-center">
              <p className="text-sm font-bold text-gray-600">No packages match this filter</p>
              <button onClick={() => { setSearch(""); setFilterRisk("all"); setFilterType("all"); setFilterEco("all"); setFilterRepo("all"); setFilterLicense("all"); setFilterScope("all"); }}
                className="mt-2 text-xs font-bold text-indigo-600">Clear filters →</button>
            </div>
          ) : filtered.map(dep => {
            const risk    = RISK_STYLE[dep.risk];
            const eco     = ECO_COLOR[dep.ecosystem];
            const licStyle= LICENSE_STYLE[dep.license_risk];
            const isOpen  = expanded === dep.id;
            return (
              <div key={dep.id}>
                <div className="grid items-center px-5 py-3.5 cursor-pointer hover:bg-gray-50/70 transition-colors border-b border-gray-50 last:border-0"
                  style={{ gridTemplateColumns:"140px 90px 80px 80px 1fr 120px" }}
                  onClick={() => setExpanded(isOpen ? null : dep.id)}>

                  {/* Package */}
                  <div className="min-w-0 pr-2">
                    <div className="flex items-center gap-1.5 flex-wrap">
                      <p className="text-xs font-bold font-mono text-gray-900 truncate">{dep.package_name}</p>
                      {dep.exploit_public && (
                        <span className="text-[8px] font-black text-rose-700 bg-rose-50 border border-rose-200 px-1 py-0.5 rounded" title={dep.exploit_detail}>⚡ Exploit</span>
                      )}
                      {dep.is_transitive && (
                        <span className="text-[8px] font-bold text-gray-400 bg-gray-100 px-1 py-0.5 rounded">transitive</span>
                      )}
                      {dep.scope === "dev" && (
                        <span className="text-[8px] font-bold text-sky-700 bg-sky-50 px-1 py-0.5 rounded" title="Only used to develop, test or build — not shipped at runtime">dev</span>
                      )}
                      {dep.reachability && (
                        <span className="text-[8px] font-bold px-1 py-0.5 rounded border whitespace-nowrap" title={`${REACHABILITY_LABEL[dep.reachability.tier]}: ${REACHABILITY_DESC[dep.reachability.tier]}\n\n${dep.reachability.summary}`}
                          style={{ background:REACH_STYLE[dep.reachability.tier].bg, color:REACH_STYLE[dep.reachability.tier].text, borderColor:REACH_STYLE[dep.reachability.tier].border }}>
                          {REACH_STYLE[dep.reachability.tier].icon} {REACHABILITY_LABEL[dep.reachability.tier]}
                        </span>
                      )}
                      {dep.is_archived && (
                        <span className="text-[8px] font-bold text-gray-400 bg-gray-100 px-1 py-0.5 rounded">archived</span>
                      )}
                    </div>
                    <span className="text-[9px] text-gray-400">{dep.manager}</span>
                  </div>

                  {/* Ecosystem */}
                  <span className="text-[10px] font-bold px-2 py-0.5 rounded-md w-fit" style={{ background:eco.bg, color:eco.text }}>{dep.ecosystem}</span>

                  {/* Risk */}
                  <span className="text-[10px] font-bold px-2 py-0.5 rounded-full border w-fit" style={{ background:risk.bg, color:risk.text, borderColor:risk.border }}>{dep.risk}</span>

                  {/* Health */}
                  {healthBar(dep.health_score)}

                  {/* Issue */}
                  <div className="min-w-0 px-2">
                    <div className="flex items-center gap-2 flex-wrap">
                      <span className="text-[10px] font-bold text-gray-700">{TYPE_LABELS[dep.type]}</span>
                      {dep.cve && <span className="text-[10px] font-mono text-gray-400">{dep.cve}</span>}
                      {dep.cvss && <span className="text-[10px] font-black tabular-nums" style={{ color:cvssColor(dep.cvss) }}>CVSS {dep.cvss}</span>}
                    </div>
                    <p className="text-[10px] text-gray-500 mt-0.5 truncate">{dep.description.slice(0,70)}…</p>
                  </div>

                  {/* License */}
                  <div className="flex items-center justify-between gap-1 pl-1">
                    <span className="text-[9px] font-bold px-1.5 py-0.5 rounded border truncate max-w-[80px]"
                      style={{ background:licStyle.bg, color:licStyle.text, borderColor:licStyle.border }}
                      title={dep.license_note}>
                      {dep.license_spdx ?? "Unknown"}
                    </span>
                    <svg className="text-gray-300 shrink-0" width="12" height="12" viewBox="0 0 24 24" fill="none" stroke="currentColor" strokeWidth="2.5"
                      style={{ transform:isOpen?"rotate(180deg)":"none", transition:"transform 0.2s" }}>
                      <polyline points="6 9 12 15 18 9"/>
                    </svg>
                  </div>
                </div>

                {/* Expanded */}
                {isOpen && (
                  <div className="px-5 pb-5 pt-4 space-y-4 border-b border-gray-100" style={{ background:"rgba(59,130,246,0.14)" }}>
                    <div className="grid grid-cols-1 sm:grid-cols-3 gap-4">
                      {/* Description */}
                      <div className="sm:col-span-2 space-y-3">
                        <div>
                          <p className="text-[10px] font-black uppercase tracking-widest text-gray-400 mb-1.5">Description</p>
                          <p className="text-xs text-gray-600 leading-relaxed">{dep.description}</p>
                        </div>
                        {dep.reachability && (
                          <div className="rounded-xl border px-3 py-2.5" style={{ borderColor:REACH_STYLE[dep.reachability.tier].border, background:REACH_STYLE[dep.reachability.tier].bg }}>
                            <p className="text-[10px] font-black uppercase tracking-widest mb-1" style={{ color:REACH_STYLE[dep.reachability.tier].text }}>
                              Reachability · {REACHABILITY_LABEL[dep.reachability.tier]}
                            </p>
                            <p className="text-xs text-gray-700 leading-relaxed">{dep.reachability.summary}</p>
                            {dep.reachability.evidence.length > 0 && (
                              <ul className="mt-2 space-y-1">
                                {dep.reachability.evidence.map((e, i) => (
                                  <li key={i} className="flex items-baseline gap-2 min-w-0">
                                    <span className="text-[9px] font-bold uppercase tracking-wide text-gray-400 w-10 shrink-0">{e.kind}</span>
                                    <span className="text-[10px] font-mono text-gray-600 shrink-0">{e.file}{e.kind !== "entry" ? `:${e.line}` : ""}</span>
                                    {e.kind !== "entry" && <code className="text-[10px] font-mono text-gray-500 truncate min-w-0">{e.text}</code>}
                                  </li>
                                ))}
                              </ul>
                            )}
                            {dep.reachability.vulnerableSymbols && (
                              <p className="text-[10px] text-gray-500 mt-2">
                                Vulnerable functions per the advisory: <span className="font-mono">{dep.reachability.vulnerableSymbols.slice(0, 6).join(", ")}{dep.reachability.vulnerableSymbols.length > 6 ? ", …" : ""}</span>
                              </p>
                            )}
                          </div>
                        )}
                        {(dep.advisories?.length ?? 0) > 1 && (
                          <div>
                            <p className="text-[10px] font-black uppercase tracking-widest text-gray-400 mb-1.5">All {dep.advisories!.length} advisories for this version</p>
                            <ul className="space-y-1">
                              {dep.advisories!.map(a => {
                                const cve = a.aliases.find(x => x.startsWith("CVE-"));
                                return (
                                  <li key={a.id} className="flex items-baseline gap-2 text-[11px] min-w-0">
                                    <span className="font-bold w-16 shrink-0" style={{ color: RISK_STYLE[a.severity].text }}>{a.severity}</span>
                                    <a href={`https://osv.dev/vulnerability/${encodeURIComponent(a.id)}`} target="_blank" rel="noopener noreferrer" className="font-mono text-indigo-600 hover:underline shrink-0">{cve ?? a.id}</a>
                                    <span className="text-gray-600 truncate min-w-0">{a.summary ?? ""}</span>
                                    <span className="ml-auto shrink-0 font-mono text-emerald-700">{a.fixedIn ? `fixed in ${a.fixedIn}` : "no fix yet"}</span>
                                  </li>
                                );
                              })}
                            </ul>
                          </div>
                        )}
                        {dep.exploit_public && (
                          <div className="flex items-start gap-2 bg-rose-50 border border-rose-200 rounded-xl px-3 py-2">
                            <span className="text-rose-600 text-sm shrink-0">⚡</span>
                            <div>
                              <p className="text-xs font-bold text-rose-800">Public exploit available</p>
                              <p className="text-[10px] text-rose-600 mt-0.5">{dep.exploit_detail}</p>
                            </div>
                          </div>
                        )}
                        {dep.cvss_vector && (
                          <div>
                            <p className="text-[10px] font-black uppercase tracking-widest text-gray-400 mb-1">CVSS Vector</p>
                            <code className="text-[10px] font-mono text-gray-600 bg-gray-100 px-2 py-1 rounded break-all">{dep.cvss_vector}</code>
                          </div>
                        )}
                      </div>

                      {/* Right panel: package health + license */}
                      <div className="space-y-3">
                        {/* Package health */}
                        <div>
                          <p className="text-[10px] font-black uppercase tracking-widest text-gray-400 mb-2">Package Health</p>
                          <div className="space-y-1.5">
                            <div className="flex items-center justify-between">
                              <span className="text-[10px] text-gray-500">Health score</span>
                              {healthBar(dep.health_score)}
                            </div>
                            {dep.weekly_downloads && (
                              <div className="flex items-center justify-between">
                                <span className="text-[10px] text-gray-500">Weekly downloads</span>
                                <span className="text-[10px] font-bold text-gray-700">{dep.weekly_downloads}</span>
                              </div>
                            )}
                            {dep.last_publish && (
                              <div className="flex items-center justify-between">
                                <span className="text-[10px] text-gray-500">Last published</span>
                                <span className="text-[10px] font-mono text-gray-700">{dep.last_publish}</span>
                              </div>
                            )}
                            <div className="flex items-center justify-between">
                              <span className="text-[10px] text-gray-500">Archived</span>
                              <span className={`text-[10px] font-bold ${dep.is_archived?"text-rose-600":"text-emerald-600"}`}>{dep.is_archived?"Yes — abandoned":"No"}</span>
                            </div>
                            <div className="flex items-center justify-between">
                              <span className="text-[10px] text-gray-500">Deprecated</span>
                              <span className={`text-[10px] font-bold ${dep.is_deprecated?"text-amber-600":"text-emerald-600"}`}>{dep.is_deprecated?"Yes":"No"}</span>
                            </div>
                          </div>
                        </div>

                        {/* License */}
                        <div>
                          <p className="text-[10px] font-black uppercase tracking-widest text-gray-400 mb-2">License</p>
                          <span className="text-[10px] font-bold px-2 py-1 rounded-lg border"
                            style={{ background:LICENSE_STYLE[dep.license_risk].bg, color:LICENSE_STYLE[dep.license_risk].text, borderColor:LICENSE_STYLE[dep.license_risk].border }}>
                            {dep.license_spdx ?? "Unknown"}
                          </span>
                          {dep.license_note && <p className="text-[10px] text-gray-500 mt-1.5 leading-relaxed">{dep.license_note}</p>}
                        </div>
                      </div>
                    </div>

                    {/* Metadata row */}
                    <div className="flex items-center gap-4 flex-wrap pt-1 border-t border-gray-100">
                      <span className="text-[10px] text-gray-500">Found in: <span className="font-mono font-semibold">{dep.file_path.split("/").pop()}</span></span>
                      <span className="text-[10px] text-gray-500">Repo: {dep.repo.split("/").pop()} · PR #{dep.pr_number}</span>
                      {dep.is_transitive && <span className="text-[10px] text-gray-500">Pulled by: <span className="font-mono font-semibold">{dep.pulled_by}</span></span>}
                      <span className="text-[10px] text-gray-500">AI-introduced: {dep.ai_introduced?"Yes":"Unclear"}</span>
                      {dep.version_used && <span className="text-[10px] font-mono text-rose-600 bg-rose-50 px-1.5 py-0.5 rounded">{dep.version_used}</span>}
                      {dep.latest_version && <span className="text-[10px] font-mono text-emerald-600 bg-emerald-50 px-1.5 py-0.5 rounded">→ {dep.latest_version}</span>}
                      {dep.scope && <span className="text-[10px] text-gray-500">Scope: {dep.scope === "dev" ? "development only" : "runtime"}</span>}
                    </div>
                    {dep.version_source && (
                      <p className="text-[10px] text-gray-500 -mt-2">{versionSourceText(dep)}</p>
                    )}

                    {/* Fix */}
                    {dep.fix && (
                      <div>
                        <div className="flex items-center justify-between mb-1.5">
                          <p className="text-[10px] font-black uppercase tracking-widest text-gray-400">Remediation</p>
                          <button onClick={() => copy(dep.fix!, `fix-${dep.id}`)}
                            className="text-[9px] font-bold text-indigo-600 bg-indigo-50 px-2 py-0.5 rounded border border-indigo-100 hover:bg-indigo-100">
                            {copied === `fix-${dep.id}` ? "Copied ✓" : "Copy"}
                          </button>
                        </div>
                        <div data-dark="" className="bg-gray-900 rounded-xl px-4 py-3">
                          <code className="text-xs text-emerald-400 font-mono">{dep.fix}</code>
                        </div>
                      </div>
                    )}

                    {/* External links */}
                    <div className="flex items-center gap-2 flex-wrap">
                      {dep.cve && (
                        <a href={`https://nvd.nist.gov/vuln/detail/${dep.cve}`} target="_blank" rel="noopener noreferrer"
                          className="text-[10px] font-bold text-indigo-600 bg-indigo-50 border border-indigo-100 px-2.5 py-1 rounded-lg hover:bg-indigo-100 transition-colors">
                          {dep.cve} on NVD ↗
                        </a>
                      )}
                      {dep.cve && (
                        <a href={`https://github.com/advisories?query=${dep.cve}`} target="_blank" rel="noopener noreferrer"
                          className="text-[10px] font-bold text-gray-600 bg-gray-50 border border-gray-200 px-2.5 py-1 rounded-lg hover:bg-gray-100 transition-colors">
                          GitHub Advisory ↗
                        </a>
                      )}
                    </div>
                  </div>
                )}
              </div>
            );
          })}
        </div>

        {/* Footer note */}
        <div className="animate-fade-up flex items-start gap-3 bg-violet-50 border border-violet-100 rounded-xl px-4 py-3">
          <svg className="shrink-0 mt-0.5 text-violet-500" width="13" height="13" viewBox="0 0 24 24" fill="none" stroke="currentColor" strokeWidth="2.5" strokeLinecap="round" strokeLinejoin="round">
            <circle cx="12" cy="12" r="10"/><line x1="12" y1="8" x2="12" y2="12"/><line x1="12" y1="16" x2="12.01" y2="16"/>
          </svg>
          <p className="text-xs text-violet-800 leading-relaxed">
            <span className="font-bold">How it works:</span> Imports are parsed from real scanned file content across Python, TypeScript, JS, Go, Java, Rust, Ruby, C# and PHP.
            Each import is cross-referenced live against OSV.dev (CVE/GHSA vulnerability data) and the npm registry (license data), plus a curated list of hallucinated/typosquatted/unmaintained packages OSV can't know about.
            SBOM exports are generated in SPDX 2.3 and CycloneDX 1.5 format.
          </p>
        </div>
      </div>
      </PageSkeleton>
    </AuthGuard>
  );
}
