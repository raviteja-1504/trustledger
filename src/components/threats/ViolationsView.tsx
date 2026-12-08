"use client";

import { csvLine } from "@/lib/csv";
import { useState, useMemo, useEffect, useCallback, useRef } from "react";
import Link from "next/link";
import AuthGuard from "@/components/AuthGuard";
import PageSkeleton from "@/components/PageSkeleton";
import InfoTooltip from "@/components/InfoTooltip";
import { useToastHelpers } from "@/lib/toast";
import CodeViewer from "@/components/CodeViewer";
import { api } from "@/lib/api";
import { readSeed } from "@/lib/offlineData";
import type { DashboardData, FileResult, ScanResult } from "@/types";
import { patchDataWithAttestations } from "@/lib/trustScore";
import { authedFetch, isSeedMode } from "@/lib/useRealData";
import { readLocalStatuses } from "@/lib/localStatuses";
import { assigneeFor, canAttestSeverity, detailsFromOverrides, fetchServerOverrides, invalidateServerStatuses, localDetailUploads, type OverridePatch, type ServerOverride, type TeamMember } from "@/lib/violationStatuses";
import { useViolationsRealtime } from "@/lib/realtime";
import { useAuth } from "@/lib/auth";
import { useRole } from "@/lib/roles";
import { fileReviewHref } from "@/lib/reviewLinks";
import { deriveViolations, type Violation, type VSeverity, type VType, type VStatus } from "@/lib/violations";
import { realReachability, REACH_COLORS, REACH_LABEL, realRemediationUrgency, URGENCY_COLORS, URGENCY_LABEL } from "@/lib/signalClassification";



// ── Inline Code Review ─────────────────────────────────────────────────────────

const SIGNAL_DESC: Record<string, string> = {
  // Security vulnerabilities
  "sql-injection":         "f-string or string concatenation in SQL query — bypasses parameterization, enables data exfiltration",
  "hardcoded-secret":      "API key, password, or cryptographic secret embedded directly in source code",
  "eval-exec":             "User-controlled input passed to eval()/exec() — arbitrary server-side code execution risk",
  "jwt-none-alg":          "JWT library configured to accept 'none' algorithm — allows forging any token without signature",
  "command-injection":     "User input interpolated into shell command string — OS command injection risk",
  "path-traversal":        "File path constructed from user input without sanitization — directory traversal risk",
  "xxe-injection":         "XML parser configured with external entity expansion enabled — XXE attack vector",
  "insecure-deserialize":  "Untrusted data passed to pickle/unserialize — arbitrary object injection risk",
  "hallucinated-method-call": "Call to a non-existent method on a built-in array/object/string — AI-generated code invented an API that will throw at runtime",
  "license-header-contamination": "An SPDX identifier, license header, or third-party copyright notice was found in this file — may indicate code copied from a licensed source",
  "ai-blast-radius": "An AI-generated file that's imported by other files in this PR and/or sits in a sensitive area (payment, auth, webhooks) — risk compounds with reach",
  "file-inclusion": "Request-derived value passed to PHP include/require — allows local (and, if allow_url_include is on, remote) file inclusion",
  "weak-signing-secret": "JWT/session signing key is a hardcoded literal — anyone with repo access can forge valid tokens",
  "privilege-escalation": "A role, admin flag or permission is taken from the request and stored — a user can grant themselves higher privileges",
  "resource-exhaustion": "Memory or work sized by the request with no upper bound, or a huge request body limit — one request can exhaust the server",
  "insecure-permissions": "A file or directory is made writable by every user on the system, or the umask is cleared",
  "graphql-introspection-enabled": "GraphQL introspection/IDE (GraphiQL/Playground) is explicitly enabled — exposes the complete schema for attacker reconnaissance",
  "bola-identity-mismatch": "Caller identity was established via a token/session check, then a write used a different identifier with no ownership comparison nearby",
  "bola-missing-ownership-check": "A Spring @PathVariable/@RequestParam-sourced identifier reaches a repository/map lookup with no @PreAuthorize/@Secured/@RolesAllowed and no identity comparison anywhere in the method",
  "plaintext-password-storage": "Password assigned directly from request input with no hashing function anywhere on the line",
  "debug-mode-enabled": "Framework debug mode is explicitly enabled — exposes stack traces, source code, and (Werkzeug) an interactive RCE console",

  // AI provenance signals
  "ai-comment-pattern":    "Comment verbosity and phrasing match GitHub Copilot / ChatGPT output signatures — over-explained, instructional tone",
  "structural-uniformity": "All code blocks at exactly 4-space indent with no human variation — indicates AI copy-paste without editing",
  "comment-density":       "Comment-to-code ratio exceeds 35% — typical of AI output that documents every obvious statement",
  "identifier-entropy":    "Variable names are generic (data, result, item, obj) — AI models default to low-entropy identifiers",
  "boilerplate-pattern":   "Highly repetitive try-catch or validation blocks — AI generates defensive boilerplate without context",
};

const SEV_SIGNAL: Record<string, string> = {
  "sql-injection":"#7c3aed","hardcoded-secret":"#ef4444","eval-exec":"#ef4444",
  "jwt-none-alg":"#f97316","ai-comment-pattern":"#94a3b8",
  "structural-uniformity":"#f59e0b","comment-density":"#94a3b8","identifier-entropy":"#f59e0b",
  "hallucinated-method-call":"#f59e0b","license-header-contamination":"#f59e0b","ai-blast-radius":"#f59e0b",
  "file-inclusion":"#f97316","weak-signing-secret":"#7c3aed","graphql-introspection-enabled":"#f59e0b","bola-identity-mismatch":"#f97316","bola-missing-ownership-check":"#f97316","plaintext-password-storage":"#f97316","debug-mode-enabled":"#f97316",
};

interface InlineCodeReviewProps {
  scanId: string;
  filePath: string;
  onResolve: () => void;
  onReopen: () => void;
  /** Whether the viewer's role may sign this file off; otherwise the button only opens the file. */
  canAttest: boolean;
}

// Derive risk indicators from file content — used when backend scan is unavailable
function detectIndicators(content: string): string[] {
  const found: string[] = [];
  const lower = content.toLowerCase();

  // Security vulnerabilities (high confidence — exact pattern matches)
  if (/['"]\s*\+\s*\w+|f["'].*{.*}\s*(?:where|from|insert|select|delete)/i.test(content) ||
      /execute\s*\(.*\+|cursor\.execute\s*\(.*%\s*\(/i.test(content))             found.push("sql-injection");

  if (/eval\s*\(|exec\s*\(|new Function\s*\(/i.test(content))                     found.push("eval-exec");

  if (/algorithms.*none|"none"\s*,|'none'\s*,|verify\s*=\s*False/i.test(content)) found.push("jwt-none-alg");

  if (/(sk_live|sk_test|AKIA|ghp_|SG\.|AIza|xoxb-|-----BEGIN.*(PRIVATE|RSA))/i.test(content) ||
      /(password|secret|api_key|token)\s*=\s*["'][^"']{8,}["']/i.test(content))   found.push("hardcoded-secret");

  if (/subprocess\.(call|run|Popen).*shell\s*=\s*True|os\.system\s*\(.*\+/i.test(content)) found.push("command-injection");

  if (/open\s*\([^)]*\.\.\//i.test(content) ||
      /path\.join\s*\(.*request|send_file\s*\(.*request/i.test(content))           found.push("path-traversal");

  // AI provenance signals (statistical — less precise, use content analysis)
  const lines = content.split("\n").filter(l => l.trim().length > 0);
  if (lines.length > 10) {
    // Comment density: >30% lines are pure comments
    const commentLines = lines.filter(l => /^\s*(#|\/\/|\/\*|\*|"""|''')/.test(l)).length;
    if (commentLines / lines.length > 0.30) found.push("comment-density");

    // Structural uniformity: >80% of indented lines use the SAME indent step
    const indents = lines.map(l => l.match(/^(\s+)/)?.[1]?.length ?? 0).filter(n => n > 0);
    const positiveIndents = indents.filter(n => n > 0);
    if (positiveIndents.length > 5) {
      const step = Math.min(...positiveIndents);   // safe — array is non-empty
      const uniform = step > 0 ? positiveIndents.filter(n => n % step === 0).length / positiveIndents.length : 0;
      if (uniform > 0.90 && step === 4) found.push("structural-uniformity");
    }

    // AI comment phrases — over-explained, instructional tone
    const aiPhrases = /(this function|this method|this class|initialize the|here we|note that|step [0-9]+:|# first,|# then,|# finally,|helper function|utility function)/i;
    const aiCommentCount = lines.filter(l => /^\s*(#|\/\/)/.test(l) && aiPhrases.test(l)).length;
    if (aiCommentCount >= 2) found.push("ai-comment-pattern");

    // Low identifier entropy — check for generic names
    const genericNames = /(^|\s)(data|result|response|value|item|element|temp|obj|arr|lst|num|str|val|ret|res)\s*=/gi;
    const matches = content.match(genericNames);
    if (matches && matches.length >= 3) found.push("identifier-entropy");
  }

  return Array.from(new Set(found));
}

/** One download per scan for a minute: expanding several violations of the same scan used to fetch the whole scan
 *  (every file's source) once per violation. */
const SCAN_MEMO_MS = 60_000;
const scanMemo = new Map<string, { at: number; scan: Promise<ScanResult> }>();
function getScanOnce(scanId: string): Promise<ScanResult> {
  const hit = scanMemo.get(scanId);
  if (hit && Date.now() - hit.at < SCAN_MEMO_MS) return hit.scan;
  const scan = api.getScan(scanId);
  scanMemo.set(scanId, { at: Date.now(), scan });
  scan.catch(() => { if (scanMemo.get(scanId)?.scan === scan) scanMemo.delete(scanId); });
  return scan;
}

function InlineCodeReview({ scanId, filePath, onResolve, onReopen, canAttest }: InlineCodeReviewProps) {
  const [copied, setCopied] = useState(false);
  const [file, setFile] = useState<FileResult | null>(null);
  const [loading, setLoading] = useState(true);

  useEffect(() => {
    let active = true;
    setLoading(true);
    getScanOnce(scanId)
      .then(result => {
        if (!active) return;
        setFile(result.files.find(f => f.file_path === filePath) ?? null);
      })
      .catch(() => { if (active) setFile(null); })
      .finally(() => { if (active) setLoading(false); });
    return () => { active = false; };
  }, [scanId, filePath]);

  const content = file?.content
    ?? `# File: ${filePath}\n# Content preview not available.\n# Click "Full PR view" to review this file in context.`;
  const lang = filePath.endsWith(".ts") || filePath.endsWith(".tsx") ? "typescript" : "python";
  const aiPct = file ? Math.round(file.ai_percentage * 100) : null;
  const indicators = file?.risk_indicators?.length ? file.risk_indicators : detectIndicators(content);

  if (loading) {
    return (
      <div className="border-t border-gray-100 px-5 py-8 text-center">
        <p className="text-xs text-gray-400">Loading file content…</p>
      </div>
    );
  }

  return (
    <div className="border-t border-gray-100">
      {/* Reviewer header */}
      <div className="flex items-center justify-between px-5 py-3"
        style={{ background:"linear-gradient(90deg,rgba(245,158,11,0.16),rgba(245,158,11,0.05))" }}>
        <div className="flex items-center gap-2.5">
          <div className="w-2 h-2 rounded-full bg-amber-500" />
          <span className="text-xs font-bold text-amber-800">Under Review</span>
          <span className="text-[10px] text-amber-700 font-mono bg-amber-100 px-2 py-0.5 rounded">
            {filePath.split("/").pop()}
          </span>
          <span className="text-[10px] text-amber-700">
            {aiPct !== null ? `${aiPct}% AI evidence · ` : ""}{lang}
          </span>
        </div>
        <div className="flex items-center gap-2">
          <button
            onClick={() => { navigator.clipboard.writeText(content).catch(() => {}); setCopied(true); setTimeout(() => setCopied(false), 2000); }}
            className="text-[10px] font-semibold text-gray-500 hover:text-gray-700 bg-white border border-gray-200 px-2 py-1 rounded-lg transition-colors">
            {copied ? "Copied ✓" : "Copy code"}
          </button>
          <Link href={`/pr/${scanId}`} target="_blank"
            className="text-[10px] font-bold text-indigo-600 bg-indigo-50 hover:bg-indigo-100 border border-indigo-100 px-2 py-1 rounded-lg transition-colors flex items-center gap-1">
            Full PR view →
          </Link>
        </div>
      </div>

      {/* Risk signals */}
      {indicators.length > 0 && (
        <div className="px-5 py-3 flex flex-wrap gap-2 border-b border-gray-100"
          style={{ background:"rgba(59,130,246,0.14)" }}>
          <span className="text-[9px] font-black uppercase tracking-wider text-gray-400 self-center">Detected signals:</span>
          {indicators.map(sig => {
            const instances = (file?.indicators ?? []).filter(i => i.id === sig);
            const reach = realReachability(instances);
            const urgency = realRemediationUrgency(instances);
            return (
              <span key={sig} className="flex items-center gap-1 text-[10px] font-bold px-2 py-0.5 rounded-full"
                style={{ background:`${SEV_SIGNAL[sig] ?? "#94a3b8"}15`, color: SEV_SIGNAL[sig] ?? "#94a3b8", border:`1px solid ${SEV_SIGNAL[sig] ?? "#94a3b8"}30` }}>
                <span className="w-1.5 h-1.5 rounded-full" style={{ background: SEV_SIGNAL[sig] ?? "#94a3b8" }} />
                {sig} — {SIGNAL_DESC[sig] ?? sig}
                {reach !== "unknown" && (
                  <span className={`ml-1 px-1.5 py-px rounded-md ring-1 uppercase ${REACH_COLORS[reach].badge}`}>
                    {REACH_LABEL[reach]}
                  </span>
                )}
                {urgency !== null && (
                  <span className={`ml-1 px-1.5 py-px rounded-md ring-1 uppercase ${URGENCY_COLORS[urgency].badge}`}>
                    {URGENCY_LABEL[urgency]}
                  </span>
                )}
              </span>
            );
          })}
        </div>
      )}

      {/* Code viewer */}
      <div className="px-5 py-3">
        <CodeViewer
          code={content}
          language={lang}
          filename={filePath}
          indicators={file?.indicators}
          riskIndicators={indicators}
          maxHeight="320px"
        />
      </div>

      {/* Reviewer action bar */}
      <div className="flex items-center justify-between px-5 py-3 border-t border-gray-100"
        style={{ background:"rgba(59,130,246,0.14)" }}>
        <p className="text-[10px] text-gray-400 max-w-sm leading-relaxed">
          {canAttest
            ? <>Reviewed it and it&apos;s acceptable? Attest it — a signed review that unblocks the merge. Close it without review only for a false alarm or a file fixed in a later commit.</>
            : <>A reviewer has to sign this file off; your role can&apos;t attest it. Open it in the PR to see the findings and fix them.</>}
        </p>
        <div className="flex items-center gap-2 shrink-0">
          <button onClick={onReopen}
            className="px-3 py-2 text-xs font-semibold text-gray-500 hover:text-gray-700 rounded-lg hover:bg-gray-100 transition-colors">
            Re-open
          </button>
          <button onClick={onResolve}
            title="The file doesn't count as attested and its merge stays blocked."
            className="px-3 py-2 text-xs font-semibold text-emerald-700 bg-emerald-50 border border-emerald-200 rounded-lg hover:bg-emerald-100 transition-colors">
            Close without review
          </button>
          <Link href={fileReviewHref(scanId, filePath, canAttest)}
            className="flex items-center gap-1.5 px-4 py-2 text-sm font-bold text-white rounded-xl transition-all active:scale-[0.98] bg-indigo-600 hover:bg-indigo-700">
            <svg width="13" height="13" viewBox="0 0 24 24" fill="none" stroke="currentColor" strokeWidth="2.5" strokeLinecap="round" strokeLinejoin="round"><path d="M12 22s8-4 8-10V5l-8-3-8 3v7c0 6 8 10 8 10z"/></svg>
            {canAttest ? "Attest" : "Open in PR"}
          </Link>
        </div>
      </div>
    </div>
  );
}

// ── Persistence ────────────────────────────────────────────────────────────────

// Status, assignee, note and escalation all live server-side in violation_overrides (/api/violation-status), so
// every device shows the same. These browser keys held assignee/note/escalation before that; whatever is still in
// them is uploaded once (for violations the server has nothing for) and then removed -- see migrateLocalDetails.
const ASSIGNEE_KEY = "tl_violation_assignees";

function notifyBadgeSync() {
  if (typeof window !== "undefined") {
    invalidateServerStatuses();
    window.dispatchEvent(new Event("tl:badge"));
    window.dispatchEvent(new Event("tl:attestation"));
  }
}

function readLocalDetails() {
  const obj = (k: string) => { try { const v = JSON.parse(localStorage.getItem(k) ?? "{}"); return v && typeof v === "object" && !Array.isArray(v) ? v as Record<string, string> : {}; } catch { return {}; } };
  let escalated: string[] = [];
  try { const v = JSON.parse(localStorage.getItem(ESCALATE_KEY) ?? "[]"); if (Array.isArray(v)) escalated = v; } catch { /* none */ }
  return { assignees: obj(ASSIGNEE_KEY), notes: obj(NOTES_KEY), escalated };
}

// ── Helpers ─────────────────────────────────────────────────────────────────────

const SEV_STYLE: Record<VSeverity, { bg:string; text:string; border:string; dot:string }> = {
  CRITICAL: { bg:"rgba(139,92,246,0.12)", text:"#c4b5fd", border:"rgba(139,92,246,0.38)", dot:"#7c3aed" },
  HIGH:     { bg:"rgba(245,158,11,0.17)", text:"#fdba74", border:"rgba(245,158,11,0.38)", dot:"#f97316" },
  MEDIUM:   { bg:"rgba(234,179,8,0.24)", text:"#fdba74", border:"rgba(234,179,8,0.38)", dot:"#f59e0b" },
};

const STATUS_STYLE: Record<VStatus, { bg:string; text:string; border:string; label:string }> = {
  open:       { bg:"rgba(239,68,68,0.12)", text:"#fda4af", border:"rgba(244,63,94,0.38)", label:"Open"       },
  in_review:  { bg:"rgba(234,179,8,0.12)", text:"#fdba74", border:"rgba(234,179,8,0.38)", label:"In Review"  },
  resolved:   { bg:"rgba(34,197,94,0.12)", text:"#86efac", border:"rgba(34,197,94,0.38)", label:"Resolved"   },
};

const TYPE_LABELS: Record<VType, string> = {
  unattested_critical: "Unattested Critical",
  unattested_high:     "Unattested High",
  unattested_medium:   "Unattested Medium",
  ai_threshold:        "AI Threshold",
  no_reviewer:         "Low Coverage",
  deploy_blocked:      "Deploy Blocked",
  sla_breach:          "SLA Breach",
};

function timeAgo(iso: string) {
  const s = Math.floor((Date.now() - new Date(iso).getTime()) / 1000);
  if (s < 3600)  return `${Math.floor(s/60)}m ago`;
  if (s < 86400) return `${Math.floor(s/3600)}h ago`;
  return `${Math.floor(s/86400)}d ago`;
}

// ── Page ────────────────────────────────────────────────────────────────────────

const NOTES_KEY     = "tl_violation_notes";
const ESCALATE_KEY  = "tl_violation_escalations";

// Per-type remediation checklist
const REMEDIATION: Record<VType, string[]> = {
  unattested_critical: [
    "Open the PR and review all CRITICAL-flagged files",
    "Confirm no hardcoded secrets, eval(), or SQL injection patterns",
    "Verify AI content percentage matches expected level",
    "Assign a designated security reviewer in the PR",
    "Attest each file on its PR — the signed review clears this violation and unblocks the merge",
    "Only use 'Close without review' for a false alarm or a file fixed in a later commit (the merge stays blocked)",
  ],
  unattested_high:     [
    "Review the HIGH-risk file in the PR detail view",
    "Check risk indicators: hardcoded secrets, JWT bypass, eval/exec",
    "Confirm file purpose is understood and risk is acceptable",
    "Attest the file via the PR review page",
  ],
  unattested_medium:   [
    "Review the MEDIUM-risk file in the PR detail view",
    "Confirm the AI-generated sections are intentional and understood",
    "Attest the file before the next quarterly review deadline",
  ],
  ai_threshold:        [
    "Review the repo's AI-generated code percentage in Analytics",
    "Identify which recent PRs pushed AI% above the threshold",
    "Require dual-reviewer attestation for all new PRs in this repo",
    "Consider adding an AI content gate to the CI pipeline",
  ],
  no_reviewer:         [
    "Identify unreviewed files in the repo's PR history",
    "Assign designated reviewers to the repo in Settings",
    "Work through the backlog using the Violations filter by repo",
    "Set a recurring review schedule to prevent recurrence",
  ],
  deploy_blocked:      [
    "Navigate to the Violations page and filter by the blocked repo",
    "Attest all CRITICAL and HIGH files to unblock deployment",
    "Verify attestation rate reaches 100% for the deploy window",
    "Re-trigger the CI/CD pipeline once all attestations are complete",
  ],
  sla_breach:          [
    "Immediately escalate to the security lead",
    "Document the reason for the SLA breach in the violation notes",
    "Attest or accept the risk with CISO sign-off",
    "File a post-incident review within 48h of resolution",
  ],
};

interface RecentScan {
  id: string;
  repo_full_name: string;
  pr_number: number | null;
  overall_risk: string;
  file_count: number;
  created_at: string;
  triggered_by: string | null;
}

export default function ViolationsView() {
  const { success, info, error: toastError } = useToastHelpers();

  // The org's own ticket tracker (Settings → Integrations), if one is connected: violations can be sent to it.
  const [tracker, setTracker] = useState<"jira" | "linear" | null>(null);
  const [tickets, setTickets] = useState<Record<string, { key: string; url: string }>>({});
  const [ticketBusy, setTicketBusy] = useState<string | null>(null);
  useEffect(() => {
    if (isSeedMode()) return;
    authedFetch<{ integrations: { provider: "jira" | "linear"; connected: boolean }[] }>("/api/integrations/ticket/config")
      .then(r => setTracker((Array.isArray(r?.integrations) ? r.integrations : []).find(i => i.connected)?.provider ?? null))
      .catch(() => {});
  }, []);
  async function createTicketFor(v: Violation) {
    if (!tracker || ticketBusy) return;
    setTicketBusy(v.id);
    try {
      const priority = v.severity === "CRITICAL" ? "highest" : v.severity === "HIGH" ? "high" : "medium";
      const r = await authedFetch<{ ticket_key: string; ticket_url: string }>("/api/integrations/ticket", { method: "POST", body: JSON.stringify({
        provider: tracker, title: `[TrustLedger] ${v.title}${v.file ? ` — ${v.file.split("/").pop()}` : ""}`.slice(0, 255),
        description: v.description, priority, violation_id: v.id, scan_id: v.scan_id, file_path: v.file, repo: v.repo, risk_score: v.severity,
      }) });
      setTickets(t => ({ ...t, [v.id]: { key: r.ticket_key, url: r.ticket_url } }));
      success("Ticket created", `${r.ticket_key} in ${tracker === "jira" ? "Jira" : "Linear"}.`);
    } catch (e) {
      toastError("Couldn't create the ticket", e instanceof Error ? e.message : "Please try again.");
    } finally {
      setTicketBusy(null);
    }
  }
  const { profile } = useAuth();
  const { canAttestRisk } = useRole();
  const [data,         setData]         = useState<DashboardData | null>(null);
  const [loading,      setLoading]      = useState(true);
  const [statuses,     setStatuses]     = useState<Record<string, VStatus>>({});
  const [assignees,    setAssignees]    = useState<Record<string, string>>({});
  const [notes,        setNotes]        = useState<Record<string, string>>({});
  const [escalated,    setEscalated]    = useState<Set<string>>(new Set());
  const [selected,     setSelected]     = useState<Set<string>>(new Set());
  const [teamMembers,  setTeamMembers]  = useState<TeamMember[]>([]);
  // The server's overrides as loaded: assignees are looked up across scans of the same file (assigneeFor).
  const [serverOverrides, setServerOverrides] = useState<Record<string, ServerOverride>>({});
  const [mineOnly,     setMineOnly]     = useState(false);
  const [expandedNote, setExpandedNote] = useState<string | null>(null);
  const [filterSev,    setFilterSev]    = useState<VSeverity | "all">("all");
  const [filterStat,   setFilterStat]   = useState<VStatus | "all">("open");
  const [filterRepo,   setFilterRepo]   = useState("all");
  const [reviewingId,  setReviewingId]  = useState<string | null>(null);
  const [refreshing,   setRefreshing]   = useState(false);
  const [lastRefreshed,setLastRefreshed]= useState<Date | null>(null);
  const [loadError,    setLoadError]    = useState<string | null>(null);
  const [recentScans,  setRecentScans]  = useState<RecentScan[]>([]);

  // Status, assignee, note and escalation come from the server (violation_overrides, see
  // api/violation-status/route.ts), so they're identical on every device. Demo mode keeps them in the browser.
  const applyOverrides = useCallback((o: Record<string, ServerOverride>) => {
    const next: Record<string, VStatus> = {};
    for (const [id, v] of Object.entries(o)) next[id] = v.status as VStatus;
    setStatuses(next);
    setServerOverrides(o);
    const d = detailsFromOverrides(o);
    setAssignees(d.assignees); setNotes(d.notes); setEscalated(d.escalated);
  }, []);

  const fetchStatuses = useCallback(async () => {
    if (isSeedMode()) {
      const l = readLocalDetails();
      setAssignees(l.assignees); setNotes(l.notes); setEscalated(new Set(l.escalated));
      return;
    }
    if (!profile?.org_id) return;
    let server: Record<string, ServerOverride>;
    try { server = await fetchServerOverrides(); } catch { return; /* offline — keep whatever's currently shown */ }
    applyOverrides(server);
    // One-time move of details this browser held before they were stored server-side.
    const uploads = localDetailUploads(server, readLocalDetails());
    if (uploads.length === 0) { [ASSIGNEE_KEY, NOTES_KEY, ESCALATE_KEY].forEach(k => { try { localStorage.removeItem(k); } catch {} }); return; }
    const ok = await Promise.all(uploads.map(u => authedFetch("/api/violation-status", { method: "PATCH", body: JSON.stringify(u) }).then(() => true, () => false)));
    if (ok.every(Boolean)) {
      [ASSIGNEE_KEY, NOTES_KEY, ESCALATE_KEY].forEach(k => { try { localStorage.removeItem(k); } catch {} });
      invalidateServerStatuses();
      fetchServerOverrides().then(applyOverrides, () => {});
    }
  }, [profile?.org_id, applyOverrides]);

  useEffect(() => { fetchStatuses(); }, [fetchStatuses]);
  // Changes made on another device or tab: pick them up when this tab regains focus or another page signals one.
  useEffect(() => {
    const on = () => { invalidateServerStatuses(); fetchStatuses(); };
    window.addEventListener("focus", on);
    window.addEventListener("tl:attest-complete", on);
    return () => { window.removeEventListener("focus", on); window.removeEventListener("tl:attest-complete", on); };
  }, [fetchStatuses]);

  // Fetch real team members for the reviewer dropdown
  useEffect(() => {
    if (!profile?.org_id) return;
    authedFetch<{ members: TeamMember[] }>("/api/team")
      .then(r => setTeamMembers((r.members ?? []).filter(m => m.email)))
      .catch(() => {});
  }, [profile?.org_id]);

  const fetchData = useCallback(async (spinner = false) => {
    if (spinner) setRefreshing(true);
    const seed = readSeed();
    if (seed) { setData(seed); setLoadError(null); setLastRefreshed(new Date()); setLoading(false); if (spinner) setRefreshing(false); return; }
    try {
      const [d, scansResp] = await Promise.all([
        api.dashboard(profile?.org_slug ?? "org", 90),
        profile?.org_id
          ? authedFetch<{ scans: RecentScan[] }>("/api/scans?limit=5").catch(() => ({ scans: [] }))
          : Promise.resolve({ scans: [] }),
      ]);
      setData(d);
      setRecentScans(scansResp.scans ?? []);
      setLoadError(null); setLastRefreshed(new Date());
    } catch (e) {
      setData(null);
      setLoadError(e instanceof Error ? e.message : "Failed to load violations data");
    }
    setLoading(false); if (spinner) setRefreshing(false);
  // eslint-disable-next-line react-hooks/exhaustive-deps
  }, [profile?.org_id]);

  // Initial fetch + 3min drift safety-net poll (skipped while tab is hidden).
  // useViolationsRealtime below already gives instant updates on DB changes.
  useEffect(() => {
    fetchData();
    const id = setInterval(() => { if (!document.hidden) fetchData(); }, 180_000);
    const onFocus = () => fetchData();
    window.addEventListener("focus", onFocus);
    return () => { clearInterval(id); window.removeEventListener("focus", onFocus); };
  // eslint-disable-next-line react-hooks/exhaustive-deps
  }, []);

  // Immediate refresh when PR page attestAll() completes
  useEffect(() => {
    const onDone = () => fetchData(false);
    window.addEventListener("tl:attest-complete", onDone);
    return () => window.removeEventListener("tl:attest-complete", onDone);
  // eslint-disable-next-line react-hooks/exhaustive-deps
  }, []);

  // Realtime: refresh when violations table changes in DB
  useViolationsRealtime(profile?.org_id, () => fetchData(false));

  // Write violation status through to the server. This is now the only
  // place status is persisted -- no localStorage fallback -- so a failure
  // must roll the UI back to what the server actually has, rather than
  // leaving it showing a change that never took effect.
  const syncViolationToAPI = useCallback(async (violation_id: string, status: VStatus, extra: Omit<OverridePatch, "violation_id" | "status"> = {}) => {
    if (!profile?.org_id) throw new Error("no org");
    await authedFetch("/api/violation-status", {
      method: "PATCH",
      body:   JSON.stringify({ violation_id, status, ...extra }),
    });
    invalidateServerStatuses();
  }, [profile?.org_id]);

  // Derive violations from live data, apply persisted statuses.
  // Active violations come from patched data (resolved files removed, repo rates correct).
  // Resolved violations are re-added from unpatched data so the "Resolved" tab shows them.
  const violations = useMemo<(Violation & { status: VStatus; assignee?: string; assigneeFrom?: string })[]>(() => {
    if (!data) return [];
    const raw     = data;
    // Server statuses plus this tab's just-made sign-offs (demo data: the browser's own).
    const active  = deriveViolations(patchDataWithAttestations(raw, isSeedMode() ? undefined : { ...statuses, ...readLocalStatuses() }), statuses);
    const activeIds = new Set(active.map(v => v.id));

    // Violations that patchData removed (resolved files) — add them back for history
    const resolvedExtras = deriveViolations(raw, statuses)
      .filter(v => !activeIds.has(v.id) && statuses[v.id] === "resolved");

    return [...active, ...resolvedExtras].map(v => {
      // This violation's own assignee (including one just changed here, "" = removed), else the newest one set on
      // the same file in an earlier scan of the repo -- a new push re-keys the violation.
      const carried = v.id in assignees ? null : assigneeFor(v.id, v.repo, v.file, serverOverrides);
      return {
        ...v,
        status:   (statuses[v.id] as VStatus) ?? "open",
        assignee: (v.id in assignees ? assignees[v.id] : carried?.email) || undefined,
        assigneeFrom: carried && carried.from !== v.id ? carried.from : undefined,
      };
    });
  }, [data, statuses, assignees, serverOverrides]);

  function setStatus(id: string, status: VStatus) {
    const prev = statuses;
    setStatuses({ ...statuses, [id]: status });
    notifyBadgeSync();
    syncViolationToAPI(id, status).catch(() => {
      setStatuses(prev);
      toastError("Couldn't save", "That status change didn't reach the server — please try again.");
    });
    if (status === "in_review") {
      // Clear any hide override so the code panel auto-opens
      if (reviewingId === `hide::${id}`) setReviewingId(null);
      setFilterStat("in_review");
      info("Review started", "Code panel opened below — review and mark resolved when done.");
    }
    else if (status === "resolved") {
      setReviewingId(null);
      setFilterStat("open");
      success("Violation resolved", "Status updated and saved.");
    }
    else if (status === "open") { info("Re-opened", "Violation moved back to open status."); }
  }

  // Assignee / note / escalation: saved to the server (demo mode: this browser). The status sent is the current one,
  // and the server only writes the fields sent, so nothing else about the violation changes. A failed save rolls
  // the screen back to what the server has.
  function saveDetail(id: string, extra: Omit<OverridePatch, "violation_id" | "status">, localKey: string, localValue: unknown, rollback: () => void) {
    if (isSeedMode()) { try { localStorage.setItem(localKey, JSON.stringify(localValue)); } catch {} return; }
    syncViolationToAPI(id, statuses[id] ?? "open", extra).catch(() => {
      rollback();
      toastError("Couldn't save", "That change didn't reach the server — please try again.");
    });
  }

  // The note box saves as you type: one request once typing pauses, not one per keystroke.
  const noteTimers = useRef(new Map<string, ReturnType<typeof setTimeout>>());
  useEffect(() => () => { noteTimers.current.forEach(clearTimeout); }, []);
  function saveNote(id: string, text: string) {
    const prev = notes;
    const next = { ...notes, [id]: text };
    setNotes(next);
    const t = noteTimers.current.get(id);
    if (t) clearTimeout(t);
    noteTimers.current.set(id, setTimeout(() => {
      noteTimers.current.delete(id);
      saveDetail(id, { note: text.slice(0, 2000) }, NOTES_KEY, next, () => setNotes(prev));
    }, 800));
  }

  function toggleEscalate(id: string) {
    const prev = escalated;
    const next = new Set(Array.from(escalated));
    const on = !next.has(id);
    // Nothing is sent anywhere: escalation marks the violation for attention here and records it in the audit log.
    if (on) { next.add(id);    success("Escalated", "Marked for attention and recorded in the audit trail."); }
    else    { next.delete(id); info("Escalation removed", "Violation de-escalated."); }
    setEscalated(next);
    saveDetail(id, { escalated: on }, ESCALATE_KEY, Array.from(next), () => setEscalated(prev));
  }

  function setAssignee(id: string, email: string, carriedFrom?: string) {
    const prev = assignees;
    const next = { ...assignees, [id]: email };
    setAssignees(next);
    saveDetail(id, { assigned_email: email }, ASSIGNEE_KEY, next, () => setAssignees(prev));
    // An assignee carried over from an earlier scan of the file lives on that scan's violation: clear it there too,
    // or it would be carried straight back.
    if (!email && carriedFrom && serverOverrides[carriedFrom]) {
      authedFetch("/api/violation-status", { method: "PATCH",
        body: JSON.stringify({ violation_id: carriedFrom, status: serverOverrides[carriedFrom].status, assigned_email: "" }) })
        .then(() => { invalidateServerStatuses(); fetchStatuses(); }, () => {});
    }
    if (email) success("Reviewer assigned", `${email.split("@")[0]} can find it under "Assigned to me".`);
    else info("Reviewer removed", "Nobody is assigned to this violation now.");
  }

  function bulkResolve() {
    const prev = statuses;
    const ids  = Array.from(selected);
    const next = { ...statuses };
    ids.forEach(id => { next[id] = "resolved"; });
    setStatuses(next);
    notifyBadgeSync();
    setSelected(new Set());
    Promise.all(ids.map(id => syncViolationToAPI(id, "resolved"))).then(
      () => success(`${ids.length} violation${ids.length > 1 ? "s" : ""} resolved`, "Bulk resolution complete."),
      () => { setStatuses(prev); toastError("Couldn't save", "Bulk resolution didn't reach the server — please try again."); },
    );
  }

  function toggleSelect(id: string) {
    setSelected(prev => {
      const n = new Set(Array.from(prev));
      n.has(id) ? n.delete(id) : n.add(id);
      return n;
    });
  }

  function exportCSV() {
    const rows = [
      ["ID","Severity","Type","Status","Repo","File","PR","Detected","SLA Deadline","Assignee","Note","Escalated"],
      ...filtered.map(v => [
        v.id, v.severity, TYPE_LABELS[v.type], v.status,
        v.repo ?? "", v.file ?? "", v.pr_number?.toString() ?? "",
        v.detected_at, v.sla_deadline ?? "",
        assignees[v.id] ?? "", notes[v.id] ?? "",
        escalated.has(v.id) ? "YES" : "NO",
      ]),
    ];
    const csv = rows.map(csvLine).join("\n");
    const a = document.createElement("a");
    a.href = URL.createObjectURL(new Blob([csv], { type:"text/csv" }));
    a.download = `violations-${new Date().toISOString().split("T")[0]}.csv`;
    a.click();
  }

  const repos = useMemo(() => Array.from(new Set(violations.filter(v => v.repo).map(v => v.repo!))), [violations]);

  // "Assigned to me": the signed-in reviewer's queue.
  const myEmail = (profile?.email ?? "").toLowerCase();
  const isMine = (a?: string) => !!myEmail && (a ?? "").toLowerCase() === myEmail;
  const mineOpen = violations.filter(v => v.status !== "resolved" && isMine(v.assignee)).length;

  const filtered = useMemo(() => violations.filter(v => {
    if (filterSev  !== "all" && v.severity !== filterSev)  return false;
    if (filterStat !== "all" && v.status   !== filterStat) return false;
    if (filterRepo !== "all" && v.repo     !== filterRepo) return false;
    if (mineOnly && !isMine(v.assignee)) return false;
    return true;
  }), [violations, filterSev, filterStat, filterRepo, mineOnly, myEmail]);

  // Scope card counts to current severity + repo filters so they match the visible list
  const cardBase = violations.filter(v => {
    if (filterSev  !== "all" && v.severity !== filterSev)  return false;
    if (filterRepo !== "all" && v.repo     !== filterRepo) return false;
    return true;
  });
  const open     = cardBase.filter(v => v.status === "open").length;
  const critical = cardBase.filter(v => v.severity === "CRITICAL" && v.status !== "resolved").length;
  const slaOver  = cardBase.filter(v => v.sla_deadline && new Date(v.sla_deadline) < new Date() && v.status !== "resolved").length;
  const inReview = cardBase.filter(v => v.status === "in_review").length;

  const refreshAgo = lastRefreshed
    ? (() => {
        const s = Math.floor((Date.now() - lastRefreshed.getTime()) / 1000);
        return s < 10 ? "just now" : s < 60 ? `${s}s ago` : `${Math.floor(s/60)}m ago`;
      })()
    : "";

  return (
    <AuthGuard>
      <PageSkeleton loading={loading} label="violations" rows={6} cards={4}>
      <div className="max-w-7xl mx-auto space-y-5 pb-10">

        {/* Header */}
        <div className="animate-fade-up flex items-start justify-between gap-4 flex-wrap">
          <div>
            <div className="flex items-center gap-2.5 mb-1">
              <div className="w-8 h-8 rounded-xl flex items-center justify-center"
                style={{ background:"rgba(239,68,68,0.1)", border:"1px solid rgba(239,68,68,0.2)" }}>
                <svg width="16" height="16" viewBox="0 0 24 24" fill="none" stroke="#ef4444" strokeWidth="2" strokeLinecap="round" strokeLinejoin="round">
                  <circle cx="12" cy="12" r="10"/><line x1="4.93" y1="4.93" x2="19.07" y2="19.07"/>
                </svg>
              </div>
              <h2 className="text-xl font-black text-gray-900 tracking-tight">Policy Violations</h2>
              {open > 0 && (
                <span className="text-xs font-black text-white bg-rose-500 px-2 py-0.5 rounded-full animate-pulse">
                  {open} open
                </span>
              )}
            </div>
            <p className="text-sm text-gray-400">
              Your work queue: each file or rule out of policy, from the latest scan of every repository.
            </p>
          </div>

          <div className="flex flex-col items-end gap-0.5">
            <div className="flex items-center gap-2">
              <Link href="/settings"
                className="flex items-center gap-1.5 px-3 py-2 text-xs font-semibold text-gray-600 bg-white border border-gray-200 rounded-xl hover:bg-gray-50 transition-all shadow-sm">
                <svg width="11" height="11" viewBox="0 0 24 24" fill="none" stroke="currentColor" strokeWidth="2.5" strokeLinecap="round" strokeLinejoin="round">
                  <circle cx="12" cy="12" r="3"/><path d="M19.4 15a1.65 1.65 0 0 0 .33 1.82l.06.06a2 2 0 0 1-2.83 2.83l-.06-.06a1.65 1.65 0 0 0-1.82-.33 1.65 1.65 0 0 0-1 1.51V21a2 2 0 0 1-4 0v-.09A1.65 1.65 0 0 0 9 19.4a1.65 1.65 0 0 0-1.82.33l-.06.06a2 2 0 0 1-2.83-2.83l.06-.06A1.65 1.65 0 0 0 4.68 15a1.65 1.65 0 0 0-1.51-1H3a2 2 0 0 1 0-4h.09A1.65 1.65 0 0 0 4.6 9a1.65 1.65 0 0 0-.33-1.82l-.06-.06a2 2 0 0 1 2.83-2.83l.06.06A1.65 1.65 0 0 0 9 4.68a1.65 1.65 0 0 0 1-1.51V3a2 2 0 0 1 4 0v.09a1.65 1.65 0 0 0 1 1.51 1.65 1.65 0 0 0 1.82-.33l.06-.06a2 2 0 0 1 2.83 2.83l-.06.06A1.65 1.65 0 0 0 19.4 9a1.65 1.65 0 0 0 1.51 1H21a2 2 0 0 1 0 4h-.09a1.65 1.65 0 0 0-1.51 1z"/>
                </svg>
                Edit Policies
              </Link>
              <button onClick={exportCSV}
                className="flex items-center gap-1.5 px-3 py-2 text-xs font-semibold text-gray-600 bg-white border border-gray-200 rounded-xl hover:bg-gray-50 transition-all shadow-sm">
                <svg width="11" height="11" viewBox="0 0 24 24" fill="none" stroke="currentColor" strokeWidth="2.5" strokeLinecap="round" strokeLinejoin="round">
                  <path d="M21 15v4a2 2 0 0 1-2 2H5a2 2 0 0 1-2-2v-4"/><polyline points="7 10 12 15 17 10"/><line x1="12" y1="15" x2="12" y2="3"/>
                </svg>
                Export CSV
              </button>
              <button onClick={() => fetchData(true)} disabled={refreshing}
                className="flex items-center gap-1.5 px-3 py-2 text-xs font-semibold text-indigo-600 bg-indigo-50 border border-indigo-200 rounded-xl hover:bg-indigo-100 disabled:opacity-50 transition-all shadow-sm">
                <svg className={refreshing ? "animate-spin" : ""} width="12" height="12" viewBox="0 0 24 24" fill="none" stroke="currentColor" strokeWidth="2.5" strokeLinecap="round" strokeLinejoin="round">
                  <polyline points="23 4 23 10 17 10"/><path d="M20.49 15a9 9 0 1 1-2.12-9.36L23 10"/>
                </svg>
                {refreshing ? "Refreshing…" : "Refresh"}
              </button>
            </div>
            {refreshAgo && <span className="text-[9px] text-gray-400">Updated {refreshAgo}</span>}
          </div>
        </div>

        {/* Recent scan origin banner — explains why violations re-appeared */}
        {recentScans.length > 0 && (() => {
          const latest = recentScans[0];
          const pr = latest.pr_number ? `PR #${latest.pr_number}` : null;
          const triggeredByLabel =
            latest.triggered_by === "webhook" ? (pr ?? "Pull request")
            : latest.triggered_by === "manual" ? (pr ? `${pr} (started from the dashboard)` : "Dashboard scan")
            : pr ?? "API scan";
          const ago = (() => {
            const m = Math.floor((Date.now() - new Date(latest.created_at).getTime()) / 60000);
            if (m < 1) return "just now";
            if (m < 60) return `${m}m ago`;
            const h = Math.floor(m / 60);
            if (h < 24) return `${h}h ago`;
            return `${Math.floor(h / 24)}d ago`;
          })();
          return (
            <div className="animate-fade-up flex items-start gap-3 px-4 py-3 rounded-xl border text-xs bg-gray-50 border-gray-200">
              <svg width="14" height="14" className="shrink-0 mt-0.5 text-gray-400" viewBox="0 0 24 24" fill="none" stroke="currentColor" strokeWidth="2" strokeLinecap="round" strokeLinejoin="round">
                <circle cx="12" cy="12" r="10"/><polyline points="12 6 12 12 16 14"/>
              </svg>
              <div className="flex-1 min-w-0">
                <span className="font-bold text-gray-700">Latest scan: {triggeredByLabel}</span>
                <span className="ml-1 text-gray-500">· {latest.repo_full_name} · {latest.file_count} files · {ago}</span>
              </div>
              <Link href="/scans" className="shrink-0 font-semibold hover:underline text-gray-500">
                All scans →
              </Link>
            </div>
          );
        })()}

        {/* Error banner */}
        {loadError && !loading && (
          <div className="animate-fade-up flex items-center justify-between gap-3 px-4 py-3 rounded-2xl border"
            style={{ background:"rgba(239,68,68,0.12)", borderColor:"rgba(244,63,94,0.38)" }}>
            <p className="text-sm text-rose-700">
              <span className="font-bold">Couldn&apos;t load violations.</span> {loadError}
            </p>
            <button onClick={() => fetchData(true)} disabled={refreshing}
              className="shrink-0 px-3 py-1.5 text-xs font-bold text-rose-700 bg-white border border-rose-200 rounded-xl hover:bg-rose-50 disabled:opacity-50 transition-colors">
              {refreshing ? "Retrying…" : "Retry"}
            </button>
          </div>
        )}

        {/* Summary cards — click to filter */}
        <div className="animate-fade-up grid grid-cols-2 sm:grid-cols-4 gap-3">
          {[
            { label:"Open Violations", value:open,     color:"#ef4444", bg:"rgba(239,68,68,0.12)", status:"open"      as VStatus|"all", info:{ title:"Open Violations", description:"Policy violations with status 'Open' — not yet acknowledged or under review. These require immediate action." } },
            { label:"Critical Active", value:critical, color:"#7c3aed", bg:"rgba(139,92,246,0.12)", status:"all"       as VStatus|"all", info:{ title:"Critical Active",  description:"Violations with CRITICAL severity that have not been resolved. CRITICAL = likelihood × impact ≥ 20, or CRITICAL-risk file unattested." } },
            { label:"SLA Breaches",    value:slaOver,  color:"#f97316", bg:"rgba(245,158,11,0.12)", status:"open"      as VStatus|"all", info:{ title:"SLA Breaches",    description:"Violations where the remediation deadline has passed. CRITICAL files must be resolved within 24h; HIGH within 48h." } },
            { label:"In Review",       value:inReview, color:"#f59e0b", bg:"rgba(234,179,8,0.12)", status:"in_review" as VStatus|"all", info:{ title:"In Review",       description:"Violations with status 'In Review' — a reviewer has started working on them but they are not yet resolved." } },
          ].map(s => (
            <div key={s.label}
              className="rounded-2xl p-4 border"
              style={{ background:s.bg, borderColor:s.color+"30" }}>
              <p className="text-2xl font-black tabular-nums" style={{ color:s.color }}>{s.value}</p>
              <div className="flex items-center gap-1.5 mt-1">
                <p className="text-xs font-semibold text-gray-500">{s.label}</p>
                <InfoTooltip title={s.info.title} description={s.info.description} position="top" />
              </div>
            </div>
          ))}
        </div>

        {/* Filters */}
        <div className="animate-fade-up flex flex-wrap items-center gap-2">
          {/* Status tabs with counts — scoped to current repo + severity filters */}
          <div className="flex items-center gap-0.5 bg-gray-100 p-0.5 rounded-xl">
            {(["all","open","in_review","resolved"] as const).map(s => {
              // Apply repo + severity filter first, then count by status
              const base = violations.filter(v => {
                if (filterSev  !== "all" && v.severity !== filterSev)  return false;
                if (filterRepo !== "all" && v.repo     !== filterRepo) return false;
                return true;
              });
              const count = s === "all" ? base.length : base.filter(v => v.status === s).length;
              const label = s==="all"?"All":s==="in_review"?"In Review":s.charAt(0).toUpperCase()+s.slice(1);
              return (
                <button key={s} onClick={() => setFilterStat(s)}
                  className={`flex items-center gap-1.5 px-3 py-1.5 text-xs font-semibold rounded-lg transition-all ${filterStat===s?"bg-white text-gray-900 shadow-sm":"text-gray-500 hover:text-gray-700"}`}>
                  {label}
                  {count > 0 && (
                    <span className={`text-[9px] font-black px-1.5 py-0.5 rounded-full tabular-nums ${
                      filterStat===s
                        ? s==="open"?"bg-rose-100 text-rose-700":s==="in_review"?"bg-amber-100 text-amber-700":s==="resolved"?"bg-emerald-100 text-emerald-700":"bg-gray-200 text-gray-600"
                        : "bg-gray-200/70 text-gray-500"
                    }`}>{count}</span>
                  )}
                </button>
              );
            })}
          </div>

          {/* Severity */}
          <div className="flex items-center gap-0.5 bg-gray-100 p-0.5 rounded-xl">
            {(["all","CRITICAL","HIGH","MEDIUM"] as const).map(s => (
              <button key={s} onClick={() => setFilterSev(s)}
                className={`px-3 py-1.5 text-xs font-semibold rounded-lg transition-all ${filterSev===s?"bg-white text-gray-900 shadow-sm":"text-gray-500 hover:text-gray-700"}`}>
                {s==="all"?"All Severity":s}
              </button>
            ))}
          </div>

          {/* Repo */}
          {repos.length > 1 && (
            <select value={filterRepo} onChange={e => setFilterRepo(e.target.value)}
              className="text-xs font-semibold text-gray-600 bg-white border border-gray-200 rounded-xl px-3 py-2 focus:outline-none focus:ring-2 focus:ring-indigo-400">
              <option value="all">All Repos</option>
              {repos.map(r => <option key={r} value={r}>{r.split("/").pop()}</option>)}
            </select>
          )}

          {myEmail && (
            <button onClick={() => setMineOnly(m => !m)} aria-pressed={mineOnly}
              className={`flex items-center gap-1.5 px-3 py-1.5 text-xs font-semibold rounded-xl border transition-colors ${mineOnly
                ? "bg-indigo-600 text-white border-indigo-600" : "bg-white text-gray-600 border-gray-200 hover:border-indigo-300"}`}>
              Assigned to me
              <span className={`text-[9px] font-black px-1.5 py-0.5 rounded-full tabular-nums ${mineOnly ? "bg-white/20 text-white" : "bg-indigo-50 text-indigo-700"}`}>{mineOpen}</span>
            </button>
          )}

          {(filterStat !== "all" || filterSev !== "all" || filterRepo !== "all" || mineOnly) && (
            <button onClick={() => { setFilterStat("all"); setFilterSev("all"); setFilterRepo("all"); setMineOnly(false); }}
              className="text-xs font-bold text-rose-600 hover:text-rose-800 px-2 py-1 rounded-lg hover:bg-rose-50 transition-colors">
              Clear filters
            </button>
          )}

          <span className="text-xs text-gray-400 ml-auto">
            {filtered.length} of {violations.length} violation{violations.length!==1?"s":""}
            {filterStat !== "all" && <span className="ml-1 text-indigo-500 font-semibold">· {filterStat === "in_review" ? "In Review" : filterStat.charAt(0).toUpperCase()+filterStat.slice(1)} only</span>}
          </span>
        </div>

        {/* Bulk action bar — appears when violations are selected */}
        {selected.size > 0 && (
          <div className="animate-fade-up flex items-center gap-3 bg-indigo-950 text-white px-5 py-3 rounded-2xl shadow-lg">
            <span className="text-sm font-bold">{selected.size} selected</span>
            <div className="flex-1" />
            <button onClick={bulkResolve}
              className="flex items-center gap-1.5 px-3 py-1.5 text-xs font-bold bg-emerald-500 hover:bg-emerald-400 rounded-lg transition-colors">
              <svg width="10" height="10" viewBox="0 0 24 24" fill="none" stroke="currentColor" strokeWidth="3" strokeLinecap="round" strokeLinejoin="round"><polyline points="20 6 9 17 4 12"/></svg>
              Resolve All
            </button>
            <button onClick={() => {
              const prev = statuses;
              const ids  = Array.from(selected);
              const next = { ...statuses };
              ids.forEach(id => { next[id] = "in_review"; });
              setStatuses(next); notifyBadgeSync(); setSelected(new Set());
              Promise.all(ids.map(id => syncViolationToAPI(id, "in_review"))).then(
                () => info(`${ids.length} violations moved to review`, ""),
                () => { setStatuses(prev); toastError("Couldn't save", "That change didn't reach the server — please try again."); },
              );
            }}
              className="flex items-center gap-1.5 px-3 py-1.5 text-xs font-bold bg-amber-500 hover:bg-amber-400 rounded-lg transition-colors">
              Mark In Review
            </button>
            <button onClick={() => setSelected(new Set())}
              className="text-xs text-indigo-300 hover:text-white px-2 py-1.5 rounded-lg transition-colors">
              Cancel
            </button>
          </div>
        )}

        {/* Violations list */}
        <div className="animate-fade-up space-y-3">
          {violations.length === 0 && !loading && !loadError ? (
            <div className="section-card py-16 text-center">
              <div className="w-12 h-12 rounded-2xl bg-emerald-50 flex items-center justify-center text-emerald-500 mx-auto mb-3">
                <svg width="20" height="20" viewBox="0 0 24 24" fill="none" stroke="currentColor" strokeWidth="2" strokeLinecap="round" strokeLinejoin="round">
                  <path d="M22 11.08V12a10 10 0 1 1-5.93-9.14"/><polyline points="22 4 12 14.01 9 11.01"/>
                </svg>
              </div>
              <p className="text-sm font-bold text-gray-700">No violations detected</p>
              <p className="text-xs text-gray-400 mt-1">All files are attested and within policy thresholds</p>
            </div>
          ) : violations.length === 0 && !loading && loadError ? (
            <div className="section-card py-16 text-center">
              <p className="text-sm font-bold text-gray-700">No violation data available</p>
              <p className="text-xs text-gray-400 mt-1">Retry the load above once the connection is restored.</p>
            </div>
          ) : filtered.length === 0 ? (
            <div className="section-card py-12 text-center space-y-2">
              <p className="text-sm font-bold text-gray-600">
                {filterStat === "resolved" ? "No resolved violations yet" :
                 filterStat === "in_review" ? "No violations currently in review" :
                 "No violations match these filters"}
              </p>
              <p className="text-xs text-gray-400">
                {filterStat !== "all" || filterSev !== "all" || filterRepo !== "all"
                  ? "Try adjusting the filters above to see more results."
                  : "All files are attested and within policy thresholds. ✓"}
              </p>
              {(filterStat !== "all" || filterSev !== "all" || filterRepo !== "all") && (
                <button onClick={() => { setFilterStat("all"); setFilterSev("all"); setFilterRepo("all"); }}
                  className="text-xs font-bold text-indigo-600 hover:text-indigo-800 hover:underline">
                  Clear all filters →
                </button>
              )}
            </div>
          ) : filtered.map(v => {
            const sev  = SEV_STYLE[v.severity];
            const stat = STATUS_STYLE[v.status];
            const deadline  = v.sla_deadline ? new Date(v.sla_deadline) : null;
            const isOver    = deadline ? deadline < new Date() : false;
            const hoursLeft = deadline ? Math.ceil((deadline.getTime() - Date.now()) / 3_600_000) : null;
            const isSelected   = selected.has(v.id);
            const isEscalated  = escalated.has(v.id);
            const violationNote = notes[v.id] ?? "";

            return (
              <div key={v.id}
                className={`section-card overflow-hidden border-l-4 transition-all hover:shadow-md ${isSelected ? "ring-2 ring-indigo-400" : ""} ${isEscalated ? "ring-1 ring-rose-400" : ""}`}
                style={{ borderLeftColor: isEscalated ? "#ef4444" : sev.dot }}>
                <div className="flex items-start gap-4 p-5">
                  {/* Checkbox */}
                  <div className="shrink-0 pt-1 flex flex-col items-center gap-2">
                    <input type="checkbox" checked={isSelected} onChange={() => toggleSelect(v.id)}
                      className="w-4 h-4 accent-indigo-600 cursor-pointer" />
                    {isEscalated && (
                      <span className="text-[8px] font-black text-rose-600 bg-rose-50 px-1 py-0.5 rounded border border-rose-200 animate-pulse">ESC</span>
                    )}
                  </div>

                  {/* Content */}
                  <div className="flex-1 min-w-0 space-y-2">
                    <div className="flex items-start justify-between gap-3 flex-wrap">
                      <div className="flex items-center gap-2 flex-wrap">
                        <span className="text-[10px] font-bold px-2 py-0.5 rounded-full border"
                          style={{ background:sev.bg, color:sev.text, borderColor:sev.border }}>
                          {v.severity}
                        </span>
                        <span className="text-[10px] font-semibold text-gray-500 bg-gray-50 px-2 py-0.5 rounded border border-gray-100">
                          {TYPE_LABELS[v.type]}
                        </span>
                        <span className="text-[10px] font-bold px-2 py-0.5 rounded-full border"
                          style={{ background:stat.bg, color:stat.text, borderColor:stat.border }}>
                          {stat.label}
                        </span>
                        {v.status === "resolved" && v.file && (
                          // Only unattested files are violations, so a closed file one was closed without a review.
                          <span title="Closed without an attestation: it doesn't count as attested, and its pull request stays blocked until someone attests it."
                            className="text-[10px] font-bold px-2 py-0.5 rounded-full border text-amber-800 bg-amber-50 border-amber-200">
                            Not reviewed · merge still blocked
                          </span>
                        )}
                      </div>
                      {/* SLA indicator */}
                      {deadline && v.status !== "resolved" && (
                        <span className={`text-[10px] font-bold px-2 py-0.5 rounded-full tabular-nums ${
                          isOver ? "text-rose-700 bg-rose-50 border border-rose-200 animate-pulse"
                                 : hoursLeft !== null && hoursLeft <= 24 ? "text-orange-700 bg-orange-50 border border-orange-200"
                                 : "text-gray-500 bg-gray-50 border border-gray-200"
                        }`}>
                          ⏱ {isOver ? `${Math.abs(hoursLeft!)}h overdue` : `${hoursLeft}h left`}
                        </span>
                      )}
                    </div>

                    <p className="text-sm font-bold text-gray-900">{v.title}</p>
                    <p className="text-xs text-gray-500 leading-relaxed">{v.description}</p>

                    <div className="flex items-center gap-4 flex-wrap">
                      {v.repo && (
                        <span className="text-[10px] font-mono text-indigo-600 bg-indigo-50 px-2 py-0.5 rounded">
                          {v.repo.split("/").pop()}
                        </span>
                      )}
                      {v.file && (() => {
                        const parts = v.file.split("/");
                        const name = parts.pop() ?? "";
                        const parent = parts.pop() ?? "";
                        // Show parent/filename when the filename alone is generic (route.ts, page.tsx, index.ts etc.)
                        const isGeneric = /^(route|page|index|layout|middleware|types|utils|helpers)\.(ts|tsx|js|jsx|py)$/.test(name);
                        const display = isGeneric && parent ? `${parent}/${name}` : name;
                        return (
                          <span className="text-[10px] font-mono text-gray-500" title={v.file}>{display}</span>
                        );
                      })()}
                      {v.scan_id && v.file && (
                        // The PR page lists every file of the scan with its sign-off. (`pr_number && ...` rendered a
                        // stray "0" for a scan with no PR.)
                        <Link href={`/pr/${v.scan_id}`}
                          className="text-[10px] font-bold text-indigo-600 bg-white border border-indigo-200 hover:bg-indigo-50 px-1.5 py-0.5 rounded flex items-center gap-0.5">
                          {v.pr_number ? `Open PR #${v.pr_number}` : "Open scan"} · all files →
                        </Link>
                      )}
                      {v.prs && v.prs.length > 0 && v.prs.map(p => (
                        <Link key={p.scan_id} href={`/pr/${p.scan_id}`}
                          className="text-[10px] font-bold text-indigo-600 bg-white border border-indigo-200 hover:bg-indigo-50 px-1.5 py-0.5 rounded whitespace-nowrap">
                          {p.repo.split("/").pop()} {p.pr_number ? `PR #${p.pr_number}` : "scan"} →
                        </Link>
                      ))}
                      <span className="text-[10px] font-mono text-gray-400 bg-gray-50 px-1.5 py-0.5 rounded border border-gray-100">
                        {v.policy_rule}
                      </span>
                      {/* Compliance framework impact tags */}
                      {(() => {
                        const tags: { fw:string; color:string }[] = [];
                        if (v.policy_rule.includes("CC") || v.policy_rule.includes("A1.")) {
                          tags.push({ fw:"SOC 2", color:"#6366f1" });
                        }
                        if (v.policy_rule.includes("6.") && !v.policy_rule.includes("CC6")) {
                          tags.push({ fw:"PCI DSS", color:"#10b981" });
                        }
                        return tags.map(t => (
                          <span key={`${v.id}-${t.fw}`} className="text-[8px] font-black px-1.5 py-0.5 rounded text-white"
                            style={{ background:t.color }}>
                            {t.fw}
                          </span>
                        ));
                      })()}
                      <span className="text-[10px] text-gray-400">{timeAgo(v.detected_at)}</span>
                      {/* Assignee display / picker */}
                      <div className="flex items-center gap-1">
                        <svg width="9" height="9" viewBox="0 0 24 24" fill="none" stroke="currentColor" strokeWidth="2.5"><path d="M20 21v-2a4 4 0 0 0-4-4H8a4 4 0 0 0-4 4v2"/><circle cx="12" cy="7" r="4"/></svg>
                        {(() => {
                          // A file can only be signed off by someone whose role may attest its risk level, so only
                          // they are offered. A current assignee who can't stays visible, marked.
                          const eligible = teamMembers.filter(m => canAttestSeverity(m, v.file ? v.severity : null));
                          const current = v.assignee && !eligible.some(m => m.email.toLowerCase() === v.assignee!.toLowerCase())
                            ? teamMembers.find(m => m.email.toLowerCase() === v.assignee!.toLowerCase()) ?? { email: v.assignee, name: null }
                            : null;
                          return (
                            <select value={v.assignee ?? ""} onChange={e => setAssignee(v.id, e.target.value, v.assigneeFrom)}
                              onClick={e => e.stopPropagation()}
                              aria-label="Assign reviewer"
                              title={v.assigneeFrom ? "Assigned on an earlier push of this file" : undefined}
                              className={`text-[10px] bg-transparent border-none outline-none cursor-pointer hover:text-indigo-600 max-w-[160px] truncate ${isMine(v.assignee) ? "font-bold text-indigo-600" : "text-gray-500"}`}>
                              <option value="">{eligible.length === 0 && teamMembers.length > 0 ? `Nobody can attest ${v.severity}` : "Assign reviewer…"}</option>
                              {current && <option value={current.email}>{current.name || current.email.split("@")[0]} (can&apos;t attest {v.severity})</option>}
                              {eligible.map(m => (
                                <option key={m.email} value={m.email}>
                                  {m.name || m.email.split("@")[0]}{m.email.toLowerCase() === myEmail ? " (you)" : ""}
                                </option>
                              ))}
                            </select>
                          );
                        })()}
                      </div>
                      {violationNote && (
                        <span className="text-[10px] text-indigo-600 italic flex items-center gap-1">
                          <svg width="9" height="9" viewBox="0 0 24 24" fill="none" stroke="currentColor" strokeWidth="2.5"><path d="M21 15a2 2 0 0 1-2 2H7l-4 4V5a2 2 0 0 1 2-2h14a2 2 0 0 1 2 2z"/></svg>
                          Note added
                        </span>
                      )}
                    </div>
                  </div>

                  {/* Actions */}
                  <div className="shrink-0 flex flex-col gap-1.5">
                    {/* Escalate button */}
                    <button onClick={() => toggleEscalate(v.id)}
                      aria-label={isEscalated ? "Remove escalation" : "Escalate this violation to security lead"}
                      className={`text-[11px] font-bold px-3 py-1.5 rounded-lg transition-colors whitespace-nowrap flex items-center gap-1 ${isEscalated ? "text-rose-700 bg-rose-50 border border-rose-200" : "text-gray-500 bg-gray-50 border border-gray-200 hover:border-rose-200 hover:text-rose-600"}`}>
                      <svg width="10" height="10" viewBox="0 0 24 24" fill="none" stroke="currentColor" strokeWidth="2.5" strokeLinecap="round" strokeLinejoin="round">
                        <path d="M10.29 3.86 1.82 18a2 2 0 0 0 1.71 3h16.94a2 2 0 0 0 1.71-3L13.71 3.86a2 2 0 0 0-3.42 0z"/><line x1="12" y1="9" x2="12" y2="13"/><line x1="12" y1="17" x2="12.01" y2="17"/>
                      </svg>
                      {isEscalated ? "Escalated" : "Escalate"}
                    </button>
                    {tracker && (tickets[v.id]
                      ? <a href={tickets[v.id].url} target="_blank" rel="noopener noreferrer"
                          className="text-[11px] font-bold px-3 py-1.5 rounded-lg whitespace-nowrap text-emerald-700 bg-emerald-50 border border-emerald-200 text-center">
                          {tickets[v.id].key} ↗
                        </a>
                      : <button onClick={() => createTicketFor(v)} disabled={ticketBusy === v.id}
                          aria-label={`Create a ${tracker === "jira" ? "Jira" : "Linear"} ticket for this violation`}
                          className="text-[11px] font-bold px-3 py-1.5 rounded-lg whitespace-nowrap text-gray-600 bg-gray-50 border border-gray-200 hover:border-indigo-200 hover:text-indigo-700 disabled:opacity-50 transition-colors">
                          {ticketBusy === v.id ? "Creating…" : "Create ticket"}
                        </button>)}
                    {v.status !== "resolved" && v.scan_id && v.file && (
                      // The way to clear a file: a signed review on its PR, which also unblocks the merge.
                      <Link href={fileReviewHref(v.scan_id, v.file, canAttestRisk(v.severity))}
                        className="text-[11px] font-bold text-white bg-indigo-600 border border-indigo-600 px-3 py-1.5 rounded-lg hover:bg-indigo-700 transition-colors whitespace-nowrap flex items-center gap-1">
                        <svg width="10" height="10" viewBox="0 0 24 24" fill="none" stroke="currentColor" strokeWidth="2.5" strokeLinecap="round" strokeLinejoin="round"><path d="M12 22s8-4 8-10V5l-8-3-8 3v7c0 6 8 10 8 10z"/></svg>
                        {canAttestRisk(v.severity) ? "Attest" : "Open in PR"}
                      </Link>
                    )}
                    {v.status === "open" && (
                      <>
                        <button onClick={() => setStatus(v.id, "resolved")}
                          title={v.file ? "Closes this violation without a review: the file doesn't count as attested and its merge stays blocked. Use it for a false alarm or a file fixed in a later commit." : undefined}
                          className="text-[11px] font-bold text-emerald-700 bg-emerald-50 border border-emerald-200 px-3 py-1.5 rounded-lg hover:bg-emerald-100 transition-colors whitespace-nowrap flex items-center gap-1">
                          <svg width="10" height="10" viewBox="0 0 24 24" fill="none" stroke="currentColor" strokeWidth="2.5" strokeLinecap="round" strokeLinejoin="round"><polyline points="20 6 9 17 4 12"/></svg>
                          {v.file ? "Close without review" : "Mark Resolved"}
                        </button>
                        {v.scan_id && v.file ? (
                          <button onClick={() => setStatus(v.id, "in_review")}
                            className="text-[11px] font-medium text-amber-700 bg-amber-50 border border-amber-200 px-3 py-1.5 rounded-lg hover:bg-amber-100 transition-colors whitespace-nowrap flex items-center gap-1">
                            <svg width="10" height="10" viewBox="0 0 24 24" fill="none" stroke="currentColor" strokeWidth="2.5" strokeLinecap="round" strokeLinejoin="round">
                              <path d="M14 2H6a2 2 0 0 0-2 2v16a2 2 0 0 0 2 2h12a2 2 0 0 0 2-2V8z"/><polyline points="14 2 14 8 20 8"/>
                            </svg>
                            Review Code
                          </button>
                        ) : v.repo ? (
                          <Link href={`/repo/${v.repo}`}
                            className="text-[11px] font-medium text-indigo-700 bg-indigo-50 border border-indigo-200 px-3 py-1.5 rounded-lg hover:bg-indigo-100 transition-colors whitespace-nowrap flex items-center gap-1">
                            <svg width="10" height="10" viewBox="0 0 24 24" fill="none" stroke="currentColor" strokeWidth="2.5" strokeLinecap="round" strokeLinejoin="round">
                              <path d="M3 9l9-7 9 7v11a2 2 0 0 1-2 2H5a2 2 0 0 1-2-2z"/><polyline points="9 22 9 12 15 12 15 22"/>
                            </svg>
                            View Repo
                          </Link>
                        ) : null}
                      </>
                    )}
                    {v.status === "in_review" && (
                      <>
                        <button onClick={() => setStatus(v.id, "resolved")}
                          title={v.file ? "Closes this violation without a review: the file doesn't count as attested and its merge stays blocked." : undefined}
                          className="text-[11px] font-bold text-emerald-700 bg-emerald-50 border border-emerald-200 px-3 py-1.5 rounded-lg hover:bg-emerald-100 transition-colors whitespace-nowrap flex items-center gap-1">
                          <svg width="10" height="10" viewBox="0 0 24 24" fill="none" stroke="currentColor" strokeWidth="2.5" strokeLinecap="round" strokeLinejoin="round"><polyline points="20 6 9 17 4 12"/></svg>
                          {v.file ? "Close without review" : "Mark Resolved"}
                        </button>
                        {v.scan_id && v.file && (
                          <button onClick={() => setReviewingId(reviewingId === `hide::${v.id}` ? null : `hide::${v.id}`)}
                            className={`text-[11px] font-medium px-3 py-1.5 rounded-lg transition-colors whitespace-nowrap flex items-center gap-1 ${
                              reviewingId === `hide::${v.id}`
                                ? "text-amber-700 bg-amber-50 border border-amber-200 hover:bg-amber-100"
                                : "text-amber-800 bg-amber-100 border border-amber-300"
                            }`}>
                            <svg width="10" height="10" viewBox="0 0 24 24" fill="none" stroke="currentColor" strokeWidth="2.5" strokeLinecap="round" strokeLinejoin="round">
                              <path d="M14 2H6a2 2 0 0 0-2 2v16a2 2 0 0 0 2 2h12a2 2 0 0 0 2-2V8z"/><polyline points="14 2 14 8 20 8"/>
                            </svg>
                            {reviewingId === `hide::${v.id}` ? "View Code" : "Hide Code"}
                          </button>
                        )}
                      </>
                    )}
                    {v.status === "resolved" && (
                      <button onClick={() => setStatus(v.id, "open")}
                        className="text-[11px] font-semibold text-gray-400 hover:text-rose-600 px-3 py-1.5 rounded-lg hover:bg-rose-50 transition-colors whitespace-nowrap">
                        Re-open
                      </button>
                    )}
                    {/* Add note toggle */}
                    <button onClick={() => setExpandedNote(expandedNote === v.id ? null : v.id)}
                      className={`text-[11px] font-medium px-3 py-1.5 rounded-lg transition-colors whitespace-nowrap flex items-center gap-1 ${expandedNote === v.id || violationNote ? "text-indigo-700 bg-indigo-50 border border-indigo-200" : "text-gray-400 hover:text-indigo-600 hover:bg-indigo-50 border border-gray-200"}`}>
                      <svg width="10" height="10" viewBox="0 0 24 24" fill="none" stroke="currentColor" strokeWidth="2.5" strokeLinecap="round" strokeLinejoin="round"><path d="M21 15a2 2 0 0 1-2 2H7l-4 4V5a2 2 0 0 1 2-2h14a2 2 0 0 1 2 2z"/></svg>
                      {violationNote ? "Edit Note" : "Add Note"}
                    </button>
                  </div>
                </div>

                {/* Note input */}
                {expandedNote === v.id && (
                  <div className="px-5 pb-4 border-t border-gray-100" style={{ background:"rgba(59,130,246,0.14)" }}>
                    <p className="text-[10px] font-bold text-indigo-600 uppercase tracking-widest mt-3 mb-2">Reviewer Note</p>
                    <textarea
                      value={violationNote}
                      onChange={e => saveNote(v.id, e.target.value)}
                      placeholder="Add context: risk accepted, waiting for vendor fix, escalation reason, etc."
                      rows={3}
                      className="w-full text-xs text-gray-700 bg-white border border-indigo-100 rounded-xl px-3 py-2 resize-none focus:outline-none focus:ring-2 focus:ring-indigo-300"
                    />
                    {violationNote && (
                      <button onClick={() => saveNote(v.id, "")}
                        className="text-[10px] text-gray-400 hover:text-rose-500 mt-1">
                        Clear note
                      </button>
                    )}
                  </div>
                )}

                {/* Remediation checklist — always visible when not resolved */}
                {v.status !== "resolved" && REMEDIATION[v.type] && (
                  <div className="px-5 pb-4 border-t border-gray-100" style={{ background:"rgba(59,130,246,0.14)" }}>
                    <p className="text-[10px] font-bold uppercase tracking-widest text-gray-400 mt-3 mb-2">Remediation Steps</p>
                    <div className="space-y-1.5">
                      {REMEDIATION[v.type].map((step, i) => (
                        <div key={i} className="flex items-start gap-2">
                          <span className="shrink-0 w-4 h-4 rounded-full border-2 border-gray-200 bg-white flex items-center justify-center mt-0.5 text-[8px] font-black text-gray-400">{i+1}</span>
                          <span className="text-[11px] text-gray-600 leading-snug">{step}</span>
                        </div>
                      ))}
                    </div>
                  </div>
                )}

                {/* Inline code review panel — shown when in_review and not explicitly hidden */}
                {v.status === "in_review" && reviewingId !== `hide::${v.id}` && v.scan_id && v.file && (
                  <InlineCodeReview
                    scanId={v.scan_id}
                    filePath={v.file}
                    onResolve={() => setStatus(v.id, "resolved")}
                    onReopen={() => setStatus(v.id, "open")}
                    canAttest={canAttestRisk(v.severity)}
                  />
                )}
              </div>
            );
          })}
        </div>

        {/* Policy note */}
        <div className="animate-fade-up flex items-start gap-3 bg-indigo-50 border border-indigo-100 rounded-xl px-4 py-3">
          <svg className="shrink-0 mt-0.5 text-indigo-500" width="13" height="13" viewBox="0 0 24 24" fill="none" stroke="currentColor" strokeWidth="2.5" strokeLinecap="round" strokeLinejoin="round">
            <circle cx="12" cy="12" r="10"/><line x1="12" y1="8" x2="12" y2="12"/><line x1="12" y1="16" x2="12.01" y2="16"/>
          </svg>
          <p className="text-xs text-indigo-800 leading-relaxed">
            <span className="font-bold">Violation SLA policy:</span> CRITICAL violations must be resolved within 24 hours.
            HIGH violations within 48 hours. Status changes are saved locally and persist across sessions.
            Violations auto-update from live scan data every 30 seconds.
            <Link href="/settings" className="font-bold ml-1 underline underline-offset-2">Edit policies →</Link>
          </p>
        </div>

      </div>
      </PageSkeleton>
    </AuthGuard>
  );
}
