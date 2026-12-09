"use client"; // v2

import { useEffect, useState, useMemo, useRef, Suspense } from "react";
import { createPortal } from "react-dom";
import { useParams, useSearchParams } from "next/navigation";
import Link from "next/link";
import AuthGuard from "@/components/AuthGuard";
import RiskBadge from "@/components/RiskBadge";
import ProgressBar from "@/components/ProgressBar";
import CodeViewer from "@/components/CodeViewer";
import type { FileNavigation } from "@/components/InlineFinding";
import { crossFileMarks, type CrossFileMark } from "@/lib/dataFlowEvidence";
import { api } from "@/lib/api";
import { loadPolicy, evaluatePolicy, withOrgSettings, type OrgPolicy, type PolicyResult } from "@/lib/policy";
import { DEFAULT_GATE, blocksMerge } from "@/lib/mergeGate";
import type { FileResult, ScanResult, RiskLevel } from "@/types";
import { useAttestationsRealtime } from "@/lib/realtime";
import { authedFetch, isSeedMode } from "@/lib/useRealData";
import AttestationProof from "@/components/AttestationProof";
import { readLocalStatuses, recordLocalStatuses } from "@/lib/localStatuses";
import { invalidateServerStatuses } from "@/lib/violationStatuses";
import { formatDateTime, useTimezone } from "@/lib/timezone";
import { useAuth } from "@/lib/auth";
import Tour, { TourButton, useTour } from "@/components/tour/Tour";
import { PR_TOUR } from "@/lib/tour";
import { usePresence, initials } from "@/lib/presence";
import AIAttributionBadge from "@/components/AIAttributionBadge";
import AiProvenancePanel from "@/components/AiProvenancePanel";
import SuggestedReviewersPanel from "@/components/SuggestedReviewersPanel";
import { isSecuritySignal, realSeverity, realReachability, REACH_COLORS, REACH_LABEL, REACH_DESC, realRemediationUrgency, URGENCY_COLORS, URGENCY_LABEL, URGENCY_DESC } from "@/lib/signalClassification";
import InfoTooltip from "@/components/InfoTooltip";
import { findingMeta } from "@/lib/findingCatalog";
import ScanStatusPanel from "@/components/ScanStatusPanel";
import ScanCountsSummary from "@/components/ScanCounts";
import FlaggedFilesReview from "@/components/FlaggedFilesReview";
import Tip from "@/components/Tip";
import { ACTION_TIP, COLUMN_TIP, EVIDENCE_TIP, FILTER_TIP, OVERALL_TIP, RISK_TIP, STATUS_TIP } from "@/lib/prTooltips";
import { computeScanCounts, listNewFindings, fileCounts } from "@/lib/scanCounts";
import { FindingTriageContext, TriageDecisionsList, type FindingTriageContextValue } from "@/components/FindingTriage";
import { summarize as summarizeLifecycle, type FindingStatus } from "@/lib/findingLifecycle";
import { useRole, ROLE_LABELS } from "@/lib/roles";
import { deepLinkAction } from "@/lib/reviewLinks";
import { buildPrSecuritySummary } from "@/lib/prSecuritySummary";
import { resolveReviewer } from "@/lib/reviewerIdentity";
import { attributionSentence } from "@/lib/aiAttributionSummary";

// ── Signal library ────────────────────────────────────────────────────────────

type SignalSev = "critical" | "high" | "medium" | "low";

const SIGNAL_META: Record<string, { label: string; desc: string; sev: SignalSev; security?: boolean }> = {
  // ── Security vulnerabilities (shown with line numbers) ─────────────────────
  "sql-injection":           { label: "SQL Injection",             desc: "Query built with string interpolation — use parameterised queries",                          sev: "critical", security: true },
  "nosql-injection":         { label: "NoSQL Injection",           desc: "User input in MongoDB operator/query without schema validation",                             sev: "critical", security: true },
  "hardcoded-secret":        { label: "Hardcoded Secret",          desc: "API key, password, or token embedded directly in source code",                               sev: "critical", security: true },
  "eval-exec":               { label: "Eval / Exec",               desc: "Dynamic code execution via eval() or exec() — arbitrary code execution risk",                sev: "critical", security: true },
  "command-injection":       { label: "Command Injection",         desc: "User input flows into shell command — allows arbitrary OS command execution",                 sev: "critical", security: true },
  "path-traversal":          { label: "Path Traversal",            desc: "User-controlled path could escape sandbox and read/write arbitrary files",                    sev: "critical", security: true },
  "xxe":                     { label: "XML External Entity (XXE)", desc: "XML parser with external entities enabled — disable DTD processing in parser config",            sev: "critical", security: true },
  "insecure-file-upload":    { label: "Insecure File Upload",      desc: "File upload without MIME validation and size limits — add fileFilter and limits to config",       sev: "high",     security: true },
  "file-inclusion":          { label: "PHP File Inclusion",        desc: "Request-derived value reaches include/require — can read arbitrary local files or execute remote code", sev: "high",     security: true },
  "privilege-escalation":    { label: "Privilege Escalation",      desc: "A role, admin flag or permission is taken from the request and stored — a user can grant themselves higher privileges", sev: "high", security: true },
  "resource-exhaustion":     { label: "Unbounded Resource Allocation", desc: "Memory or work sized by the request with no upper bound — one request can exhaust the server", sev: "medium", security: true },
  "insecure-permissions":    { label: "Insecure File Permissions", desc: "A file or directory is writable by every user on the system — any local process can tamper with it", sev: "medium", security: true },
  "weak-signing-secret":     { label: "Hardcoded Signing Secret",  desc: "JWT/session signing key is a literal committed to source control — anyone with repo access can forge valid tokens", sev: "critical", security: true },
  "graphql-introspection-enabled": { label: "GraphQL Introspection Enabled", desc: "GraphiQL/Playground/introspection is explicitly enabled — exposes the complete schema for attacker reconnaissance", sev: "medium", security: true },
  "bola-identity-mismatch":  { label: "Broken Object Level Authorization", desc: "Caller identity was established via a token/session check, then a write used a different identifier with no ownership comparison", sev: "medium", security: true },
  "bola-missing-ownership-check": { label: "Broken Object Level Authorization (AST-verified)", desc: "A Spring resource-identifier parameter reaches a repository/map lookup with no @PreAuthorize/@Secured/@RolesAllowed and no identity comparison anywhere in the method — real per-parameter AST evidence, not a keyword-proximity guess", sev: "high", security: true },
  "plaintext-password-storage": { label: "Plaintext Password Storage", desc: "Password assigned directly from request input with no hashing function anywhere on the line", sev: "high", security: true },
  "debug-mode-enabled":      { label: "Debug Mode Enabled",         desc: "Framework debug mode is explicitly enabled — exposes stack traces, source code, and (Werkzeug) an interactive RCE console", sev: "high", security: true },
  "ssrf":                    { label: "SSRF",                      desc: "Server-side request forgery — user controls the URL of an outgoing request",                  sev: "critical", security: true },
  "jwt-none-alg":            { label: "JWT None Algorithm",        desc: "JWT verification may accept 'none' algorithm, bypassing signature checks",                    sev: "critical", security: true },
  "prototype-pollution":     { label: "Prototype Pollution",       desc: "Object property assignment from user input can pollute global prototype",                    sev: "high",     security: true },
  "xss":                     { label: "XSS",                       desc: "User-controlled value inserted into DOM without sanitisation",                                sev: "high",     security: true },
  "mass-assignment":         { label: "Mass Assignment",           desc: "Request body fields assigned to model without allowlist — may expose sensitive fields",        sev: "high",     security: true },
  "insecure-deserialisation":{ label: "Insecure Deserialisation",  desc: "Untrusted data deserialised without type validation",                                         sev: "high",     security: true },
  "weak-crypto":             { label: "Weak Cryptography",         desc: "Deprecated or weak algorithm (MD5, SHA1, DES) used for security-critical operation",          sev: "high",     security: true },
  "open-redirect":           { label: "Open Redirect",             desc: "User-controlled redirect target can send users to malicious sites",                           sev: "high",     security: true },
  "pii-in-logs":             { label: "PII in Logs",               desc: "Personally identifiable information may be written to logs",                                  sev: "high",     security: true },
  "idor":                    { label: "IDOR",                      desc: "Object referenced by user-supplied ID without ownership check",                               sev: "high",     security: true },
  "insecure-randomness":     { label: "Insecure Randomness",       desc: "Math.random() or weak RNG used for security tokens",                                         sev: "high",     security: true },
  "cookie-insecurity":       { label: "Insecure Cookie",          desc: "Cookie missing Secure, HttpOnly, or SameSite attribute",                                      sev: "medium",   security: true },
  "verbose-errors":          { label: "Verbose Error Exposure",    desc: "Stack traces or internal details exposed to clients",                                         sev: "medium",   security: true },
  "sensitive-data-in-url":   { label: "Sensitive Data in URL",     desc: "Credentials or tokens passed in URL query parameters (logged by proxies)",                   sev: "medium",   security: true },
  "timing-attack":           { label: "Timing Attack",             desc: "Non-constant-time comparison of secrets enables timing oracle attacks",                       sev: "medium",   security: true },
  "watermark-detection":     { label: "AI Watermark",              desc: "Invisible Unicode characters detected — AI tool may have embedded a watermark",               sev: "high",     security: true },
  "backdoor-detection":      { label: "Backdoor / Logic Bomb",     desc: "Date-gated condition, hardcoded bypass, or exfiltration pattern detected",                    sev: "critical", security: true },
  "prompt-leakage":          { label: "Prompt Leakage",            desc: "AI system prompt or instruction text may be embedded in this file",                          sev: "high",     security: true },
  "behavioral-risk":         { label: "Behavioral Risk",           desc: "Suspicious behavioral pattern (logic bomb, exfiltration, hidden channel)",                    sev: "high",     security: true },
  "supply-chain-risk":       { label: "Supply Chain Risk",         desc: "Risky or typosquatted package imports detected",                                              sev: "medium",   security: true },
  "cross-file-taint-exposure":{ label: "Cross-file Taint",        desc: "Tainted data from an imported module may reach a sensitive sink in this file",                sev: "high",     security: true },
  "hallucinated-method-call": { label: "Hallucinated Method Call", desc: "Call to a method/property that does not exist on this built-in type — will throw TypeError at runtime", sev: "medium",   security: true },
  "license-header-contamination": { label: "License Header Contamination", desc: "An SPDX identifier, license header, or third-party copyright notice was found in this file — may indicate code copied from a licensed source", sev: "medium", security: true },
  "ai-blast-radius": { label: "AI Blast Radius", desc: "An AI-generated file that's imported by other files in this PR and/or sits in a sensitive area (payment, auth, webhooks) — risk compounds with reach", sev: "medium", security: true },
  // ── AI detection signals (file-level, no line numbers) ───────────────────────
  "comment-phrasing":        { label: "AI Comment Phrasing",       desc: "Formulaic, instructional comment style matches AI generation signatures",                    sev: "low"  },
  "language-specific":       { label: "Language-specific Pattern", desc: "Stereotyped per-language patterns frequently produced by AI code generators",                sev: "low"  },
  "ngram-fingerprint":       { label: "Token N-gram Fingerprint",  desc: "Characteristic token sequences (e.g. 'return {success:' 'const result=await') match AI output", sev: "low" },
  "test-structure":          { label: "Uniform Test Structure",    desc: "Robotically uniform test suite layout — AI models generate repetitive test boilerplate",      sev: "low"  },
  "structural-clones":       { label: "Structural Clones",         desc: "3+ near-identical function bodies — indicates AI-generated CRUD scaffold",                   sev: "low"  },
  "lexical-diversity":       { label: "Low Lexical Diversity",     desc: "Low type-token ratio — AI reuses a small vocabulary of ~200 identifiers consistently",        sev: "low"  },
  "variable-vocabulary":     { label: "Generic Variable Names",    desc: "Generic names (result, handler, payload, data) are an AI hallmark",                          sev: "low"  },
  "sentence-identifiers":    { label: "Long Identifier Names",     desc: "4-word function names (processUserAuthentication) are a characteristic AI pattern",           sev: "low"  },
  "error-uniformity":        { label: "Uniform Error Handling",    desc: "Robotically consistent error handling across all functions",                                  sev: "low"  },
  "cyclomatic-uniformity":   { label: "Uniform Complexity",        desc: "All functions have near-identical cyclomatic complexity — AI generates identically structured code", sev: "low" },
  "doc-coverage":            { label: "Full Doc Coverage",         desc: "Every function documented — AI documents all; humans skip obvious ones",                      sev: "low"  },
  "structural-repetition":   { label: "Structural Repetition",     desc: "Try/catch boilerplate repeated in every function",                                           sev: "low"  },
  "function-size":           { label: "Uniform Function Size",     desc: "Suspiciously same-sized functions — AI generates to a target line count",                    sev: "low"  },
  "comment-density":         { label: "High Comment Density",      desc: "AI comments every block; senior developers comment sparingly",                               sev: "low"  },
  "method-chain-density":    { label: "Method Chain Density",      desc: "AI prefers fluent method chains; humans use intermediate variables",                         sev: "low"  },
  "structured-logging":      { label: "Structured Logging",        desc: "AI uses structured context objects in every log call",                                       sev: "low"  },
  "guard-clause-density":    { label: "Guard Clause Density",      desc: "AI applies early-return guards mechanically to every function",                              sev: "low"  },
  "exhaustive-switches":     { label: "Exhaustive Switches",       desc: "AI adds default cases to all switch statements",                                            sev: "low"  },
  "exception-specificity":   { label: "Specific Exceptions",       desc: "Specific exception types in every catch block — AI pattern",                                sev: "low"  },
  "magic-number-absence":    { label: "No Magic Numbers",          desc: "AI names all constants; human developers sometimes inline them",                            sev: "low"  },
  "boilerplate":             { label: "Boilerplate Density",       desc: "Repetitive template patterns characteristic of AI scaffolding",                             sev: "low"  },
  "error-message-phrasing":  { label: "AI Error Messages",         desc: "'Invalid X', 'X is required', 'Failed to X' — formulaic AI error templates",               sev: "low"  },
  "identifier-length":       { label: "Uniform Identifier Length", desc: "No short loop variables (i, j) — AI avoids brevity",                                       sev: "low"  },
  "token-frequency":         { label: "Token Frequency Profile",   desc: "await/const/interface surplus vs var/this/prototype matches AI output distribution",        sev: "low"  },
  "hallucinated-api":        { label: "Hallucinated API",          desc: "Non-existent method calls (validateAndSave, Array.isEmpty) — AI hallucination",             sev: "medium" },
  "copy-paste-pattern":      { label: "Copy-paste Pattern",        desc: "Verbatim StackOverflow or tutorial implementation",                                         sev: "low"  },
  "style-drift":             { label: "Style Drift",               desc: "AI-signal density jumps sharply mid-file — partial AI insertion",                          sev: "low"  },
  "async-consistency":       { label: "Async Consistency",         desc: "Modern async/await used throughout — consistent with AI output",                            sev: "low"  },
  "functional-preference":   { label: "Functional Style",          desc: "Consistent use of map/filter/reduce over loops — AI preference",                           sev: "low"  },
  "template-literals":       { label: "Template Literals",         desc: "Exclusive template literal usage — modern style AI consistently applies",                   sev: "low"  },
  "naming-consistency":      { label: "Naming Consistency",        desc: "Perfectly consistent camelCase/snake_case — AI enforces style rules uniformly",             sev: "low"  },
  "import-organization":     { label: "Organised Imports",         desc: "Imports grouped and ordered — AI applies this consistently, humans vary",                   sev: "low"  },
  "dead-code-absence":       { label: "No Dead Code",              desc: "No unused variables or imports — AI avoids them; humans accumulate them",                   sev: "low"  },
  "async-try-catch":         { label: "Async Try-catch",           desc: "Every async function wrapped in try/catch — AI best-practice adherence",                   sev: "low"  },
  "immutable-preference":    { label: "Immutable Preference",      desc: "Consistent const usage — AI prefers immutability",                                         sev: "low"  },
  "type-guards":             { label: "Type Guards",               desc: "TypeScript type guards applied systematically — AI follows strict-mode patterns",           sev: "low"  },
  "return-types":            { label: "Return Type Annotations",   desc: "Every function has explicit return type — AI strict-mode output",                          sev: "low"  },
  "verb-prefix":             { label: "Verb Prefix Naming",        desc: "All functions prefixed with verb (get, set, handle) — AI naming convention",               sev: "low"  },
  "destructuring-density":   { label: "Object Destructuring",      desc: "Consistent destructuring — modern JS pattern AI applies everywhere",                       sev: "low"  },
  "line-length":             { label: "Line Length Uniformity",    desc: "Very uniform line lengths — Prettier-formatted AI output",                                 sev: "low"  },
  "default-params":          { label: "Default Parameters",        desc: "Default parameter values used consistently — AI best practice",                            sev: "low"  },
  "arrow-consistency":       { label: "Arrow Functions",           desc: "Consistent arrow function style throughout — AI modern JS preference",                     sev: "low"  },
  "blank-line-regularity":   { label: "Blank Line Regularity",     desc: "Max 1 blank line between blocks, perfect regularity — AI formatting signature",            sev: "low"  },
  "nesting-depth":           { label: "Shallow Nesting",           desc: "Shallow nesting depth throughout — AI applies early-exit patterns",                        sev: "low"  },
  "ai-model-attribution":    { label: "AI Model Attribution",      desc: "Specific AI tool detected from style fingerprints",                                        sev: "low"  },
  "ai-comment-pattern":      { label: "AI Comment Pattern",        desc: "Comment verbosity and style strongly match AI generation signatures",                      sev: "low"  },
  "structural-uniformity":   { label: "Structural Uniformity",     desc: "Code blocks show unusually uniform structure — AI copy-paste without human variation",     sev: "low"  },
  "identifier-entropy":      { label: "Low Identifier Entropy",    desc: "Generic, predictable naming — AI tends toward low-entropy identifiers",                    sev: "low"  },
};

// A finding's name comes from the shared catalog -- the same name SARIF, check-run annotations and the PR
// comment use. SIGNAL_META supplies this page's description, severity fallback and security flag.
function signalMeta(id: string, fallbackLabel?: string): { label: string; desc?: string; sev?: SignalSev; security?: boolean } {
  const m = SIGNAL_META[id];
  const label = findingMeta(id, m?.label ?? fallbackLabel).title;
  return m ? { ...m, label } : { label };
}
const describeSignal = (id: string) => signalMeta(id);
const NO_CURATED_DESC = "No curated description for this finding — see detail below.";

const SEV_COLORS: Record<SignalSev, { badge: string; dot: string }> = {
  critical: { badge: "bg-violet-100 text-violet-800 ring-violet-300", dot: "bg-violet-500" },
  high:     { badge: "bg-orange-100 text-orange-800 ring-orange-300", dot: "bg-orange-500" },
  medium:   { badge: "bg-amber-100 text-amber-800 ring-amber-300",    dot: "bg-amber-400"  },
  low:      { badge: "bg-sky-100 text-sky-700 ring-sky-200",          dot: "bg-sky-400"    },
};

// ── Helpers ───────────────────────────────────────────────────────────────────

const LANG_COLORS: Record<string, string> = {
  python:     "bg-blue-50 text-blue-700 ring-blue-100",
  javascript: "bg-yellow-50 text-yellow-700 ring-yellow-100",
  typescript: "bg-blue-50 text-blue-600 ring-blue-100",
  go:         "bg-cyan-50 text-cyan-700 ring-cyan-100",
  java:       "bg-orange-50 text-orange-700 ring-orange-100",
  rust:       "bg-red-50 text-red-700 ring-red-100",
  cpp:        "bg-violet-50 text-violet-700 ring-violet-100",
};

function riskOrder(r: RiskLevel): number {
  return ({ CRITICAL: 4, HIGH: 3, MEDIUM: 2, LOW: 1, UNKNOWN: 0 } as const)[r] ?? 0;
}

// ── Icons ─────────────────────────────────────────────────────────────────────

function ShieldIcon({ size = 14 }: { size?: number }) {
  return (
    <svg width={size} height={size} viewBox="0 0 24 24" fill="none" stroke="currentColor" strokeWidth="2" strokeLinecap="round" strokeLinejoin="round">
      <path d="M12 22s8-4 8-10V5l-8-3-8 3v7c0 6 8 10 8 10z" />
      <polyline points="9 12 11 14 15 10" />
    </svg>
  );
}

function SpinnerIcon() {
  return (
    <svg className="animate-spin w-3 h-3" viewBox="0 0 24 24" fill="none" stroke="currentColor" strokeWidth="2.5">
      <path d="M21 12a9 9 0 1 1-6.219-8.56" />
    </svg>
  );
}

function AlertTriIcon({ size = 15 }: { size?: number }) {
  return (
    <svg width={size} height={size} viewBox="0 0 24 24" fill="none" stroke="currentColor" strokeWidth="2" strokeLinecap="round" strokeLinejoin="round">
      <path d="M10.29 3.86 1.82 18a2 2 0 0 0 1.71 3h16.94a2 2 0 0 0 1.71-3L13.71 3.86a2 2 0 0 0-3.42 0z" />
      <line x1="12" y1="9" x2="12" y2="13" /><line x1="12" y1="17" x2="12.01" y2="17" />
    </svg>
  );
}

function CheckCircleIcon({ size = 15 }: { size?: number }) {
  return (
    <svg width={size} height={size} viewBox="0 0 24 24" fill="none" stroke="currentColor" strokeWidth="2" strokeLinecap="round" strokeLinejoin="round">
      <circle cx="12" cy="12" r="10" /><polyline points="9 12 11 14 15 10" />
    </svg>
  );
}

function UserIcon() {
  return (
    <svg width="14" height="14" viewBox="0 0 24 24" fill="none" stroke="currentColor" strokeWidth="2" strokeLinecap="round" strokeLinejoin="round">
      <path d="M20 21v-2a4 4 0 0 0-4-4H8a4 4 0 0 0-4 4v2" /><circle cx="12" cy="7" r="4" />
    </svg>
  );
}

function PencilIcon() {
  return (
    <svg width="11" height="11" viewBox="0 0 24 24" fill="none" stroke="currentColor" strokeWidth="2" strokeLinecap="round" strokeLinejoin="round">
      <path d="M11 4H4a2 2 0 0 0-2 2v14a2 2 0 0 0 2 2h14a2 2 0 0 0 2-2v-7" />
      <path d="M18.5 2.5a2.121 2.121 0 0 1 3 3L12 15l-4 1 1-4 9.5-9.5z" />
    </svg>
  );
}

// ── Reviewer Bar ──────────────────────────────────────────────────────────────

const EMAIL_RE = /^[^\s@]+@[^\s@]+\.[^\s@]+$/;
function isValidEmail(email: string): boolean {
  return EMAIL_RE.test(email);
}

interface TeamMember { email: string; name: string | null; github_login: string | null; role: string; }

function ReviewerBar({ email, github, onSave, locked }: {
  email: string; github: string; onSave: (e: string, g: string) => void;
  /** Signed in: the attestation is recorded for this account, so there is no one else to pick. */
  locked: boolean;
}) {
  const [editing, setEditing]     = useState(!email && !locked);
  const [draftEmail,  setDE]      = useState(email);
  const [draftGithub, setDG]      = useState(github);
  const [members, setMembers]     = useState<TeamMember[]>([]);

  useEffect(() => { setDE(email); setDG(github); }, [email, github]);

  // Load team members for the dropdown
  useEffect(() => {
    authedFetch<{ members: TeamMember[] }>("/api/team")
      .then(r => setMembers((r.members ?? []).filter(m => m.email)))
      .catch(() => {});
  }, []);

  // When a team member is selected from dropdown, also fill GitHub handle
  function selectMember(selectedEmail: string) {
    setDE(selectedEmail);
    const m = members.find(m => m.email === selectedEmail);
    if (m?.github_login) setDG(m.github_login);
  }

  if (!editing || locked) {
    const member = members.find(m => m.email === email);
    const displayName = member?.name || email.split("@")[0];
    return (
      <div className="flex items-center gap-3 px-4 py-2.5 bg-indigo-50/70 border border-indigo-100 rounded-xl">
        <div className="w-7 h-7 rounded-full bg-indigo-100 flex items-center justify-center text-xs font-bold text-indigo-600 shrink-0">
          {displayName.slice(0, 2).toUpperCase()}
        </div>
        <div className="flex-1 min-w-0">
          <span className="text-xs font-semibold text-indigo-800">{displayName}</span>
          <span className="text-xs text-indigo-400 ml-2 truncate">{email}</span>
          {github && <span className="text-xs text-indigo-300 ml-2">· @{github}</span>}
        </div>
        <span className="text-[10px] text-indigo-400 hidden sm:block">{locked ? "Attesting as you" : "Attesting as"}</span>
        {!locked && (
          <button
            onClick={() => setEditing(true)}
            className="flex items-center gap-1.5 text-[11px] font-semibold text-indigo-500 hover:text-indigo-700 px-2.5 py-1.5 rounded-lg hover:bg-indigo-100 transition-colors shrink-0"
          >
            <PencilIcon /> Change
          </button>
        )}
      </div>
    );
  }

  return (
    <div className="flex flex-col gap-3 px-4 py-3 bg-indigo-50 border border-indigo-200 rounded-xl">
      <div className="flex items-center gap-2">
        <UserIcon />
        <span className="text-xs font-bold text-indigo-800">Who is attesting?</span>
        <span className="text-[10px] text-indigo-400">Select yourself or a delegated reviewer</span>
      </div>
      <div className="flex flex-col sm:flex-row gap-2">
        {/* Email — dropdown if team members loaded, free-text fallback */}
        {members.length > 0 ? (
          <select
            value={draftEmail}
            onChange={e => selectMember(e.target.value)}
            className="flex-1 text-xs border border-indigo-200 bg-white rounded-lg px-2.5 py-2 focus:outline-none focus:ring-2 focus:ring-indigo-400"
          >
            <option value="">— select reviewer —</option>
            {members.map(m => (
              <option key={m.email} value={m.email}>
                {m.name ? `${m.name} (${m.email})` : m.email}
                {m.role === "admin" ? " · Admin" : m.role === "security_reviewer" ? " · Reviewer" : ""}
              </option>
            ))}
          </select>
        ) : (
          <input
            type="email"
            placeholder="your@email.com"
            value={draftEmail}
            onChange={e => setDE(e.target.value)}
            className="flex-1 text-xs border border-indigo-200 bg-white rounded-lg px-2.5 py-2 focus:outline-none focus:ring-2 focus:ring-indigo-400"
          />
        )}
        {/* GitHub handle */}
        <input
          type="text"
          placeholder="github-username"
          value={draftGithub}
          onChange={e => setDG(e.target.value)}
          className="w-40 text-xs border border-indigo-200 bg-white rounded-lg px-2.5 py-2 focus:outline-none focus:ring-2 focus:ring-indigo-400"
        />
        <button
          disabled={!isValidEmail(draftEmail)}
          onClick={() => { onSave(draftEmail, draftGithub); setEditing(false); }}
          className="px-4 py-2 text-xs font-bold bg-indigo-600 text-white rounded-lg disabled:opacity-40 hover:bg-indigo-700 transition-colors whitespace-nowrap"
        >
          Confirm
        </button>
        {email && (
          <button
            onClick={() => { setDE(email); setDG(github); setEditing(false); }}
            className="px-3 py-2 text-xs font-semibold text-gray-500 hover:text-gray-700 rounded-lg hover:bg-gray-100 transition-colors"
          >
            Cancel
          </button>
        )}
      </div>
      {draftEmail && !isValidEmail(draftEmail) && (
        <p className="text-[11px] text-rose-600">Enter a valid email address</p>
      )}
      {!draftGithub && isValidEmail(draftEmail) && (
        <p className="text-[11px] text-indigo-400">GitHub username is optional but improves attestation records</p>
      )}
    </div>
  );
}

// ── Attest Review Modal ───────────────────────────────────────────────────────

function AttestReviewModal({ file, reviewerEmail, onConfirm, onClose }: {
  file: FileResult;
  reviewerEmail: string;
  onConfirm: () => Promise<void>;
  onClose: () => void;
}) {
  const [attesting, setAttesting] = useState(false);
  const [mounted, setMounted] = useState(false);

  useEffect(() => { setMounted(true); }, []);

  async function handleConfirm() {
    setAttesting(true);
    try { await onConfirm(); } finally { setAttesting(false); }
  }

  if (!mounted) return null;

  return createPortal(
    <>
      <div className="fixed inset-0 z-40 bg-black/50 backdrop-blur-sm" onClick={onClose} />
      <div className="fixed right-0 top-0 z-50 h-screen w-full max-w-2xl bg-white shadow-2xl flex flex-col overflow-hidden">

        {/* Header */}
        <div className="shrink-0 px-6 pt-5 pb-4 border-b border-gray-100 flex items-center justify-between gap-3">
          <div className="flex items-center gap-3 min-w-0">
            <div className="w-9 h-9 shrink-0 rounded-xl bg-gradient-to-br from-indigo-500 to-violet-600 flex items-center justify-center text-white shadow-md shadow-indigo-200">
              <ShieldIcon size={16} />
            </div>
            <div className="min-w-0">
              <h2 className="text-sm font-black text-gray-900">Review & Attest</h2>
              <p className="text-[11px] text-gray-400 mt-0.5 font-mono truncate">{file.file_path}</p>
            </div>
          </div>
          <button onClick={onClose} className="w-8 h-8 shrink-0 rounded-lg flex items-center justify-center text-gray-400 hover:text-gray-600 hover:bg-gray-100 transition-colors">
            <svg width="16" height="16" viewBox="0 0 24 24" fill="none" stroke="currentColor" strokeWidth="2.5" strokeLinecap="round" strokeLinejoin="round">
              <line x1="18" y1="6" x2="6" y2="18" /><line x1="6" y1="6" x2="18" y2="18" />
            </svg>
          </button>
        </div>

        {/* Body */}
        <div className="flex-1 min-h-0 overflow-y-auto px-6 py-5 space-y-5">

          {/* Source code — first so it's immediately visible */}
          <div>
            <p className="text-[10px] font-bold uppercase tracking-wider text-gray-400 mb-2">
              Source Code
              {file.risk_indicators.length > 0 && (
                <span className="ml-2 normal-case font-normal text-gray-500">(risky lines highlighted)</span>
              )}
            </p>
            {file.content ? (
              <CodeViewer
                code={file.content}
                language={file.language}
                filename={file.file_path}
                indicators={file.indicators}
                riskIndicators={file.risk_indicators}
                fixes={file.fix_suggestions}
                describe={describeSignal}
                maxHeight="60vh"
              />
            ) : (
              <div className="flex items-center gap-3 bg-gray-50 border border-dashed border-gray-200 rounded-xl px-4 py-4">
                <svg width="18" height="18" viewBox="0 0 24 24" fill="none" stroke="#9ca3af" strokeWidth="1.75" strokeLinecap="round" strokeLinejoin="round">
                  <path d="M14 2H6a2 2 0 0 0-2 2v16a2 2 0 0 0 2 2h12a2 2 0 0 0 2-2V8z"/>
                  <polyline points="14 2 14 8 20 8"/>
                </svg>
                <div>
                  <p className="text-xs font-semibold text-gray-600">Source not available</p>
                  <p className="text-[11px] text-gray-400 mt-0.5">Re-submit this scan with file content to enable inline code review.</p>
                </div>
              </div>
            )}
          </div>

          {/* Meta */}
          <div className="flex flex-wrap items-start gap-5 pt-1">
            <div>
              <p className="text-[10px] font-bold uppercase tracking-wider text-gray-400 mb-1.5">Language</p>
              <span className={`text-[10px] font-bold px-2 py-0.5 rounded-md ring-1 ${LANG_COLORS[file.language?.toLowerCase() ?? ""] ?? "bg-gray-50 text-gray-600 ring-gray-100"}`}>
                {file.language ?? "unknown"}
              </span>
            </div>
            <div>
              <p className="text-[10px] font-bold uppercase tracking-wider text-gray-400 mb-1.5">AI evidence</p>
              <div className="flex items-center gap-2">
                <div className="w-28"><ProgressBar value={file.ai_percentage} mode="ai" height="h-2" /></div>
                <span className="text-sm font-black text-gray-800 tabular-nums">{Math.round(file.ai_percentage * 100)}%</span>
              </div>
            </div>
            <div>
              <p className="text-[10px] font-bold uppercase tracking-wider text-gray-400 mb-1.5">Risk</p>
              <RiskBadge level={file.risk_score} />
            </div>
            {reviewerEmail && (
              <div>
                <p className="text-[10px] font-bold uppercase tracking-wider text-gray-400 mb-1.5">Reviewer</p>
                <span className="text-xs font-semibold text-indigo-700">{reviewerEmail}</span>
              </div>
            )}
          </div>

          {/* Signals — split into security vulnerabilities and AI detection */}
          {file.risk_indicators.length > 0 && (() => {
            // Sorted by worst-case exploitability_score descending so a
            // reviewer sees the findings that are actually reachable from an
            // entry point first, instead of scanning every row to find them.
            const exploitabilityOf = (sig: string) =>
              Math.max(0, ...(file.indicators ?? []).filter(i => i.id === sig).map(i => i.exploitability_score ?? 0));
            const securitySigs = file.risk_indicators
              .filter(s => isSecuritySignal(s, file, SIGNAL_META[s]?.security))
              .sort((a, b) => exploitabilityOf(b) - exploitabilityOf(a));
            const aiSigs       = file.risk_indicators.filter(s => !isSecuritySignal(s, file, SIGNAL_META[s]?.security));

            const renderSignal = (sig: string) => {
              const instances = (file.indicators ?? []).filter(i => i.id === sig);
              const meta = { desc: NO_CURATED_DESC, ...signalMeta(sig, instances[0]?.label) };
              const sev = realSeverity(instances, SIGNAL_META[sig]?.sev);
              const { badge, dot } = SEV_COLORS[sev];
              const lines = instances.map(i => i.line).filter((l): l is number => typeof l === "number");
              const detail = instances[0]?.detail;
              const isSec = isSecuritySignal(sig, file, SIGNAL_META[sig]?.security);
              const reach = realReachability(instances);
              const urgency = realRemediationUrgency(instances);
              // Every instance of this signal in this file must share the
              // category for the card to be muted -- if even one instance is
              // real application code, this still reflects the file's real
              // risk and must stay at full severity (mirrors calculateRisk's
              // own "any own instance escalates" semantics).
              const allThirdParty = instances.length > 0 && instances.every(i => i.codeCategory === "third_party");
              const allTestCode   = instances.length > 0 && instances.every(i => i.codeCategory === "test_code");
              const isMuted = allThirdParty || allTestCode;
              return (
                <div key={sig} className={`flex items-start gap-3 rounded-xl border p-3 ${
                  isMuted ? "bg-gray-50 border-gray-100"
                  : isSec && sev === "critical" ? "bg-rose-50 border-rose-200"
                  : isSec && sev === "high"   ? "bg-orange-50 border-orange-200"
                  : isSec && sev === "medium"  ? "bg-amber-50 border-amber-200"
                  : "bg-gray-50 border-gray-100"}`}>
                  <div className={`w-1.5 h-1.5 rounded-full shrink-0 mt-1.5 ${isMuted ? "bg-gray-300" : dot}`} />
                  <div className="min-w-0 flex-1">
                    <div className="flex items-center gap-2 mb-0.5 flex-wrap">
                      <p className="text-xs font-bold text-gray-900">{meta.label}</p>
                      <span className={`text-[10px] font-bold px-1.5 py-px rounded-md ring-1 uppercase ${badge}`}>{sev}</span>
                      {isSec && reach !== "unknown" && (
                        <span className={`inline-flex items-center gap-1 text-[10px] font-bold px-1.5 py-px rounded-md ring-1 uppercase ${REACH_COLORS[reach].badge}`}>
                          {REACH_LABEL[reach]}
                          <InfoTooltip title={REACH_LABEL[reach]} description={REACH_DESC[reach]} size="sm" />
                        </span>
                      )}
                      {isSec && urgency !== null && (
                        <span className={`inline-flex items-center gap-1 text-[10px] font-bold px-1.5 py-px rounded-md ring-1 uppercase ${URGENCY_COLORS[urgency].badge}`}>
                          {URGENCY_LABEL[urgency]}
                          <InfoTooltip title={URGENCY_LABEL[urgency]} description={URGENCY_DESC[urgency]} size="sm" />
                        </span>
                      )}
                      {isMuted && (
                        <span className="text-[10px] font-bold px-1.5 py-px rounded-md ring-1 uppercase bg-gray-100 text-gray-500 ring-gray-300">
                          {allThirdParty ? "Third-party code" : "Test code"}
                        </span>
                      )}
                      {lines.length > 0 && (
                        <span className="ml-auto text-[10px] font-bold text-gray-600 bg-white border border-gray-200 px-2 py-px rounded-md font-mono">
                          {lines.length === 1 ? `Line ${lines[0]}` : `Lines ${lines.slice(0, 3).join(", ")}${lines.length > 3 ? ` +${lines.length - 3}` : ""}`}
                        </span>
                      )}
                    </div>
                    <p className="text-[11px] text-gray-500 leading-relaxed">
                      {meta.desc}{isMuted && " — excluded from this file's risk score."}
                    </p>
                    {detail && (
                      <p className={`text-[10px] font-mono rounded-md px-2 py-1 mt-1.5 truncate ${isMuted ? "text-gray-500 bg-white border border-gray-200" : "text-rose-700 bg-rose-50 border border-rose-100"}`} title={detail}>
                        {detail}
                      </p>
                    )}
                  </div>
                </div>
              );
            };

            return (
              <div className="space-y-4">
                {/* Security vulnerabilities */}
                {securitySigs.length > 0 && (
                  <div>
                    <p className="text-[10px] font-bold uppercase tracking-wider text-rose-500 mb-2">
                      Security Vulnerabilities ({securitySigs.length})
                    </p>
                    <div className="space-y-2">{securitySigs.map(renderSignal)}</div>
                  </div>
                )}
                {/* AI detection signals */}
                {aiSigs.length > 0 && (
                  <div>
                    <p className="text-[10px] font-bold uppercase tracking-wider text-gray-400 mb-2">
                      AI Detection Signals ({aiSigs.length})
                    </p>
                    <div className="space-y-1.5">{aiSigs.map(renderSignal)}</div>
                  </div>
                )}
              </div>
            );
          })()}
        </div>

        {/* Footer */}
        <div className="shrink-0 px-6 py-4 border-t border-gray-100 bg-gray-50/60">
          <div className="flex items-center justify-between gap-3">
            <p className="text-xs text-gray-400">
              Review the code above, then confirm. This action is logged in the audit trail.
            </p>
            <div className="flex items-center gap-2 shrink-0">
              <button onClick={onClose} disabled={attesting} className="px-4 py-2 text-sm font-semibold text-gray-500 rounded-xl hover:bg-gray-100 transition-colors disabled:opacity-40">
                Cancel
              </button>
              <button
                onClick={handleConfirm}
                disabled={attesting}
                className="inline-flex items-center gap-2 px-5 py-2 text-sm font-bold bg-gradient-to-r from-indigo-600 to-violet-600 text-white rounded-xl hover:from-indigo-700 hover:to-violet-700 disabled:opacity-40 shadow-md shadow-indigo-200 transition-all active:scale-[0.98]"
              >
                {attesting ? <><SpinnerIcon /> Attesting…</> : <><ShieldIcon size={13} /> Confirm Attestation</>}
              </button>
            </div>
          </div>
        </div>
      </div>
    </>,
    document.body
  );
}

// ── File Row ──────────────────────────────────────────────────────────────────

/** A security finding is an indicator with a CWE; everything else is an AI-provenance or code-hygiene signal. */
const isSecurityIndicator = (i: { id: string; label?: string; cwe?: string }) => !!(i.cwe ?? findingMeta(i.id, i.label).cwe);

const OPEN_FILE_EVENT = "tl:open-file";

/** Cross-file data-flow steps link to the other file's row on this page: it expands and scrolls to the line. */
function fileNav(shownFiles: readonly FileResult[]): FileNavigation {
  const openable = new Set(shownFiles.filter(f => f.content).map(f => f.file_path));
  return {
    canOpenFile: file => openable.has(file),
    openFile: (file, line) => window.dispatchEvent(new CustomEvent(OPEN_FILE_EVENT, { detail: { file, line } })),
  };
}

function FileRow({ file, reviewerEmail, reviewerGithub, onRequestAttest, canAttest, nav, crossFileMarks: marks, flagged, onGoToFile, onOpenReview }: {
  file: FileResult;
  /** Whether the viewer's role may sign off this file's risk level. */
  canAttest: boolean;
  reviewerEmail: string;
  reviewerGithub: string;
  onRequestAttest: (f: FileResult) => void;
  nav?: FileNavigation;
  crossFileMarks?: CrossFileMark[];
  /** Where this file sits among the PR's files with findings, and its neighbours -- to step file to file. */
  flagged?: { index: number; total: number; prev?: string; next?: string };
  onGoToFile?: (path: string) => void;
  onOpenReview?: (path: string) => void;
}) {
  const [attested,  setAttested]  = useState(file.attested);
  const [expanded,  setExpanded]  = useState(false);
  const [jumpRequest, setJumpRequest] = useState<{ line: number; seq: number }>();

  const rowRef = useRef<HTMLTableRowElement>(null);
  // Another file's finding (or the scan-health list) links into this file: open it, and scroll to the line
  // -- or, without a line, bring the file itself into view.
  useEffect(() => {
    const onOpen = (e: Event) => {
      const { file: target, line } = (e as CustomEvent<{ file: string; line?: number }>).detail;
      if (target !== file.file_path) return;
      setExpanded(true);
      if (line != null) setJumpRequest(r => ({ line, seq: (r?.seq ?? 0) + 1 }));
      else requestAnimationFrame(() => rowRef.current?.scrollIntoView({ behavior: "smooth", block: "start" }));
    };
    window.addEventListener(OPEN_FILE_EVENT, onOpen);
    return () => window.removeEventListener(OPEN_FILE_EVENT, onOpen);
  }, [file.file_path]);

  // Keep attested in sync when parent marks the file via attestedSet
  useEffect(() => { setAttested(file.attested); }, [file.attested]);

  const isHigh      = file.risk_score === "HIGH" || file.risk_score === "CRITICAL";
  const pendingAttest = !attested && isHigh;
  const needsAttest = pendingAttest && canAttest;

  const fileShort = file.file_path.split("/").slice(-1)[0];
  const fileDir   = file.file_path.includes("/")
    ? file.file_path.split("/").slice(0, -1).join("/") + "/"
    : "";

  const rowBg = attested
    ? "bg-emerald-50/20"
    : isHigh
      ? "bg-rose-50/25"
      : "";

  return (
    <>
      {/* ── Main row ── */}
      <tr
        ref={rowRef}
        className={`transition-colors cursor-pointer hover:bg-indigo-50/30 scroll-mt-20 ${rowBg} ${expanded ? "!bg-indigo-50/40" : ""}`}
        onClick={() => setExpanded(v => !v)}
      >
        {/* File path */}
        <td className="px-4 py-3.5 pl-5">
          <div className="flex items-start gap-2 min-w-0">
            <span className={`text-gray-400 mt-0.5 shrink-0 transition-transform duration-150 inline-block ${expanded ? "rotate-90" : ""}`}>›</span>
            <div className="min-w-0">
              {fileDir && <span className="text-[10px] text-gray-400 font-mono block truncate leading-tight">{fileDir}</span>}
              <span className="font-mono text-xs font-semibold text-gray-900 break-all">{fileShort}</span>
            </div>
          </div>
        </td>

        {/* Language */}
        <td className="px-3 py-3.5 hidden sm:table-cell">
          {file.language && (
            <span className={`text-[10px] font-bold px-2 py-0.5 rounded-md ring-1 ${LANG_COLORS[file.language?.toLowerCase()] ?? "bg-gray-50 text-gray-600 ring-gray-100"}`}>
              {file.language}
            </span>
          )}
        </td>

        {/* AI % */}
        <td className="px-4 py-3.5 min-w-[120px]">
          <Tip tip={STATUS_TIP.aiContent} className="flex w-full"><div className="w-full"><ProgressBar value={file.ai_percentage} mode="ai" /></div></Tip>
        </td>

        {/* Risk */}
        <td className="px-3 py-3.5">
          <Tip tip={RISK_TIP[file.risk_score] ?? RISK_TIP.UNKNOWN} title={file.risk_score}>
            <span tabIndex={0} className="cursor-help focus:outline-none focus-visible:ring-2 focus-visible:ring-sky-400 rounded-full"><RiskBadge level={file.risk_score} /></span>
          </Tip>
        </td>

        {/* Findings: this file's security findings, counted exactly as the Security findings card counts them; other signals apart */}
        <td className="px-3 py-3.5 hidden md:table-cell">
          {(() => {
            const counts = Array.isArray(file.indicators) ? fileCounts(file.indicators, isSecurityIndicator) : { security: 0, other: file.risk_indicators.length };
            const pill = "cursor-help inline-flex items-center gap-1 text-[11px] font-semibold px-2 py-0.5 rounded-full ring-1 focus:outline-none focus-visible:ring-2 focus-visible:ring-sky-400";
            if (counts.security === 0 && counts.other === 0) return <span className="text-gray-300 text-xs">—</span>;
            return (
              <span className="inline-flex flex-wrap items-center gap-1">
                {counts.security > 0 && (
                  <Tip tip={STATUS_TIP.findings}>
                    <span tabIndex={0} className={`${pill} text-indigo-700 bg-indigo-50 ring-indigo-100`}>{counts.security} finding{counts.security !== 1 ? "s" : ""}</span>
                  </Tip>
                )}
                {counts.other > 0 && (
                  <Tip tip={STATUS_TIP.signals}>
                    <span tabIndex={0} className={`${pill} text-gray-500 bg-gray-50 ring-gray-200`}>{counts.security > 0 ? "+ " : ""}{counts.other} signal{counts.other !== 1 ? "s" : ""}</span>
                  </Tip>
                )}
              </span>
            );
          })()}
        </td>

        {/* Status */}
        <td className="px-3 py-3.5">
          {attested ? (
            <Tip tip={STATUS_TIP.verified}>
              <span tabIndex={0} className="cursor-help inline-flex items-center gap-1 text-[11px] font-bold text-emerald-700 bg-emerald-50 px-2.5 py-1 rounded-full ring-1 ring-emerald-200 focus:outline-none focus-visible:ring-2 focus-visible:ring-sky-400">
                <svg width="9" height="9" viewBox="0 0 24 24" fill="none" stroke="currentColor" strokeWidth="3.5" strokeLinecap="round" strokeLinejoin="round"><polyline points="20 6 9 17 4 12" /></svg>
                Verified
              </span>
            </Tip>
          ) : isHigh ? (
            <Tip tip={STATUS_TIP.pending}>
              <span tabIndex={0} className="cursor-help inline-flex items-center gap-1 text-[11px] font-semibold text-rose-600 bg-rose-50 px-2.5 py-1 rounded-full ring-1 ring-rose-200 focus:outline-none focus-visible:ring-2 focus-visible:ring-sky-400">
                Pending
              </span>
            </Tip>
          ) : (
            <Tip tip={STATUS_TIP.ok}><span tabIndex={0} className="cursor-help text-gray-300 text-xs font-medium focus:outline-none focus-visible:ring-2 focus-visible:ring-sky-400 rounded">OK</span></Tip>
          )}
        </td>

        {/* Attest action */}
        <td className="px-3 py-3.5 pr-5 text-right" onClick={e => e.stopPropagation()}>
          {needsAttest && (
            <Tip tip={ACTION_TIP.attest}>
              <button
                onClick={e => { e.stopPropagation(); onRequestAttest(file); }}
                data-tour="pr-attest"
                className="inline-flex items-center gap-1.5 px-3 py-1.5 text-xs font-bold rounded-lg transition-all active:scale-95 shadow-sm bg-indigo-600 text-white hover:bg-indigo-700 hover:shadow-md"
              >
                <ShieldIcon size={12} /> Attest
              </button>
            </Tip>
          )}
          {pendingAttest && !canAttest && (
            <Tip tip={`${ACTION_TIP.needsReviewer} (${file.risk_score} files.)`}>
              <span tabIndex={0} className="cursor-help text-[11px] font-semibold text-gray-400 focus:outline-none focus-visible:ring-2 focus-visible:ring-sky-400 rounded">Needs reviewer</span>
            </Tip>
          )}
        </td>
      </tr>

      {/* ── Expanded detail panel ── */}
      {expanded && (
        <tr className="bg-slate-50/80">
          <td colSpan={7} className="px-5 py-4 pl-11 border-b border-gray-100">
            <div className="space-y-4">

              {/* Move through the PR's flagged files, or open this one full screen */}
              {(flagged || onOpenReview) && (
                <div className="flex flex-wrap items-center gap-2 rounded-xl border border-indigo-100 bg-white px-3 py-2">
                  {flagged && (
                    <>
                      <span className="text-[11px] font-semibold text-gray-600" data-testid="flagged-position">Flagged file {flagged.index + 1} of {flagged.total}</span>
                      <Tip tip={ACTION_TIP.prevFile}>
                        <button type="button" disabled={!flagged.prev} aria-label="Previous flagged file"
                          onClick={() => { if (flagged.prev) { setExpanded(false); onGoToFile?.(flagged.prev); } }}
                          className="rounded-lg bg-gray-100 px-2.5 py-1 text-[11px] font-semibold text-gray-700 hover:bg-gray-200 disabled:opacity-40">‹ Previous file</button>
                      </Tip>
                      <Tip tip={ACTION_TIP.nextFile}>
                        <button type="button" disabled={!flagged.next} aria-label="Next flagged file"
                          onClick={() => { if (flagged.next) { setExpanded(false); onGoToFile?.(flagged.next); } }}
                          className="rounded-lg bg-gray-100 px-2.5 py-1 text-[11px] font-semibold text-gray-700 hover:bg-gray-200 disabled:opacity-40">Next file ›</button>
                      </Tip>
                    </>
                  )}
                  <span className="flex-1" />
                  {onOpenReview && file.content && (
                    <Tip tip={ACTION_TIP.openReview}>
                      <button type="button" onClick={() => onOpenReview(file.file_path)}
                        className="inline-flex items-center gap-1.5 rounded-lg bg-indigo-600 px-3 py-1 text-[11px] font-bold text-white hover:bg-indigo-700">
                        ⤢ Open full-screen review
                      </button>
                    </Tip>
                  )}
                </div>
              )}

              {/* Full path */}
              <div>
                <p className="text-[10px] font-bold uppercase tracking-wider text-gray-400 mb-1">Full Path</p>
                <code className="text-xs font-mono text-gray-700 bg-white border border-gray-200 px-3 py-1.5 rounded-lg block w-fit">{file.file_path}</code>
              </div>

              {/* AI breakdown */}
              <div className="flex items-start gap-6 flex-wrap">
                <div>
                  <p className="text-[10px] font-bold uppercase tracking-wider text-gray-400 mb-2">AI evidence</p>
                  <div className="flex items-center gap-3">
                    <div className="w-36"><ProgressBar value={file.ai_percentage} mode="ai" height="h-2" /></div>
                    <span className="text-sm font-black text-gray-800 tabular-nums">{Math.round(file.ai_percentage * 100)}%</span>
                    <span className={`text-[11px] font-semibold px-2 py-0.5 rounded-full ${
                      file.ai_percentage > 0.7 ? "bg-rose-100 text-rose-700" :
                      file.ai_percentage > 0.4 ? "bg-amber-100 text-amber-700" :
                      "bg-emerald-100 text-emerald-700"
                    }`}>
                      {file.ai_percentage > 0.7 ? "Strong AI signals" : file.ai_percentage > 0.4 ? "Some AI signals" : "Few AI signals"}
                    </span>
                  </div>
                </div>
                {/* AI model attribution */}
                {file.content && (
                  <div>
                    <p className="text-[10px] font-bold uppercase tracking-wider text-gray-400 mb-2">Likely Source</p>
                    <AIAttributionBadge
                      content={file.content}
                      language={file.language}
                      attribution={file.attribution}
                      showBreakdown
                    />
                  </div>
                )}
                <div>
                  <p className="text-[10px] font-bold uppercase tracking-wider text-gray-400 mb-2">Risk Level</p>
                  <RiskBadge level={file.risk_score} />
                </div>
                <div>
                  <p className="text-[10px] font-bold uppercase tracking-wider text-gray-400 mb-2">Attestation</p>
                  {attested ? (
                    <>
                      <span className="inline-flex items-center gap-1.5 text-xs font-semibold text-emerald-700">
                        <CheckCircleIcon size={13} /> Reviewer confirmed
                      </span>
                      {file.attestation_id && <AttestationProof attestationId={file.attestation_id} />}
                    </>
                  ) : isHigh ? (
                    <span className="inline-flex items-center gap-1.5 text-xs font-semibold text-rose-600">
                      <AlertTriIcon size={13} /> Required before deploy
                    </span>
                  ) : (
                    <span className="text-xs text-gray-400">Not required ({file.risk_score})</span>
                  )}
                </div>
              </div>

              {/* Signals — security vulnerabilities + AI detection */}
              {file.risk_indicators.length > 0 && (() => {
                const exploitabilityOfRow = (sig: string) =>
                  Math.max(0, ...(file.indicators ?? []).filter(i => i.id === sig).map(i => i.exploitability_score ?? 0));
                const secSigs = file.risk_indicators
                  .filter(s => isSecuritySignal(s, file, SIGNAL_META[s]?.security))
                  .sort((a, b) => exploitabilityOfRow(b) - exploitabilityOfRow(a));
                const aiSigs  = file.risk_indicators.filter(s => !isSecuritySignal(s, file, SIGNAL_META[s]?.security));
                const renderRowSignal = (sig: string) => {
                  const instances = (file.indicators ?? []).filter(i => i.id === sig);
                  const meta = { desc: NO_CURATED_DESC, ...signalMeta(sig, instances[0]?.label) };
                  const sev = realSeverity(instances, SIGNAL_META[sig]?.sev);
                  const { badge, dot } = SEV_COLORS[sev];
                  const lines = instances.map(i => i.line).filter((l): l is number => typeof l === "number");
                  const detail = instances[0]?.detail;
                  const isSec = isSecuritySignal(sig, file, SIGNAL_META[sig]?.security);
                  const reach = realReachability(instances);
                  const urgency = realRemediationUrgency(instances);
                  const allThirdParty = instances.length > 0 && instances.every(i => i.codeCategory === "third_party");
                  const allTestCode   = instances.length > 0 && instances.every(i => i.codeCategory === "test_code");
                  const isMuted = allThirdParty || allTestCode;
                  return (
                    <div key={sig} className={`flex items-start gap-3 rounded-xl border p-3 shadow-sm ${
                      isMuted ? "bg-gray-50 border-gray-100"
                      : isSec && sev === "critical" ? "bg-rose-50 border-rose-200"
                      : isSec && sev === "high"   ? "bg-orange-50 border-orange-200"
                      : "bg-white border-gray-100"}`}>
                      <div className={`w-1.5 h-1.5 rounded-full shrink-0 mt-1.5 ${isMuted ? "bg-gray-300" : dot}`} />
                      <div className="min-w-0 flex-1">
                        <div className="flex items-center gap-2 mb-0.5 flex-wrap">
                          <p className="text-xs font-bold text-gray-900">{meta.label}</p>
                          <span className={`text-[10px] font-bold px-1.5 py-px rounded-md ring-1 uppercase ${badge}`}>{sev}</span>
                          {isSec && reach !== "unknown" && (
                            <span className={`inline-flex items-center gap-1 text-[10px] font-bold px-1.5 py-px rounded-md ring-1 uppercase ${REACH_COLORS[reach].badge}`}>
                              {REACH_LABEL[reach]}
                              <InfoTooltip title={REACH_LABEL[reach]} description={REACH_DESC[reach]} size="sm" />
                            </span>
                          )}
                          {isSec && urgency !== null && (
                            <span className={`inline-flex items-center gap-1 text-[10px] font-bold px-1.5 py-px rounded-md ring-1 uppercase ${URGENCY_COLORS[urgency].badge}`}>
                              {URGENCY_LABEL[urgency]}
                              <InfoTooltip title={URGENCY_LABEL[urgency]} description={URGENCY_DESC[urgency]} size="sm" />
                            </span>
                          )}
                          {isMuted && (
                            <span className="text-[10px] font-bold px-1.5 py-px rounded-md ring-1 uppercase bg-gray-100 text-gray-500 ring-gray-300">
                              {allThirdParty ? "Third-party code" : "Test code"}
                            </span>
                          )}
                          {lines.length > 0 && (
                            <span className="ml-auto text-[10px] font-bold text-gray-600 bg-white border border-gray-200 px-2 py-px rounded-md font-mono">
                              {lines.length === 1 ? `Line ${lines[0]}` : `Lines ${lines.slice(0,3).join(", ")}${lines.length > 3 ? ` +${lines.length-3}` : ""}`}
                            </span>
                          )}
                        </div>
                        <p className="text-[11px] text-gray-500 leading-relaxed">
                          {meta.desc}{isMuted && " — excluded from this file's risk score."}
                        </p>
                        {detail && (
                          <p className={`text-[10px] font-mono rounded-md px-2 py-1 mt-1 truncate ${isMuted ? "text-gray-500 bg-white border border-gray-200" : "text-rose-700 bg-rose-50 border border-rose-100"}`} title={detail}>{detail}</p>
                        )}
                      </div>
                    </div>
                  );
                };
                return (
                  <div className="space-y-3">
                    {secSigs.length > 0 && (
                      <div>
                        <p className="text-[10px] font-bold uppercase tracking-wider text-rose-500 mb-2">
                          Security Vulnerabilities ({secSigs.length})
                        </p>
                        <div className="grid grid-cols-1 sm:grid-cols-2 gap-2">{secSigs.map(renderRowSignal)}</div>
                      </div>
                    )}
                    {aiSigs.length > 0 && (
                      <div>
                        <p className="text-[10px] font-bold uppercase tracking-wider text-gray-400 mb-2">
                          AI Detection Signals ({aiSigs.length})
                        </p>
                        <div className="grid grid-cols-1 sm:grid-cols-2 gap-2">{aiSigs.map(renderRowSignal)}</div>
                      </div>
                    )}
                  </div>
                );
              })()}

              {file.risk_indicators.length === 0 && !isHigh && (
                <p className="text-xs text-gray-400 italic">No risk signals detected — file meets AI provenance requirements</p>
              )}

              {/* Attest CTA inside expanded row */}
              {needsAttest && (
                <div className="flex items-center justify-between bg-amber-50 border border-amber-200 rounded-xl px-4 py-3">
                  <div>
                    <p className="text-xs font-bold text-amber-800">Ready to attest?</p>
                    <p className="text-[11px] text-amber-600 mt-0.5">Open the code review panel to inspect source and confirm.</p>
                  </div>
                  <button
                    onClick={e => { e.stopPropagation(); onRequestAttest(file); }}
                    className="inline-flex items-center gap-2 px-4 py-2 text-xs font-bold bg-indigo-600 text-white rounded-xl hover:bg-indigo-700 transition-colors shadow-sm shrink-0"
                  >
                    <ShieldIcon size={12} /> Review & Attest
                  </button>
                </div>
              )}

              {/* Source code */}
              {file.content ? (
                <div>
                  <p className="text-[10px] font-bold uppercase tracking-wider text-gray-400 mb-2">
                    Source Code
                    <span className="ml-2 normal-case font-normal text-gray-500">
                      (risky lines highlighted in red)
                    </span>
                  </p>
                  <CodeViewer
                    code={file.content}
                    language={file.language}
                    filename={file.file_path}
                    indicators={file.indicators}
                    riskIndicators={file.risk_indicators}
                    fixes={file.fix_suggestions}
                    describe={describeSignal}
                    maxHeight="min(82vh, 960px)"
                    nav={nav}
                    jumpRequest={jumpRequest}
                    crossFileMarks={marks}
                  />
                </div>
              ) : (
                <div className="flex items-center gap-3 bg-gray-50 border border-dashed border-gray-200 rounded-xl px-4 py-3.5">
                  <div className="w-8 h-8 rounded-lg bg-gray-100 flex items-center justify-center shrink-0">
                    <svg width="15" height="15" viewBox="0 0 24 24" fill="none" stroke="currentColor" strokeWidth="1.75" strokeLinecap="round" strokeLinejoin="round" className="text-gray-400">
                      <path d="M14 2H6a2 2 0 0 0-2 2v16a2 2 0 0 0 2 2h12a2 2 0 0 0 2-2V8z" />
                      <polyline points="14 2 14 8 20 8" />
                      <line x1="16" y1="13" x2="8" y2="13" />
                      <line x1="16" y1="17" x2="8" y2="17" />
                      <polyline points="10 9 9 9 8 9" />
                    </svg>
                  </div>
                  <div>
                    <p className="text-xs font-semibold text-gray-600">Source not captured in this scan</p>
                    <p className="text-[11px] text-gray-400 mt-0.5">
                      File content was not submitted when this scan was created. Re-submit this PR with file content to enable code review.
                    </p>
                  </div>
                </div>
              )}
            </div>
          </td>
        </tr>
      )}
    </>
  );
}

// ── Policy Gate ───────────────────────────────────────────────────────────────

function PolicyGate({ result, policy }: { result: PolicyResult; policy: OrgPolicy }) {
  const sevColors: Record<string, string> = {
    critical: "text-violet-700 bg-violet-50 ring-violet-200",
    high:     "text-orange-700 bg-orange-50 ring-orange-200",
    medium:   "text-amber-700  bg-amber-50  ring-amber-200",
  };
  const sevDot: Record<string, string> = {
    critical: "bg-violet-500",
    high:     "bg-orange-500",
    medium:   "bg-amber-400",
  };

  return (
    <div role="region" aria-label="Policy result" className={`rounded-2xl border overflow-hidden ${
      result.pass
        ? "border-emerald-200 bg-emerald-50/50"
        : result.gated
          ? "border-rose-200 bg-rose-50/40"
          : "border-amber-200 bg-amber-50/40"
    }`}>
      <div className="px-5 py-3.5 flex items-center gap-3 flex-wrap">
        {/* Status badge */}
        <div className={`flex items-center gap-2 px-3 py-1.5 rounded-xl font-bold text-xs ${
          result.pass
            ? "bg-emerald-100 text-emerald-800"
            : result.gated
              ? "bg-rose-100 text-rose-800"
              : "bg-amber-100 text-amber-800"
        }`}>
          {result.pass ? (
            <svg width="11" height="11" viewBox="0 0 24 24" fill="none" stroke="currentColor" strokeWidth="3" strokeLinecap="round" strokeLinejoin="round">
              <polyline points="20 6 9 17 4 12" />
            </svg>
          ) : (
            <svg width="11" height="11" viewBox="0 0 24 24" fill="none" stroke="currentColor" strokeWidth="2.5" strokeLinecap="round" strokeLinejoin="round">
              <line x1="18" y1="6" x2="6" y2="18" /><line x1="6" y1="6" x2="18" y2="18" />
            </svg>
          )}
          {result.pass ? "Policy PASS" : result.gated ? "Policy FAIL — Merge Blocked" : "Policy WARN"}
        </div>

        <div className="flex-1 min-w-0">
          <p className="text-xs font-semibold text-gray-700">
            Policy: <span className="font-bold text-gray-900">{policy.name}</span>
            <span className="mx-2 text-gray-300">·</span>
            {result.pass
              ? "All requirements met — this PR is clear to merge"
              : result.blocking === result.violations.length
                ? `${result.blocking} violation${result.blocking !== 1 ? "s" : ""} — resolve before merging`
                : result.blocking > 0
                  ? `${result.blocking} block the merge · ${result.violations.length - result.blocking} more to review`
                  : `${result.violations.length} to review — none block the merge`}
          </p>
        </div>

        <Link
          href="/settings"
          className="text-xs font-semibold text-indigo-500 hover:text-indigo-700 shrink-0"
        >
          Edit policy →
        </Link>
      </div>

      {/* Violations */}
      {result.violations.length > 0 && (
        <div className="border-t border-current/10 px-5 py-3 space-y-2"
          style={{ borderColor: result.gated ? "rgba(239,68,68,0.35)" : "rgba(245,158,11,0.35)" }}>
          {result.violations.map((v, i) => {
            const name = v.file.split("/").pop();
            if (!v.title) {
              // No specific finding behind it (a risk-level or AI-share rule): the rule's own short sentence says it all.
              return (
                <div key={i} className="flex items-start gap-2.5">
                  <span className={`w-1.5 h-1.5 rounded-full shrink-0 mt-1.5 ${sevDot[v.severity] ?? "bg-gray-400"}`} />
                  <p className="text-xs text-gray-700 leading-relaxed">
                    <span className={`text-[10px] font-bold px-1.5 py-px rounded ring-1 mr-1.5 ${sevColors[v.severity] ?? ""}`}>
                      {v.severity.toUpperCase()}
                    </span>
                    <code className="font-mono text-gray-600 mr-1">{name}</code>
                    {v.reason}
                  </p>
                </div>
              );
            }
            // A real finding: what it is, where, and how sure we are. The data-flow story lives in the file's own view.
            const dir = v.file.includes("/") ? v.file.slice(0, v.file.lastIndexOf("/")) : "";
            const meta = v.indicator_id ? signalMeta(v.indicator_id, v.title) : null;
            const meaning = meta?.desc && meta.desc !== NO_CURATED_DESC ? meta.desc : null;
            const chip = "text-[10px] font-semibold text-gray-600 bg-white ring-1 ring-gray-200 rounded-full px-2 py-0.5 whitespace-nowrap";
            return (
              <div key={i} data-testid="policy-violation" className="rounded-xl border border-black/5 bg-white/70 px-3.5 py-2.5">
                <div className="flex flex-wrap items-center gap-x-2 gap-y-1">
                  <span className={`text-[10px] font-bold px-1.5 py-px rounded ring-1 ${sevColors[v.severity] ?? ""}`}>{v.severity.toUpperCase()}</span>
                  <span className="text-sm font-bold text-gray-900">{meta?.label ?? v.title}</span>
                  <span className="ml-auto flex items-center gap-1.5">
                    {v.cwe && <span className={chip}>{v.cwe}</span>}
                    {v.confidence != null && <span className={chip}>{v.confidence}% confidence</span>}
                  </span>
                </div>
                <div className="mt-1 flex flex-wrap items-center gap-x-2 text-xs">
                  <button type="button" title="Open this file in the review"
                    onClick={() => window.dispatchEvent(new CustomEvent(OPEN_FILE_EVENT, { detail: { file: v.file, line: v.line } }))}
                    className="font-mono font-semibold text-indigo-600 hover:underline">
                    {name}{typeof v.line === "number" ? `:${v.line}` : ""}
                  </button>
                  {dir && <span className="font-mono text-gray-400 truncate max-w-full" title={v.file}>{dir}</span>}
                </div>
                {meaning && <p className="mt-1 text-xs text-gray-600 leading-relaxed">{meaning}</p>}
              </div>
            );
          })}
        </div>
      )}
    </div>
  );
}

// ── Page ──────────────────────────────────────────────────────────────────────

function PRDetailContent() {
  const id = (useParams<{ id: string }>() ?? { id: "" }).id;
  const searchParams = useSearchParams();
  const { profile } = useAuth();
  const tz = useTimezone();

  const [scan,    setScan]    = useState<ScanResult | null>(null);
  const [error,   setError]   = useState<string | null>(null);
  const [syncRetrying, setSyncRetrying] = useState(false);
  const { permissions: rolePerms, canAttestRisk, role, isDemo } = useRole();
  const tour = useTour(PR_TOUR, !!scan);   // first visit: a short guide to reading the files and attesting
  /** A file someone linked here to attest, which this viewer's role can't sign off: shown read-only with a note. */
  const [viewOnly, setViewOnly] = useState<FileResult | null>(null);
  const canTriage = rolePerms.canTriage;
  const [attestError, setAttestError] = useState<string | null>(null);

  // Triage decisions update this page's copy of the scan at once; merge gating picks them up on the next scan.
  // `unappliedDecisions` counts the ones saved here since then, so the page can offer the rescan that applies them.
  const [unappliedDecisions, setUnappliedDecisions] = useState(0);
  useEffect(() => { setUnappliedDecisions(0); }, [scan?.scan_id]);
  const triageContext = useMemo<FindingTriageContextValue | null>(() => scan ? {
    repo: scan.repo,
    canTriage,
    onDecision: (fingerprint, decision) => { setUnappliedDecisions(n => n + 1); setScan(s => s ? {
      ...s,
      files: s.files.map(f => ({
        ...f,
        indicators: (f.indicators ?? []).map(i => i.fingerprint !== fingerprint ? i : {
          ...i,
          triage: decision ?? undefined,
          lifecycle_status: decision ? decision.status : "reopened",
        }),
      })),
    } : s); },
  } : null, [scan, canTriage]);

  // Lifecycle counts from the findings as they are now (so a decision shows immediately).
  const liveLifecycle = useMemo(() => {
    if (!scan?.lifecycle) return undefined;
    const statuses = scan.files.flatMap(f => (f.indicators ?? []).map(i => i.lifecycle_status).filter((s): s is FindingStatus => !!s));
    return { ...scan.lifecycle, summary: summarizeLifecycle(statuses, scan.lifecycle.fixed.length) };
  }, [scan]);

  // Retries the GitHub check-run flip-to-success after it failed following
  // an attestation (see src/lib/attestation.ts's syncCheckRunToSuccess) --
  // reuses the existing /api/sync-check-run recovery endpoint rather than a
  // new mechanism.
  async function retrySyncCheckRun() {
    if (!scan || syncRetrying) return;
    setSyncRetrying(true);
    try {
      await authedFetch("/api/sync-check-run", {
        method: "POST",
        body:   JSON.stringify({ scan_id: scan.scan_id }),
      });
      setScan(s => s ? { ...s, check_run_sync_error: null } : s);
    } catch { /* banner stays visible, user can retry again */ }
    setSyncRetrying(false);
  }

  // Realtime presence — show who else is reviewing this scan
  const { reviewers } = usePresence(scan?.scan_id ?? null);
  // Initialise attestedSet from this tab's recent sign-offs so navigation doesn't reset state before the scan reloads
  const [attestedSet, setAttestedSet] = useState<Set<string>>(() => {
    if (typeof window === "undefined") return new Set<string>();
    try {
      const statuses = readLocalStatuses();
      const paths = Object.entries(statuses)
        .filter(([key, val]) => (val === "attested" || val === "resolved") && key.split("::")[1] === id)
        .map(([key]) => key.split("::").slice(2).join("::"));
      return new Set(paths);
    } catch { return new Set<string>(); }
  });
  // The page's numbers, each in its own unit (lib/scanCounts.ts). A security finding is one with a CWE;
  // AI-provenance and hygiene signals are reported apart and never added into the finding counts.
  const isSecurityInd = isSecurityIndicator;
  const counts = useMemo(() => scan ? computeScanCounts(scan.files, {
    isSecurity: isSecurityInd,
    attestedPaths: attestedSet,
    lifecycle: scan.lifecycle ? { hasPreviousScan: scan.lifecycle.has_previous_scan, fixed: scan.lifecycle.fixed, fixedTotal: scan.lifecycle.summary.fixed } : undefined,
  }) : undefined, [scan, attestedSet]);
  // Defaults to "high" (CRITICAL + HIGH only) rather than "all" -- MEDIUM/LOW
  // files mixed in at equal visual weight buried what actually needs review.
  // The full file list (including MEDIUM/LOW) is still one click away.
  const [riskFilter, setRiskFilter]   = useState<"all" | "unattested" | "high">("high");
  const [reviewerEmail,  setReviewerEmail]  = useState("");
  const [reviewerGithub, setReviewerGithub] = useState("");
  const [attestingAll, setAttestingAll]     = useState(false);
  const [attestTarget, setAttestTarget]     = useState<FileResult | null>(null);
  /** The file the full-screen review opened on (null: closed). */
  const [reviewFile, setReviewFile]         = useState<string | null>(null);
  const [policy,   setPolicy]   = useState<OrgPolicy | null>(null);
  const [syncingCheck, setSyncingCheck] = useState(false);
  const [syncResult, setSyncResult] = useState<{ ok: boolean; msg: string; canForce?: boolean } | null>(null);

  // Restore reviewer + policy from localStorage, falling back to profile identity
  useEffect(() => {
    const storedEmail  = localStorage.getItem("tl_reviewer_email") ?? "";
    const storedGithub = localStorage.getItem("tl_reviewer_github") ?? "";
    // Signed in, you attest as yourself (lib/reviewerIdentity.ts): a reviewer remembered from an earlier sign-in
    // in this browser is not shown.
    const { email: resolvedEmail, github: resolvedGithub, signedIn } = resolveReviewer(profile, { email: storedEmail, github: storedGithub });
    setReviewerEmail(resolvedEmail);
    setReviewerGithub(resolvedGithub);
    // Persist auto-filled values so they survive page reload
    if (resolvedEmail)  localStorage.setItem("tl_reviewer_email",  resolvedEmail);
    if (resolvedGithub || signedIn) localStorage.setItem("tl_reviewer_github", resolvedGithub);
    setPolicy(loadPolicy());
    // The org's settings decide what blocks the merge (the GitHub check uses them), not this browser's copy.
    if (profile?.org_id) {
      authedFetch<{ org?: { block_on_critical?: boolean; block_on_high?: boolean; ai_threshold?: number } }>("/api/settings")
        .then(res => setPolicy(withOrgSettings(loadPolicy(), res.org)))
        .catch(() => {});
    }
    // Re-sync attestedSet in case localStorage was updated while away
    try {
      const statuses = readLocalStatuses();
      const paths = Object.entries(statuses)
        .filter(([key, val]) => (val === "attested" || val === "resolved") && key.split("::")[1] === id)
        .map(([key]) => key.split("::").slice(2).join("::"));
      if (paths.length > 0) setAttestedSet(prev => new Set([...Array.from(prev), ...paths]));
    } catch {}
  // eslint-disable-next-line react-hooks/exhaustive-deps
  }, [id, profile?.email, profile?.github_login]);

  // Deep link from Reports/Dashboard: ?attest=<file_path> opens the
  // Review & Attest modal for that file once the scan has loaded, so
  // reviewers always see the source code before attesting. A viewer whose
  // role can't sign it off (a developer) -- and ?file=<file_path> -- gets
  // the file opened in place instead, never the attestation form.
  const deepLinked = useRef<string | null>(null);
  useEffect(() => {
    const attestPath = searchParams?.get("attest");
    const target = attestPath ?? searchParams?.get("file");
    // Wait for the role: before the profile loads everyone looks like a developer.
    if (!target || !scan || (!isDemo && !profile)) return;
    const file = scan.files.find(f => f.file_path === target);
    if (!file) return;
    const action = deepLinkAction(attestPath ? "attest" : "file", file.attested || attestedSet.has(file.file_path), canAttestRisk(file.risk_score));
    if (action === "attest") { setAttestTarget(file); return; }
    if (deepLinked.current === target) return;
    deepLinked.current = target;
    if (action === "open-read-only") setViewOnly(file);
    // The default filter shows HIGH/CRITICAL files; widen it for anything else.
    if (file.risk_score !== "HIGH" && file.risk_score !== "CRITICAL") setRiskFilter("all");
    setTimeout(() => window.dispatchEvent(new CustomEvent(OPEN_FILE_EVENT, { detail: { file: file.file_path } })), 80);
  // canAttestRisk is rebuilt every render; the role it reads is covered by profile.
  // eslint-disable-next-line react-hooks/exhaustive-deps
  }, [searchParams, scan, attestedSet, profile, isDemo]);

  useEffect(() => {
    api.getScan(id).then(setScan).catch(() => setError("404 Not Found"));
  }, [id]);

  async function syncCheckRun(force = false) {
    if (!scan) return;
    setSyncingCheck(true);
    if (!force) setSyncResult(null);
    try {
      const data = await authedFetch<{
        synced?: boolean; reason?: string; message?: string; error?: string;
      }>("/api/sync-check-run", {
        method: "POST",
        body: JSON.stringify({ scan_id: scan.scan_id, force }),
      });
      if (data.synced) {
        setSyncResult({ ok: true, msg: "GitHub check run updated to ✓ success." });
      } else if (data.reason === "no_check_run") {
        setSyncResult({ ok: false, msg: "No GitHub check run is linked to this scan." });
      } else if (data.reason === "files_pending") {
        setSyncResult({ ok: false, msg: data.message ?? "Some files are still pending.", canForce: true });
      } else {
        setSyncResult({ ok: false, msg: data.error ?? "Sync failed." });
      }
    } catch {
      setSyncResult({ ok: false, msg: "Network error — could not reach the server." });
    } finally {
      setSyncingCheck(false);
    }
  }

  function saveReviewer(email: string, github: string) {
    setReviewerEmail(email);
    setReviewerGithub(github);
    localStorage.setItem("tl_reviewer_email",  email);
    localStorage.setItem("tl_reviewer_github", github);
  }

  function recordActivityEvent(path: string, email: string) {
    if (!scan) return;
    const file = scan.files.find(f => f.file_path === path);
    const event = {
      type: "attestation",
      timestamp: new Date().toISOString(),
      repo: scan.repo,
      pr_number: scan.pr_number,
      scan_id: scan.scan_id,
      overall_risk: file?.risk_score ?? "HIGH",
      file_count: 0,
      total_ai_pct: file?.ai_percentage ?? 0,
      file_path: path,
      reviewer_email: email,
    };
    try {
      const existing = JSON.parse(localStorage.getItem("tl_local_activity") ?? "[]");
      localStorage.setItem("tl_local_activity", JSON.stringify([event, ...existing].slice(0, 200)));
    } catch {}
  }

  function resolveOneFile(path: string) {
    if (!scan) return;
    try {
      const snap   = JSON.parse(localStorage.getItem("tl_notif_snapshot") ?? "null");
      const updates: Record<string,string> = {};

      const riskPfx = (r: string) =>
        r === "CRITICAL" ? "crit" : r === "HIGH" ? "high" : r === "MEDIUM" ? "med" : "low";

      // Resolve this specific file — any risk level
      if (snap?.top_risk_files) {
        (snap.top_risk_files as { scan_id:string; file_path:string; risk_score:string }[])
          .filter(f => f.scan_id === scan.scan_id && f.file_path === path)
          .forEach(f => { updates[`${riskPfx(f.risk_score)}::${scan.scan_id}::${path}`] = "attested"; });
      }
      // Fallback: use scan file risk_score
      if (Object.keys(updates).length === 0) {
        const mockFile = scan.files.find(f => f.file_path === path);
        if (mockFile) updates[`${riskPfx(mockFile.risk_score)}::${scan.scan_id}::${path}`] = "attested";
      }
      if (Object.keys(updates).length > 0) {
        recordLocalStatuses(updates);
        invalidateServerStatuses();
        window.dispatchEvent(new Event("tl:badge"));
      }
    } catch {}
  }

  // Persist an attestation to the real API so it's recorded in Supabase and,
  // for GitHub-sourced scans, can flip the PR's Check Run to "success".
  // Falls back to a retry queue in localStorage if the API is unreachable.
  async function persistAttestation(path: string, email: string, github: string): Promise<boolean> {
    if (!scan) return false;
    // Guard: org_id required for the API — if profile isn't loaded yet, queue it
    if (!profile?.org_id) {
      // Save to retry queue so next page load can re-submit
      try {
        const queue = JSON.parse(localStorage.getItem("tl_attest_retry_queue") ?? "[]");
        queue.push({ scan_id: scan.scan_id, file_path: path, reviewer_email: email, reviewer_github: github, ts: Date.now() });
        localStorage.setItem("tl_attest_retry_queue", JSON.stringify(queue));
      } catch {}
      return false;
    }
    try {
      const res = await authedFetch<{ pending?: boolean; approvals?: number; required?: number }>("/api/attest", {
        method: "POST",
        body:   JSON.stringify({
          scan_id:         scan.scan_id,
          file_path:       path,
          reviewer_email:  email,
          reviewer_github: github || undefined,
        }),
      });
      // The org needs more reviewers for this file: this approval counts, but the file is not signed off yet.
      if (res?.pending) {
        setAttestedSet(s => { const n = new Set(s); n.delete(path); return n; });
        const left = (res.required ?? 2) - (res.approvals ?? 1);
        setAttestError(`Approval recorded (${res.approvals} of ${res.required} reviewers). ${path.split("/").pop()} is signed off once ${left} more ${left === 1 ? "reviewer approves" : "reviewers approve"}.`);
        return false;
      }
      return true;
    } catch (e) {
      if ((e as { status?: number }).status === 403) {
        setAttestedSet(s => { const n = new Set(s); n.delete(path); return n; });
        const code = (e as { code?: string }).code;
        setAttestError(code === "self_attestation_not_allowed" || code === "reviewer_unverified"
          ? (e as Error).message
          : "Your role can't attest this file's risk level — ask a security reviewer or admin to sign it off.");
        return false;
      }
      // Save to retry queue — will be flushed on next load
      try {
        const queue = JSON.parse(localStorage.getItem("tl_attest_retry_queue") ?? "[]");
        queue.push({ scan_id: scan.scan_id, file_path: path, reviewer_email: email, reviewer_github: github, ts: Date.now() });
        localStorage.setItem("tl_attest_retry_queue", JSON.stringify(queue));
      } catch {}
      return false;
    }
  }

  // Flush any attestations that failed to persist on a previous visit.
  //
  // Entries are only removed from tl_attest_retry_queue once their retry
  // actually succeeds. Previously the whole "mine" batch was removed from
  // the queue up front, before any retry fetch had even started -- if a
  // retry failed again, the entry vanished from the queue forever (silently
  // swallowed by .catch(() => {})) with no further attempt ever made, while
  // the UI had already shown it as attested since the very first (failed)
  // attempt. resolveOneFile() is also now called on a successful retry,
  // which the old code never did here -- it only updated attestedSet
  // (this page's own state), not the tl_violation_statuses override that
  // the dashboard/SLA/scans pages read for cross-page badge sync, so even a
  // successful retry never corrected the gap visible on other pages/devices.
  useEffect(() => {
    if (!profile?.org_id || !scan) return;
    try {
      const queue: { scan_id: string; file_path: string; reviewer_email: string; reviewer_github: string; ts: number }[] =
        JSON.parse(localStorage.getItem("tl_attest_retry_queue") ?? "[]");
      if (queue.length === 0) return;
      // Only retry entries for this scan
      const mine = queue.filter(q => q.scan_id === scan.scan_id);
      if (mine.length === 0) return;
      mine.forEach(q =>
        authedFetch("/api/attest", {
          method: "POST",
          body: JSON.stringify({ scan_id: q.scan_id, file_path: q.file_path, reviewer_email: q.reviewer_email, reviewer_github: q.reviewer_github }),
        }).then((r) => {
          // An approval toward a multi-reviewer quorum: recorded on the server, but the file is not signed off yet.
          const pending = !!(r as { pending?: boolean } | null)?.pending;
          // Success — remove just this entry from the queue now, and mark it
          // resolved both in this page's own state and in the cross-page
          // localStorage override.
          try {
            const current: typeof queue = JSON.parse(localStorage.getItem("tl_attest_retry_queue") ?? "[]");
            localStorage.setItem("tl_attest_retry_queue", JSON.stringify(
              current.filter(c => !(c.scan_id === q.scan_id && c.file_path === q.file_path)),
            ));
          } catch {}
          if (pending) return;
          setAttestedSet(s => { const n = new Set(s); n.add(q.file_path); return n; });
          resolveOneFile(q.file_path);
          window.dispatchEvent(new Event("tl:badge"));
        }).catch(() => {
          // Still failing — leave it in the queue so the next visit to this
          // scan retries again, instead of silently dropping it.
        })
      );
    } catch {}
  // eslint-disable-next-line react-hooks/exhaustive-deps
  }, [profile?.org_id, scan?.scan_id]);

  function markAttested(path: string) {
    setAttestedSet(s => { const n = new Set(s); n.add(path); return n; });
    if (scan) {
      const email = reviewerEmail || "reviewer@trustledger.dev";
      recordActivityEvent(path, email);
      // resolveOneFile() (the cross-page localStorage "resolved" marker read
      // by the dashboard/SLA/scans pages) must only fire once the server
      // call actually succeeds. Calling it unconditionally here used to mark
      // a file as resolved locally even when persistAttestation() failed and
      // fell back to the retry queue -- on the originating device the file
      // looked permanently attested, while the server (and every other
      // device/browser, which has no copy of this localStorage override)
      // never actually received the attestation.
      persistAttestation(path, email, reviewerGithub).then(ok => {
        if (!ok) return;
        resolveOneFile(path);
        // Notify all open pages to update badges immediately
        window.dispatchEvent(new CustomEvent("tl:attest-complete", { detail: { scan_id: scan.scan_id, file_path: path } }));
        window.dispatchEvent(new Event("tl:attestation"));
        window.dispatchEvent(new Event("tl:badge"));
        const remaining = scan.files.filter(
          f => (f.risk_score === "HIGH" || f.risk_score === "CRITICAL") &&
               f.file_path !== path && !f.attested && !attestedSet.has(f.file_path)
        );
        if (remaining.length === 0) {
          syncCheckRun(true);
          // Safety net: if another reviewer is attesting different files in
          // this repo at the same time, /api/attest's inline alert check
          // could have raced and missed resolving the alert. This recheck
          // catches that once our own files are all clear.
          if (profile?.org_id) {
            authedFetch("/api/alerts/recheck", {
              method: "POST",
              body: JSON.stringify({ scan_id: scan.scan_id }),
              keepalive: true,
            }).catch(() => {});
          }
        }
      });
    }
  }

  // Realtime — when another reviewer attests a file, update our attestedSet
  useAttestationsRealtime(
    scan?.scan_id,
    (att: Record<string, unknown>) => {
      const fp = att.file_path as string | undefined;
      if (fp) setAttestedSet(s => { const n = new Set(s); n.add(fp); return n; });
    },
  );

  // Reads tl_notif_snapshot to find EXACTLY which violation keys the dashboard tracks
  // for this scan, then marks them all resolved.
  function resolveViolationsForScan(scanId: string) {
    try {
      const snap    = JSON.parse(localStorage.getItem("tl_notif_snapshot") ?? "null");
      const updates: Record<string,string> = {};

      const riskPfx = (r: string) =>
        r === "CRITICAL" ? "crit" : r === "HIGH" ? "high" : r === "MEDIUM" ? "med" : "low";

      // Mark ALL top_risk_files from this scan as resolved (any risk level)
      if (snap?.top_risk_files) {
        (snap.top_risk_files as { scan_id:string; file_path:string; risk_score:string }[])
          .filter(f => f.scan_id === scanId)
          .forEach(f => {
            updates[`${riskPfx(f.risk_score)}::${scanId}::${f.file_path}`] = "attested";
          });
      }

      // Also write for all current scan files to ensure full coverage
      if (scan) {
        scan.files.forEach(f => {
          updates[`${riskPfx(f.risk_score)}::${scanId}::${f.file_path}`] = "attested";
        });
      }

      recordLocalStatuses(updates);
      invalidateServerStatuses();
      window.dispatchEvent(new Event("tl:badge"));
    } catch {}
  }

  async function performAttest(file: FileResult) {
    const email  = reviewerEmail  || "reviewer@trustledger.dev";
    const github = reviewerGithub || "reviewer";
    if (!reviewerEmail || !reviewerGithub) saveReviewer(email, github);
    markAttested(file.file_path);
    setAttestTarget(null);
  }

  async function attestAll() {
    if (!scan) return;
    setAttestingAll(true);
    const email  = reviewerEmail  || "reviewer@trustledger.dev";
    const github = reviewerGithub || "reviewer";
    if (!reviewerEmail || !reviewerGithub) saveReviewer(email, github);
    const toAttest = scan.files.filter(
      f => (f.risk_score === "HIGH" || f.risk_score === "CRITICAL") &&
           !f.attested && !attestedSet.has(f.file_path) && canAttestRisk(f.risk_score)
    );
    // Run all attestations in parallel so the whole batch completes in ~1s
    // instead of N × ~750ms sequentially. This means navigation away mid-attest
    // is unlikely, but even if it happens, each file writes its own violation
    // status to localStorage immediately so progress survives navigation.
    //
    // resolveOneFile()/setAttestedSet() only fire for files whose server call
    // actually succeeded (persistAttestation() returned true). Previously
    // these ran unconditionally after the await, regardless of success -- a
    // failed/queued-for-retry attestation still got marked "resolved" in the
    // localStorage override that the dashboard/SLA/scans pages read for
    // cross-page badge sync. That made the file look permanently attested on
    // the originating device even when the server never received it -- a gap
    // only visible on a different device/browser, which has no copy of that
    // localStorage override and shows the true (unattested) server state.
    const results = await Promise.allSettled(
      toAttest.map(async f => {
        const ok = await persistAttestation(f.file_path, email, github);
        if (ok) {
          resolveOneFile(f.file_path);
          setAttestedSet(s => { const n = new Set(s); n.add(f.file_path); return n; });
          recordActivityEvent(f.file_path, email);
        }
        return ok;
      })
    );
    const allSucceeded = results.every(r => r.status === "fulfilled" && r.value === true);
    // Belt-and-suspenders: mark all scan violations resolved in case any
    // individual resolveOneFile() call missed a key variant -- but only when
    // every file in this batch genuinely persisted; otherwise this would
    // re-introduce the same "looks resolved, isn't" gap for files that failed
    // and are sitting in the retry queue.
    if (allSucceeded) resolveViolationsForScan(scan.scan_id);
    setAttestingAll(false);

    // Final alert-resolution recheck. Each parallel /api/attest call above
    // independently checks "are all repo violations resolved?" and resolves
    // the alert if so — but under N concurrent requests, every single one
    // can observe "N-1 others still open" at the moment it checks, since the
    // other requests' writes haven't landed yet. None of them ever sees zero,
    // so the alert can be left firing even though every file is now attested.
    // This recheck runs once, after Promise.allSettled has confirmed every
    // individual attest call has fully completed, so it sees the true final
    // state instead of a mid-flight race.
    //
    // Awaited (not fire-and-forget) with keepalive: true — by this point all
    // attestation progress is already persisted (localStorage + DB), so there
    // is nothing left to lose by waiting. A fire-and-forget fetch here was
    // found to be silently cancelled when the user navigated away right after
    // seeing files marked attested, since this call fires last in the
    // sequence; keepalive ensures the browser completes the request even if
    // the page unloads mid-flight.
    if (profile?.org_id) {
      await authedFetch("/api/alerts/recheck", {
        method: "POST",
        body: JSON.stringify({ scan_id: scan.scan_id }),
        keepalive: true,
      }).catch(() => {});
    }

    // Notify all open pages (violations, alerts, incidents, sidebar) to
    // re-fetch immediately instead of waiting for their 30s poll. Also
    // dispatch tl:attestation which the alerts page specifically listens for.
    window.dispatchEvent(new CustomEvent("tl:attest-complete", { detail: { scan_id: scan.scan_id } }));
    window.dispatchEvent(new Event("tl:attestation"));
    window.dispatchEvent(new Event("tl:badge"));
    await syncCheckRun(true);
  }

  // When this repo is fully attested, find the next repo with open HIGH/CRIT work.
  // Must be declared before any early returns to satisfy Rules of Hooks.
  const nextUnresolved = useMemo<{ scanId: string; repoName: string } | null>(() => {
    if (!scan) return null;
    const hf = scan.files.filter(f => f.risk_score === "HIGH" || f.risk_score === "CRITICAL");
    const clear = hf.length > 0 && hf.filter(f => !f.attested && !attestedSet.has(f.file_path)).length === 0;
    if (!clear) return null;
    try {
      const snap = JSON.parse(localStorage.getItem("tl_notif_snapshot") ?? "null") as
        { top_risk_files: { scan_id: string; file_path: string; risk_score: string; attested: boolean; repo: string }[] } | null;
      const statuses = readLocalStatuses();
      const pfx = (r: string) => r === "CRITICAL" ? "crit" : r === "HIGH" ? "high" : "med";
      const next = (snap?.top_risk_files ?? []).find(f => {
        if (f.scan_id === scan.scan_id) return false;
        if (f.attested) return false;
        if (f.risk_score !== "CRITICAL" && f.risk_score !== "HIGH") return false;
        const st = statuses[`${pfx(f.risk_score)}::${f.scan_id}::${f.file_path}`];
        return st !== "attested" && st !== "resolved" && st !== "in_review";
      });
      if (!next) return null;
      return { scanId: next.scan_id, repoName: next.repo.split("/").pop() ?? next.repo };
    } catch { return null; }
  }, [scan, attestedSet]);

  // ── Loading skeleton ────────────────────────────────────────────────────────
  if (!scan && !error) {
    return (
      <AuthGuard>
        <div className="max-w-5xl mx-auto animate-pulse space-y-4">
          <div className="h-40 rounded-2xl bg-gray-100" />
          <div className="h-12 rounded-xl bg-gray-100" />
          <div className="h-72 rounded-2xl bg-gray-100" />
        </div>
      </AuthGuard>
    );
  }

  // ── Error / not found ────────────────────────────────────────────────────────
  if (error && !scan) {
    const is404 = error.includes("404") || error.toLowerCase().includes("not found");
    const isOffline = error.toLowerCase().includes("failed to fetch") || error.toLowerCase().includes("network");
    return (
      <AuthGuard>
        <div className="max-w-5xl mx-auto">
          <div className="rounded-2xl overflow-hidden border border-gray-200"
            style={{ boxShadow:"0 4px 24px rgba(0,0,0,0.06)" }}>
            {/* Dark top bar */}
            <div className="px-8 py-6 flex items-center gap-4"
              style={{ background:"linear-gradient(135deg,#0f172a,#1e1b4b)" }}>
              <div className="w-12 h-12 rounded-2xl flex items-center justify-center shrink-0"
                style={{ background:"rgba(239,68,68,0.15)", border:"1px solid rgba(239,68,68,0.3)" }}>
                <svg width="22" height="22" viewBox="0 0 24 24" fill="none" stroke="#f87171" strokeWidth="2" strokeLinecap="round" strokeLinejoin="round">
                  {is404
                    ? <><circle cx="11" cy="11" r="8"/><line x1="21" y1="21" x2="16.65" y2="16.65"/><line x1="11" y1="8" x2="11" y2="12"/><line x1="11" y1="16" x2="11.01" y2="16"/></>
                    : <><path d="M10.29 3.86 1.82 18a2 2 0 0 0 1.71 3h16.94a2 2 0 0 0 1.71-3L13.71 3.86a2 2 0 0 0-3.42 0z"/><line x1="12" y1="9" x2="12" y2="13"/><line x1="12" y1="17" x2="12.01" y2="17"/></>
                  }
                </svg>
              </div>
              <div>
                <p className="text-white font-black text-lg">
                  {is404 ? "Scan not found" : isOffline ? "API offline" : "Failed to load scan"}
                </p>
                <p className="text-slate-400 text-sm mt-0.5">
                  {is404
                    ? `No scan record exists for ID: ${id}`
                    : isOffline
                    ? "The TrustLedger backend is not reachable"
                    : error}
                </p>
              </div>
            </div>

            {/* Body */}
            <div className="px-8 py-8 bg-white space-y-4">
              <p className="text-sm text-gray-600">
                {is404
                  ? `Scan "${id}" is from the live backend and isn't available in local demo mode. Use the Violations page to review and attest files instead.`
                  : "Make sure the backend server is running and your network is available."}
              </p>

              <div className="flex flex-wrap gap-3 pt-2">
                {is404 && (
                  <Link href="/violations"
                    className="inline-flex items-center gap-2 px-4 py-2.5 rounded-xl text-sm font-bold text-white transition-all"
                    style={{ background:"linear-gradient(135deg,#6366f1,#7c3aed)", boxShadow:"0 2px 10px rgba(99,102,241,0.35)" }}>
                    <svg width="14" height="14" viewBox="0 0 24 24" fill="none" stroke="currentColor" strokeWidth="2.5" strokeLinecap="round" strokeLinejoin="round">
                      <path d="M9 11l3 3L22 4"/><path d="M21 12v7a2 2 0 0 1-2 2H5a2 2 0 0 1-2-2V5a2 2 0 0 1 2-2h11"/>
                    </svg>
                    Review in Violations
                  </Link>
                )}
                <Link href="/dashboard"
                  className="inline-flex items-center gap-2 px-4 py-2.5 rounded-xl text-sm font-bold text-gray-700 bg-gray-100 hover:bg-gray-200 transition-colors">
                  Go to Dashboard
                </Link>
              </div>
            </div>
          </div>
        </div>
      </AuthGuard>
    );
  }

  // ── Derived stats ───────────────────────────────────────────────────────────
  const allFiles    = scan?.files ?? [];
  // Lines of each file that another file's data flow passes through (see dataFlowEvidence.ts crossFileMarks).
  const flowMarks   = crossFileMarks(allFiles, (id, label) => signalMeta(id, label).label);
  const totalFiles  = allFiles.length;
  const highFiles   = allFiles.filter(f => f.risk_score === "HIGH" || f.risk_score === "CRITICAL");
  const highCount   = highFiles.length;
  const highAttested = highFiles.filter(f => f.attested || attestedSet.has(f.file_path)).length;
  const unattested   = highFiles.filter(f => !f.attested && !attestedSet.has(f.file_path)).length;
  // Of those, the ones the org's merge gate blocks on (CRITICAL, and HIGH unless "Block HIGH" is off).
  const unattestedBlocking = highFiles.filter(f => !f.attested && !attestedSet.has(f.file_path) && blocksMerge(f.risk_score, policy ?? DEFAULT_GATE)).length;
  const attestableNow = highFiles.filter(f => !f.attested && !attestedSet.has(f.file_path) && canAttestRisk(f.risk_score)).length;
  const allClear     = highCount > 0 && unattested === 0;

  const filteredFiles = allFiles
    .filter(f => {
      if (riskFilter === "unattested") return !f.attested && !attestedSet.has(f.file_path) && (f.risk_score === "HIGH" || f.risk_score === "CRITICAL");
      if (riskFilter === "high")       return f.risk_score === "HIGH" || f.risk_score === "CRITICAL";
      return true;
    })
    .sort((a, b) => riskOrder(b.risk_score) - riskOrder(a.risk_score));

  // The files with security findings, worst first -- the order the previous/next buttons and the full-screen review
  // walk, whatever the table's filter currently shows. A signed-off file stays in the list (marked), so the walk
  // covers the whole PR.
  const flaggedFiles = allFiles
    .filter(f => (f.indicators ?? []).some(isSecurityInd))
    .map(f => ({ ...f, attested: f.attested || attestedSet.has(f.file_path) }))
    .sort((a, b) => riskOrder(b.risk_score) - riskOrder(a.risk_score) || a.file_path.localeCompare(b.file_path));

  // Open a file's row from elsewhere on the page (the scan-health list): widen the filter first if the file is
  // hidden by it, then let the row mount before asking it to open.
  function revealFile(path: string, line?: number) {
    const visible = filteredFiles.some(f => f.file_path === path);
    if (!visible) setRiskFilter("all");
    setTimeout(() => window.dispatchEvent(new CustomEvent(OPEN_FILE_EVENT, { detail: { file: path, line } })), visible ? 0 : 80);
  }
  const openableGapFiles = new Set(allFiles.map(f => f.file_path));

  return (
    <AuthGuard>
      <FindingTriageContext.Provider value={triageContext}>
      <div className="max-w-6xl mx-auto space-y-4 pb-10">

        {/* ── Hero header ────────────────────────────────────────────────── */}
        {scan && (
          <div className="animate-fade-up relative overflow-hidden rounded-2xl bg-gradient-to-br from-slate-900 via-indigo-950 to-slate-900 px-6 py-6">
            <div
              className="absolute inset-0 opacity-10 pointer-events-none"
              style={{ backgroundImage: "radial-gradient(circle at 70% 40%, #6366f1 0%, transparent 55%)" }}
            />
            <div className="relative">
              {/* Breadcrumb */}
              <div className="flex items-center gap-1.5 text-xs text-slate-500 mb-3 font-medium flex-wrap">
                <span>{scan.repo.split("/")[0]}</span>
                <span className="text-slate-700">/</span>
                <span className="text-slate-400">{scan.repo.split("/").slice(1).join("/")}</span>
                <span className="text-slate-700">/</span>
                <span className="text-indigo-300 font-bold">PR #{scan.pr_number}</span>
                {/* Live reviewer presence */}
                {reviewers.length > 0 && (
                  <div className="flex items-center gap-1.5 ml-3">
                    <span className="w-1.5 h-1.5 rounded-full bg-emerald-400 animate-pulse" />
                    <span className="text-emerald-400 font-semibold">{reviewers.length} also reviewing</span>
                    <div className="flex -space-x-1.5">
                      {reviewers.slice(0, 3).map(r => (
                        <div key={r.user_id}
                          title={r.name ?? r.email}
                          className="w-5 h-5 rounded-full flex items-center justify-center text-[8px] font-black text-white border border-slate-900 shrink-0"
                          style={{ background:"linear-gradient(135deg,#6366f1,#7c3aed)" }}>
                          {initials(r.email, r.name)}
                        </div>
                      ))}
                      {reviewers.length > 3 && (
                        <div className="w-5 h-5 rounded-full flex items-center justify-center text-[8px] font-bold text-white bg-slate-600 border border-slate-900 shrink-0">
                          +{reviewers.length - 3}
                        </div>
                      )}
                    </div>
                  </div>
                )}
              </div>

              <div className="flex flex-col sm:flex-row sm:items-start justify-between gap-4">
                <div>
                  <h1 className="text-xl font-extrabold text-white tracking-tight">
                    PR #{scan.pr_number} · Scan Detail
                  </h1>
                  <div className="flex items-center gap-2.5 mt-2 flex-wrap">
                    <Tip tip={OVERALL_TIP.commit}>
                      <span data-dark="" tabIndex={0} className="cursor-help font-mono text-xs text-slate-400 bg-slate-800/70 px-2.5 py-1 rounded-lg focus:outline-none focus-visible:ring-2 focus-visible:ring-sky-400">{scan.commit_sha.slice(0, 8)}</span>
                    </Tip>
                    <Tip tip={OVERALL_TIP.risk} title={`Overall: ${scan.overall_risk}`}>
                      <span tabIndex={0} className="cursor-help focus:outline-none focus-visible:ring-2 focus-visible:ring-sky-400 rounded-full"><RiskBadge level={scan.overall_risk} /></span>
                    </Tip>
                    <span className="text-xs text-slate-400">{formatDateTime(scan.timestamp, tz)}</span>
                  </div>
                </div>

              </div>

              {/* The numbers, each named by its unit: files, security findings, and what changed since the previous scan */}
              {counts && (
                <ScanCountsSummary
                  counts={counts}
                  previousScan={scan.lifecycle?.previous_scan}
                  commitSha={scan.commit_sha}
                  newFindings={listNewFindings(scan.files, isSecurityInd, i => findingMeta(i.id, i.label).title)}
                  fixed={(scan.lifecycle?.fixed ?? []).filter(f => isSecurityInd({ id: f.id, label: f.label }))}
                  canOpenFile={path => openableGapFiles.has(path)}
                  onOpenFile={revealFile}
                  formatWhen={iso => formatDateTime(iso, tz)}
                  decisions={<TriageDecisionsList files={scan.files} labelOf={i => findingMeta(i.id, i.label).title} canOpenFile={path => openableGapFiles.has(path)} onOpenFile={revealFile} />}
                />
              )}

              {/* GitHub sync failure banner — shown when attestation's automatic
                  check-run flip-to-success failed after a retry (see
                  src/lib/attestation.ts). Reuses the existing
                  /api/sync-check-run recovery endpoint. */}
              {scan.check_run_sync_error && (
                <div className="mt-4 flex items-center justify-between gap-3 rounded-xl border border-rose-800/50 bg-rose-950/40 px-4 py-2.5">
                  <div className="flex items-center gap-2 min-w-0">
                    <svg className="shrink-0 text-rose-400" width="14" height="14" viewBox="0 0 24 24" fill="none" stroke="currentColor" strokeWidth="2.5">
                      <circle cx="12" cy="12" r="10"/><line x1="12" y1="8" x2="12" y2="12"/><line x1="12" y1="16" x2="12.01" y2="16"/>
                    </svg>
                    <span className="text-xs text-rose-300 truncate">
                      GitHub status update failed — the PR may still show as blocked even though this is attested.
                    </span>
                  </div>
                  <button
                    onClick={retrySyncCheckRun}
                    disabled={syncRetrying}
                    className="shrink-0 text-xs font-bold text-rose-200 bg-rose-900/60 hover:bg-rose-900 border border-rose-700/50 rounded-lg px-3 py-1.5 disabled:opacity-50 transition-colors"
                  >
                    {syncRetrying ? "Retrying…" : "Retry"}
                  </button>
                </div>
              )}

              {/* Scan health, lifecycle since the last push, timing, rescan and baseline */}
              <ScanStatusPanel
                scanId={scan.scan_id}
                health={scan.health}
                telemetry={scan.telemetry}
                currentEngineVersion={scan.current_engine_version}
                lifecycle={liveLifecycle}
                repo={scan.repo}
                prNumber={scan.pr_number}
                commitSha={scan.commit_sha}
                scanCreatedAt={scan.timestamp}
                securityOpen={counts?.security.open}
                unappliedDecisions={unappliedDecisions}
                canTriage={canTriage}
                summaryMarkdown={buildPrSecuritySummary(scan, {
                  lifecycle: liveLifecycle?.summary,
                  reviewUrl: typeof window !== "undefined" ? `${window.location.origin}/pr/${scan.scan_id}` : undefined,
                })}
                canOpenFile={path => openableGapFiles.has(path)}
                onOpenFile={revealFile}
                onChanged={() => { api.getScan(id).then(setScan).catch(() => {}); }}
              />

              {/* Attestation progress bar */}
              {highCount > 0 && (
                <div className="mt-5">
                  <div className="flex items-center justify-between mb-1.5">
                    <Tip tip={OVERALL_TIP.progress}>
                      <span tabIndex={0} className="cursor-help text-xs text-slate-400 font-medium focus:outline-none focus-visible:ring-2 focus-visible:ring-sky-400 rounded">
                        {allClear ? "All high-risk files attested ✓" : `${unattested} file${unattested !== 1 ? "s" : ""} pending attestation`}
                      </span>
                    </Tip>
                    <span className={`text-xs font-black tabular-nums ${allClear ? "text-emerald-400" : "text-amber-400"}`}>
                      {highAttested} / {highCount}
                    </span>
                  </div>
                  <div className="h-1.5 w-full rounded-full bg-slate-700/60 overflow-hidden">
                    <div
                      className={`h-full rounded-full transition-all duration-700 ${allClear ? "bg-emerald-500" : "bg-amber-400"}`}
                      style={{ width: `${(highAttested / highCount) * 100}%` }}
                    />
                  </div>
                </div>
              )}
            </div>
          </div>
        )}

        {/* ── Evidence breakdown panel ────────────────────────────────────── */}
        {scan?.evidence_breakdown && (
          <div className="animate-fade-up section-card p-5">
            <div className="flex items-center justify-between mb-4">
              <div>
                <p className="font-bold text-gray-900 text-sm">AI Likelihood</p>
                <p className="text-xs text-gray-400 mt-0.5">Multi-signal evidence across code, PR behavior, git history and tooling</p>
              </div>
              <div className="text-right">
                <p className="text-lg font-black" style={{
                  color: scan.evidence_breakdown.likelihood === "Strong AI Evidence" ? "#ef4444"
                       : scan.evidence_breakdown.likelihood === "Likely AI-Assisted"   ? "#f97316"
                       : scan.evidence_breakdown.likelihood === "Mixed Authorship"     ? "#f59e0b"
                       : scan.evidence_breakdown.likelihood === "Human with Tool Assistance" ? "#6366f1"
                       : "#10b981"
                }}>
                  {Math.round(scan.evidence_breakdown.combined * 100)}%
                </p>
                <p className="text-[10px] font-semibold text-gray-500">{scan.evidence_breakdown.likelihood}</p>
              </div>
            </div>

            {/* Evidence bars */}
            <div className="grid grid-cols-2 gap-3 mb-4">
              {([
                { key: "code_evidence",     label: "Code Signals",       weight: "25%", color: "#6366f1" },
                { key: "pr_evidence",       label: "PR Behavior",        weight: "25%", color: "#f97316" },
                { key: "git_evidence",      label: "Git Provenance",     weight: "25%", color: "#8b5cf6" },
                { key: "baseline_evidence", label: "Author Baseline",    weight: "15%", color: "#ec4899" },
                { key: "tool_evidence",     label: "Tool Artifacts",     weight: "10%", color: "#06b6d4" },
              ] as const).map(({ key, label, weight, color }) => {
                const val = (scan.evidence_breakdown as unknown as Record<string, number>)[key] ?? 0;
                return (
                  <div key={key}>
                    <div className="flex items-center justify-between mb-1">
                      <Tip tip={EVIDENCE_TIP[key]}><span tabIndex={0} className="cursor-help text-[10px] font-semibold text-gray-600 underline decoration-dotted decoration-gray-300 underline-offset-2 focus:outline-none focus-visible:decoration-solid">{label}</span></Tip>
                      <div className="flex items-center gap-1.5">
                        <span className="text-[10px] text-gray-400">{weight}</span>
                        <span className="text-[11px] font-bold tabular-nums" style={{ color }}>{Math.round(val * 100)}%</span>
                      </div>
                    </div>
                    <div className="h-1.5 rounded-full overflow-hidden bg-gray-100">
                      <div className="h-full rounded-full transition-all duration-700"
                        style={{ width: `${val * 100}%`, background: color }} />
                    </div>
                  </div>
                );
              })}
            </div>

            {/* Boosts */}
            {scan.evidence_breakdown.boosts.length > 0 && (
              <div className="border-t border-gray-100 pt-3">
                <p className="text-[10px] font-bold uppercase tracking-wider text-gray-400 mb-2">Signal Boosts</p>
                <div className="space-y-1">
                  {scan.evidence_breakdown.boosts.map((b, i) => (
                    <div key={i} className="flex items-start gap-2 text-[11px] text-amber-700 bg-amber-50 border border-amber-100 rounded-lg px-3 py-1.5">
                      <span className="shrink-0 mt-0.5">⚡</span>
                      <span>{b}</span>
                    </div>
                  ))}
                </div>
              </div>
            )}
          </div>
        )}

        {/* ── AI Tool Provenance ──────────────────────────────────────────────
            Distinct from the "AI Likelihood" panel above (a blended multi-
            signal score) and the per-file "Likely Source" badges in the files
            table below (a stylistic guess). These are explicit, literal
            facts: a specific config file is present, or a specific string
            appears verbatim in a file or commit -- not an inference. */}
        {scan?.ai_tooling && scan.ai_tooling.length > 0 && (
          <div className="animate-fade-up section-card p-5">
            <div className="flex items-center justify-between mb-4">
              <div>
                <p className="font-bold text-gray-900 text-sm">AI Tool Provenance</p>
                <p className="text-xs text-gray-400 mt-0.5">
                  Explicit AI-tooling artifacts found in this PR — agent config files and generated-by/co-authorship markers
                </p>
              </div>
              <span className="text-[10px] font-bold uppercase tracking-wider text-emerald-700 bg-emerald-50 border border-emerald-200 rounded-full px-2.5 py-1 shrink-0">
                Factual detection
              </span>
            </div>

            <div className="space-y-2 mb-4">
              {scan.ai_tooling.map((a, i) => (
                <div key={`${a.tool}-${a.file}-${i}`} className="flex items-start gap-3 rounded-lg border border-gray-100 bg-gray-50 px-3 py-2">
                  <span className="shrink-0 text-[10px] font-bold uppercase tracking-wide text-indigo-700 bg-indigo-50 border border-indigo-100 rounded px-1.5 py-0.5 mt-0.5">
                    {a.tool}
                  </span>
                  <div className="min-w-0 flex-1">
                    <p className="text-xs font-semibold text-gray-800">{a.label}</p>
                    <code className="text-[11px] text-gray-500 font-mono truncate block">{a.file}</code>
                  </div>
                </div>
              ))}
            </div>

            <div className="rounded-xl border border-indigo-100 bg-indigo-50/60 px-4 py-3">
              <p className="text-[10px] font-black uppercase tracking-widest text-indigo-700 mb-1.5">
                How This Differs From Per-File &quot;Likely Source&quot; Badges
              </p>
              <p className="text-xs text-gray-700 leading-relaxed">
                The detections above are explicit facts — a specific AI-agent config file exists in this repo, or a
                specific co-authorship/generated-by string appears verbatim in a file or commit trailer. They are not
                a stylistic inference. The per-file &quot;Likely Source&quot; badges shown in the files table below are a
                separate, much softer signal: a statistical estimate from comment style, docstring formatting, and
                naming conventions, which can misattribute short, heavily-edited, or unusually-styled human code.
                Treat tool-provenance artifacts as strong evidence; treat per-file attribution badges as a hint worth
                a second look, not a verdict.
              </p>
            </div>
          </div>
        )}

        {scan?.ai_provenance && <AiProvenancePanel provenance={scan.ai_provenance} />}

        {scan?.scan_id && !isSeedMode() && <SuggestedReviewersPanel scanId={scan.scan_id} />}

        {/* ── Reviewer identity bar ───────────────────────────────────────── */}
        {scan && (
          <div className="animate-fade-up delay-50">
            <ReviewerBar email={reviewerEmail} github={reviewerGithub} onSave={saveReviewer} locked={!!profile?.email} />
          </div>
        )}

        {/* ── Action needed banner ────────────────────────────────────────── */}
        {unattested > 0 && (
          <div className="animate-fade-up flex items-center gap-3 bg-rose-50 border border-rose-200 rounded-xl px-4 py-3">
            <div className="w-8 h-8 rounded-lg bg-rose-100 flex items-center justify-center text-rose-600 shrink-0">
              <AlertTriIcon />
            </div>
            <div className="flex-1 min-w-0">
              <p className="text-sm font-bold text-rose-800">
                {unattested} file{unattested !== 1 ? "s" : ""} pending attestation
              </p>
              <p className="text-xs text-rose-600 mt-0.5">
                {unattestedBlocking === unattested
                  ? "HIGH and CRITICAL files require reviewer sign-off before merging"
                  : unattestedBlocking > 0
                    ? `${unattestedBlocking} of them block the merge under your policy; the other ${unattested - unattestedBlocking} need review but don't block`
                    : "They need review, but none block the merge under your policy"}
                {attestableNow < unattested && (attestableNow === 0
                  ? " — your role can't sign these off; a security reviewer or admin needs to."
                  : ` — you can sign off ${attestableNow} of them.`)}
              </p>
              {attestError && <p className="text-xs font-semibold text-rose-700 mt-1">{attestError}</p>}
            </div>
            {attestableNow > 0 && <button
              onClick={attestAll}
              disabled={attestingAll}
              className="shrink-0 inline-flex items-center gap-1.5 px-3.5 py-1.5 text-xs font-bold rounded-lg bg-rose-600 text-white hover:bg-rose-700 disabled:opacity-60 transition-colors shadow-sm"
            >
              {attestingAll ? <><SpinnerIcon /> Attesting…</> : <><ShieldIcon size={12} /> Attest All</>}
            </button>}
          </div>
        )}

        {/* ── All-clear banner ───────────────────────────────────────────── */}
        {allClear && (
          <div className="animate-fade-up flex flex-col gap-2">
            <div className="flex items-center gap-3 bg-emerald-50 border border-emerald-200 rounded-xl px-4 py-3 flex-wrap">
              <div className="w-8 h-8 rounded-lg bg-emerald-100 flex items-center justify-center text-emerald-600 shrink-0">
                <CheckCircleIcon />
              </div>
              <div className="flex-1 min-w-0">
                <p className="text-sm font-bold text-emerald-800">
                  All {highCount} HIGH/CRITICAL file{highCount !== 1 ? "s" : ""} attested — cleared for deployment
                </p>
                {scan?.repo && (
                  <Link
                    href={`/repo/${scan.repo}`}
                    className="text-xs text-emerald-600 hover:text-emerald-800 hover:underline font-medium"
                  >
                    View repo: {scan.repo} →
                  </Link>
                )}
              </div>
              <button
                onClick={(e) => { e.preventDefault(); syncCheckRun(); }}
                disabled={syncingCheck}
                className="shrink-0 inline-flex items-center gap-1 px-3 py-1.5 text-xs font-bold text-emerald-700 bg-emerald-100 hover:bg-emerald-200 disabled:opacity-50 rounded-lg border border-emerald-200 transition-colors whitespace-nowrap"
              >
                {syncingCheck ? "Syncing…" : "↑ Sync GitHub Check"}
              </button>
              {nextUnresolved ? (
                <Link
                  href={`/pr/${nextUnresolved.scanId}`}
                  className="shrink-0 inline-flex items-center gap-1 px-3 py-1.5 text-xs font-bold text-emerald-700 bg-emerald-100 hover:bg-emerald-200 rounded-lg border border-emerald-200 transition-colors whitespace-nowrap"
                >
                  Review next: {nextUnresolved.repoName} →
                </Link>
              ) : (
                <Link
                  href="/dashboard"
                  className="shrink-0 inline-flex items-center gap-1 px-3 py-1.5 text-xs font-bold text-emerald-700 bg-emerald-100 hover:bg-emerald-200 rounded-lg border border-emerald-200 transition-colors whitespace-nowrap"
                >
                  Dashboard →
                </Link>
              )}
            </div>
            {syncResult && (
              <div className={`flex items-center gap-2 rounded-lg px-4 py-2 text-xs font-medium ${syncResult.ok ? "bg-emerald-50 text-emerald-700 border border-emerald-200" : "bg-red-50 text-red-700 border border-red-200"}`}>
                <span>{syncResult.ok ? "✓" : "✕"} {syncResult.msg}</span>
                {!syncResult.ok && syncResult.canForce && (
                  <button
                    onClick={(e) => { e.preventDefault(); syncCheckRun(true); }}
                    disabled={syncingCheck}
                    className="ml-auto shrink-0 px-2 py-0.5 text-xs font-bold text-red-700 bg-red-100 hover:bg-red-200 disabled:opacity-50 rounded border border-red-200 transition-colors"
                  >
                    Force Sync
                  </button>
                )}
              </div>
            )}
          </div>
        )}

        {/* ── Policy gate ────────────────────────────────────────────────── */}
        {scan && policy && (() => {
          const result = evaluatePolicy(policy, scan.files, attestedSet);
          return (
            <div className="animate-fade-up">
              <PolicyGate result={result} policy={policy} />
            </div>
          );
        })()}

        {tour.active && <Tour def={PR_TOUR} onClose={tour.close} />}

        {/* ── Files table ────────────────────────────────────────────────── */}
        {scan && (
          <div className="section-card animate-fade-up delay-100" data-tour="pr-files">

            {/* Table header + filter */}
            <div className="flex flex-col sm:flex-row sm:items-center justify-between gap-3 px-5 py-4 border-b border-gray-100">
              <div>
                <p className="font-bold text-gray-900 text-sm">
                  Files
                  <span className="ml-1.5 text-gray-400 font-normal text-xs">({filteredFiles.length} shown of {totalFiles})</span>
                </p>
                <p className="text-xs text-gray-400 mt-0.5">
                  Click any row to expand · {attributionSentence(scan.ai_attribution) ?? `${Math.round(scan.total_ai_percentage * 100)}% average AI evidence (an estimate, not proof of authorship)`}
                </p>
                {scan.evidence_breakdown?.attribution && scan.evidence_breakdown.attribution.confidence.level !== "none" && (
                  <p className="text-xs text-gray-400 mt-0.5" data-testid="ai-confidence">
                    <strong className="text-gray-600">How much to rely on it: {scan.evidence_breakdown.attribution.confidence.level}.</strong>{" "}
                    {scan.evidence_breakdown.attribution.confidence.reasons.join(" ")}
                    {scan.evidence_breakdown.attribution.confidence.unavailable.length > 0 && ` Not available for this scan: ${scan.evidence_breakdown.attribution.confidence.unavailable.join(", ")}.`}
                  </p>
                )}
              </div>
              <div className="flex flex-wrap items-center gap-2 self-start sm:self-auto">
              {flaggedFiles.some(f => f.content) && (
                <Tip tip={ACTION_TIP.reviewFlagged}>
                <button type="button" onClick={() => setReviewFile((flaggedFiles.find(f => f.content) ?? flaggedFiles[0]).file_path)}
                  className="inline-flex items-center gap-1.5 rounded-lg bg-indigo-600 px-3 py-1.5 text-xs font-bold text-white hover:bg-indigo-700 shadow-sm">
                  ⤢ Review flagged files <span className="rounded-full bg-white/20 px-1.5 tabular-nums">{flaggedFiles.length}</span>
                </button>
                </Tip>
              )}
              {tour.available && <TourButton onClick={tour.start} />}
              <div className="flex items-center gap-0.5 bg-gray-100 p-0.5 rounded-lg" data-tour="pr-filters">
                {([
                  ["high",       "Critical & High", null],
                  ["unattested", "Needs Attest",     unattested],
                  ["all",        "All Files",        null],
                ] as const).map(([v, label, count]) => (
                  <Tip key={v} tip={FILTER_TIP[v]}>
                  <button
                    onClick={() => setRiskFilter(v)}
                    className={`flex items-center gap-1 px-2.5 py-1 text-xs font-semibold rounded-md transition-all ${
                      riskFilter === v ? "bg-white text-gray-900 shadow-sm" : "text-gray-500 hover:text-gray-700"
                    }`}
                  >
                    {label}
                    {count !== null && count > 0 && (
                      <span className="text-[10px] bg-rose-100 text-rose-700 rounded-full px-1.5 font-bold">{count}</span>
                    )}
                  </button>
                  </Tip>
                ))}
              </div>
              </div>
            </div>

            {viewOnly && (
              <div role="status" className="flex items-start justify-between gap-3 px-5 py-3 border-b border-amber-100 bg-amber-50/70">
                <p className="text-xs text-amber-900 leading-relaxed">
                  <strong>{viewOnly.file_path.split("/").pop()}</strong> is {viewOnly.risk_score} risk and needs a reviewer&apos;s sign-off.
                  Your role ({ROLE_LABELS[role] ?? role}) can&apos;t attest it — it&apos;s opened below so you can read the findings and fix them.
                </p>
                <button onClick={() => setViewOnly(null)} aria-label="Dismiss" className="text-amber-700 hover:text-amber-900 text-sm leading-none">✕</button>
              </div>
            )}

            {/* Table */}
            <div className="overflow-x-auto">
              <table className="w-full">
                <thead>
                  <tr className="border-b border-gray-100 bg-gray-50/60">
                    {["File", "Lang", "AI evidence", "Risk", "Findings", "Status", "Action"].map(h => (
                      <th key={h} className="px-4 py-2.5 text-left text-[10px] font-bold uppercase tracking-wider text-gray-400 first:pl-5 last:pr-5 last:text-right">
                        <Tip tip={COLUMN_TIP[h]}><span tabIndex={0} className="cursor-help focus:outline-none focus-visible:ring-2 focus-visible:ring-sky-400 rounded">{h}</span></Tip>
                      </th>
                    ))}
                  </tr>
                </thead>
                <tbody className="divide-y divide-gray-50">
                  {filteredFiles.map(f => (
                    <FileRow
                      key={f.file_path}
                      file={{ ...f, attested: f.attested || attestedSet.has(f.file_path) }}
                      reviewerEmail={reviewerEmail}
                      reviewerGithub={reviewerGithub}
                      onRequestAttest={setAttestTarget}
                      canAttest={canAttestRisk(f.risk_score)}
                      nav={fileNav(filteredFiles)}
                      crossFileMarks={flowMarks.get(f.file_path)}
                      flagged={(() => {
                        const i = flaggedFiles.findIndex(x => x.file_path === f.file_path);
                        return i < 0 ? undefined : { index: i, total: flaggedFiles.length, prev: flaggedFiles[i - 1]?.file_path, next: flaggedFiles[i + 1]?.file_path };
                      })()}
                      onGoToFile={revealFile}
                      onOpenReview={setReviewFile}
                    />
                  ))}
                </tbody>
              </table>
            </div>

            {/* Empty state */}
            {filteredFiles.length === 0 && (
              <div className="py-12 text-center">
                <div className="w-12 h-12 rounded-2xl bg-emerald-50 flex items-center justify-center mx-auto mb-3">
                  <svg className="text-emerald-500 w-6 h-6" viewBox="0 0 24 24" fill="none" stroke="currentColor" strokeWidth="2">
                    <polyline points="20 6 9 17 4 12" />
                  </svg>
                </div>
                <p className="text-sm font-bold text-gray-700">
                  {riskFilter === "unattested" ? "All high-risk files are attested!" : "No files match this filter"}
                </p>
                <p className="text-xs text-gray-400 mt-1">
                  {riskFilter !== "all" ? 'Switch to "All" to view every file' : "No files in this scan"}
                </p>
              </div>
            )}

            {/* Footer */}
            <div className="px-5 py-3 border-t border-gray-100 bg-gray-50/40 flex items-center justify-between flex-wrap gap-2">
              <div className="flex items-center gap-4 text-xs text-gray-400">
                <span>{totalFiles} files</span>
                <span>·</span>
                <span>{highCount} HIGH/CRITICAL</span>
                <span>·</span>
                <span className={highAttested === highCount && highCount > 0 ? "text-emerald-600 font-semibold" : ""}>{highAttested} attested</span>
              </div>
              {allClear && highCount > 0 && (
                <span className="inline-flex items-center gap-1.5 text-xs font-bold text-emerald-700 bg-emerald-50 px-2.5 py-1 rounded-full ring-1 ring-emerald-200">
                  <svg width="10" height="10" viewBox="0 0 24 24" fill="none" stroke="currentColor" strokeWidth="3.5" strokeLinecap="round" strokeLinejoin="round">
                    <polyline points="20 6 9 17 4 12" />
                  </svg>
                  Ready to deploy
                </span>
              )}
            </div>
          </div>
        )}

      </div>

      {/* ── Full-screen review of the flagged files ───────────────────────── */}
      {reviewFile && (
        <FlaggedFilesReview
          files={flaggedFiles}
          initialFile={reviewFile}
          describe={describeSignal}
          isSecurity={isSecurityInd}
          nav={fileNav(flaggedFiles)}
          onClose={() => setReviewFile(null)}
          canAttest={f => canAttestRisk(f.risk_score)}
          onRequestAttest={f => { setReviewFile(null); setAttestTarget(f); }}
        />
      )}

      {/* ── Attest review modal ───────────────────────────────────────────── */}
      {attestTarget && canAttestRisk(attestTarget.risk_score) && (
        <AttestReviewModal
          file={attestTarget}
          reviewerEmail={reviewerEmail || "reviewer@trustledger.dev"}
          onConfirm={() => performAttest(attestTarget)}
          onClose={() => setAttestTarget(null)}
        />
      )}
      </FindingTriageContext.Provider>
    </AuthGuard>
  );
}

export default function PRDetailPage() {
  return (
    <Suspense fallback={
      <div className="flex items-center justify-center h-64">
        <svg className="animate-spin w-8 h-8 text-indigo-500" viewBox="0 0 24 24" fill="none" stroke="currentColor" strokeWidth="2">
          <path d="M21 12a9 9 0 1 1-6.219-8.56"/>
        </svg>
      </div>
    }>
      <PRDetailContent />
    </Suspense>
  );
}
