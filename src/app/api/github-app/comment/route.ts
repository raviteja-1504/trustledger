/**
 * GitHub PR Comment Bot
 * Posts a detailed TrustLedger risk summary as a PR comment.
 * Called after scan completion — provides rich feedback directly in the PR.
 *
 * POST /api/github-app/comment
 * Body: { scan_id, repo, pr_number, installation_id }
 */

import { NextRequest, NextResponse } from "next/server";
import { createServiceClient } from "@/lib/supabase";
import { verifyApiKey, requirePermission } from "../../_middleware";
import { getInstallationToken } from "@/lib/github";
import { allRows } from "@/lib/allRows";

const RISK_EMOJI: Record<string, string> = {
  CRITICAL:"🔴", HIGH:"🟠", MEDIUM:"🟡", LOW:"🟢", UNKNOWN:"⚪",
};

const INDICATOR_LABEL: Record<string, string> = {
  "hardcoded-secret":    "Hardcoded credential",
  "sql-injection":       "SQL injection pattern",
  "eval-exec":           "Arbitrary code execution (eval/exec)",
  "jwt-none-alg":        "JWT none-algorithm bypass",
  "command-injection":   "Command injection",
  "comment-density":     "High comment density (AI indicator)",
  "structural-uniformity":"Structural uniformity (AI indicator)",
  "identifier-entropy":  "Low-entropy identifiers (AI indicator)",
  "ai-comment-pattern":  "AI comment patterns",
  "ai-model-attribution":"AI model attribution",
};

function buildPRComment(scan: {
  scan_id:            string;
  repo:               string;
  pr_number:          number;
  overall_risk:       string;
  total_ai_percentage:number;
  files: Array<{ file_path: string; risk_score: string; ai_percentage: number; risk_indicators: string[]; attested: boolean }>;
  appUrl:             string;
}): string {
  const { CRITICAL:crit=0, HIGH:high=0, MEDIUM:med=0, LOW:low=0 } = scan.files.reduce(
    (acc, f) => { acc[f.risk_score] = (acc[f.risk_score] ?? 0) + 1; return acc; },
    {} as Record<string, number>,
  );

  const blocked  = scan.overall_risk === "CRITICAL" || scan.overall_risk === "HIGH";
  const aiPct    = (scan.total_ai_percentage * 100).toFixed(0);
  const riskEmoji= RISK_EMOJI[scan.overall_risk] ?? "⚪";
  const reviewUrl= `${scan.appUrl}/pr/${scan.scan_id}`;

  const lines: string[] = [
    `## ${riskEmoji} TrustLedger AI Governance — ${scan.overall_risk} Risk`,
    "",
    blocked
      ? `> ⛔ **Merge blocked** — ${crit + high} file(s) with CRITICAL/HIGH AI risk require attestation before this PR can be merged.`
      : `> ✅ **Policy gate passed** — all AI governance requirements are met.`,
    "",
    "### Summary",
    "",
    `| Metric | Value |`,
    `|--------|-------|`,
    `| Overall Risk | ${riskEmoji} **${scan.overall_risk}** |`,
    `| Average AI evidence (estimate) | ${aiPct}% |`,
    `| Files Scanned | ${scan.files.length} |`,
    `| CRITICAL | ${RISK_EMOJI.CRITICAL} ${crit} |`,
    `| HIGH | ${RISK_EMOJI.HIGH} ${high} |`,
    `| MEDIUM | ${RISK_EMOJI.MEDIUM} ${med} |`,
    `| LOW | ${RISK_EMOJI.LOW} ${low} |`,
  ];

  // High-risk files table
  const highRisk = scan.files.filter(f => f.risk_score === "CRITICAL" || f.risk_score === "HIGH");
  if (highRisk.length > 0) {
    lines.push("", "### Files Requiring Attestation", "");
    lines.push("| File | Risk | AI% | Indicators | Status |");
    lines.push("|------|------|-----|------------|--------|");
    highRisk.slice(0, 10).forEach(f => {
      const indicators = f.risk_indicators
        .filter(i => !i.startsWith("comment") && !i.startsWith("structural") && !i.startsWith("identifier"))
        .slice(0, 2)
        .map(i => INDICATOR_LABEL[i] ?? i)
        .join(", ") || "AI content";
      const status = f.attested ? "✅ Attested" : "⏳ Pending";
      lines.push(`| \`${f.file_path.split("/").slice(-2).join("/")}\` | ${RISK_EMOJI[f.risk_score]} ${f.risk_score} | ${(f.ai_percentage*100).toFixed(0)}% | ${indicators} | ${status} |`);
    });
    if (highRisk.length > 10) {
      lines.push(`| _...and ${highRisk.length - 10} more_ | | | | |`);
    }
  }

  // Security findings summary
  const securityFiles = scan.files.filter(f =>
    f.risk_indicators.some(i => ["hardcoded-secret","sql-injection","eval-exec","jwt-none-alg","command-injection"].includes(i))
  );
  if (securityFiles.length > 0) {
    lines.push("", "### ⚠️ Security Findings", "");
    securityFiles.slice(0, 5).forEach(f => {
      const secIndicators = f.risk_indicators.filter(i =>
        ["hardcoded-secret","sql-injection","eval-exec","jwt-none-alg","command-injection"].includes(i)
      );
      secIndicators.forEach(ind => {
        lines.push(`- **${INDICATOR_LABEL[ind] ?? ind}** in \`${f.file_path}\``);
      });
    });
  }

  lines.push(
    "",
    "---",
    "",
    `**[📋 Full review in TrustLedger](${reviewUrl})** · Scan ID: \`${scan.scan_id.slice(0,8)}\``,
    "",
    blocked
      ? `To unblock: attest all CRITICAL and HIGH files in TrustLedger, then re-run this check.`
      : `_Powered by [TrustLedger](${scan.appUrl}) AI Code Governance_`,
  );

  return lines.join("\n");
}

async function findExistingComment(
  token: string,
  owner: string,
  repo: string,
  prNumber: number,
): Promise<number | null> {
  const res = await fetch(
    `https://api.github.com/repos/${owner}/${repo}/issues/${prNumber}/comments?per_page=50`,
    { headers: { Authorization: `token ${token}`, Accept: "application/vnd.github+json" } },
  );
  if (!res.ok) return null;
  const comments = await res.json() as Array<{ id: number; body: string; user: { login: string } }>;
  const existing  = comments.find(c => c.body.includes("TrustLedger AI Governance") && c.user.login.endsWith("[bot]"));
  return existing?.id ?? null;
}

async function upsertComment(
  token: string,
  owner: string,
  repo: string,
  prNumber: number,
  body: string,
  existingId?: number | null,
): Promise<void> {
  const GITHUB_API = "https://api.github.com";
  const headers    = { Authorization: `token ${token}`, Accept: "application/vnd.github+json", "Content-Type": "application/json" };

  if (existingId) {
    await fetch(`${GITHUB_API}/repos/${owner}/${repo}/issues/comments/${existingId}`, {
      method: "PATCH", headers, body: JSON.stringify({ body }),
    });
  } else {
    await fetch(`${GITHUB_API}/repos/${owner}/${repo}/issues/${prNumber}/comments`, {
      method: "POST", headers, body: JSON.stringify({ body }),
    });
  }
}

export async function POST(req: NextRequest) {
  const auth = await verifyApiKey(req);
  const { org_id, error } = auth;
  if (error) return NextResponse.json({ error }, { status: 401 });
  const permErr = await requirePermission(auth, "can_trigger_scans");
  if (permErr) return NextResponse.json({ error: permErr }, { status: 403 });

  const body = await req.json() as {
    scan_id:          string;
    repo:             string;
    pr_number:        number;
    installation_id?: number;
  };

  if (!body.scan_id || !body.repo || !body.pr_number) {
    return NextResponse.json({ error: "missing_fields" }, { status: 400 });
  }

  const db = createServiceClient();

  // Fetch scan + files
  const { data: scan } = await db
    .from("scans")
    .select("id, repo_full_name, pr_number, overall_risk, total_ai_percentage, installation_id")
    .eq("id", body.scan_id).eq("org_id", org_id)
    .single() as { data: Record<string, unknown> | null };

  if (!scan) return NextResponse.json({ error: "scan_not_found" }, { status: 404 });

  // WHERE the comment goes is decided by the scan (which this organisation owns), never by the request: a body that names
  // another repository or pull request, or another organisation's GitHub installation, would make the app post on someone
  // else's PR with their installation's token.
  const repoFullName = scan.repo_full_name as string;
  const prNumber = scan.pr_number as number | null;
  if (!prNumber) return NextResponse.json({ error: "scan_has_no_pr", message: "This scan didn't come from a pull request, so there is nothing to comment on." }, { status: 409 });
  if (body.repo !== repoFullName || Number(body.pr_number) !== prNumber) {
    return NextResponse.json({ error: "scan_mismatch", message: "The repository and pull request must be the ones this scan was run on." }, { status: 400 });
  }

  // Paged (lib/allRows.ts): past 1000 rows the comment described part of the scan.
  const { data: files } = await allRows((f, t) => db
    .from("scan_files")
    .select("file_path, risk_score, ai_percentage, risk_indicators")
    .eq("scan_id", body.scan_id)
    .eq("org_id", org_id)
    .order("file_path", { ascending: true })
    .range(f, t)) as { data: Array<{ file_path: string; risk_score: string; ai_percentage: number; risk_indicators: string[] }> };

  const { data: attests } = await allRows((f, t) => db
    .from("attestations")
    .select("file_path")
    .eq("scan_id", body.scan_id)
    .order("file_path", { ascending: true })
    .range(f, t)) as { data: Array<{ file_path: string }> };

  const attestedPaths = new Set((attests ?? []).map(a => a.file_path));

  const filesWithAttest = (files ?? []).map(f => ({
    ...f, attested: attestedPaths.has(f.file_path),
  }));

  // Get GitHub token: only an installation this organisation has connected (the one the scan ran through, or a named one that is
  // really the organisation's own).
  const { data: installs } = await db
    .from("github_installations")
    .select("installation_id")
    .eq("org_id", org_id) as { data: Array<{ installation_id: number }> | null };
  const own = new Set((installs ?? []).map(i => Number(i.installation_id)));
  const wanted = [body.installation_id, scan.installation_id, ...(installs ?? []).map(i => i.installation_id)]
    .map(Number).find(id => Number.isFinite(id) && id > 0 && own.has(id));
  let token: string | null = null;
  if (wanted) {
    try { const t = await getInstallationToken(wanted); token = t.token; } catch {}
  }

  if (!token) return NextResponse.json({ error: "no_github_token" }, { status: 422 });

  const [owner, repoName] = repoFullName.split("/");
  const appUrl = process.env.NEXT_PUBLIC_APP_URL ?? "https://app.trustledger.dev";

  const comment = buildPRComment({
    scan_id:            body.scan_id,
    repo:               repoFullName,
    pr_number:          prNumber,
    overall_risk:       scan.overall_risk as string,
    total_ai_percentage:scan.total_ai_percentage as number,
    files:              filesWithAttest,
    appUrl,
  });

  // Find existing TrustLedger comment to update (avoid spam)
  const existingId = await findExistingComment(token, owner, repoName, prNumber);
  await upsertComment(token, owner, repoName, prNumber, comment, existingId);

  return NextResponse.json({ ok: true, updated: !!existingId });
}
