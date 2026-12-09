/**
 * Default-branch security debt (lib/baselineScan.ts)
 *
 * GET /api/repos/security-debt?repo=owner/name → the latest baseline of the repository's default branch (security-finding
 * counts, open vs accepted / false positive) and its trend over the last 90 days, one point per baseline. The files
 * carrying the most findings are listed for every role except developer (developers see their own pull requests, not the
 * whole branch's file list). `available: false` = baselines are not set up on this database yet (migration 20261210).
 */
import { NextRequest, NextResponse } from "next/server";
import { createServiceClient } from "@/lib/supabase";
import { verifyApiKey } from "../../_middleware";
import { BASELINE_TREND_DAYS, readStoredFiles, type DebtSummary } from "@/lib/baselineScan";

const REPO_RE = /^[A-Za-z0-9_.-]+\/[A-Za-z0-9_.-]+$/;
const MAX_POINTS = 200;
const TOP_FILES = 10;
const SEV_WEIGHT: Record<string, number> = { critical: 1000, high: 100, medium: 10, low: 1 };

interface Row { id: string; branch: string; commit_sha: string; created_at: string; complete: boolean; files_scanned: number; files_inherited: number; summary: DebtSummary | null }

export async function GET(req: NextRequest) {
  const auth = await verifyApiKey(req);
  if (auth.error) return NextResponse.json({ error: auth.error }, { status: 401 });
  const repo = req.nextUrl.searchParams.get("repo") ?? "";
  if (!REPO_RE.test(repo)) return NextResponse.json({ error: "invalid_repo", message: "Use the owner/name form." }, { status: 400 });
  const db = createServiceClient();

  const since = new Date(Date.now() - BASELINE_TREND_DAYS * 86_400_000).toISOString();
  const { data, error } = await db.from("baseline_scans")
    .select("id, branch, commit_sha, created_at, complete, files_scanned, files_inherited, summary")
    .eq("org_id", auth.org_id).eq("repo_full_name", repo).gte("created_at", since)
    .order("created_at", { ascending: false }).limit(MAX_POINTS) as { data: Row[] | null; error: unknown };
  if (error) return NextResponse.json({ available: false, latest: null, trend: [], top_files: [] });

  const rows = data ?? [];
  const latest = rows[0] ?? null;
  let topFiles: Array<{ path: string; critical: number; high: number; medium: number; low: number }> = [];
  if (latest && auth.role !== "developer") {
    const { data: full } = await db.from("baseline_scans").select("files")
      .eq("org_id", auth.org_id).eq("id", latest.id).maybeSingle() as { data: { files: unknown } | null };
    topFiles = readStoredFiles(full?.files).map(f => {
      const c = { critical: 0, high: 0, medium: 0, low: 0 };
      for (const i of f.f) if (i.s in c) c[i.s]++;
      return { path: f.p, ...c };
    }).sort((a, b) => score(b) - score(a) || a.path.localeCompare(b.path)).slice(0, TOP_FILES);
  }

  return NextResponse.json({
    available: true,
    latest: latest ? {
      branch: latest.branch, commit_sha: latest.commit_sha, created_at: latest.created_at, complete: latest.complete,
      files_scanned: latest.files_scanned, files_inherited: latest.files_inherited, summary: latest.summary,
    } : null,
    // oldest first, for a left-to-right trend
    trend: rows.slice().reverse().map(r => ({ created_at: r.created_at, commit_sha: r.commit_sha, open: r.summary?.open ?? 0, total: r.summary?.total ?? 0, critical: r.summary?.critical ?? 0, high: r.summary?.high ?? 0 })),
    top_files: topFiles,
  }, { headers: { "Cache-Control": "no-store" } });
}

const score = (c: { critical: number; high: number; medium: number; low: number }) =>
  c.critical * SEV_WEIGHT.critical + c.high * SEV_WEIGHT.high + c.medium * SEV_WEIGHT.medium + c.low * SEV_WEIGHT.low;
