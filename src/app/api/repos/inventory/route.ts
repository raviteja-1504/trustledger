/**
 * Repository inventory (lib/repoInventory.ts)
 *
 * GET /api/repos/inventory → every repository of the org with its risk now (the latest completed scan's findings as
 * Fix First ranks them, plus the default branch's open findings), its trend, sign-off, open secrets, contributors and
 * coverage gaps, and an org summary. Developers see their own pull requests' scans only (as on the dashboard); the
 * repository list and default-branch baselines are the org's. `baselines: false` = baselines aren't set up on this
 * database (migration 20261210), so "default branch not scanned" isn't judged. Never cached at the edge.
 */
import { NextRequest, NextResponse } from "next/server";
import { verifyApiKey } from "../../_middleware";
import { createServiceClient } from "@/lib/supabase";
import { safeError } from "@/lib/errors";
import { allRows, completedScans, scanFileRows, visibleScans } from "@/lib/latestScans";
import { latestScanPerRepo } from "@/lib/ruleUsage";
import { loadOrgTriage } from "@/lib/findingTriageStore";
import { rankFindings, type FindingFileRow } from "@/lib/fixFirst";
import { buildInventory, summarize, type InvBaseline, type InvRepo } from "@/lib/repoInventory";

type Page<T> = PromiseLike<{ data: T[] | null; error: unknown }>;
const IN_CHUNK = 200;

async function inScans<T>(scanIds: readonly string[], page: (ids: string[], from: number, to: number) => Page<T>): Promise<T[]> {
  const out: T[] = [];
  for (let i = 0; i < scanIds.length; i += IN_CHUNK) {
    const chunk = scanIds.slice(i, i + IN_CHUNK);
    out.push(...await allRows<T>((f, t) => page(chunk, f, t)));
  }
  return out;
}

export async function GET(req: NextRequest) {
  const auth = await verifyApiKey(req);
  if (auth.error) return NextResponse.json({ error: auth.error }, { status: 401 });
  const orgId = auth.org_id!;
  try {
    const db = createServiceClient();
    const [{ data: repoRows, error: repoErr }, { scans, scope }, triage] = await Promise.all([
      db.from("repositories").select("repo_full_name, is_active, default_branch, created_at").eq("org_id", orgId).order("repo_full_name") as unknown as Promise<{ data: InvRepo[] | null; error: unknown }>,
      visibleScans(db, orgId, auth.role, auth.user_id),
      loadOrgTriage(db, orgId),
    ]);
    if (repoErr) throw repoErr;

    const latest = latestScanPerRepo(completedScans(scans));
    const ids = [...latest.keys()];
    const [files, attestations, secrets, baselines] = await Promise.all([
      scanFileRows<FindingFileRow & { risk_score: string }>(db, orgId, ids, "scan_id, file_path, risk_score, indicators"),
      inScans<{ scan_id: string; file_path: string }>(ids, (chunk, f, t) => db.from("attestations").select("scan_id, file_path")
        .eq("org_id", orgId).in("scan_id", chunk).order("scan_id", { ascending: true }).range(f, t) as unknown as Page<{ scan_id: string; file_path: string }>),
      inScans<{ scan_id: string }>(ids, (chunk, f, t) => db.from("secret_findings").select("scan_id")
        .eq("org_id", orgId).eq("status", "open").in("scan_id", chunk).order("scan_id", { ascending: true }).range(f, t) as unknown as Page<{ scan_id: string }>),
      allRows<InvBaseline>((f, t) => db.from("baseline_scans").select("repo_full_name, created_at, complete, summary")
        .eq("org_id", orgId).order("created_at", { ascending: false }).range(f, t) as unknown as Page<InvBaseline>).catch(() => null),
    ]);

    const attested = new Set(attestations.map(a => `${a.scan_id}::${a.file_path}`));
    const signoff = new Map<string, { required: number; attested: number }>();
    for (const f of files) {
      if (f.risk_score !== "CRITICAL" && f.risk_score !== "HIGH") continue;
      const repo = latest.get(f.scan_id)!;
      const s = signoff.get(repo) ?? { required: 0, attested: 0 };
      s.required++;
      if (attested.has(`${f.scan_id}::${f.file_path}`)) s.attested++;
      signoff.set(repo, s);
    }
    const openSecrets = new Map<string, number>();
    for (const s of secrets) { const repo = latest.get(s.scan_id); if (repo) openSecrets.set(repo, (openSecrets.get(repo) ?? 0) + 1); }

    const now = Date.now();
    const rows = buildInventory({
      repos: repoRows ?? [], scans, findings: rankFindings(files, latest, triage, new Date(now)),
      signoff, secrets: openSecrets, baselines, now,
    });
    return NextResponse.json(
      { repos: rows, summary: summarize(rows, now), scope, baselines: baselines !== null },
      { headers: { "Cache-Control": "private, no-store" } },
    );
  } catch (err) {
    return safeError(err, { code: "repo_inventory_failed", message: "We couldn't load your repositories right now. Please try again." });
  }
}
