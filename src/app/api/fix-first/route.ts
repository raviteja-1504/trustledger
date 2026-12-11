/**
 * Fix First API (lib/fixFirst.ts)
 *
 * GET /api/fix-first → the open security findings in the latest scan of each active repository, ranked by how much
 * fixing each lowers real risk (severity x reachability x confidence). Accepted and false-positive findings are left
 * out. Developers see their own pull requests' scans only, as on the dashboard. Up to MAX_ITEMS are returned, with
 * `total` saying how many there were. Never cached at the edge (per-org data).
 */
import { NextRequest, NextResponse } from "next/server";
import { verifyApiKey } from "../_middleware";
import { createServiceClient } from "@/lib/supabase";
import { safeError } from "@/lib/errors";
import { completedScans, visibleScans, scanFileRows } from "@/lib/latestScans";
import { latestScanPerRepo } from "@/lib/ruleUsage";
import { loadOrgTriage } from "@/lib/findingTriageStore";
import { rankFindings, type FindingFileRow } from "@/lib/fixFirst";

const MAX_ITEMS = 1000;          // route files may only export handlers and route config

export async function GET(req: NextRequest) {
  const auth = await verifyApiKey(req);
  if (auth.error) return NextResponse.json({ error: auth.error }, { status: 401 });
  try {
    const db = createServiceClient();
    const { scans, scope } = await visibleScans(db, auth.org_id!, auth.role, auth.user_id);
    const latest = latestScanPerRepo(completedScans(scans));
    const [rows, triage] = await Promise.all([
      scanFileRows<FindingFileRow>(db, auth.org_id!, [...latest.keys()], "scan_id, file_path, indicators"),
      loadOrgTriage(db, auth.org_id!),
    ]);
    const items = rankFindings(rows, latest, triage);
    const scannedAt = Object.fromEntries(scans.filter(s => latest.has(s.id)).map(s => [s.repo_full_name, s.created_at]));
    return NextResponse.json(
      { items: items.slice(0, MAX_ITEMS), total: items.length, repos: latest.size, scannedAt, scope },
      { headers: { "Cache-Control": "private, no-store" } },
    );
  } catch (err) {
    return safeError(err, { code: "fix_first_failed", message: "We couldn't rank your findings right now. Please try again." });
  }
}
