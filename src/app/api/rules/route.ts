/**
 * Rule catalog API
 *
 * GET /api/rules → every rule the scanner can report (lib/ruleCatalog.ts). Static per deploy, so it is built
 * once per server instance.
 *
 * GET /api/rules?usage=1 → also `usage`: for each rule, how many files and repositories it fires on in the latest
 * scan of each active repository, and how many files are new or fixed against each repository's previous scan
 * (lib/ruleUsage.ts). Developers see their own pull requests' scans only, as on the dashboard. Never cached at
 * the edge (per-org data).
 *
 * GET /api/rules?rule=<id>[&repo=<owner/name>] → every file that rule fires on (up to the cap), for "Show all files".
 */
import { NextRequest, NextResponse } from "next/server";
import { verifyApiKey } from "../_middleware";
import { buildRuleCatalog, type CatalogRule } from "@/lib/ruleCatalog";
import { createServiceClient } from "@/lib/supabase";
import { safeError } from "@/lib/errors";
import { countRuleUsage, latestScanPerRepo, locationsForRule, previousScanPerRepo, type IndicatorRow, type RuleUsage } from "@/lib/ruleUsage";
import { completedScans, scanFileRows, visibleScans } from "@/lib/latestScans";

let cachedRules: CatalogRule[] | null = null;

async function indicatorRows(db: ReturnType<typeof createServiceClient>, orgId: string, scanIds: string[]): Promise<IndicatorRow[]> {
  return scanFileRows<IndicatorRow>(db, orgId, scanIds, "scan_id, file_path, risk_indicators");
}

async function usageFor(orgId: string, role: string | undefined, userId: string | null | undefined): Promise<{ usage: Record<string, RuleUsage>; scope: "org" | "own" }> {
  const db = createServiceClient();
  const { scans: seen, scope } = await visibleScans(db, orgId, role, userId);
  const scans = completedScans(seen);
  const latest = latestScanPerRepo(scans);
  const previous = previousScanPerRepo(scans);
  const [rows, prevRows] = await Promise.all([indicatorRows(db, orgId, [...latest.keys()]), indicatorRows(db, orgId, [...previous.keys()])]);
  return { usage: countRuleUsage(rows, latest, { rows: prevRows, scanRepo: previous }), scope };
}

async function locationsFor(orgId: string, role: string | undefined, userId: string | null | undefined, ruleId: string, repo: string | null) {
  const db = createServiceClient();
  const { scans: seen, scope } = await visibleScans(db, orgId, role, userId);
  const scans = completedScans(seen);
  const latest = latestScanPerRepo(scans);
  const rows = await indicatorRows(db, orgId, [...latest.keys()]);
  return { ...locationsForRule(rows, latest, ruleId, { repo }), scope };
}

export async function GET(req: NextRequest) {
  const auth = await verifyApiKey(req);
  if (auth.error) return NextResponse.json({ error: auth.error }, { status: 401 });
  cachedRules ??= buildRuleCatalog();
  const params = req.nextUrl.searchParams;
  const ruleId = params.get("rule");
  if (ruleId) {
    if (!cachedRules.some(r => r.id === ruleId)) return NextResponse.json({ error: "unknown_rule" }, { status: 404 });
    try {
      return NextResponse.json(await locationsFor(auth.org_id!, auth.role, auth.user_id, ruleId, params.get("repo")), { headers: { "Cache-Control": "private, no-store" } });
    } catch (err) {
      return safeError(err, { code: "rule_locations_failed", message: "We couldn't list the files for that rule right now. Please try again." });
    }
  }
  if (params.get("usage") !== "1") return NextResponse.json({ rules: cachedRules });
  try {
    const { usage, scope } = await usageFor(auth.org_id!, auth.role, auth.user_id);
    return NextResponse.json({ rules: cachedRules, usage, scope }, { headers: { "Cache-Control": "private, no-store" } });
  } catch (err) {
    return safeError(err, { code: "rule_usage_failed", message: "We couldn't count where rules fire right now. Please try again." });
  }
}
