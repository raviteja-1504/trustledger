/**
 * GET /api/reviewers/workload -> every member who can sign off files, with their open assigned review work (open,
 * CRITICAL, overdue, review debt, oldest) and sign-offs in the last 30 days (lib/reviewerRouting.ts reviewerWorkload).
 *
 * For whoever routes and balances review work: reviewers and admins (can_resolve_violations or can_manage_team). It
 * describes queues, not performance; it is not a measure of any person.
 */
import { NextRequest, NextResponse } from "next/server";
import { createServiceClient } from "@/lib/supabase";
import { verifyApiKey, permissionsFor } from "../../_middleware";
import { safeError } from "@/lib/errors";
import { reviewerWorkload } from "@/lib/reviewerRouting";
import { loadOpenAssigned, loadRecentSignoffs, loadRoutingMembers } from "@/lib/reviewerRoutingStore";

export async function GET(req: NextRequest) {
  const auth = await verifyApiKey(req);
  if (auth.error) return NextResponse.json({ error: auth.error }, { status: 401 });
  const perms = await permissionsFor(auth);
  if (!perms.can_resolve_violations && !perms.can_manage_team) return NextResponse.json({ error: "insufficient_permissions" }, { status: 403 });

  const db = createServiceClient();
  try {
    const now = Date.now();
    const [members, open, signoffs] = await Promise.all([
      loadRoutingMembers(db, auth.org_id),
      loadOpenAssigned(db, auth.org_id),
      loadRecentSignoffs(db, auth.org_id, new Date(now - 30 * 86_400_000).toISOString()),
    ]);
    const reviewers = reviewerWorkload(members, open, signoffs, now);
    const canSignOff = new Set(reviewers.map(r => r.email.toLowerCase()));
    return NextResponse.json({
      reviewers,
      // Work assigned to someone who is no longer a member, or can't sign off -- it needs reassigning.
      unassignable: open.filter(w => !canSignOff.has(w.assigned_email.toLowerCase())).length,
    });
  } catch (err) {
    return safeError(err, { code: "workload_failed", message: "We couldn't load reviewer workload. Please try again." });
  }
}
