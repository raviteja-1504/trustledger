/**
 * POST /api/integrations/ticket -- create a Jira or Linear ticket from a TrustLedger violation or incident, in the
 * caller's OWN organisation's tracker (lib/ticketIntegrations.ts; connected in Settings → Integrations).
 *
 * It used to read the platform's JIRA_* / LINEAR_* environment variables: on the hosted service that is one tracker for
 * every organisation, so one customer's repository and file names would have landed in a tracker that is not theirs.
 */
import { NextRequest, NextResponse } from "next/server";
import { z } from "zod";
import { createServiceClient } from "@/lib/supabase";
import { verifyApiKey, requirePermission } from "../../_middleware";
import { writeAuditLog } from "@/lib/audit";
import { safeError } from "@/lib/errors";
import { createTicket, TicketError } from "@/lib/ticketIntegrations";

const TicketSchema = z.object({
  provider:     z.enum(["jira", "linear"]),
  title:        z.string().trim().min(1).max(255),
  description:  z.string().max(10_000).default(""),
  priority:     z.enum(["highest", "high", "medium", "low"]).default("high"),
  labels:       z.array(z.string().max(50)).max(10).optional(),
  violation_id: z.string().max(100).optional(),
  incident_id:  z.string().max(100).optional(),
  scan_id:      z.string().max(100).optional(),
  file_path:    z.string().max(1000).optional(),
  repo:         z.string().max(300).optional(),
  risk_score:   z.string().max(20).optional(),
});

export async function POST(req: NextRequest) {
  const auth = await verifyApiKey(req);
  const { org_id, user_id, actor_email, error } = auth;
  if (error) return NextResponse.json({ error }, { status: 401 });
  const permErr = await requirePermission(auth, "can_resolve_violations");
  if (permErr) return NextResponse.json({ error: permErr }, { status: 403 });

  const parsed = TicketSchema.safeParse(await req.json().catch(() => null));
  if (!parsed.success) return NextResponse.json({ error: "missing_fields", message: parsed.error.issues[0]?.message ?? "Check the fields." }, { status: 400 });
  const payload = parsed.data;

  const db = createServiceClient();

  // Rich description with TrustLedger context
  const contextLines: string[] = [payload.description, "", "---", "TrustLedger context"];
  if (payload.repo)       contextLines.push(`Repository: ${payload.repo}`);
  if (payload.file_path)  contextLines.push(`File: ${payload.file_path}`);
  if (payload.risk_score) contextLines.push(`Risk: ${payload.risk_score}`);
  if (payload.scan_id) {
    const appUrl = process.env.NEXT_PUBLIC_APP_URL ?? "https://app.trustledger.dev";
    contextLines.push(`Review: ${appUrl}/pr/${encodeURIComponent(payload.scan_id)}`);
  }

  try {
    const ticket = await createTicket(db, org_id, payload.provider, {
      title: payload.title, description: contextLines.join("\n"), priority: payload.priority, labels: payload.labels,
    });

    // Note the ticket on the violation -- only a violation of the caller's org (violation_id comes from the body).
    if (payload.violation_id) {
      const { data: viol } = await db.from("violations").select("notes")
        .eq("id", payload.violation_id).eq("org_id", org_id).maybeSingle() as { data: { notes: unknown[] } | null };
      if (viol) {
        const notes = [...(Array.isArray(viol.notes) ? viol.notes : []), {
          text: `${payload.provider === "jira" ? "Jira" : "Linear"} ticket created: ${ticket.key} — ${ticket.url}`,
          by:   actor_email ?? "system",
          at:   new Date().toISOString(),
        }];
        await db.from("violations").update({ notes }).eq("id", payload.violation_id).eq("org_id", org_id);
      }
    }

    await writeAuditLog(db, {
      org_id,
      event_type:    "violation_escalated",
      actor_id:      user_id ?? null,
      actor_email:   actor_email ?? null,
      resource_type: "ticket",
      resource_id:   ticket.id,
      payload: { provider: payload.provider, url: ticket.url, key: ticket.key, title: payload.title, violation_id: payload.violation_id ?? null },
    });

    return NextResponse.json({ ok: true, ticket_id: ticket.id, ticket_key: ticket.key, ticket_url: ticket.url, provider: payload.provider });
  } catch (e) {
    if (e instanceof TicketError) {
      return NextResponse.json({ error: e.code, message: e.userMessage }, { status: e.code === "not_connected" || e.code === "token_unreadable" ? 422 : 502 });
    }
    return safeError(e, { code: "ticket_creation_failed", message: "We couldn't create that ticket. Please check your integration settings and try again." });
  }
}
