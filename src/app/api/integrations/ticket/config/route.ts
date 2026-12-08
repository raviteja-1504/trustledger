/**
 * The organisation's ticket tracker connections (Jira, Linear).
 *
 *   GET    -- which trackers are connected, with their non-secret settings (any member; the token is never returned)
 *   PUT    -- connect or update one (admin); a PUT without a token keeps the stored one
 *   DELETE -- disconnect one (admin): ?provider=jira|linear
 *
 * Connecting and disconnecting are configuration changes: each is on the audit record or reported as failed (and undone).
 */
import { NextRequest, NextResponse } from "next/server";
import { createServiceClient } from "@/lib/supabase";
import { verifyApiKey, requireRole } from "../../../_middleware";
import { requireAudit } from "@/lib/auditRequired";
import { ConnectSchema, listIntegrations, publicView, removeIntegration, saveIntegration, type TicketProvider } from "@/lib/ticketIntegrations";

export async function GET(req: NextRequest) {
  const auth = await verifyApiKey(req);
  if (auth.error) return NextResponse.json({ error: auth.error }, { status: 401 });
  const rows = await listIntegrations(createServiceClient(), auth.org_id);
  return NextResponse.json({ integrations: rows.map(publicView) });
}

export async function PUT(req: NextRequest) {
  const auth = await verifyApiKey(req);
  if (auth.error) return NextResponse.json({ error: auth.error }, { status: 401 });
  const roleErr = requireRole(auth, "admin");
  if (roleErr) return NextResponse.json({ error: roleErr }, { status: 403 });

  const parsed = ConnectSchema.safeParse(await req.json().catch(() => null));
  if (!parsed.success) {
    return NextResponse.json({ error: "invalid_integration", message: parsed.error.issues[0]?.message ?? "Check the fields and try again.",
      issues: parsed.error.issues.map(i => ({ path: i.path.join("."), message: i.message })) }, { status: 400 });
  }
  const db = createServiceClient();
  const saved = await saveIntegration(db, auth.org_id, parsed.data, auth.actor_email ?? null);
  if (!saved.ok) return NextResponse.json({ error: saved.error, message: saved.message }, { status: saved.error === "save_failed" ? 500 : 400 });

  const { api_token: _t, api_key: _k, ...visible } = parsed.data as Record<string, unknown>;
  void _t; void _k;
  const failed = await requireAudit(db, {
    org_id: auth.org_id, event_type: "org_settings_changed", actor_id: auth.user_id ?? null, actor_email: auth.actor_email ?? null,
    resource_type: "integration", resource_id: parsed.data.provider,
    payload: { integration: parsed.data.provider, action: saved.created ? "connected" : "updated", ...visible, token_changed: !!(parsed.data.provider === "jira" ? parsed.data.api_token : parsed.data.api_key) },
  }, saved.created ? { undo: async () => { await removeIntegration(db, auth.org_id, parsed.data.provider); } } : undefined);
  if (failed) return failed;

  const row = (await listIntegrations(db, auth.org_id)).find(r => r.provider === parsed.data.provider);
  return NextResponse.json({ ok: true, integration: row ? publicView(row) : null });
}

export async function DELETE(req: NextRequest) {
  const auth = await verifyApiKey(req);
  if (auth.error) return NextResponse.json({ error: auth.error }, { status: 401 });
  const roleErr = requireRole(auth, "admin");
  if (roleErr) return NextResponse.json({ error: roleErr }, { status: 403 });
  const provider = req.nextUrl.searchParams.get("provider");
  if (provider !== "jira" && provider !== "linear") return NextResponse.json({ error: "unsupported_provider" }, { status: 400 });

  const db = createServiceClient();
  if (!(await removeIntegration(db, auth.org_id, provider as TicketProvider))) {
    return NextResponse.json({ error: "delete_failed", message: "Couldn't disconnect. Please try again." }, { status: 500 });
  }
  const failed = await requireAudit(db, {
    org_id: auth.org_id, event_type: "org_settings_changed", actor_id: auth.user_id ?? null, actor_email: auth.actor_email ?? null,
    resource_type: "integration", resource_id: provider, payload: { integration: provider, action: "disconnected" },
  });
  if (failed) return failed;
  return NextResponse.json({ ok: true });
}
