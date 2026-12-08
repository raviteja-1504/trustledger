/**
 * The organisation's GitLab / Bitbucket connections (lib/repoHostIntegrations.ts).
 *
 *   GET    -- which hosts this deployment has enabled, and the org's connections (any member; no secret is returned)
 *   PUT    -- connect or update one (admin). The response carries `webhook_secret` only when one was just created or
 *             rotated: it is shown once, to be pasted into GitLab / Bitbucket. A PUT without a token keeps the stored one.
 *   DELETE -- disconnect one (admin): ?provider=gitlab|bitbucket
 *
 * Each change is on the audit record or reported as failed (and a new connection undone).
 */
import { NextRequest, NextResponse } from "next/server";
import { createServiceClient } from "@/lib/supabase";
import { verifyApiKey, requireRole } from "../../../_middleware";
import { requireAudit } from "@/lib/auditRequired";
import {
  listRepoHosts, publicRepoHostView, removeRepoHost, repoHostEnabled, RepoHostConnectSchema, saveRepoHost, type RepoHost,
} from "@/lib/repoHostIntegrations";

const available = () => ({ gitlab: repoHostEnabled("gitlab"), bitbucket: repoHostEnabled("bitbucket") });

export async function GET(req: NextRequest) {
  const auth = await verifyApiKey(req);
  if (auth.error) return NextResponse.json({ error: auth.error }, { status: 401 });
  const rows = await listRepoHosts(createServiceClient(), auth.org_id);
  return NextResponse.json({ available: available(), integrations: rows.map(publicRepoHostView) });
}

export async function PUT(req: NextRequest) {
  const auth = await verifyApiKey(req);
  if (auth.error) return NextResponse.json({ error: auth.error }, { status: 401 });
  const roleErr = requireRole(auth, "admin");
  if (roleErr) return NextResponse.json({ error: roleErr }, { status: 403 });

  const parsed = RepoHostConnectSchema.safeParse(await req.json().catch(() => null));
  if (!parsed.success) {
    return NextResponse.json({ error: "invalid_integration", message: parsed.error.issues[0]?.message ?? "Check the fields and try again." }, { status: 400 });
  }
  if (!repoHostEnabled(parsed.data.provider)) {
    return NextResponse.json({ error: "provider_disabled", message: "This TrustLedger server does not accept events from that host." }, { status: 400 });
  }
  const db = createServiceClient();
  const saved = await saveRepoHost(db, auth.org_id, parsed.data, auth.actor_email ?? null);
  if (!saved.ok) return NextResponse.json({ error: saved.error, message: saved.message }, { status: saved.error === "save_failed" ? 500 : 400 });

  const failed = await requireAudit(db, {
    org_id: auth.org_id, event_type: "org_settings_changed", actor_id: auth.user_id ?? null, actor_email: auth.actor_email ?? null,
    resource_type: "integration", resource_id: parsed.data.provider,
    payload: {
      integration: parsed.data.provider, action: saved.created ? "connected" : "updated", namespace: parsed.data.namespace,
      token_changed: !!(parsed.data.provider === "gitlab" ? parsed.data.api_token : parsed.data.app_password),
      webhook_secret_rotated: !!saved.webhook_secret && !saved.created,
    },
  }, saved.created ? { undo: async () => { await removeRepoHost(db, auth.org_id, parsed.data.provider); } } : undefined);
  if (failed) return failed;

  const row = (await listRepoHosts(db, auth.org_id)).find(r => r.provider === parsed.data.provider);
  return NextResponse.json({ ok: true, integration: row ? publicRepoHostView(row) : null, ...(saved.webhook_secret ? { webhook_secret: saved.webhook_secret } : {}) });
}

export async function DELETE(req: NextRequest) {
  const auth = await verifyApiKey(req);
  if (auth.error) return NextResponse.json({ error: auth.error }, { status: 401 });
  const roleErr = requireRole(auth, "admin");
  if (roleErr) return NextResponse.json({ error: roleErr }, { status: 403 });
  const provider = req.nextUrl.searchParams.get("provider");
  if (provider !== "gitlab" && provider !== "bitbucket") return NextResponse.json({ error: "unsupported_provider" }, { status: 400 });

  const db = createServiceClient();
  if (!(await removeRepoHost(db, auth.org_id, provider as RepoHost))) {
    return NextResponse.json({ error: "delete_failed", message: "Couldn't disconnect. Please try again." }, { status: 500 });
  }
  const failed = await requireAudit(db, {
    org_id: auth.org_id, event_type: "org_settings_changed", actor_id: auth.user_id ?? null, actor_email: auth.actor_email ?? null,
    resource_type: "integration", resource_id: provider, payload: { integration: provider, action: "disconnected" },
  });
  if (failed) return failed;
  return NextResponse.json({ ok: true });
}
