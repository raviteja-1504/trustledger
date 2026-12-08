import { NextRequest, NextResponse } from "next/server";
import { createServiceClient } from "@/lib/supabase";
import { verifyApiKey, requirePermission, permissionsFor } from "../_middleware";
import { API_KEY_SCOPES, type ApiKeyScope } from "@/lib/permissions";
import { requireAudit } from "@/lib/auditRequired";
import { checkRateLimit, RATE_LIMITS } from "@/lib/rateLimit";
import crypto from "crypto";

export async function GET(req: NextRequest) {
  const auth = await verifyApiKey(req);
  if (auth.error) return NextResponse.json({ error: auth.error }, { status: 401 });
  const roleErr = await requirePermission(auth, "can_manage_integrations");
  if (roleErr) return NextResponse.json({ error: roleErr }, { status: 403 });
  const { org_id } = auth;

  const db = createServiceClient();
  const { data, error } = await db
    .from("api_keys")
    .select("id, name, key_prefix, created_at, last_used, expires_at, revoked, scopes")
    .eq("org_id", org_id)
    .order("created_at", { ascending: false });
  if (!error) return NextResponse.json({ keys: data ?? [] });
  // a database without api_keys.scopes (2026-12-09): every key there has the old fixed set
  const { data: old } = await db.from("api_keys")
    .select("id, name, key_prefix, created_at, last_used, expires_at, revoked").eq("org_id", org_id).order("created_at", { ascending: false });
  return NextResponse.json({ keys: old ?? [] });
}

export async function POST(req: NextRequest) {
  const auth = await verifyApiKey(req);
  if (auth.error) return NextResponse.json({ error: auth.error }, { status: 401 });
  const roleErr = await requirePermission(auth, "can_manage_integrations");
  if (roleErr) return NextResponse.json({ error: roleErr }, { status: 403 });
  const { org_id, user_id, actor_email } = auth;

  const rl = await checkRateLimit(org_id, RATE_LIMITS.keyCreate);
  if (!rl.success) {
    return NextResponse.json({ error: "rate_limited" }, { status: 429, headers: rl.headers });
  }

  const body = await req.json().catch(() => ({})) as { name?: string; expires_days?: number; scopes?: unknown };
  if (!body.name) return NextResponse.json({ error: "missing_name" }, { status: 400 });

  // What the key may do: a subset of API_KEY_SCOPES (none at all: a read-only key). Omitted: every key scope, as before
  // scopes existed. Never more than the person creating it may do themselves.
  if (body.scopes !== undefined && (!Array.isArray(body.scopes) || body.scopes.some(s => !(API_KEY_SCOPES as readonly unknown[]).includes(s)))) {
    return NextResponse.json({ error: "invalid_scopes", message: `Scopes must be some of: ${API_KEY_SCOPES.join(", ")}` }, { status: 400 });
  }
  const scopes = [...new Set((body.scopes as ApiKeyScope[] | undefined) ?? API_KEY_SCOPES)];
  const mine = await permissionsFor(auth);
  const beyond = scopes.filter(s => !mine[s]);
  if (beyond.length) return NextResponse.json({ error: "scope_exceeds_creator", message: `You can't give a key permissions you don't have: ${beyond.join(", ")}` }, { status: 403 });

  // Generate the key: "tl_live_" + 40 random hex chars
  const rawKey   = `tl_live_${crypto.randomBytes(20).toString("hex")}`;
  const keyHash  = crypto.createHash("sha256").update(rawKey).digest("hex");
  const prefix   = rawKey.slice(0, 16) + "...";
  const expiresAt = body.expires_days
    ? new Date(Date.now() + body.expires_days * 86400_000).toISOString()
    : null;

  const db = createServiceClient();
  const { data, error: insErr } = await db
    .from("api_keys")
    .insert({ org_id, name: body.name, key_hash: keyHash, key_prefix: prefix, created_by: user_id ?? null, expires_at: expiresAt, scopes })
    .select("id, name, key_prefix, created_at, scopes")
    .single();

  if (insErr) return NextResponse.json({ error: "api_key_create_failed" }, { status: 500 });

  // A key with no record of its creation must not exist: if the entry cannot be written the key is removed again.
  const auditFailed = await requireAudit(db, {
    org_id, event_type: "api_key_created",
    actor_id: user_id ?? null, actor_email: actor_email ?? null,
    resource_type: "api_key", resource_id: data!.id,
    payload: { name: body.name, scopes },
  }, { undo: async () => { const { error } = await db.from("api_keys").delete().eq("id", data!.id).eq("org_id", org_id); if (error) throw error; } });
  if (auditFailed) return auditFailed;

  // Return raw key ONCE — never stored
  return NextResponse.json({ ...data, raw_key: rawKey });
}

export async function DELETE(req: NextRequest) {
  const auth = await verifyApiKey(req);
  const { org_id, user_id, actor_email, error } = auth;
  if (error) return NextResponse.json({ error }, { status: 401 });
  const permErr = await requirePermission(auth, "can_manage_integrations");
  if (permErr) return NextResponse.json({ error: permErr }, { status: 403 });

  const body = await req.json() as { id: string };
  if (!body.id) return NextResponse.json({ error: "missing_id" }, { status: 400 });

  const db = createServiceClient();
  const { error: revokeErr } = await db.from("api_keys").update({ revoked: true }).eq("id", body.id).eq("org_id", org_id);
  if (revokeErr) return NextResponse.json({ error: "api_key_revoke_failed" }, { status: 500 });

  // A revocation stays in force even if it cannot be recorded (the safe direction); the caller is told it was not recorded.
  const auditFailed = await requireAudit(db, {
    org_id, event_type: "api_key_revoked",
    actor_id: user_id ?? null, actor_email: actor_email ?? null,
    resource_type: "api_key", resource_id: body.id,
    payload: {},
  });
  if (auditFailed) return auditFailed;

  return NextResponse.json({ ok: true });
}
