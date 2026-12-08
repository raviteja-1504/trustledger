import { NextRequest, NextResponse } from "next/server";
import { createServiceClient } from "@/lib/supabase";
import { verifyApiKey, requireRole, requirePermission } from "../_middleware";
import { requireAudit } from "@/lib/auditRequired";
import { checkMemberSlot } from "@/lib/planGate";
import { checkRateLimit } from "@/lib/rateLimit";
import { safeError } from "@/lib/errors";
import { ASSIGNABLE_ROLES, isAssignableRole } from "@/lib/memberRoles";
import { checkGrantable } from "@/lib/permissionResolver";
import { OrgSettingsSchema } from "@/lib/validation";

// â”€â”€ GET org settings â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€

export async function GET(req: NextRequest) {
  const { org_id, error } = await verifyApiKey(req);
  if (error) return NextResponse.json({ error }, { status: 401 });

  const db = createServiceClient();

  const BASE_COLUMNS = "id, slug, name, github_org, plan, ai_threshold, attest_sla_hours, block_on_critical, block_on_high, require_two_reviewers, pci_applicable, slack_webhook, teams_webhook, created_at";
  // The review-policy columns (migration 20261208_policy_enforcement); a database without them still answers.
  let { data: org, error: orgErr } = await db
    .from("organizations")
    .select(`${BASE_COLUMNS}, block_on_medium, signoffs_critical, signoffs_high, signoffs_medium, allow_self_attestation`)
    .eq("id", org_id)
    .single() as { data: Record<string, unknown> | null; error: unknown };
  if (orgErr && !org) {
    ({ data: org } = await db.from("organizations").select(BASE_COLUMNS).eq("id", org_id).single() as { data: Record<string, unknown> | null; error: unknown });
  }

  if (!org) return NextResponse.json({ error: "org_not_found" }, { status: 404 });

  const { data: members } = await db
    .from("org_members")
    .select("id, email, name, role, github_login, avatar_url, created_at")
    .eq("org_id", org_id)
    .order("created_at", { ascending: true }) as { data: Record<string, unknown>[] | null };

  const { data: repos } = await db
    .from("repositories")
    .select("id, repo_full_name, default_branch, is_active, created_at")
    .eq("org_id", org_id)
    .order("repo_full_name") as { data: Record<string, unknown>[] | null };

  const { data: keys } = await db
    .from("api_keys")
    .select("id, name, key_prefix, created_at, last_used, expires_at, revoked")
    .eq("org_id", org_id)
    .eq("revoked", false)
    .order("created_at", { ascending: false }) as { data: Record<string, unknown>[] | null };

  return NextResponse.json({
    org,
    members:    members ?? [],
    repos:      repos   ?? [],
    api_keys:   keys    ?? [],
  });
}

// â”€â”€ PATCH org settings â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€

export async function PATCH(req: NextRequest) {
  const auth = await verifyApiKey(req);
  if (auth.error) return NextResponse.json({ error: auth.error }, { status: 401 });
  const roleErr = requireRole(auth, "admin");
  if (roleErr) return NextResponse.json({ error: roleErr }, { status: 403 });
  const { org_id, user_id, actor_email } = auth;

  // Typed and bounded (lib/validation.ts): a wrong type is refused instead of reaching the database. Unknown keys are dropped.
  const parsed = OrgSettingsSchema.safeParse(await req.json().catch(() => null));
  if (!parsed.success) {
    return NextResponse.json({ error: "invalid_settings", issues: parsed.error.issues.map(i => ({ path: i.path.join("."), message: i.message })) }, { status: 400 });
  }
  const updates = Object.fromEntries(Object.entries(parsed.data).filter(([, v]) => v !== undefined));

  if (Object.keys(updates).length === 0) {
    return NextResponse.json({ error: "no_valid_fields" }, { status: 400 });
  }

  const db = createServiceClient();
  const { data, error: upErr } = await db
    .from("organizations")
    .update(updates)
    .eq("id", org_id)
    .select("id")
    .single() as { data: { id: string } | null; error: unknown };

  if (upErr || !data) return NextResponse.json({ error: "update_failed" }, { status: 500 });

  const auditFailed = await requireAudit(db, {
    org_id,
    event_type:    "org_settings_changed",
    actor_id:      user_id ?? null,
    actor_email:   actor_email ?? null,
    resource_type: "organization",
    resource_id:   org_id,
    payload: updates,
  });
  if (auditFailed) return auditFailed;

  return NextResponse.json({ ok: true });
}

// â”€â”€ POST â€” invite team member â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€

export async function POST(req: NextRequest) {
  const auth = await verifyApiKey(req);
  const { org_id, user_id, actor_email, error } = auth;
  if (error) return NextResponse.json({ error }, { status: 401 });

  // Team membership: admins, or a custom role with team management.
  if (await requirePermission(auth, "can_manage_team")) {
    return NextResponse.json({ error: "forbidden" }, { status: 403 });
  }

  const body = await req.json() as {
    action: "invite_member" | "remove_member" | "update_member_role";
    email?: string;
    user_id?: string;
    role?: string;
  };

  const db = createServiceClient();

  // An unchecked role here let an org admin make anyone -- themselves included -- platform_admin, which
  // reads every organisation's data.
  if (body.role !== undefined && !isAssignableRole(body.role)) {
    return NextResponse.json({ error: "invalid_role", valid: ASSIGNABLE_ROLES }, { status: 400 });
  }
  if (body.action === "invite_member" || body.action === "update_member_role") {
    const grantErr = await checkGrantable(auth, { role: body.role ?? "developer" });
    if (grantErr) return NextResponse.json({ error: grantErr }, { status: 403 });
  }

  if (body.action === "invite_member") {
    if (!body.email) return NextResponse.json({ error: "missing_email" }, { status: 400 });
    // Rate-limit invitations: max 10 per org per hour to prevent email spam
    const rl = await checkRateLimit(org_id, { limit: 10, windowMs: 60 * 60_000, prefix: "invite" });
    if (!rl.success) {
      return NextResponse.json({ error: "too_many_invites" }, { status: 429, headers: rl.headers });
    }

    // Plan limit on team size (counts members already invited too)
    const seat = await checkMemberSlot(db, org_id);
    if (!seat.allowed) return NextResponse.json({ error: "plan_limit_members", message: seat.message }, { status: 403 });

    // Send Supabase magic link invite
    const { data: invited, error: invErr } = await db.auth.admin.inviteUserByEmail(body.email, {
      data:        { invited_to_org: org_id },
      redirectTo:  `${process.env.NEXT_PUBLIC_APP_URL}/api/auth/callback`,
    });

    if (invErr) return safeError(invErr, { code: "invite_failed", message: "We couldn't send that invite. Please check the email address and try again." });

    // Pre-create org membership (will be confirmed when user accepts)
    await db.from("org_members").upsert({
      org_id,
      user_id:  invited.user.id,
      email:    body.email,
      role:     body.role ?? "developer",
    }, { onConflict: "org_id,user_id" });

    const auditFailed2 = await requireAudit(db, {
      org_id,
      event_type:    "user_added",
      actor_id:      user_id ?? null,
      actor_email:   actor_email ?? null,
      resource_type: "user",
      resource_id:   invited.user.id,
      payload: { email: body.email, role: body.role ?? "developer" },
    });
    if (auditFailed2) return auditFailed2;

    return NextResponse.json({ ok: true, user_id: invited.user.id });
  }

  if (body.action === "update_member_role") {
    if (!body.user_id || !body.role) return NextResponse.json({ error: "missing_fields" }, { status: 400 });
    const { error: roleErr } = await db.from("org_members").update({ role: body.role }).eq("user_id", body.user_id).eq("org_id", org_id);
    if (roleErr) return NextResponse.json({ error: "update_failed" }, { status: 500 });
    const auditFailed3 = await requireAudit(db, {
      org_id,
      event_type:    "member_role_changed",
      actor_id:      user_id ?? null,
      actor_email:   actor_email ?? null,
      resource_type: "user",
      resource_id:   body.user_id,
      payload: { new_role: body.role },
    });
    if (auditFailed3) return auditFailed3;
    return NextResponse.json({ ok: true });
  }

  if (body.action === "remove_member") {
    if (!body.user_id) return NextResponse.json({ error: "missing_user_id" }, { status: 400 });
    const { error: removeErr } = await db.from("org_members").delete().eq("user_id", body.user_id).eq("org_id", org_id);
    if (removeErr) return NextResponse.json({ error: "update_failed" }, { status: 500 });
    const auditFailed4 = await requireAudit(db, {
      org_id,
      event_type:    "user_removed",
      actor_id:      user_id ?? null,
      actor_email:   actor_email ?? null,
      resource_type: "user",
      resource_id:   body.user_id,
      payload: {},
    });
    if (auditFailed4) return auditFailed4;
    return NextResponse.json({ ok: true });
  }

  return NextResponse.json({ error: "unknown_action" }, { status: 400 });
}

