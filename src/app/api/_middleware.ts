/**
 * Shared API middleware helpers
 * Authenticates requests via:
 *   1. Supabase session JWT (browser clients)
 *   2. TrustLedger API key (CI/CD, integrations)
 *
 * Also enforces:
 *   - IP allowlist (per API key)
 *
 * Global per-IP rate limiting and the 10MB request-body cap live in
 * src/middleware.ts (edge middleware, applied to every /api/* route
 * automatically). Endpoint-specific limits (scan submission, attestation,
 * key creation, webhooks) are still applied per-route via checkRateLimit().
 */

import { NextRequest, NextResponse } from "next/server";
import { createServiceClient } from "@/lib/supabase";
import { getJwtSessionId, getJwtSsoProviderId } from "@/lib/jwt";
import { resolveSsoMembership, ssoEnforcement, ssoRequiredError } from "@/lib/ssoMembership";
import { annotateTrace } from "@/lib/trace";
import { authBypassEnabled } from "@/lib/authBypass";
import { getClientIp } from "@/lib/clientIp";
import { orgRequiresMfa, isMfaEnrolmentPath } from "@/lib/mfaPolicy";
import crypto from "crypto";
export { permissionsFor, requirePermission } from "@/lib/permissionResolver";

/** Add standard API response headers (version, timing, request ID). */
export function addApiHeaders(res: NextResponse, startMs?: number): NextResponse {
  res.headers.set("X-API-Version",         "1.0.0");
  res.headers.set("X-Request-Id",          crypto.randomUUID().slice(0, 8));
  if (startMs) {
    res.headers.set("X-Response-Time-Ms",  String(Date.now() - startMs));
  }
  return res;
}

// ── IP allowlist check ────────────────────────────────────────────────────────
// Returns null if allowed, error string if blocked.
async function checkIPAllowlist(
  allowlist: string[] | null | undefined,
  req:    NextRequest,
): Promise<string | null> {
  // The allowlist belongs to the key that authenticated this request (not some other key of the org).
  if (!allowlist || allowlist.length === 0) return null; // no restriction

  const clientIp = getClientIp(req.headers);

  if (allowlist.includes(clientIp) || allowlist.includes("*")) return null;
  return `ip_not_allowed: ${clientIp} is not in the allowlist`;
}

export interface AuthResult {
  org_id:       string;
  user_id?:     string;
  actor_email?: string;
  role?:        string;   // "admin" | "security_reviewer" | "developer"
  error?:       string;
  /** Set when the caller is an org API key: which key, and what it was created to do (null: a key from before scopes). */
  api_key_id?:     string;
  api_key_scopes?: string[] | null;
}

/** How an API key appears on the audit record and anywhere an actor is shown: never blank, never a person's email. */
export function apiKeyActor(name: string | null | undefined, prefix: string | null | undefined): string {
  const p = String(prefix ?? "").replace(/\.+$/, "");
  return `api-key:${String(name ?? "").trim() || "unnamed"}${p ? ` (${p})` : ""}`;
}

export interface JWTResult {
  user_id:  string;
  email:    string;
  name?:    string | null;
  error?:   string;
}

/**
 * Validates the Bearer JWT and returns the Supabase user — does NOT require
 * an org_members record. Used by endpoints that run before an org exists
 * (e.g. POST /api/orgs/create).
 */
export async function verifyJWT(req: NextRequest): Promise<JWTResult> {
  const authHeader = req.headers.get("Authorization") ?? "";
  if (!authHeader.startsWith("Bearer ")) return { user_id: "", email: "", error: "missing_token" };
  const token = authHeader.slice(7);
  const db = createServiceClient();
  const { data: { user }, error } = await db.auth.getUser(token);
  if (error || !user) return { user_id: "", email: "", error: "invalid_token" };
  const meta = user.user_metadata ?? {};
  return { user_id: user.id, email: user.email ?? "", name: (meta.full_name ?? meta.name ?? null) as string | null };
}

const ROLE_RANK: Record<string, number> = { developer: 0, security_reviewer: 1, admin: 2 };

/** Platform-wide operations (MSP: create client orgs). platform_admin is never grantable by an org admin. */
export function requirePlatformAdmin(result: AuthResult): string | null {
  return result.role === "platform_admin" ? null : "insufficient_permissions";
}

/** Returns an error string if caller's role is below the required minimum, null if allowed. */
export function requireRole(
  result: AuthResult,
  min: "developer" | "security_reviewer" | "admin",
): string | null {
  const rank = ROLE_RANK[result.role ?? "developer"] ?? 0;
  if (rank < (ROLE_RANK[min] ?? 0)) return "insufficient_permissions";
  return null;
}

/** The path of the request (works for any Request, not only NextRequest). */
function requestPath(req: { url: string }): string {
  try { return new URL(req.url, "http://localhost").pathname; } catch { return ""; }
}

export async function verifyApiKey(req: NextRequest): Promise<AuthResult> {
  // ── Demo / local-testing bypass (never in a production runtime: lib/authBypass.ts) ──────────────────────
  if (authBypassEnabled()) {
    return { org_id: "demo", actor_email: "demo@trustledger.dev" };
  }

  const authHeader = req.headers.get("Authorization") ?? "";
  const db = createServiceClient();

  // ── Bearer JWT from Supabase session ──────────────────────────────────────
  if (authHeader.startsWith("Bearer ")) {
    const token = authHeader.slice(7);
    const { data: { user }, error } = await db.auth.getUser(token);
    if (error || !user) return { org_id: "", error: "invalid_token" };

    let { data: member } = await db
      .from("org_members")
      .select("org_id, role, email, active_session_id")
      .eq("user_id", user.id)
      .single();

    const ssoProviderId = getJwtSsoProviderId(token);
    const memberCols = "org_id, role, email, active_session_id";

    if (!member && ssoProviderId) {
      // An SSO identity joins only the org that owns its IdP, and only for that org's verified domains
      // (lib/ssoMembership.ts) -- never by matching an email, which an IdP can assert freely.
      const sso = await resolveSsoMembership(db, user, ssoProviderId);
      if (sso.status !== "member") return { org_id: "", error: sso.status };
      const { data: joined } = await db.from("org_members").select(memberCols).eq("user_id", user.id).eq("org_id", sso.org_id!).maybeSingle();
      member = joined;
    }

    // A pending invite (user_id still null) is claimed by the person who confirms that email address. A seat
    // recorded against a different account is claimed only if that account no longer exists (an older invite
    // flow stored a UID that was never used) -- never from another live account, e.g. the same person's
    // SSO identity.
    if (!member && !ssoProviderId && user.email && user.email_confirmed_at) {
      const { data: seat } = await db
        .from("org_members")
        .select("id, user_id")
        .eq("email", user.email)
        // null OR a different id — a bare .neq() would skip the null rows (SQL: NULL <> x is not true)
        .or(`user_id.is.null,user_id.neq.${user.id}`)
        .maybeSingle() as { data: { id: string; user_id: string | null } | null };
      let claimable = !!seat && !seat.user_id;
      if (seat?.user_id) {
        const { data: holder, error: holderErr } = await db.auth.admin.getUserById(seat.user_id);
        claimable = !holder?.user && /not.?found|404/i.test(String(holderErr?.message ?? holderErr?.status ?? ""));
      }
      if (seat && claimable) {
        const { data: linked } = await db
          .from("org_members")
          .update({ user_id: user.id })
          .eq("id", seat.id)
          .select(memberCols)
          .maybeSingle();
        if (linked) member = linked;
      }
    }

    if (!member) return { org_id: "", error: "no_org_membership" };

    const tokenSessionId = getJwtSessionId(token);

    // ── Two-factor enforcement ─────────────────────────────────────────────
    // With 2FA on, a session becomes the active one only after the sign-in 2FA step
    // (POST /api/auth/2fa/login), so any other session — a fresh password/GitHub/reset-link
    // sign-in included — is refused until the code is entered.
    const { data: twoFa } = await db.from("user_2fa").select("enabled").eq("user_id", user.id).maybeSingle() as { data: { enabled?: boolean } | null };
    if (twoFa?.enabled && (!tokenSessionId || member.active_session_id !== tokenSessionId)) {
      return { org_id: "", error: "mfa_required" };
    }

    // ── Organisation-wide two-factor requirement ──────────────────────────
    // A member with no two-factor (the check above only covers those who have it) is refused when the org requires it, except
    // on the calls needed to enrol. platform_admin is exempt (break-glass).
    if (!twoFa?.enabled && member.role !== "platform_admin" && !isMfaEnrolmentPath(requestPath(req)) && await orgRequiresMfa(db, member.org_id)) {
      return { org_id: "", error: "mfa_enrollment_required" };
    }

    // ── Single active session enforcement ─────────────────────────────────
    // "revoked:..." is what ending a member's sessions (POST /api/team/sessions) leaves: nothing matches it, tokens without a
    // session id included, until they sign in again.
    if (member.active_session_id?.startsWith("revoked:")) return { org_id: "", error: "session_revoked" };
    if (member.active_session_id && tokenSessionId && member.active_session_id !== tokenSessionId) {
      return { org_id: "", error: "session_revoked" };
    }

    // ── SSO enforcement ────────────────────────────────────────────────────
    const ssoErr = ssoRequiredError(await ssoEnforcement(db, member.org_id), member.role, ssoProviderId);
    if (ssoErr) return { org_id: "", error: ssoErr };

    annotateTrace({ org_id: member.org_id });   // events recorded later in this request belong to this org
    return { org_id: member.org_id, user_id: user.id, actor_email: member.email, role: member.role };
  }

  // ── TrustLedger API key (format: tl_live_<random64>) ──────────────────────
  const apiKey = req.headers.get("X-TrustLedger-Key") ?? authHeader.replace("ApiKey ", "");
  if (apiKey) {
    const keyHash = crypto.createHash("sha256").update(apiKey).digest("hex");
    type KeyRow = { id: string; org_id: string; name: string | null; key_prefix: string | null; expires_at: string | null; revoked: boolean; ip_allowlist?: string[] | null; scopes?: string[] | null };
    const cols = "id, org_id, name, key_prefix, expires_at, revoked, ip_allowlist";
    let { data: key, error: keyErr } = await db.from("api_keys").select(`${cols}, scopes`).eq("key_hash", keyHash).single() as { data: KeyRow | null; error: { code?: string; message?: string } | null };
    if (keyErr && (keyErr.code === "42703" || /scopes/.test(keyErr.message ?? ""))) {
      // a database without the 2026-12-09 column: every key is a key from before scopes
      ({ data: key } = await db.from("api_keys").select(cols).eq("key_hash", keyHash).single() as { data: KeyRow | null; error: null });
    }

    if (!key || key.revoked) return { org_id: "", error: "invalid_api_key" };
    const ipErr = await checkIPAllowlist(key.ip_allowlist, req);
    if (ipErr) return { org_id: "", error: ipErr };
    if (key.expires_at && new Date(key.expires_at) < new Date()) {
      return { org_id: "", error: "api_key_expired" };
    }

    // Update last_used (fire-and-forget)
    db.from("api_keys").update({ last_used: new Date().toISOString() })
      .eq("key_hash", keyHash).then(() => {});

    annotateTrace({ org_id: key.org_id });
    return {
      org_id: key.org_id, actor_email: apiKeyActor(key.name, key.key_prefix),
      api_key_id: key.id, api_key_scopes: Array.isArray(key.scopes) ? key.scopes : null,
    };
  }

  return { org_id: "", error: "missing_credentials" };
}
