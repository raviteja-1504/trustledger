/**
 * @jest-environment node
 *
 * API keys carry their own scopes and their own identity (api_keys.scopes, lib/permissions.ts apiKeyPermissions,
 * _middleware.ts apiKeyActor). The real key creation, authentication and permission checks run; the database is faked.
 *   - a key does only what it was created to do (a scan-only CI key can't resolve violations or touch incidents);
 *   - a key from before scopes keeps the old fixed set; a stored scope outside the key scopes never counts;
 *   - nobody can give a key more than they have; an unknown scope is refused;
 *   - what a key does is recorded under the key ("api-key:<name> (<prefix>)"), never as a blank actor.
 */
import crypto from "crypto";
import { NextRequest } from "next/server";
import { fakeSupabase } from "../helpers/fakeSupabase";

let db: ReturnType<typeof fakeSupabase>;
const session = { id: "u1", email: "admin@acme.dev" };
jest.mock("@/lib/supabase", () => ({
  createServiceClient: () => ({
    ...db.client,
    auth: { getUser: async (token: string) => token === "session-token" ? { data: { user: session }, error: null } : { data: { user: null }, error: { message: "bad" } } },
  }),
}));
jest.mock("@/lib/jwt", () => ({ getJwtSessionId: () => null, getJwtSsoProviderId: () => null }));
jest.mock("@/lib/ssoMembership", () => ({ ...jest.requireActual("@/lib/ssoMembership"), ssoEnforcement: async () => ({ enforce: false, provider_id: null }) }));
jest.mock("@/lib/rateLimit", () => ({ ...jest.requireActual("@/lib/rateLimit"), checkRateLimit: async () => ({ success: true, headers: {} }) }));
const audit = jest.fn(async () => undefined);
jest.mock("@/lib/audit", () => ({ writeAuditLog: (...a: unknown[]) => audit(...(a as [])) }));
jest.mock("@/lib/auditRequired", () => ({ requireAudit: async () => null }));

import { POST as createKey } from "@/app/api/keys/route";
import { verifyApiKey, requirePermission, apiKeyActor } from "@/app/api/_middleware";

const url = (p: string) => new URL(p, "https://app.example");
const asSession = { Authorization: "Bearer session-token", "Content-Type": "application/json" };
const hash = (k: string) => crypto.createHash("sha256").update(k).digest("hex");

beforeEach(() => {
  process.env.NEXT_PUBLIC_SKIP_AUTH = "false";
  audit.mockClear();
  db = fakeSupabase({
    org_members: [
      { org_id: "org-1", user_id: "u1", role: "admin", email: "admin@acme.dev", active_session_id: null },
    ],
    user_2fa: [], api_keys: [],
  });
});

const create = async (body: Record<string, unknown>) => {
  const res = await createKey(new NextRequest(url("/api/keys"), { method: "POST", headers: asSession, body: JSON.stringify(body) }));
  return { status: res.status, body: await res.json() as { raw_key?: string; error?: string; scopes?: string[] } };
};
const asKey = (key: string) => verifyApiKey(new NextRequest(url("/api/violations"), { headers: { "X-TrustLedger-Key": key } }));
const seedKey = (raw: string, scopes: string[] | null | undefined, name = "legacy") =>
  db.tables.api_keys.push({ id: `id-${name}`, org_id: "org-1", name, key_prefix: "tl_live_legacy00...", key_hash: hash(raw), revoked: false, expires_at: null, ...(scopes !== undefined ? { scopes } : {}) });

describe("a key does only what it was created to do", () => {
  it("a scan-only key can submit scans but not resolve violations or manage incidents", async () => {
    const made = await create({ name: "CI", scopes: ["can_trigger_scans"] });
    expect(made.status).toBe(200);
    expect(db.tables.api_keys[0].scopes).toEqual(["can_trigger_scans"]);
    const auth = await asKey(made.body.raw_key!);
    expect(await requirePermission(auth, "can_trigger_scans")).toBeNull();
    expect(await requirePermission(auth, "can_resolve_violations")).toBe("insufficient_permissions");
    expect(await requirePermission(auth, "can_manage_incidents")).toBe("insufficient_permissions");
  });

  it("no scopes: a read-only key; omitted: every key scope (as before)", async () => {
    const readOnly = await asKey((await create({ name: "Reader", scopes: [] })).body.raw_key!);
    expect(await requirePermission(readOnly, "can_trigger_scans")).toBe("insufficient_permissions");
    const full = await create({ name: "Full" });
    expect(full.body.scopes).toEqual(["can_trigger_scans", "can_resolve_violations", "can_manage_incidents", "can_create_reports"]);
  });

  it("a key from before scopes keeps the old set; a stored scope beyond the key scopes never counts", async () => {
    seedKey("tl_live_old", undefined);
    const old = await asKey("tl_live_old");
    expect(await requirePermission(old, "can_resolve_violations", "can_manage_incidents", "can_trigger_scans", "can_create_reports")).toBeNull();
    expect(await requirePermission(old, "can_attest_critical")).toBe("insufficient_permissions");

    seedKey("tl_live_tampered", ["can_manage_team", "can_attest_critical", "can_manage_integrations"], "tampered");
    const tampered = await asKey("tl_live_tampered");
    for (const p of ["can_manage_team", "can_attest_critical", "can_manage_integrations", "can_trigger_scans"] as const) {
      expect(await requirePermission(tampered, p)).toBe("insufficient_permissions");
    }
  });
});

describe("creating a key", () => {
  it("an unknown or management scope is refused", async () => {
    expect((await create({ name: "x", scopes: ["can_manage_team"] })).body.error).toBe("invalid_scopes");
    expect((await create({ name: "x", scopes: "can_trigger_scans" })).body.error).toBe("invalid_scopes");
    expect(db.tables.api_keys).toHaveLength(0);
  });

  it("nobody can give a key a permission they don't have", async () => {
    // a member who may manage integrations (a custom role) but not triage
    db.tables.org_members[0] = { ...db.tables.org_members[0], role: "developer", custom_role_id: "r1" };
    db.tables.custom_roles = [{ id: "r1", org_id: "org-1", can_manage_integrations: true, can_trigger_scans: true }];
    const r = await create({ name: "x", scopes: ["can_trigger_scans", "can_resolve_violations"] });
    expect(r.status).toBe(403);
    expect(r.body.error).toBe("scope_exceeds_creator");
    expect((await create({ name: "ok", scopes: ["can_trigger_scans"] })).status).toBe(200);
  });
});

describe("a key's identity", () => {
  it("is the key's name and prefix -- never blank, never a person's email", async () => {
    const made = await create({ name: "GitHub Actions", scopes: ["can_trigger_scans"] });
    const auth = await asKey(made.body.raw_key!);
    const prefix = String(db.tables.api_keys[0].key_prefix).replace(/\.+$/, "");
    expect(auth.actor_email).toBe(`api-key:GitHub Actions (${prefix})`);
    expect(auth.user_id).toBeUndefined();
    expect(apiKeyActor("", null)).toBe("api-key:unnamed");
  });
});
