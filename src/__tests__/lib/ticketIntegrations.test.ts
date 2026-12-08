/**
 * @jest-environment node
 */
// Each organisation's own ticket tracker: the token is sealed, never shown, never stored without an encryption key, and a
// ticket goes to the org's tracker -- not a platform-wide one -- through the SSRF-safe client.
import { ConnectSchema, createTicket, publicView, saveIntegration, TicketError } from "@/lib/ticketIntegrations";
import { openSecret } from "@/lib/secretBox";

const KEY = "a".repeat(64);

type Row = { org_id: string; provider: string; config: Record<string, string>; secret: string; connected_by: string | null; updated_at: string };
function makeDb(rows: Row[] = []) {
  const ops: Array<{ op: string; table: string; payload?: unknown }> = [];
  // eslint-disable-next-line @typescript-eslint/no-explicit-any
  const from = (table: string): any => {
    const filters: Record<string, unknown> = {};
    const match = () => rows.filter(r => Object.entries(filters).every(([k, v]) => (r as Record<string, unknown>)[k] === v));
    // eslint-disable-next-line @typescript-eslint/no-explicit-any
    const q: any = {
      select: () => q,
      eq: (k: string, v: unknown) => { filters[k] = v; return q; },
      maybeSingle: () => Promise.resolve({ data: match()[0] ?? null }),
      then: (res: (v: unknown) => void) => res({ data: match() }),
      insert: (payload: Row) => { ops.push({ op: "insert", table, payload }); rows.push(payload); return Promise.resolve({ error: null }); },
      update: (payload: Row) => { ops.push({ op: "update", table, payload }); return { eq: () => ({ eq: () => { Object.assign(match()[0] ?? {}, payload); return Promise.resolve({ error: null }); } }) }; },
    };
    return q;
  };
  return { db: { from }, ops, rows };
}

const jira = { provider: "jira" as const, base_url: "https://acme.atlassian.net", email: "sec@acme.com", project_key: "SEC", api_token: "jira-token-123" };

beforeEach(() => { process.env.DATA_ENCRYPTION_KEY = KEY; });
afterAll(() => { delete process.env.DATA_ENCRYPTION_KEY; });

describe("connecting", () => {
  it("stores the token sealed, and the browser view never includes it", async () => {
    const { db, rows } = makeDb();
    expect(await saveIntegration(db, "org-1", jira, "admin@acme.com")).toEqual({ ok: true, created: true });
    expect(rows[0].secret).toMatch(/^enc:v1:/);
    expect(openSecret(rows[0].secret)).toBe("jira-token-123");
    const view = publicView(rows[0] as never);
    expect(JSON.stringify(view)).not.toContain("jira-token-123");
    expect(JSON.stringify(view)).not.toContain(rows[0].secret);
    expect(view).toMatchObject({ provider: "jira", connected: true, base_url: "https://acme.atlassian.net", project_key: "SEC" });
  });

  it("refuses to store a token in plain text when the server has no encryption key", async () => {
    delete process.env.DATA_ENCRYPTION_KEY;
    const { db, rows } = makeDb();
    expect(await saveIntegration(db, "org-1", jira, null)).toMatchObject({ ok: false, error: "encryption_not_configured" });
    expect(rows).toHaveLength(0);
  });

  it("an update without a token keeps the stored one; a first connection needs one", async () => {
    const { db, rows } = makeDb();
    await saveIntegration(db, "org-1", jira, null);
    const sealed = rows[0].secret;
    const { api_token: _drop, ...noToken } = jira; void _drop;
    expect(await saveIntegration(db, "org-1", { ...noToken, project_key: "OPS" }, null)).toEqual({ ok: true, created: false });
    expect(rows[0].secret).toBe(sealed);
    expect(rows[0].config.project_key).toBe("OPS");
    expect(await saveIntegration(makeDb().db, "org-2", noToken, null)).toMatchObject({ ok: false, error: "token_required" });
  });

  it("only a public https address is accepted for Jira (the server will call it)", () => {
    for (const base_url of ["http://acme.atlassian.net", "https://169.254.169.254", "https://localhost", "https://10.0.0.5", "https://user:pw@acme.atlassian.net"]) {
      expect(ConnectSchema.safeParse({ ...jira, base_url }).success).toBe(false);
    }
    expect(ConnectSchema.safeParse(jira).success).toBe(true);
    expect(ConnectSchema.safeParse({ ...jira, project_key: "sec; drop" }).success).toBe(false);
  });
});

describe("creating a ticket", () => {
  const okJson = (body: unknown, status = 200) => Promise.resolve(new Response(JSON.stringify(body), { status }));

  it("goes to the org's own Jira, with the org's own credentials", async () => {
    const { db } = makeDb();
    await saveIntegration(db, "org-1", jira, null);
    const fetch = jest.fn((_url: string, _init?: { headers?: Record<string, string> }) => okJson({ id: "10001", key: "SEC-7" }));
    const t = await createTicket(db, "org-1", "jira", { title: "SQL injection in db.ts", description: "a\nb", priority: "high" }, { fetch: fetch as never });
    expect(t).toEqual({ id: "10001", key: "SEC-7", url: "https://acme.atlassian.net/browse/SEC-7" });
    expect(fetch.mock.calls[0][0]).toBe("https://acme.atlassian.net/rest/api/3/issue");
    expect(fetch.mock.calls[0][1]!.headers!.Authorization).toBe(`Basic ${Buffer.from("sec@acme.com:jira-token-123").toString("base64")}`);
  });

  it("an org with no connection gets a clear error -- never another org's tracker", async () => {
    const { db } = makeDb();
    await saveIntegration(db, "org-1", jira, null);
    const fetch = jest.fn();
    await expect(createTicket(db, "org-2", "jira", { title: "x", description: "y", priority: "low" }, { fetch: fetch as never }))
      .rejects.toMatchObject({ code: "not_connected" });
    expect(fetch).not.toHaveBeenCalled();
  });

  it("a refused request is reported, not swallowed", async () => {
    const { db } = makeDb();
    await saveIntegration(db, "org-1", jira, null);
    const fetch = jest.fn(() => okJson({ errors: {} }, 401));
    await expect(createTicket(db, "org-1", "jira", { title: "x", description: "y", priority: "low" }, { fetch: fetch as never }))
      .rejects.toBeInstanceOf(TicketError);
  });

  it("Linear: a team key is resolved to the team's id before the issue is created", async () => {
    const { db } = makeDb();
    await saveIntegration(db, "org-1", { provider: "linear", team_id: "PLAT", api_key: "lin_api_x" }, null);
    const fetch = jest.fn()
      .mockImplementationOnce(() => okJson({ data: { teams: { nodes: [{ id: "11111111-2222-3333-4444-555555555555", key: "PLAT" }] } } }))
      .mockImplementationOnce(() => okJson({ data: { issueCreate: { success: true, issue: { id: "i1", identifier: "PLAT-3", url: "https://linear.app/x/PLAT-3" } } } }));
    const t = await createTicket(db, "org-1", "linear", { title: "x", description: "y", priority: "medium" }, { fetch: fetch as never });
    expect(t.key).toBe("PLAT-3");
    expect(JSON.parse(fetch.mock.calls[1][1].body).variables.input.teamId).toBe("11111111-2222-3333-4444-555555555555");
  });
});
