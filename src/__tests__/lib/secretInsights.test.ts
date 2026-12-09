import { exposureHours, exposureLabel, rotationGuide, secretStats, sharedCredential, type SecretLike } from "@/lib/secretInsights";

const NOW = Date.parse("2026-12-01T12:00:00Z");
const ago = (h: number) => new Date(NOW - h * 3600_000).toISOString();
const f = (o: Partial<SecretLike> & { id: string }): SecretLike => ({
  type: "api_key", label: "Some key", masked_value: "ab••••", file_path: "src/a.ts", repo: "o/api", detected_at: ago(10), status: "open", ...o,
});

describe("rotationGuide", () => {
  it("matches the provider from the label, then the type; anything else gets the generic steps", () => {
    expect(rotationGuide({ label: "Stripe API Key (live)", type: "api_key" }).provider).toBe("Stripe");
    expect(rotationGuide({ label: "AWS Access Key ID", type: "api_key" }).provider).toBe("AWS");
    expect(rotationGuide({ label: "SendGrid API Key", type: "api_key" }).provider).toBe("SendGrid");
    expect(rotationGuide({ label: "OpenAI API Key", type: "api_key" }).provider).toBe("OpenAI");
    expect(rotationGuide({ label: "Legacy CRM Database Password", type: "db_password" }).provider).toBe("Database");
    expect(rotationGuide({ label: "Hardcoded secret", type: "db_password" }).provider).toBe("Database");
    expect(rotationGuide({ label: "Signing secret", type: "jwt_secret" }).provider).toBe("JWT signing secret");
    expect(rotationGuide({ label: "RSA key", type: "private_key" }).provider).toBe("Private key");
    // "laws" is not AWS; a plain password is not a database
    expect(rotationGuide({ label: "Draws key", type: "api_key" }).provider).toBe("Credential");
    expect(rotationGuide({ label: "Admin password", type: "password" }).provider).toBe("Credential");
    expect(rotationGuide({ label: "x", type: "x" }).steps.length).toBeGreaterThan(0);
  });
});

describe("exposure", () => {
  it("open: detection to now; resolved: detection to resolution; unreadable: null", () => {
    expect(exposureHours(f({ id: "a" }), NOW)).toBe(10);
    expect(exposureHours(f({ id: "b", status: "resolved", resolved_at: ago(4) }), NOW)).toBe(6);
    expect(exposureHours(f({ id: "c", status: "resolved" }), NOW)).toBeNull();
    expect(exposureHours(f({ id: "d", detected_at: "nope" }), NOW)).toBeNull();
    expect(exposureHours(f({ id: "e", detected_at: ago(-1) }), NOW)).toBe(0);
  });
  it("hours under two days, then days", () => {
    expect(exposureLabel(5.7)).toBe("5h");
    expect(exposureLabel(47)).toBe("47h");
    expect(exposureLabel(48)).toBe("2d");
  });
});

describe("sharedCredential", () => {
  it("links findings with the same type and masked value, never a finding to itself", () => {
    const list = [
      f({ id: "1", masked_value: "sk••1" }), f({ id: "2", masked_value: "sk••1", repo: "o/web" }), f({ id: "3", masked_value: "sk••1", status: "resolved" }),
      f({ id: "4", masked_value: "sk••1", type: "jwt_secret" }), f({ id: "5", masked_value: "zz••" }), f({ id: "6", masked_value: "" }), f({ id: "7", masked_value: "" }),
    ];
    const m = sharedCredential(list);
    expect([...m.keys()].sort()).toEqual(["1", "2", "3"]);
    expect(m.get("1")!.map(o => o.id)).toEqual(["2", "3"]);
  });
});

describe("secretStats", () => {
  it("median time to rotate over resolved findings, and the oldest open exposure", () => {
    const s = secretStats([
      f({ id: "1", status: "resolved", detected_at: ago(10), resolved_at: ago(8) }),   // 2h
      f({ id: "2", status: "resolved", detected_at: ago(30), resolved_at: ago(20) }),  // 10h
      f({ id: "3", status: "resolved", detected_at: ago(50), resolved_at: ago(44) }),  // 6h
      f({ id: "4", status: "resolved", detected_at: ago(9), resolved_at: ago(1) }),    // 8h
      f({ id: "5", detected_at: ago(72) }), f({ id: "6", detected_at: ago(3) }),
    ], NOW);
    expect(s).toEqual({ medianHoursToRotate: 7, resolvedCount: 4, oldestOpenHours: 72 });
    expect(secretStats([f({ id: "1", status: "resolved", detected_at: ago(5), resolved_at: ago(2) }), f({ id: "2", status: "resolved", detected_at: ago(9), resolved_at: ago(8) }), f({ id: "3", status: "resolved", detected_at: ago(9), resolved_at: ago(4) })], NOW).medianHoursToRotate).toBe(3);
    expect(secretStats([], NOW)).toEqual({ medianHoursToRotate: null, resolvedCount: 0, oldestOpenHours: null });
  });
});
