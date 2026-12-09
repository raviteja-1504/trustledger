/**
 * Secret findings, made actionable:
 *
 *   rotationGuide -- where and how to rotate THIS credential (by provider, from the finding's label and type),
 *                    instead of one generic paragraph for every secret.
 *   exposureHours -- how long it has been in the code: detection to resolution, or to now while open.
 *   sharedCredential -- findings that look like the same credential (same type and masked value) in other files:
 *                    rotating it once fixes all of them, and resolving one while the others stay open doesn't.
 *   secretStats   -- typical time to rotate (median over resolved findings) and the oldest open exposure.
 * Pure; the page passes GET /api/secrets findings.
 */

export interface SecretLike {
  id: string;
  type: string;
  label: string;
  masked_value: string;
  file_path: string;
  repo: string;
  detected_at: string;
  status: string;
  resolved_at?: string;
}

export interface RotationGuide { provider: string; steps: string[] }

const GUIDES: Array<{ match: RegExp; guide: RotationGuide }> = [
  { match: /stripe/i, guide: { provider: "Stripe", steps: ["Stripe Dashboard → Developers → API keys: roll the key (set an expiry for the old one if live traffic uses it).", "Update the key in your secrets manager and redeploy.", "Check Developers → Logs for requests made with the old key since it was committed."] } },
  { match: /\baws\b|amazon/i, guide: { provider: "AWS", steps: ["IAM → Users → Security credentials: create a new access key, then deactivate and delete the exposed one.", "Update the key wherever it is used (prefer an IAM role so no key is needed at all).", "Search CloudTrail for activity by the exposed access key ID since it was committed."] } },
  { match: /github/i, guide: { provider: "GitHub", steps: ["GitHub → Settings → Developer settings: revoke the token (or the app's private key).", "Create a replacement with the narrowest scopes and an expiry.", "Review the organisation's audit log for use of the old token."] } },
  { match: /gitlab/i, guide: { provider: "GitLab", steps: ["GitLab → User / project settings → Access tokens: revoke the token.", "Issue a replacement with the narrowest scopes and an expiry."] } },
  { match: /slack/i, guide: { provider: "Slack", steps: ["api.slack.com → Your apps: regenerate the token or webhook URL (a webhook is revoked by removing it).", "Update it in your secrets manager and redeploy."] } },
  { match: /openai/i, guide: { provider: "OpenAI", steps: ["platform.openai.com → API keys: revoke the key and create a new one in the right project.", "Check Usage for unexpected spend since the key was committed."] } },
  { match: /anthropic|claude/i, guide: { provider: "Anthropic", steps: ["Anthropic Console → API keys: disable the key and create a new one.", "Check usage for unexpected spend since the key was committed."] } },
  { match: /google|gcp|firebase/i, guide: { provider: "Google Cloud", steps: ["Google Cloud console → APIs & Services → Credentials (or IAM → Service accounts → Keys): delete the exposed key and create a new one.", "Restrict the new key to the APIs and origins that need it.", "Review Cloud Audit Logs for its use."] } },
  { match: /azure|microsoft/i, guide: { provider: "Azure", steps: ["Azure portal: regenerate the key (storage account / app registration secret), then remove the old one.", "Update Key Vault and redeploy."] } },
  { match: /sendgrid/i, guide: { provider: "SendGrid", steps: ["SendGrid → Settings → API Keys: delete the key and create a new one with only the permissions it needs.", "Check Activity for mail sent with the old key."] } },
  { match: /twilio/i, guide: { provider: "Twilio", steps: ["Twilio Console → Account → API keys & tokens: create a new key and delete the exposed one (rotate the auth token if that was exposed).", "Check usage logs for calls or messages you didn't make."] } },
  { match: /jwt/i, guide: { provider: "JWT signing secret", steps: ["Generate a new signing secret and store it in your secrets manager.", "Deploy it: every token signed with the old secret stops being valid, so users sign in again.", "Anyone with the old secret could mint tokens: review sessions issued since it was committed."] } },
  { match: /private.?key|ssh|rsa|pem/i, guide: { provider: "Private key", steps: ["Generate a new key pair.", "Replace the public key wherever the old one is trusted (servers, deploy keys, certificates) and remove the old one.", "Revoke any certificate issued for the old key."] } },
  { match: /database|db_password|postgres|mysql|mongo|redis/i, guide: { provider: "Database", steps: ["Change the database user's password (or create a new user and drop the old one).", "Update the connection string in your secrets manager and redeploy.", "Check the database's connection logs for logins from unknown hosts."] } },
];

const GENERIC: RotationGuide = { provider: "Credential", steps: ["Revoke or rotate the credential in the system that issued it.", "Store the new value in an environment variable or secrets manager, never in code.", "Check the issuer's logs for use since it was committed."] };

/** The rotation steps for a finding: matched on its label first, then its type. */
export function rotationGuide(f: Pick<SecretLike, "label" | "type">): RotationGuide {
  for (const g of GUIDES) if (g.match.test(f.label)) return g.guide;
  for (const g of GUIDES) if (g.match.test(f.type.replace(/_/g, " ")) || g.match.test(f.type)) return g.guide;
  return GENERIC;
}

/** Hours the secret has been (or was) in the code; null when the dates can't be read. */
export function exposureHours(f: Pick<SecretLike, "detected_at" | "status" | "resolved_at">, now: number): number | null {
  const from = Date.parse(f.detected_at);
  const to = f.status === "resolved" ? (f.resolved_at ? Date.parse(f.resolved_at) : NaN) : now;
  if (!Number.isFinite(from) || !Number.isFinite(to)) return null;
  return Math.max(0, (to - from) / 3600_000);
}

/** "5h", "3d". */
export function exposureLabel(h: number): string {
  return h < 48 ? `${Math.max(0, Math.floor(h))}h` : `${Math.floor(h / 24)}d`;
}

/** For each finding, the OTHER findings that look like the same credential (same type and masked value). */
export function sharedCredential<T extends SecretLike>(findings: readonly T[]): Map<string, T[]> {
  const groups = new Map<string, T[]>();
  for (const f of findings) {
    if (!f.masked_value) continue;
    const k = `${f.type}::${f.masked_value}`;
    groups.set(k, [...(groups.get(k) ?? []), f]);
  }
  const out = new Map<string, T[]>();
  for (const list of groups.values()) {
    if (list.length < 2) continue;
    for (const f of list) out.set(f.id, list.filter(o => o.id !== f.id));
  }
  return out;
}

export interface SecretStats { medianHoursToRotate: number | null; resolvedCount: number; oldestOpenHours: number | null }

export function secretStats(findings: readonly SecretLike[], now: number): SecretStats {
  const rotated = findings.filter(f => f.status === "resolved").map(f => exposureHours(f, now)).filter((h): h is number => h != null).sort((a, b) => a - b);
  const open = findings.filter(f => f.status !== "resolved").map(f => exposureHours(f, now)).filter((h): h is number => h != null);
  const mid = rotated.length ? (rotated.length % 2 ? rotated[(rotated.length - 1) / 2] : (rotated[rotated.length / 2 - 1] + rotated[rotated.length / 2]) / 2) : null;
  return { medianHoursToRotate: mid, resolvedCount: rotated.length, oldestOpenHours: open.length ? Math.max(...open) : null };
}
