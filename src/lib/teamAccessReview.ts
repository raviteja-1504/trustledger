/**
 * What a periodic access review (SOC 2 CC6.2/CC6.3, ISO 27001 A.5.18) asks of the member list, as findings:
 *
 *   single_admin    -- one admin: if they leave or lose access, nobody can manage members, keys or settings.
 *   many_admins     -- more than a third of a team of 4+ are admins: least privilege says fewer.
 *   few_signers     -- under two people can sign off high-risk code, so someone's own change can't be reviewed by
 *                      someone else (built-in roles only; a member on a custom role is left out of the count and the
 *                      check isn't run when any exist).
 *   stale_invites   -- added more than a week ago and never signed in.
 *   no_github       -- members with no GitHub login linked: their sign-offs can't be compared with the pull request
 *                      author, which is what the "reviewer is not the author" evidence needs.
 * Each lists the emails it is about. Pure.
 */
import { BUILTIN_PERMISSIONS } from "./permissions";

export interface MemberLike { email: string; role: string; user_id: string | null; github_login: string | null; created_at: string }

export type AccessFindingKey = "single_admin" | "many_admins" | "few_signers" | "stale_invites" | "no_github";
export interface AccessFinding { key: AccessFindingKey; tone: "bad" | "warn"; title: string; detail: string; emails: string[] }

export const STALE_INVITE_DAYS = 7;

const canSign = (role: string) => !!BUILTIN_PERMISSIONS[role as keyof typeof BUILTIN_PERMISSIONS]?.can_attest_high;

export function accessReview(members: readonly MemberLike[], customRoleUserIds: ReadonlySet<string> = new Set(), now = Date.now()): AccessFinding[] {
  const out: AccessFinding[] = [];
  const active = members.filter(m => m.user_id);
  const admins = active.filter(m => m.role === "admin");

  if (admins.length === 1 && active.length > 1) {
    out.push({ key: "single_admin", tone: "bad", title: "Only one admin", emails: admins.map(m => m.email),
      detail: "If they leave or lose access, nobody can manage members, API keys or settings. Make a second, trusted person an admin." });
  }
  if (active.length >= 4 && admins.length * 3 > active.length) {
    out.push({ key: "many_admins", tone: "warn", title: `${admins.length} of ${active.length} members are admins`, emails: admins.map(m => m.email),
      detail: "Least privilege: give admin only to those who manage the organisation; Security Reviewer can sign off without it." });
  }
  if (customRoleUserIds.size === 0 && active.length >= 2) {
    const signers = active.filter(m => canSign(m.role));
    if (signers.length < 2) {
      out.push({ key: "few_signers", tone: "bad", title: signers.length ? "Only one person can sign off high-risk code" : "Nobody can sign off high-risk code", emails: signers.map(m => m.email),
        detail: "A change by the only reviewer can't be reviewed by someone else. Make another member a Security Reviewer." });
    }
  }
  const stale = members.filter(m => !m.user_id && now - Date.parse(m.created_at) > STALE_INVITE_DAYS * 86_400_000);
  if (stale.length) {
    out.push({ key: "stale_invites", tone: "warn", title: `${stale.length} invite${stale.length === 1 ? "" : "s"} unused for over a week`, emails: stale.map(m => m.email),
      detail: "Resend the sign-in link, or remove the invite if it is no longer needed." });
  }
  const noGh = active.filter(m => !m.github_login && canSign(m.role));
  if (noGh.length) {
    out.push({ key: "no_github", tone: "warn", title: `${noGh.length} reviewer${noGh.length === 1 ? " has" : "s have"} no GitHub login linked`, emails: noGh.map(m => m.email),
      detail: "Their sign-offs can't be checked against the pull request author, so they don't count as independent review evidence." });
  }
  return out;
}
