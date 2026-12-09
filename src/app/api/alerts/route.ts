import { NextRequest, NextResponse } from "next/server";
import { createServiceClient } from "@/lib/supabase";
import { verifyApiKey, requirePermission } from "../_middleware";
import { writeAuditLog } from "@/lib/audit";
import { deliverAlert, type AlertPayload } from "@/lib/alertDelivery";
import { hasOpenRepoViolations } from "@/lib/repoViolations";
import { blockingRisks, loadRepoGates } from "@/lib/mergeGate";
import { ensurePolicyAlerts } from "@/lib/policyAlerts";
import { progressByScan, latestScanByPr, policyAlertVerdict, progressTitle } from "@/lib/alertProgress";
import { safeError } from "@/lib/errors";

// ── GET — list alerts ──────────────────────────────────────────────────────────

// Alert sources recognised by the dashboard UI (src/app/alerts/page.tsx AlertSource)
const KNOWN_SOURCES = new Set(["scan", "policy", "secret", "dependency", "sla", "anomaly", "exploit"]);

interface AlertRow {
  id: string;
  alert_type: string | null;
  severity: string;
  status: string;
  title: string;
  body: string;
  repo: string | null;
  scan_id: string | null;
  runbook_url: string | null;
  escalation_emails: string[] | null;
  fired_at: string;
  acknowledged_by: string | null;
  snooze_until: string | null;
  resolved_at: string | null;
}

// Normalise a raw `alerts` table row into the shape the alerts page UI expects
// (Alert interface in src/app/alerts/page.tsx) — DB rows lack notes/history/
// channel/pr_number/group_id and use different column names for runbook/escalation.
function toUiAlert(row: AlertRow) {
  return {
    id:               row.id,
    title:            row.title,
    body:             row.body,
    severity:         row.severity,
    source:           row.alert_type && KNOWN_SOURCES.has(row.alert_type) ? row.alert_type : "policy",
    status:           row.status,
    repo:             row.repo ?? undefined,
    scan_id:          row.scan_id ?? undefined,
    fired_at:         row.fired_at,
    acknowledged_by:  row.acknowledged_by ?? undefined,
    snooze_until:     row.snooze_until ?? undefined,
    resolved_at:      row.resolved_at ?? undefined,
    channel:          "in-app",
    runbook:          row.runbook_url ?? undefined,
    escalation:       row.escalation_emails ?? undefined,
    notes:            [] as string[],
    history:          [{ action: "Alert created", at: row.fired_at }],
  };
}

export async function GET(req: NextRequest) {
  const { org_id, error } = await verifyApiKey(req);
  if (error) return NextResponse.json({ error }, { status: 401 });

  const url    = new URL(req.url);
  const status = url.searchParams.get("status");
  const sev    = url.searchParams.get("severity");
  const limit  = parseInt(url.searchParams.get("limit") ?? "50");

  const db = createServiceClient();
  // Each PR's latest scan with open blocking files has its "merge blocked" alert, even if the scan that should
  // have raised it didn't finish (lib/policyAlerts.ts).
  await ensurePolicyAlerts(db, org_id);
  let query = db
    .from("alerts")
    .select("*")
    .eq("org_id", org_id)
    .order("fired_at", { ascending: false })
    .limit(limit);

  if (status) query = query.eq("status", status);
  if (sev)    query = query.eq("severity", sev);

  const { data, error: qErr } = await query;
  if (qErr) return safeError(qErr, { code: "alerts_fetch_failed", message: "We couldn't load alerts right now. Please try again." });

  const rows = (data ?? []) as AlertRow[];

  // Self-healing: opportunistically re-verify any still-active policy or SLA
  // alerts whose repo has no genuine open violations left, and auto-resolve
  // the stale ones on read. Covers two cases:
  //   - "policy" alerts: created by scan-worker when a PR scan finds CRITICAL/
  //     HIGH files; should resolve once all files are attested. Can get stuck
  //     if the client-side resolve call is cancelled by navigation or the
  //     attestation upsert failed silently (ON CONFLICT rule issue, now fixed).
  //   - "sla" alerts: created by the SLA cron (now removed). Without the cron,
  //     existing SLA breach alerts are never auto-resolved — they keep firing
  //     forever even after the underlying files are fully attested or the
  //     violations are otherwise resolved. Self-healing catches these on the
  //     next alerts page load without needing a running cron.
  // Capped to 10 distinct repos per request to stay cheap in the common case.
  const SELF_HEAL_TYPES = new Set(["policy", "sla"]);
  const activeRepos = [...new Set(
    rows
      .filter(r => r.alert_type && SELF_HEAL_TYPES.has(r.alert_type) && r.repo && ["firing", "acknowledged", "snoozed"].includes(r.status))
      .map(r => r.repo as string),
  )].slice(0, 10);

  // A policy alert means "merge blocked", so it heals once nothing the org's gate blocks on is open (lib/mergeGate.ts);
  // an SLA alert is about review deadlines and waits for every flagged file.
  // Each repository by its own gate (the org's, tightened by its .trustledger.yml).
  const gateFor = await loadRepoGates(db, org_id, [...new Set(rows.map(r => r.repo).filter((x): x is string => !!x))]);
  if (activeRepos.length > 0) {
    const now = new Date().toISOString();
    for (const type of SELF_HEAL_TYPES) {
      const repos = [...new Set(rows.filter(r => r.alert_type === type && r.repo && ["firing", "acknowledged", "snoozed"].includes(r.status)).map(r => r.repo as string))]
        .filter(repo => activeRepos.includes(repo));
      if (repos.length === 0) continue;
      const openChecks = await Promise.all(repos.map(repo => hasOpenRepoViolations(db, org_id, repo, type === "policy" ? blockingRisks(gateFor(repo)) : undefined)));
      const staleRepos = repos.filter((_, i) => !openChecks[i]);
      if (staleRepos.length === 0) continue;
      await db.from("alerts")
        .update({ status: "resolved", resolved_at: now })
        .eq("org_id", org_id)
        .eq("alert_type", type)
        .in("repo", staleRepos)
        .in("status", ["firing", "acknowledged", "snoozed"]);
      for (const r of rows) {
        if (r.alert_type === type && r.repo && staleRepos.includes(r.repo) && r.status !== "resolved") {
          r.status = "resolved";
          r.resolved_at = now;
        }
      }
    }
  }

  // A PR's policy alert, live (lib/alertProgress.ts): how many of its scan's files still need a sign-off, and done
  // once none do or a newer push of the PR has replaced it. Its stored title kept the count from scan time.
  const progressById = new Map<string, { open: number; total: number }>();
  const pending = rows.filter(r => r.alert_type === "policy" && r.scan_id && ["firing", "acknowledged", "snoozed"].includes(r.status));
  if (pending.length > 0) {
    const scanIds = [...new Set(pending.map(r => r.scan_id as string))];
    const repoOfScan = new Map(pending.map(r => [r.scan_id as string, r.repo as string | null]));
    const anyRisks = [...new Set(pending.flatMap(r => blockingRisks(gateFor(r.repo))))];
    const [{ data: vio }, { data: alertScans }] = await Promise.all([
      // the files that hold the merge (the gate), not every flagged file
      // (each scan by its repository's gate: fetched for every level any of them blocks, filtered per scan below)
      anyRisks.length === 0 ? Promise.resolve({ data: [] })
        : db.from("violations").select("scan_id, status, risk_score").eq("org_id", org_id).in("scan_id", scanIds).in("risk_score", anyRisks),
      db.from("scans").select("id, repo_full_name, pr_number, created_at").eq("org_id", org_id).in("id", scanIds),
    ]);
    const scanInfo = new Map(((alertScans ?? []) as { id: string; repo_full_name: string; pr_number: number | null; created_at: string }[]).map(s => [s.id, s]));
    const prs = [...new Set([...scanInfo.values()].filter(s => s.pr_number).map(s => s.pr_number as number))];
    const repos = [...new Set([...scanInfo.values()].map(s => s.repo_full_name))];
    const { data: prScans } = prs.length === 0 ? { data: [] } : await db.from("scans")
      .select("id, repo_full_name, pr_number, created_at").eq("org_id", org_id).in("repo_full_name", repos).in("pr_number", prs);
    const progress = progressByScan(((vio ?? []) as { scan_id: string; status: string | null; risk_score: string }[])
      .filter(v => (blockingRisks(gateFor(scanInfo.get(v.scan_id)?.repo_full_name ?? repoOfScan.get(v.scan_id))) as string[]).includes(v.risk_score)));
    const latest = latestScanByPr((prScans ?? []) as { id: string; repo_full_name: string; pr_number: number | null; created_at: string }[]);

    const done: string[] = [];
    for (const r of pending) {
      const info = scanInfo.get(r.scan_id as string);
      const verdict = policyAlertVerdict(r.scan_id as string, progress, info, latest);
      if (!verdict) continue;
      if (verdict.progress) {
        progressById.set(r.id, verdict.progress);
        r.title = progressTitle(verdict.progress, (r.repo ?? info?.repo_full_name ?? "").split("/").pop() ?? "", info?.pr_number ?? null);
      }
      if (verdict.state === "done") {
        done.push(r.id);
        r.status = "resolved";
        r.resolved_at = new Date().toISOString();
        if (verdict.reason === "superseded") r.body = "A newer push of this pull request replaced this scan; its own alert (if any) tracks what still needs a sign-off.";
      }
    }
    if (done.length > 0) {
      await db.from("alerts").update({ status: "resolved", resolved_at: new Date().toISOString() })
        .eq("org_id", org_id).in("id", done).in("status", ["firing", "acknowledged", "snoozed"]);
    }
  }

  // The PR each alert is about, so the page can open it with all its files (alert rows store only the scan).
  const alertScanIds = [...new Set(rows.map(r => r.scan_id).filter((s): s is string => !!s))];
  const prByScan = new Map<string, number | null>();
  if (alertScanIds.length > 0) {
    const { data: prRows } = await db.from("scans").select("id, pr_number").eq("org_id", org_id).in("id", alertScanIds);
    for (const s of (prRows ?? []) as { id: string; pr_number: number | null }[]) prByScan.set(s.id, s.pr_number);
  }

  return NextResponse.json({ alerts: rows.map(row => ({
    ...toUiAlert(row),
    pr_number: (row.scan_id && prByScan.get(row.scan_id)) || undefined,
    progress: progressById.get(row.id),
  })) });
}

// ── POST — fire a new alert + deliver it ──────────────────────────────────────

export async function POST(req: NextRequest) {
  const auth = await verifyApiKey(req);
  const { org_id, user_id, actor_email, error } = auth;
  if (error) return NextResponse.json({ error }, { status: 401 });
  const permErr = await requirePermission(auth, "can_manage_incidents");
  if (permErr) return NextResponse.json({ error: permErr }, { status: 403 });

  const body = await req.json() as {
    alert_type:       string;
    severity:         "P1" | "P2" | "P3" | "P4";
    title:            string;
    body_text:        string;
    repo?:            string;
    scan_id?:         string;
    runbook_url?:     string;
    escalation_emails?: string[];
    deliver:          boolean;  // if true, send Slack/email/PD now
  };

  if (!body.title || !body.severity) {
    return NextResponse.json({ error: "missing_fields" }, { status: 400 });
  }

  const db = createServiceClient();

  // Insert alert record
  const { data: alert, error: insErr } = await db
    .from("alerts")
    .insert({
      org_id,
      alert_type:        body.alert_type ?? "manual",
      severity:          body.severity,
      status:            "firing",
      title:             body.title,
      body:              body.body_text ?? "",
      repo:              body.repo ?? null,
      scan_id:           body.scan_id ?? null,
      runbook_url:       body.runbook_url ?? null,
      escalation_emails: body.escalation_emails ?? [],
      fired_at:          new Date().toISOString(),
    })
    .select("id")
    .single() as { data: { id: string } | null; error: unknown };

  if (insErr || !alert) {
    return NextResponse.json({ error: "insert_failed" }, { status: 500 });
  }

  // Fetch org config for delivery
  let deliveryResult = { slack: false, email: false, pagerduty: false };

  if (body.deliver && (body.severity === "P1" || body.severity === "P2")) {
    const { data: org } = await db
      .from("organizations")
      .select("name, slug, slack_webhook, teams_webhook")
      .eq("id", org_id)
      .single() as { data: { name: string; slug: string; slack_webhook: string | null; teams_webhook: string | null } | null };

    // Org-configured webhooks (now persisted to organizations.slack_webhook/
    // teams_webhook) take precedence over the global env var fallback.
    const slackWebhook  = org?.slack_webhook || process.env.SLACK_WEBHOOK_URL || "";
    const teamsWebhook  = org?.teams_webhook || "";
    const sendgridKey   = process.env.SENDGRID_API_KEY ?? "";
    const pagerdutyKey  = process.env.PAGERDUTY_KEY ?? "";
    const fromEmail     = process.env.ALERT_FROM_EMAIL ?? "alerts@trustledger.dev";
    const appUrl        = process.env.NEXT_PUBLIC_APP_URL ?? "https://app.trustledger.dev";

    const payload: AlertPayload = {
      alert_id:   alert.id,
      severity:   body.severity,
      title:      body.title,
      body:       body.body_text ?? "",
      repo:       body.repo,
      scan_id:    body.scan_id,
      runbook:    body.runbook_url,
      org_name:   org?.name ?? org_id,
      app_url:    appUrl,
    };

    deliveryResult = await deliverAlert(
      {
        slack_webhook:    slackWebhook || undefined,
        teams_webhook:    teamsWebhook || undefined,
        sendgrid_api_key: sendgridKey || undefined,
        alert_from_email: fromEmail,
        pagerduty_key:    pagerdutyKey || undefined,
        alert_emails:     body.escalation_emails ?? [],
      },
      payload,
    );
  }

  await writeAuditLog(db, {
    org_id,
    event_type:    "alert_fired",
    actor_id:      user_id ?? null,
    actor_email:   actor_email ?? null,
    resource_type: "alert",
    resource_id:   alert.id,
    payload: { title: body.title, severity: body.severity, delivery: deliveryResult },
  });

  return NextResponse.json({ alert_id: alert.id, delivered: deliveryResult });
}

// ── PATCH — acknowledge / snooze / resolve ────────────────────────────────────

export async function PATCH(req: NextRequest) {
  const auth = await verifyApiKey(req);
  const { org_id, user_id, actor_email, error } = auth;
  if (error) return NextResponse.json({ error }, { status: 401 });
  const permErr = await requirePermission(auth, "can_manage_incidents");
  if (permErr) return NextResponse.json({ error: permErr }, { status: 403 });

  const body = await req.json() as {
    id:           string;
    status:       string;
    snooze_hours?: number;
    note?:        string;
  };

  if (!body.id || !body.status) {
    return NextResponse.json({ error: "missing_fields" }, { status: 400 });
  }

  const db  = createServiceClient();
  const now = new Date().toISOString();

  const updates: Record<string, unknown> = { status: body.status };
  if (body.status === "acknowledged") {
    updates.acknowledged_by = user_id ?? null;
    updates.acknowledged_at = now;
  }
  if (body.status === "snoozed" && body.snooze_hours) {
    updates.snooze_until = new Date(Date.now() + body.snooze_hours * 3600_000).toISOString();
  }
  if (body.status === "resolved") {
    updates.resolved_at = now;
  }

  const { data, error: upErr } = await db
    .from("alerts")
    .update(updates)
    .eq("id", body.id)
    .eq("org_id", org_id)
    .select("id, title, severity")
    .single() as { data: { id: string; title: string; severity: string } | null; error: unknown };

  if (upErr || !data) return NextResponse.json({ error: "update_failed" }, { status: 500 });

  await writeAuditLog(db, {
    org_id,
    event_type:    body.status === "resolved" ? "alert_resolved" : "alert_fired",
    actor_id:      user_id ?? null,
    actor_email:   actor_email ?? null,
    resource_type: "alert",
    resource_id:   body.id,
    payload: { status: body.status, title: data.title },
  });

  return NextResponse.json({ ok: true });
}
