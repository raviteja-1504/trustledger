/**
 * POST /api/public-scan { repo } -- scan a PUBLIC GitHub repository without an account (see lib/publicRepoScan.ts).
 * Public and tightly rate-limited per IP, with a global ceiling on top, because each call downloads and scans a repository.
 */
import { NextResponse } from "next/server";
import { z } from "zod";
import { checkRateLimit } from "@/lib/rateLimit";
import { getClientIp } from "@/lib/clientIp";
import { scanPublicRepo } from "@/lib/publicRepoScan";

export const maxDuration = 60;

const Body = z.object({ repo: z.string().min(3).max(200) });

export async function POST(req: Request) {
  const ip = getClientIp(req.headers);
  const rl = await checkRateLimit(ip, { limit: 8, windowMs: 60 * 60_000, prefix: "public-scan" });
  if (!rl.success) return NextResponse.json({ error: "too_many_requests" }, { status: 429, headers: rl.headers });
  const global = await checkRateLimit("all", { limit: 300, windowMs: 60 * 60_000, prefix: "public-scan-global" });
  if (!global.success) return NextResponse.json({ error: "busy" }, { status: 429, headers: global.headers });
  let json: unknown;
  try { json = await req.json(); } catch { return NextResponse.json({ error: "invalid_json" }, { status: 400 }); }
  const parsed = Body.safeParse(json);
  if (!parsed.success) return NextResponse.json({ error: "invalid_repo" }, { status: 400 });
  const result = await scanPublicRepo(parsed.data.repo);
  if ("error" in result) return NextResponse.json({ error: result.error }, { status: result.status });
  return NextResponse.json(result, { headers: { "Cache-Control": "no-store" } });
}
