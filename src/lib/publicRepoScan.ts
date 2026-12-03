/**
 * Public repository scan (POST /api/public-scan, page /scan): anyone can paste a PUBLIC GitHub repository and get what a
 * pull-request check would report, with no account. The real scan -- runScan, every language engine -- on a bounded
 * sample of the repository's source files.
 *
 * Safe by construction:
 *  - the only host ever fetched is codeload.github.com, and the path is built from a validated owner/repo (no caller-chosen URL);
 *  - the download and its unpacked size are capped, only source-language files are read, as text, and nothing is executed;
 *  - private repositories simply answer 404 (no token is ever sent), and nothing is stored: results are cached in memory for a short while.
 */
import { gunzipSync } from "zlib";
import { runScan, looksVendored } from "@/lib/scanner";
import { blocksMerge, DEFAULT_GATE } from "@/lib/mergeGate";
import { toFileResults, warmFor, type DemoFileResult } from "@/lib/demoScan";

export const PUBLIC_SCAN_LIMITS = {
  maxDownloadBytes: 25 * 1024 * 1024,    // compressed archive
  maxUnpackedBytes: 80 * 1024 * 1024,    // everything in it, before we pick files
  maxFiles: 80,                          // source files scanned
  maxFileBytes: 60 * 1024,               // per file (a few engines are super-linear on huge classes)
  maxTotalBytes: 1024 * 1024,            // across the scanned files
  fetchTimeoutMs: 20_000,
  cacheTtlMs: 30 * 60_000,
  cacheEntries: 100,
} as const;

export type PublicScanError = { error: "invalid_repo" | "repo_not_found" | "repo_too_large" | "no_supported_source" | "upstream_failed" | "upstream_timeout"; status: number };

export interface PublicScanResponse {
  repo: string; sha: string | null; scannedAt: string; durationMs: number;
  filesInRepo: number; filesScanned: number; truncated: boolean;
  languages: Record<string, number>;
  overallRisk: string; mergeBlocked: boolean; aiShare: number;
  counts: { critical: number; high: number; medium: number };
  files: DemoFileResult[];            // only the files with findings, worst first
}

// ── input ────────────────────────────────────────────────────────────────────

const OWNER_RE = /^[A-Za-z0-9](?:[A-Za-z0-9-]{0,38})$/;
const REPO_RE = /^[A-Za-z0-9._-]{1,100}$/;

/** "owner/repo", "github.com/owner/repo", "https://github.com/owner/repo(.git)(/tree/...)": nothing else. */
export function parseRepoInput(input: string): { owner: string; repo: string } | null {
  let s = input.trim();
  if (!s || s.length > 200) return null;
  s = s.replace(/^https?:\/\//i, "").replace(/^www\./i, "");
  if (/^github\.com\//i.test(s)) s = s.slice("github.com/".length);
  else if (s.includes(".") && s.split("/")[0].includes(".")) return null;     // some other host
  const parts = s.split(/[/?#]/).filter(Boolean);
  if (parts.length < 2) return null;
  const owner = parts[0];
  const repo = parts[1].replace(/\.git$/i, "");
  if (!OWNER_RE.test(owner) || !REPO_RE.test(repo) || repo === "." || repo === "..") return null;
  return { owner, repo };
}

// ── tar.gz ───────────────────────────────────────────────────────────────────

const octal = (b: Buffer): number => { const n = parseInt(b.toString("latin1").replace(/\0.*$/, "").trim() || "0", 8); return Number.isFinite(n) ? n : 0; };
const cstr = (b: Buffer): string => b.toString("utf8").replace(/\0.*$/, "");

function paxPath(content: Buffer): string | null {
  const text = content.toString("utf8");
  const m = /(?:^|\n)\d+ path=([^\n]*)\n/.exec(text.startsWith("\n") ? text : "\n" + text);
  return m ? m[1] : null;
}

/** Minimal tar reader: regular files only (ustar prefix, pax `path`, GNU long names). The callback chooses which to keep, by path and size, before any content is copied. */
export function readTar(tar: Buffer, keep: (path: string, size: number) => boolean): { entries: { path: string; content: Buffer }[]; total: number } {
  const entries: { path: string; content: Buffer }[] = [];
  let total = 0, off = 0, nextName: string | null = null;
  while (off + 512 <= tar.length) {
    const h = tar.subarray(off, off + 512);
    if (h.every(v => v === 0)) break;
    const size = octal(h.subarray(124, 136));
    const type = String.fromCharCode(h[156] || 48);
    let name = cstr(h.subarray(0, 100));
    if (cstr(h.subarray(257, 262)) === "ustar") { const prefix = cstr(h.subarray(345, 500)); if (prefix) name = prefix + "/" + name; }
    const body = off + 512, end = body + size;
    if (end > tar.length) break;
    if (type === "x") { const p = paxPath(tar.subarray(body, end)); if (p) nextName = p; }
    else if (type === "L") { nextName = cstr(tar.subarray(body, end)); }
    else if (type === "0" || type === "\0") {
      const path = nextName ?? name; nextName = null;
      total++;
      if (keep(path, size)) entries.push({ path, content: tar.subarray(body, end) });
    } else if (type !== "g" && type !== "K") nextName = null;
    off = body + Math.ceil(size / 512) * 512;
  }
  return { entries, total };
}

// ── choosing files ───────────────────────────────────────────────────────────

const SOURCE_EXT = /\.(?:jsx?|mjs|cjs|tsx?|py|go|java|kt|kts|rb|php|rs|c|cc|cpp|cxx|h|hpp|cs)$/i;
const SKIP_DIR = /(?:^|\/)(?:node_modules|vendor|third_party|dist|build|out|target|\.git|\.next|coverage|__pycache__|venv|\.venv|bower_components|tests?|__tests__|specs?|e2e|fixtures|mocks?|docs?|benchmarks?|examples?|samples?)(?:\/|$)/i;
const SKIP_FILE = /(?:\.min\.[a-z]+|\.d\.ts|\.(?:test|spec)\.[a-z]+|_test\.go|Tests?\.(?:java|cs|kt)|\.generated\.[a-z]+|\.pb\.go)$/i;
const HOT_PATH = /(?:route|controller|handler|api|auth|login|session|admin|server|upload|user|account|payment|query|sql|db|database|middleware|webhook|exec|shell|deserial)/i;

/** Source files worth scanning, best candidates first: the places attackers reach (routes, auth, data access) before utilities, shallow before deep. */
export function selectFiles(entries: { path: string; content: Buffer }[]): { files: { path: string; content: string }[]; eligible: number } {
  const L = PUBLIC_SCAN_LIMITS;
  const ranked = entries
    .filter(e => SOURCE_EXT.test(e.path) && !SKIP_DIR.test(e.path) && !SKIP_FILE.test(e.path) && e.content.length > 0 && e.content.length <= L.maxFileBytes && !e.content.includes(0))
    .map(e => ({ e, score: (HOT_PATH.test(e.path) ? 10 : 0) - e.path.split("/").length - e.content.length / 40_000 }))
    .sort((a, b) => b.score - a.score || (a.e.path < b.e.path ? -1 : 1));
  const out: { path: string; content: string }[] = [];
  let bytes = 0;
  for (const { e } of ranked) {
    if (out.length >= L.maxFiles || bytes + e.content.length > L.maxTotalBytes) continue;
    const content = e.content.toString("utf8");
    if (looksVendored(e.path, content)) continue;
    bytes += e.content.length;
    out.push({ path: e.path, content });
  }
  return { files: out, eligible: ranked.length };
}

// ── download ─────────────────────────────────────────────────────────────────

async function download(owner: string, repo: string): Promise<Buffer | PublicScanError> {
  const L = PUBLIC_SCAN_LIMITS;
  const url = `https://codeload.github.com/${owner}/${repo}/tar.gz/HEAD`;
  let res: Response;
  try { res = await fetch(url, { signal: AbortSignal.timeout(L.fetchTimeoutMs), headers: { "User-Agent": "trustledger-public-scan" } }); }
  catch (e) { return { error: (e as Error).name === "TimeoutError" ? "upstream_timeout" : "upstream_failed", status: (e as Error).name === "TimeoutError" ? 504 : 502 }; }
  if (new URL(res.url || url).hostname !== "codeload.github.com") return { error: "upstream_failed", status: 502 };
  if (res.status === 404 || res.status === 403 || res.status === 401) return { error: "repo_not_found", status: 404 };   // private, missing or blocked: indistinguishable on purpose
  if (!res.ok || !res.body) return { error: "upstream_failed", status: 502 };
  const declared = Number(res.headers.get("content-length") ?? 0);
  if (declared > L.maxDownloadBytes) return { error: "repo_too_large", status: 413 };
  const chunks: Uint8Array[] = []; let got = 0;
  const reader = res.body.getReader();
  try {
    for (;;) {
      const { done, value } = await reader.read();
      if (done) break;
      got += value.length;
      if (got > L.maxDownloadBytes) { await reader.cancel(); return { error: "repo_too_large", status: 413 }; }
      chunks.push(value);
    }
  } catch (e) { return { error: (e as Error).name === "TimeoutError" ? "upstream_timeout" : "upstream_failed", status: (e as Error).name === "TimeoutError" ? 504 : 502 }; }
  return Buffer.concat(chunks);
}

// ── the scan ─────────────────────────────────────────────────────────────────

const cache = new Map<string, { at: number; value: PublicScanResponse }>();

/** Scans a downloaded archive. Exported for tests. */
export async function scanArchive(repoName: string, archive: Buffer): Promise<PublicScanResponse | PublicScanError> {
  const L = PUBLIC_SCAN_LIMITS;
  let tar: Buffer;
  try { tar = gunzipSync(archive, { maxOutputLength: L.maxUnpackedBytes }); } catch { return { error: "repo_too_large", status: 413 }; }
  // GitHub puts everything under one "<repo>-<sha>/" directory
  const strip = (p: string) => p.split("/").slice(1).join("/");
  const { entries, total } = readTar(tar, (p, size) => { const q = strip(p); return !!q && SOURCE_EXT.test(q) && size <= L.maxFileBytes; });
  const sha = /-([0-9a-f]{7,40})\//.exec(entries[0]?.path ?? "")?.[1] ?? null;
  const { files: selected, eligible } = selectFiles(entries.map(e => ({ path: strip(e.path), content: e.content })));
  if (!selected.length) return { error: "no_supported_source", status: 422 };

  await warmFor(selected.map(f => f.path));
  const started = Date.now();
  const out = runScan({ repo: repoName, pr_number: 1, commit_sha: sha ?? "HEAD", branch: "HEAD", files: selected });
  const durationMs = Date.now() - started;

  const results = toFileResults(out);
  const withFindings = results.filter(r => r.findings.length > 0);
  const rank: Record<string, number> = { critical: 0, high: 1, medium: 2 };
  withFindings.sort((a, b) => Math.min(...a.findings.map(f => rank[f.severity] ?? 3)) - Math.min(...b.findings.map(f => rank[f.severity] ?? 3)) || b.findings.length - a.findings.length);
  const languages: Record<string, number> = {};
  for (const r of results) languages[r.language] = (languages[r.language] ?? 0) + 1;
  const lines = results.reduce((n, r) => n + r.lineCount, 0) || 1;
  const counts = { critical: 0, high: 0, medium: 0 };
  for (const r of withFindings) for (const f of r.findings) if (f.severity in counts) counts[f.severity as keyof typeof counts]++;
  return {
    repo: repoName, sha, scannedAt: new Date().toISOString(), durationMs,
    filesInRepo: total, filesScanned: results.length,
    truncated: eligible > selected.length,
    languages, overallRisk: out.overall_risk, mergeBlocked: results.some(r => blocksMerge(r.risk, DEFAULT_GATE)),
    aiShare: Math.round(results.reduce((n, r) => n + r.aiPercentage * r.lineCount, 0) / lines),
    counts, files: withFindings.slice(0, 40),
  };
}

export async function scanPublicRepo(input: string): Promise<PublicScanResponse | PublicScanError> {
  const parsed = parseRepoInput(input);
  if (!parsed) return { error: "invalid_repo", status: 400 };
  const name = `${parsed.owner}/${parsed.repo}`;
  const key = name.toLowerCase();
  const hit = cache.get(key);
  if (hit && Date.now() - hit.at < PUBLIC_SCAN_LIMITS.cacheTtlMs) return hit.value;
  const archive = await download(parsed.owner, parsed.repo);
  if (!Buffer.isBuffer(archive)) return archive;
  const result = await scanArchive(name, archive);
  if (!("error" in result)) {
    cache.set(key, { at: Date.now(), value: result });
    while (cache.size > PUBLIC_SCAN_LIMITS.cacheEntries) cache.delete(cache.keys().next().value as string);
  }
  return result;
}

/** For tests. */
export function clearPublicScanCache(): void { cache.clear(); }
