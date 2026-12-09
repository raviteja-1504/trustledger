/**
 * Shadow AI page: how far each tool has spread, and the unapproved tools waiting on a policy decision, most widely
 * used first, with one-click approval for policy managers.
 */
import React from "react";
import { fireEvent, render, screen, waitFor, within } from "@testing-library/react";
import { buildDetections, summarize, type ScanRow } from "@/lib/shadowAi";
import { AI_TOOLS } from "@/lib/aiTools";

jest.mock("@/components/AuthGuard", () => ({ __esModule: true, default: ({ children }: { children: React.ReactNode }) => <>{children}</> }));
jest.mock("@/components/PageSkeleton", () => ({ __esModule: true, default: () => null }));
jest.mock("@/lib/auth", () => ({ useAuth: () => ({ profile: { org_id: "o", permissions: { can_manage_policies: true, can_resolve_violations: true } } }) }));

const day = (n: number) => new Date(Date.now() - n * 86_400_000).toISOString();
const scans: ScanRow[] = [
  { id: "s1", repo_full_name: "acme/api", pr_number: 1, pr_author: "ana", created_at: day(20), ai_tooling: [{ tool: "Cursor", file: ".cursorrules", label: "Cursor rules" }] },
  { id: "s2", repo_full_name: "acme/web", pr_number: 2, pr_author: "bo", created_at: day(10), ai_tooling: [{ tool: "Cursor", file: ".cursorrules", label: "Cursor rules" }] },
  { id: "s3", repo_full_name: "acme/web", pr_number: 3, pr_author: "cy", created_at: day(2), ai_tooling: [{ tool: "Windsurf", file: ".windsurfrules", label: "Windsurf rules" }] },
  { id: "s4", repo_full_name: "acme/api", pr_number: 4, pr_author: "di", created_at: day(5), ai_tooling: [{ tool: "GitHub Copilot", file: ".github/copilot-instructions.md", label: "Copilot instructions" }] },
];
const allowed = ["github-copilot"];
const detections = buildDetections(scans, [], allowed, new Map());
const calls: Array<[string, { method?: string; body?: string } | undefined]> = [];
jest.mock("@/lib/useRealData", () => ({
  isSeedMode: () => false,
  authedFetch: jest.fn(async (url: string, init?: { method?: string; body?: string }) => {
    calls.push([url, init]);
    if (init?.method === "PUT") return {};
    return { policy: { allowed }, tools: [...AI_TOOLS], detections, summary: summarize(detections, allowed), window_days: 30, scope: "org" };
  }),
}));

import ShadowAIPage from "@/app/shadow-ai/page";

it("ranks unapproved tools by reach, marks new ones, and approves one in a click", async () => {
  render(<ShadowAIPage />);
  const box = await screen.findByRole("region", { name: "Decisions waiting" });
  const rows = within(box).getAllByRole("listitem").map(li => li.textContent);
  expect(rows[0]).toMatch(/^CursorNot approved2 developers · 2 repos · 2 PRsApprove Cursor$/);
  expect(rows[1]).toBe("Windsurf (Codeium)Not approved1 developer · 1 repo · 1 PRNew this weekApprove Windsurf (Codeium)");
  expect(rows).toHaveLength(2);                                                     // Copilot is approved

  fireEvent.click(within(box).getByRole("button", { name: "Approve Cursor" }));
  await waitFor(() => expect(calls.some(([u, i]) => u === "/api/shadow-ai" && i?.method === "PUT")).toBe(true));
  const put = calls.find(([, i]) => i?.method === "PUT")!;
  expect(JSON.parse(put[1]!.body!).allowed.sort()).toEqual(["cursor", "github-copilot"]);
});
