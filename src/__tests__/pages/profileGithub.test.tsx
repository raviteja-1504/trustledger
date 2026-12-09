/**
 * Profile: the GitHub username is checked and also saved on the membership, which is where sign-offs read it (so they
 * can count as independent review); 2FA setup offers the authenticator link and a typeable key, not a fake QR box.
 */
import React from "react";
import { fireEvent, render, screen, waitFor } from "@testing-library/react";

jest.mock("@/components/AuthGuard", () => ({ __esModule: true, default: ({ children }: { children: React.ReactNode }) => <>{children}</> }));
jest.mock("@/components/PageSkeleton", () => ({ __esModule: true, default: () => null }));
jest.mock("@/lib/toast", () => ({ useToastHelpers: () => ({ success: jest.fn(), error: jest.fn() }) }));
let memberLogin: string | null = null;
jest.mock("@/lib/auth", () => ({ useAuth: () => ({ user: { id: "u1" }, profile: { org_id: "o1", email: "ana@x.io", role: "admin", github_login: memberLogin } }) }));
const upsert = jest.fn(async () => ({}));
jest.mock("@/lib/supabase", () => ({ supabase: {
  from: () => ({ select: () => ({ eq: () => ({ maybeSingle: async () => ({ data: null }) }) }), upsert }),
  auth: { signOut: jest.fn() },
} }));
const calls: Array<[string, { method?: string; body?: string } | undefined]> = [];
jest.mock("@/lib/useRealData", () => ({
  isSeedMode: () => false,
  authedFetch: jest.fn(async (url: string, init?: { method?: string; body?: string }) => {
    calls.push([url, init]);
    if (url === "/api/auth/2fa") return { enabled: false, setup_pending: false };
    if (url.startsWith("/api/auth/2fa?action=setup")) return { secret: "JBSWY3DPEHPK3PXPABCD", otp_uri: "otpauth://totp/TrustLedger:ana@x.io?secret=JBSWY3DPEHPK3PXPABCD" };
    return { ok: true };
  }),
}));

import ProfilePage from "@/app/profile/page";

beforeEach(() => { calls.length = 0; upsert.mockClear(); memberLogin = null; });
const onboarding = () => calls.filter(([u]) => u === "/api/onboarding").map(([, i]) => JSON.parse(i!.body!));

it("a pasted profile URL is cleaned to the username and linked to sign-offs", async () => {
  render(<ProfilePage />);
  const input = await screen.findByPlaceholderText("your-github-handle");
  expect(screen.getByText(/without it, they can't count as independent review/)).toBeInTheDocument();
  fireEvent.change(input, { target: { value: "https://github.com/Ana-Dev" } });
  fireEvent.click(screen.getByRole("button", { name: "Save changes" }));
  await waitFor(() => expect(onboarding()).toEqual([{ action: "save_github_login", github_login: "ana-dev" }]));
  expect(upsert).toHaveBeenCalledWith(expect.objectContaining({ github_login: "ana-dev" }));
  expect(input).toHaveValue("ana-dev");
});

it("an email or an invalid name is refused before anything is saved", async () => {
  render(<ProfilePage />);
  const input = await screen.findByPlaceholderText("your-github-handle");
  fireEvent.change(input, { target: { value: "ana@x.io" } });
  fireEvent.click(screen.getByRole("button", { name: "Save changes" }));
  expect(await screen.findByText("That looks like an email address. Enter your GitHub username instead.")).toBeInTheDocument();
  fireEvent.change(input, { target: { value: "bad name!" } });
  fireEvent.click(screen.getByRole("button", { name: "Save changes" }));
  expect(await screen.findByText(/letters, numbers and hyphens/)).toBeInTheDocument();
  expect(upsert).not.toHaveBeenCalled();
  expect(onboarding()).toEqual([]);
});

it("the same login as the membership isn't re-sent; an empty one isn't sent", async () => {
  memberLogin = "ana-dev";
  render(<ProfilePage />);
  const input = await screen.findByPlaceholderText("your-github-handle");
  expect(screen.getByText("Linked to your sign-offs as @ana-dev.")).toBeInTheDocument();
  fireEvent.change(input, { target: { value: "Ana-Dev" } });
  fireEvent.click(screen.getByRole("button", { name: "Save changes" }));
  await waitFor(() => expect(upsert).toHaveBeenCalledTimes(1));
  fireEvent.change(input, { target: { value: "" } });
  fireEvent.click(screen.getByRole("button", { name: /Save changes|Saved/ }));
  await waitFor(() => expect(upsert).toHaveBeenCalledTimes(2));
  expect(onboarding()).toEqual([]);
});

it("2FA setup: an authenticator link and the key in groups of four, no placeholder QR", async () => {
  render(<ProfilePage />);
  fireEvent.click(await screen.findByRole("button", { name: "security" }));
  fireEvent.click(screen.getByRole("button", { name: "Set up 2FA" }));
  expect(await screen.findByRole("link", { name: "Open in authenticator app" })).toHaveAttribute("href", expect.stringMatching(/^otpauth:\/\/totp\//));
  expect(screen.getByTestId("totp-secret")).toHaveTextContent("JBSW Y3DP EHPK 3PXP ABCD");
  expect(document.body.textContent).not.toMatch(/QR Code|qrcode lib/);
});
