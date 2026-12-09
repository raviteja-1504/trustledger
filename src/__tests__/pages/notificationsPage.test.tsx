/**
 * Notifications page: by day, repeats collapsed into one row (read and dismissed together), and the unread critical
 * and high alerts called out with a filter to them.
 */
import React from "react";
import { fireEvent, render, screen, within } from "@testing-library/react";
import type { Notification } from "@/lib/notifications";

jest.mock("@/components/AuthGuard", () => ({ __esModule: true, default: ({ children }: { children: React.ReactNode }) => <>{children}</> }));
const markRead = jest.fn(), dismiss = jest.fn();
const now = new Date(2026, 9, 20, 15, 0, 0).getTime();
jest.useFakeTimers({ now, doNotFake: ["setTimeout", "setInterval", "clearTimeout", "clearInterval", "nextTick", "setImmediate", "queueMicrotask"] });
const list: Notification[] = [
  { id: "a1", level: "critical", title: "Secret found in api", body: "", time: now - 60_000, read: false, href: "/secrets" },
  { id: "a2", level: "critical", title: "Secret found in api", body: "", time: now - 120_000, read: false, href: "/secrets" },
  { id: "b", level: "info", title: "Scan finished", body: "", time: now - 180_000, read: true },
  { id: "d", level: "info", title: "Weekly digest", body: "", time: now - 240_000, read: false },
  { id: "c", level: "high", title: "Old alert", body: "", time: now - 10 * 86_400_000, read: true },
];
jest.mock("@/lib/notifications", () => ({ useNotifications: () => ({ notifications: list, markRead, markAllRead: jest.fn(), dismiss, dismissAll: jest.fn() }) }));

import NotificationsPage from "@/app/notifications/page";

beforeEach(() => { markRead.mockClear(); dismiss.mockClear(); });

it("groups by day and collapses a repeated alert; reading or dismissing it covers every copy", () => {
  render(<NotificationsPage />);
  const today = screen.getByRole("region", { name: "Today" });
  const rows = within(today).getAllByRole("listitem");
  expect(rows).toHaveLength(3);
  expect(within(rows[0]).getByTestId("repeats")).toHaveTextContent("×2");
  expect(screen.getByRole("region", { name: "Older" })).toHaveTextContent("Old alert");

  fireEvent.click(rows[0]);
  expect(markRead.mock.calls.map(c => c[0])).toEqual(["a1", "a2"]);
  fireEvent.click(within(rows[0]).getByRole("button", { name: "Dismiss all 2" }));
  expect(dismiss.mock.calls.map(c => c[0])).toEqual(["a1", "a2"]);
});

it("calls out unread critical and high alerts and filters to them", () => {
  render(<NotificationsPage />);
  expect(screen.getByRole("status")).toHaveTextContent("2 critical or high alerts you haven't read yet.");
  fireEvent.click(screen.getByRole("button", { name: "Show only these" }));
  expect(screen.getByRole("button", { name: "Needs you (2)" })).toHaveAttribute("aria-pressed", "true");
  expect(screen.queryByText("Scan finished")).toBeNull();
  expect(screen.queryByText("Old alert")).toBeNull();
  expect(screen.queryByText("Weekly digest")).toBeNull();       // unread, but not critical or high
  expect(screen.queryByRole("status")).toBeNull();
});
