import { groupNotifications, urgentUnread } from "@/lib/notificationGroups";
import type { Notification } from "@/lib/notifications";

// Local time: 20 Oct 2026, 15:00
const NOW = new Date(2026, 9, 20, 15, 0, 0);
const at = (d: number, h = 12) => new Date(2026, 9, d, h, 0, 0).getTime();
let id = 0;
const n = (time: number, o: Partial<Notification> = {}): Notification => ({ id: `n${++id}`, level: "info", title: "Scan done", body: "", time, read: false, ...o });

describe("groupNotifications", () => {
  it("by local day: today from midnight, yesterday, the rest of the week, older", () => {
    const g = groupNotifications([
      n(at(20, 0), { title: "a" }), n(at(19, 23), { title: "b" }), n(at(19, 0), { title: "c" }),
      n(at(14, 0), { title: "d" }), n(at(13, 23), { title: "e" }),
    ], NOW);
    expect(g.map(x => [x.label, x.rows.map(r => r.n.title)])).toEqual([
      ["Today", ["a"]], ["Yesterday", ["b", "c"]], ["Earlier this week", ["d"]], ["Older", ["e"]],
    ]);
  });

  it("the same alert (level, title, link) is one row, newest first, with its repeats and unread count", () => {
    const g = groupNotifications([
      n(at(20, 9), { title: "Secret found", level: "critical", href: "/x", read: true }),
      n(at(20, 11), { title: "Secret found", level: "critical", href: "/x" }),
      n(at(20, 10), { title: "Secret found", level: "critical", href: "/x" }),
      n(at(20, 12), { title: "Secret found", level: "critical", href: "/y" }),   // another link: another row
      n(at(20, 13), { title: "Secret found", level: "high", href: "/x" }),       // another level
      n(at(19, 12), { title: "Secret found", level: "critical", href: "/x" }),   // another day
    ], NOW);
    const today = g[0].rows;
    expect(today.map(r => [r.n.level, r.n.href, r.n.time, r.repeats.map(x => x.time), r.unread])).toEqual([
      ["high", "/x", at(20, 13), [], 1],
      ["critical", "/y", at(20, 12), [], 1],
      ["critical", "/x", at(20, 11), [at(20, 10), at(20, 9)], 2],
    ]);
    expect(g[1]).toMatchObject({ label: "Yesterday", rows: [{ repeats: [] }] });
  });

  it("no link and an empty link are the same; nothing in, nothing out", () => {
    expect(groupNotifications([n(at(20)), n(at(20, 13), { href: "" })], NOW)[0].rows).toHaveLength(1);
    expect(groupNotifications([], NOW)).toEqual([]);
  });
});

describe("urgentUnread", () => {
  it("unread critical and high only", () => {
    expect(urgentUnread([n(1, { level: "critical" }), n(1, { level: "high" }), n(1, { level: "critical", read: true }), n(1, { level: "warning" })])).toBe(2);
  });
});
