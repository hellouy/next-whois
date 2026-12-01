import { describe, it, expect, vi, beforeEach } from "vitest";

const mocks = vi.hoisted(() => ({
  one: vi.fn(),
  many: vi.fn(),
  isDbReady: vi.fn(),
}));

vi.mock("@/lib/db-query", () => ({
  one: (...a: unknown[]) => mocks.one(...a),
  many: (...a: unknown[]) => mocks.many(...a),
  run: () => 0,
  isDbReady: (...a: unknown[]) => mocks.isDbReady(...a),
}));

vi.mock("next-auth/next", () => ({
  getServerSession: () => Promise.resolve({ user: { email: "u@test.local" } }),
}));

vi.mock("@/pages/api/auth/[...nextauth]", () => ({ authOptions: {} }));

vi.mock("@/lib/notifications", () => ({
  markNotificationRead: vi.fn(),
  markAllNotificationsRead: vi.fn(),
}));

import handler from "./notifications";

function callHandler(query: Record<string, string | undefined> = {}) {
  const req = { method: "GET", query, headers: {} } as any;
  const res: any = {
    _headers: {},
    setHeader: (k: string, v: string) => { res._headers[k] = v; },
    status: (code: number) => ({ json: (body: unknown) => { res.lastJson = { code, body }; return res; } }),
    json: (body: unknown) => { res.lastJson = { code: 200, body }; return res; },
    end: () => { res.lastJson = { code: 405 }; return res; },
  };
  return handler(req, res).then(() => res.lastJson);
}

const row = {
  id: "n1", type: "threshold", title: "t", body: null, domain: "a.com",
  read_at: null, created_at: "2026-01-01T00:00:00Z",
};

describe("api/user/notifications GET", () => {
  beforeEach(() => {
    vi.clearAllMocks();
    mocks.isDbReady.mockResolvedValue(true);
    mocks.many.mockResolvedValue([row]);
    mocks.one
      .mockResolvedValueOnce({ count: "1" })   // unread
      .mockResolvedValueOnce({ count: "5" });   // total
  });

  it("defaults to filter=all (no read filter in SQL)", async () => {
    const { body } = await callHandler();
    const sql = mocks.many.mock.calls[0][0] as string;
    expect(sql).not.toContain("read_at IS NULL");
    expect(sql).not.toContain("read_at IS NOT NULL");
    expect(body.unread).toBe(1);
    expect(body.total).toBe(5);
  });

  it("adds a read_at IS NULL filter for filter=unread", async () => {
    await callHandler({ filter: "unread" });
    const sql = mocks.many.mock.calls[0][0] as string;
    expect(sql).toContain("read_at IS NULL");
  });

  it("adds a read_at IS NOT NULL filter for filter=read", async () => {
    await callHandler({ filter: "read" });
    const sql = mocks.many.mock.calls[0][0] as string;
    expect(sql).toContain("read_at IS NOT NULL");
  });
});
