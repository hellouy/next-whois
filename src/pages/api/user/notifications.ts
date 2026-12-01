import type { NextApiRequest, NextApiResponse } from "next";
import { getServerSession } from "next-auth/next";
import { authOptions } from "@/pages/api/auth/[...nextauth]";
import { one, many, isDbReady } from "@/lib/db-query";
import { markNotificationRead, markAllNotificationsRead } from "@/lib/notifications";
import { createLogger } from "@/lib/logger";

const logger = createLogger("api/user/notifications");

export default async function handler(req: NextApiRequest, res: NextApiResponse) {
  const session = await getServerSession(req, res, authOptions);
  if (!session?.user?.email) return res.status(401).json({ error: "Unauthorized" });
  if (!(await isDbReady())) return res.status(503).json({ error: "Service temporarily unavailable" });

  const email = session.user.email;

  if (req.method === "GET") {
    try {
      const limit = Math.min(Math.max(parseInt(String(req.query.limit ?? "50"), 10) || 50, 1), 100);
      // Optional read/unread classification for the notifications page tabs.
      const filter = String(req.query.filter ?? "all");
      const readFilter = filter === "unread" ? "AND read_at IS NULL"
        : filter === "read" ? "AND read_at IS NOT NULL" : "";
      const rows = await many<{
        id: string; type: string; title: string; body: string | null; domain: string | null;
        read_at: string | null; created_at: string;
      }>(
        `SELECT id, type, title, body, domain, read_at, created_at
         FROM user_notifications WHERE email = $1 ${readFilter}
         ORDER BY created_at DESC LIMIT $2`,
        [email, limit],
      );
      // Totals are always account-wide (not filtered) so tab badges stay correct
      // regardless of which tab is active and independent of pagination.
      const [unreadRow, totalRow] = await Promise.all([
        one<{ count: string }>(
          `SELECT COUNT(*)::text AS count FROM user_notifications WHERE email = $1 AND read_at IS NULL`,
          [email],
        ),
        one<{ count: string }>(
          `SELECT COUNT(*)::text AS count FROM user_notifications WHERE email = $1`,
          [email],
        ),
      ]);
      return res.status(200).json({
        notifications: rows.map(r => ({
          id: r.id,
          type: r.type,
          title: r.title,
          body: r.body,
          domain: r.domain,
          read: r.read_at !== null,
          created_at: r.created_at,
        })),
        unread: parseInt(unreadRow?.count ?? "0", 10),
        total: parseInt(totalRow?.count ?? "0", 10),
      });
    } catch (err) {
      logger.error("[notifications] GET error:", err instanceof Error ? err.message : String(err));
      return res.status(500).json({ error: "Failed to retrieve notifications" });
    }
  }

  if (req.method === "POST") {
    const { id, markAll } = req.body ?? {};
    try {
      if (markAll) {
        await markAllNotificationsRead(email);
      } else if (id) {
        await markNotificationRead(String(id), email);
      } else {
        return res.status(400).json({ error: "Missing id or markAll" });
      }
      return res.status(200).json({ ok: true });
    } catch (err) {
      logger.error("[notifications] POST error:", err instanceof Error ? err.message : String(err));
      return res.status(500).json({ error: "Failed to update notifications" });
    }
  }

  return res.status(405).end();
}
