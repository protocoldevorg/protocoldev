import { DurableObject } from "cloudflare:workers";

export class PoppyStoreDO extends DurableObject {
  private initialized = false;

  private ensureTable() {
    if (this.initialized) return;
    this.ctx.storage.sql.exec(`
      CREATE TABLE IF NOT EXISTS kv (
        k TEXT PRIMARY KEY,
        v TEXT NOT NULL,
        expires_at INTEGER
      )
    `);
    this.ctx.storage.sql.exec(`
      CREATE TABLE IF NOT EXISTS rate_limits (
        k TEXT PRIMARY KEY,
        window_start INTEGER NOT NULL,
        count INTEGER NOT NULL,
        expires_at INTEGER NOT NULL
      )
    `);
    this.initialized = true;
  }

  async fetch(request: Request): Promise<Response> {
    this.ensureTable();
    const url = new URL(request.url);
    if (url.pathname !== "/kv" || request.method !== "POST") {
      return new Response("Not found", { status: 404 });
    }

    const body = (await request.json()) as {
      op: "get" | "take" | "put" | "del" | "rate_limit";
      key: string;
      value?: unknown;
      ttlSeconds?: number;
      limit?: number;
      windowSeconds?: number;
    };

    const now = Date.now();
    if (typeof body.key !== "string" || body.key.length > 512) {
      return new Response("Invalid key", { status: 400 });
    }
    if (body.op === "rate_limit") {
      const limit = Math.max(1, Math.min(10_000, Math.floor(body.limit ?? 1)));
      const windowSeconds = Math.max(1, Math.min(3600, Math.floor(body.windowSeconds ?? 60)));
      const windowMs = windowSeconds * 1000;
      const windowStart = Math.floor(now / windowMs) * windowMs;
      this.ctx.storage.sql.exec(
        "DELETE FROM rate_limits WHERE expires_at <= ?",
        now,
      );
      this.ctx.storage.sql.exec(
        `INSERT INTO rate_limits (k, window_start, count, expires_at) VALUES (?, ?, 1, ?)
         ON CONFLICT(k) DO UPDATE SET
           count = CASE WHEN rate_limits.window_start = excluded.window_start THEN rate_limits.count + 1 ELSE 1 END,
           window_start = excluded.window_start,
           expires_at = excluded.expires_at`,
        body.key,
        windowStart,
        windowStart + windowMs * 2,
      );
      const rows = this.ctx.storage.sql
        .exec("SELECT count FROM rate_limits WHERE k = ?", body.key)
        .toArray();
      const count = Number((rows[0] as { count: number } | undefined)?.count ?? limit + 1);
      return Response.json({
        allowed: count <= limit,
        remaining: Math.max(0, limit - count),
        retryAfterSeconds: Math.max(1, Math.ceil((windowStart + windowMs - now) / 1000)),
      });
    }

    if (body.op === "get") {
      const rows = this.ctx.storage.sql
        .exec("SELECT v, expires_at FROM kv WHERE k = ?", body.key)
        .toArray();
      if (rows.length === 0) {
        return Response.json({ found: false, value: null });
      }
      const row = rows[0] as { v: string; expires_at: number | null };
      if (row.expires_at !== null && now > row.expires_at) {
        this.ctx.storage.sql.exec("DELETE FROM kv WHERE k = ?", body.key);
        return Response.json({ found: false, value: null });
      }
      return Response.json({ found: true, value: JSON.parse(row.v) });
    }

    if (body.op === "take") {
      const rows = this.ctx.storage.sql
        .exec("SELECT v, expires_at FROM kv WHERE k = ?", body.key)
        .toArray();
      if (rows.length === 0) {
        return Response.json({ found: false, value: null });
      }
      const row = rows[0] as { v: string; expires_at: number | null };
      this.ctx.storage.sql.exec("DELETE FROM kv WHERE k = ?", body.key);
      if (row.expires_at !== null && now > row.expires_at) {
        return Response.json({ found: false, value: null });
      }
      return Response.json({ found: true, value: JSON.parse(row.v) });
    }

    if (body.op === "put") {
      const serializedValue = JSON.stringify(body.value);
      if (serializedValue.length > 256_000) {
        return new Response("Value exceeds the storage limit", { status: 413 });
      }
      if (body.ttlSeconds !== undefined && (body.ttlSeconds < 1 || body.ttlSeconds > 2_592_000)) {
        return new Response("Invalid TTL", { status: 400 });
      }
      const expiresAt = body.ttlSeconds ? now + body.ttlSeconds * 1000 : null;
      this.ctx.storage.sql.exec(
        "DELETE FROM kv WHERE k IN (SELECT k FROM kv WHERE expires_at <= ? LIMIT 100)",
        now,
      );
      this.ctx.storage.sql.exec(
        "INSERT INTO kv (k, v, expires_at) VALUES (?, ?, ?) ON CONFLICT(k) DO UPDATE SET v = excluded.v, expires_at = excluded.expires_at",
        body.key,
        serializedValue,
        expiresAt,
      );
      return Response.json({ ok: true });
    }

    if (body.op === "del") {
      this.ctx.storage.sql.exec("DELETE FROM kv WHERE k = ?", body.key);
      return Response.json({ ok: true });
    }

    return new Response("Bad operation", { status: 400 });
  }
}
