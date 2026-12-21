import net from "node:net";
import type { DB } from "../store/db.js";

export interface Ban {
  ip: string;
  reason: string;
  rule: string | null;
  auto: boolean;
  createdTs: number;
  /** When the ban lifts (epoch ms), or null if it is permanent. */
  expiresTs: number | null;
  /** Which auto-ban this is for the target (1 = first offence). */
  strikes: number;
}

export interface AddBanOpts {
  reason?: string;
  rule?: string | null;
  auto?: boolean;
  now: number;
  expiresTs?: number | null;
  strikes?: number;
}

// net.isIPv6 also accepts zone ids such as "fe80::1%eth0"; nginx does not.
const IPV6_CHARS = /^[0-9a-fA-F:.]+$/;

/**
 * Strictly validate a ban target before it can ever reach the nginx config
 * file. Only well-formed IPv4/IPv6 addresses or CIDR ranges are allowed — this
 * prevents any log-derived string from injecting nginx directives, and keeps
 * out malformed addresses that nginx would refuse to load (which would stop
 * NPM from starting on its next restart).
 */
export function isValidBanTarget(value: string): boolean {
  const s = value.trim();
  if (!s || s.length > 64) return false;
  const [addr = "", mask, extra] = s.split("/");
  if (extra !== undefined) return false;

  let width: number;
  if (net.isIPv4(addr)) width = 32;
  else if (net.isIPv6(addr) && IPV6_CHARS.test(addr)) width = 128;
  else return false;

  if (mask !== undefined) {
    if (!/^\d{1,3}$/.test(mask)) return false;
    if (Number(mask) > width) return false;
  }
  return true;
}

const BAN_COLUMNS = `ip, reason, rule, auto, created_ts AS createdTs,
                     expires_ts AS expiresTs, strikes`;

export class BanStore {
  #db: DB;
  #insert;
  #delete;
  #has;
  #strikes;
  #recordStrike;

  constructor(db: DB) {
    this.#db = db;
    this.#insert = db.prepare(`
      INSERT INTO banned_ip (ip, reason, rule, auto, created_ts, expires_ts, strikes)
      VALUES (@ip, @reason, @rule, @auto, @createdTs, @expiresTs, @strikes)
      ON CONFLICT(ip) DO UPDATE SET
        reason = excluded.reason, rule = excluded.rule, auto = excluded.auto,
        -- Changing a ban that is still in force (e.g. making it permanent)
        -- keeps its start, so its "turned away" count carries on.
        created_ts = CASE
          WHEN banned_ip.expires_ts IS NULL OR banned_ip.expires_ts > excluded.created_ts
          THEN banned_ip.created_ts ELSE excluded.created_ts END,
        expires_ts = excluded.expires_ts,
        strikes = excluded.strikes
    `);
    this.#delete = db.prepare(`DELETE FROM banned_ip WHERE ip = ?`);
    this.#has = db.prepare(
      `SELECT 1 FROM banned_ip WHERE ip = ? AND (expires_ts IS NULL OR expires_ts > ?)`,
    );
    this.#strikes = db.prepare(`SELECT strikes, last_ts AS lastTs FROM ban_strike WHERE ip = ?`);
    this.#recordStrike = db.prepare(`
      INSERT INTO ban_strike (ip, strikes, last_ts) VALUES (@ip, @strikes, @now)
      ON CONFLICT(ip) DO UPDATE SET strikes = excluded.strikes, last_ts = excluded.last_ts
    `);
  }

  /** Add or replace a ban. Returns false if the target is not a valid IP/CIDR. */
  add(ip: string, opts: AddBanOpts): boolean {
    if (!isValidBanTarget(ip)) return false;
    this.#insert.run({
      ip: ip.trim(),
      reason: opts.reason ?? "",
      rule: opts.rule ?? null,
      auto: opts.auto ? 1 : 0,
      createdTs: opts.now,
      expiresTs: opts.expiresTs ?? null,
      strikes: opts.strikes ?? 1,
    });
    return true;
  }

  remove(ip: string): void {
    this.#delete.run(ip);
  }

  /** True if this exact target has a ban in force at `now`. */
  has(ip: string, now = Date.now()): boolean {
    return this.#has.get(ip, now) !== undefined;
  }

  /** Previous auto-ban count for a target, and when the last one was made. */
  strikes(ip: string): { strikes: number; lastTs: number } | null {
    return (this.#strikes.get(ip) as { strikes: number; lastTs: number } | undefined) ?? null;
  }

  recordStrike(ip: string, strikes: number, now: number): void {
    this.#recordStrike.run({ ip, strikes, now });
  }

  clearStrikes(ip: string): void {
    this.#db.prepare(`DELETE FROM ban_strike WHERE ip = ?`).run(ip);
  }

  /** Remember that an operator lifted the ban on this target at `now`. */
  recordLift(ip: string, now: number): void {
    this.#db
      .prepare(
        `INSERT INTO ban_lift (ip, lifted_ts) VALUES (?, ?)
         ON CONFLICT(ip) DO UPDATE SET lifted_ts = excluded.lifted_ts`,
      )
      .run(ip, now);
  }

  clearLift(ip: string): void {
    this.#db.prepare(`DELETE FROM ban_lift WHERE ip = ?`).run(ip);
  }

  /** Lifts newer than `since`, as target -> lifted_ts. Older ones are deleted. */
  lifts(since: number): Map<string, number> {
    this.#db.prepare(`DELETE FROM ban_lift WHERE lifted_ts < ?`).run(since);
    const rows = this.#db
      .prepare(`SELECT ip, lifted_ts AS ts FROM ban_lift`)
      .all() as unknown as Array<{ ip: string; ts: number }>;
    return new Map(rows.map((r) => [r.ip, r.ts]));
  }

  /** Delete bans whose expiry has passed. Returns how many were lifted. */
  removeExpired(now: number): number {
    const r = this.#db
      .prepare(`DELETE FROM banned_ip WHERE expires_ts IS NOT NULL AND expires_ts <= ?`)
      .run(now);
    return Number(r.changes);
  }

  list(now = Date.now()): Ban[] {
    const rows = this.#db
      .prepare(
        `SELECT ${BAN_COLUMNS} FROM banned_ip
          WHERE expires_ts IS NULL OR expires_ts > ?
          ORDER BY created_ts DESC`,
      )
      .all(now) as unknown as Array<Omit<Ban, "auto"> & { auto: number }>;
    return rows.map((r) => ({ ...r, auto: r.auto === 1 }));
  }

  /**
   * Requests logged from each banned actor since its ban, i.e. traffic nginx
   * turned away. Matches on client_net, so it covers single IPv4 addresses
   * and IPv6 /64 bans; other ranges are not counted.
   */
  hitsSinceBan(since24h: number): Map<string, { hits: number; hits24h: number; lastHitTs: number }> {
    const rows = this.#db
      .prepare(
        `SELECT b.ip AS ip, COUNT(*) AS hits,
                SUM(CASE WHEN a.ts >= @since24h THEN 1 ELSE 0 END) AS hits24h,
                MAX(a.ts) AS lastHitTs
           FROM banned_ip b
           JOIN access_log a ON a.client_net = b.ip AND a.ts >= b.created_ts
          GROUP BY b.ip`,
      )
      .all({ since24h }) as unknown as Array<{
      ip: string;
      hits: number;
      hits24h: number;
      lastHitTs: number;
    }>;
    return new Map(rows.map((r) => [r.ip, r]));
  }

  /** Just the IP/CIDR strings of bans in force, for building the nginx snippet. */
  ips(now = Date.now()): string[] {
    const rows = this.#db
      .prepare(
        `SELECT ip FROM banned_ip
          WHERE expires_ts IS NULL OR expires_ts > ?
          ORDER BY ip`,
      )
      .all(now) as unknown as Array<{ ip: string }>;
    return rows.map((r) => r.ip);
  }
}
