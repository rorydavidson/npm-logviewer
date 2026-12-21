import type { AccessEntry } from "../types.js";
import type { DB } from "../store/db.js";
import type { BanService } from "../bans/service.js";
import type { BlockedPaths } from "./blockedPaths.js";
import { classifyIp, ipMatchesAny, ipv6Subnet } from "../ingest/networks.js";
import { DETECTORS } from "./detectors.js";
import { hasGoodHistory } from "./engine.js";
import { likeAnyMatcher } from "./likeMatch.js";
import type { ThreatConfig } from "./types.js";

const FLUSH_MS = 2_000;
/** Bound on per-actor hit counters held between flushes. */
const MAX_COUNTERS = 50_000;

interface InstantRule {
  id: string;
  title: string;
  threshold: number;
  fields: Array<"uri" | "userAgent" | "referer">;
  matches: (value: string) => boolean;
}

interface PendingBan {
  /** A representative client address, for the log line. */
  client: string;
  reason: string;
  rule: string;
  /** Blocked paths are an explicit operator decision; rules get the history guard. */
  checkHistory: boolean;
  /** When the triggering request was logged. */
  ts: number;
}

/**
 * Bans clients as their log lines are ingested, so a scanner is cut off
 * within seconds instead of after the engine's next pass (by which time a
 * burst scan has usually finished and moved to another address).
 *
 * Two triggers:
 *   - a request for a never-served path (Blocked paths, with instant ban on);
 *   - a pattern rule with "instant ban" on, once the actor reaches the rule's
 *     threshold within the detection window. These also need auto-ban to be
 *     enabled, and spare clients with an established good history.
 *
 * Bans are batched, so a burst of scanners costs one nginx reload.
 */
export class InstantBanner {
  #db: DB;
  #getConfig: () => ThreatConfig;
  #bans: BanService;
  #blockedPaths: BlockedPaths;
  #log: (msg: string, extra?: unknown) => void;
  #cfg!: ThreatConfig;
  #rules: InstantRule[] = [];
  /** Hits per rule and actor inside the window, for rules with a threshold above 1. */
  #counts = new Map<string, { n: number; first: number }>();
  /** Actors waiting to be banned, keyed by actor (IPv4 address or IPv6 /64). */
  #pending = new Map<string, PendingBan>();
  #timer: NodeJS.Timeout | null = null;

  constructor(
    db: DB,
    getConfig: () => ThreatConfig,
    bans: BanService,
    blockedPaths: BlockedPaths,
    log: (msg: string, extra?: unknown) => void = () => {},
  ) {
    this.#db = db;
    this.#getConfig = getConfig;
    this.#bans = bans;
    this.#blockedPaths = blockedPaths;
    this.#log = log;
    this.refresh();
  }

  /** Re-read the config (call after it is saved); handle() runs per line, so it is cached. */
  refresh(): void {
    const cfg = this.#getConfig();
    this.#cfg = cfg;
    this.#counts.clear();
    this.#rules = [];
    for (const d of DETECTORS) {
      const rule = cfg.rules[d.id];
      if (!d.instantFields || !rule?.enabled || !rule.instantBan) continue;
      const patterns = rule.patterns ?? [];
      if (!patterns.length) continue;
      this.#rules.push({
        id: d.id,
        title: d.title,
        threshold: Math.max(1, rule.threshold ?? 1),
        fields: d.instantFields,
        matches: likeAnyMatcher(patterns),
      });
    }
  }

  /** Ids of the rules currently banning on ingest, for the UI and logs. */
  get activeRules(): string[] {
    return this.#rules.map((r) => r.id);
  }

  /** Inspect one ingested access-log line. */
  handle(e: AccessEntry, now = Date.now()): void {
    const cfg = this.#cfg;
    const blockedOn = cfg.blockedPaths.autoBan;
    const rulesOn = cfg.autoBan.enabled && this.#rules.length > 0;
    if (!blockedOn && !rulesOn) return;

    const windowMs = cfg.windowMinutes * 60_000;
    // A restart re-reads recent logs; old hits are history, not live attacks.
    if (e.ts < now - windowMs) return;
    if (classifyIp(e.client) !== "public") return;
    if (cfg.exceptions.length && ipMatchesAny(e.client, cfg.exceptions)) return;

    const actor = ipv6Subnet(e.client) ?? e.client;
    if (this.#pending.has(actor)) return;
    // Traffic from before an operator's unban (log tailing can lag) is
    // forgiven, not grounds to ban again.
    const lifted = this.#bans.liftedAt(actor);
    if (lifted !== null && e.ts <= lifted) return;

    if (blockedOn && this.#blockedPaths.matches(e.uri)) {
      const path = this.#blockedPaths.pathOf(e.uri);
      this.#queue(actor, {
        client: e.client,
        reason: `blocked path: ${path.slice(0, 120)}`,
        rule: "blockedPath",
        checkHistory: false,
        ts: e.ts,
      });
      return;
    }
    if (!rulesOn) return;

    for (const rule of this.#rules) {
      const hit = rule.fields.find((f) => e[f] && rule.matches(e[f]));
      if (!hit) continue;
      if (!this.#reachedThreshold(rule, actor, e.ts, windowMs, lifted)) continue;
      this.#queue(actor, {
        client: e.client,
        reason: `instant: ${rule.title}: ${e[hit].slice(0, 120)}`,
        rule: rule.id,
        checkHistory: true,
        ts: e.ts,
      });
      return;
    }
  }

  #reachedThreshold(
    rule: InstantRule,
    actor: string,
    ts: number,
    windowMs: number,
    liftedTs: number | null,
  ): boolean {
    if (rule.threshold <= 1) return true;
    const key = `${rule.id}|${actor}`;
    let c = this.#counts.get(key);
    // A count started before an unban includes forgiven hits: start over.
    if (!c || ts - c.first > windowMs || (liftedTs !== null && c.first <= liftedTs)) {
      if (!c && this.#counts.size >= MAX_COUNTERS) this.#pruneCounts(ts, windowMs);
      c = { n: 0, first: ts };
      this.#counts.set(key, c);
    }
    c.n++;
    if (c.n < rule.threshold) return false;
    this.#counts.delete(key);
    return true;
  }

  #pruneCounts(now: number, windowMs: number): void {
    for (const [k, c] of this.#counts) if (now - c.first > windowMs) this.#counts.delete(k);
    // Still full of live counters: drop the oldest half rather than grow.
    if (this.#counts.size >= MAX_COUNTERS) {
      let drop = Math.floor(this.#counts.size / 2);
      for (const k of this.#counts.keys()) {
        if (drop-- <= 0) break;
        this.#counts.delete(k);
      }
    }
  }

  #queue(actor: string, ban: PendingBan): void {
    this.#pending.set(actor, ban);
    this.#timer ??= setTimeout(() => void this.flush(), FLUSH_MS);
  }

  async flush(now = Date.now()): Promise<void> {
    if (this.#timer) clearTimeout(this.#timer);
    this.#timer = null;
    const batch = [...this.#pending];
    this.#pending.clear();
    if (!batch.length) return;

    const isBanned = this.#bans.checker();
    const banned: Record<string, number> = {};
    for (const [actor, p] of batch) {
      if (isBanned(p.client)) continue;
      // Unbanned by the operator after this was queued.
      const lifted = this.#bans.liftedAt(actor);
      if (lifted !== null && p.ts <= lifted) continue;
      if (p.checkHistory && hasGoodHistory(this.#db, actor, this.#cfg.windowMinutes, now)) {
        this.#log("instant ban skipped", {
          ip: actor,
          rule: p.rule,
          reason: "established history of successful traffic (likely your own client)",
        });
        continue;
      }
      const r = await this.#bans.ban(p.client, {
        reason: p.reason,
        rule: p.rule,
        auto: true,
        now,
        deferSync: true,
      });
      if (r.ok) banned[p.rule] = (banned[p.rule] ?? 0) + 1;
    }
    if (Object.keys(banned).length) {
      await this.#bans.sync();
      this.#log("instant bans", banned);
    }
  }

  stop(): void {
    if (this.#timer) clearTimeout(this.#timer);
    this.#timer = null;
  }
}
