import { BanStore, isValidBanTarget, type Ban } from "./store.js";
import type { BanEnforcer, EnforcerStatus } from "./enforcer.js";
import {
  classifyIp,
  ipMatchesAny,
  ipv6Subnet,
  overlapsPrivate,
  prefixLength,
  rangesOverlap,
} from "../ingest/networks.js";

// Narrowest prefix a ban may use. Anything wider risks blocking most of the
// internet by typo (e.g. 0.0.0.0/0); a v6 /32 is one ISP-sized allocation.
const MIN_PREFIX_V4 = 8;
const MIN_PREFIX_V6 = 32;

/**
 * Strikes are forgotten after this long without a new auto-ban, so an address
 * that changed hands months later starts again from the shortest ban.
 */
const STRIKE_MEMORY_MS = 90 * 86_400_000;

const HOUR_MS = 3_600_000;

/**
 * How long an operator's unban is remembered. Auto-ban only needs it while
 * pre-unban evidence can still sit in a detection window, which is far
 * shorter; a day leaves plenty of margin.
 */
const LIFT_MEMORY_MS = 86_400_000;

export interface UnbanResult {
  /** Ban entries actually removed. */
  removed: string[];
  /** Bans still in force that cover (or overlap) what was asked for. */
  stillCoveredBy: string[];
}

export interface BanResult {
  ok: boolean;
  reason?: string;
  /** When the new ban lifts, or null if permanent. */
  expiresTs?: number | null;
}

export interface BanOpts {
  reason?: string;
  rule?: string | null;
  auto?: boolean;
  now: number;
  /**
   * Manual bans only: how long the ban lasts, or null/omitted for permanent.
   * Auto-bans take their length from the escalation policy instead.
   */
  durationMs?: number | null;
  /** Skip rewriting/reloading nginx now (caller will sync() once). */
  deferSync?: boolean;
}

/**
 * Coordinates the ban list and its enforcement, applying safety rules: never
 * ban a private/Docker address or anything on the threat exception list (so you
 * cannot lock yourself out by trusting your own IP), including via a CIDR that
 * covers one, and never ban an absurdly broad range.
 *
 * Auto-bans expire and escalate: each repeat offence moves the target to the
 * next duration in the policy, and past the end of the list it is permanent.
 */
export class BanService {
  #store: BanStore;
  #enforcer: BanEnforcer;
  #isException: (ip: string) => boolean;
  #durationsHours: () => number[];
  #log: (msg: string, extra?: unknown) => void;
  /** Recent operator unbans, target -> when. Read per log line, so cached. */
  #lifts: Map<string, number> | null = null;

  constructor(
    store: BanStore,
    enforcer: BanEnforcer,
    isException: (ip: string) => boolean,
    log: (msg: string, extra?: unknown) => void = () => {},
    /** Auto-ban length per strike, in hours. Empty means auto-bans are permanent. */
    durationsHours: () => number[] = () => [],
  ) {
    this.#store = store;
    this.#enforcer = enforcer;
    this.#isException = isException;
    this.#log = log;
    this.#durationsHours = durationsHours;
  }

  get canReload(): boolean {
    return this.#enforcer.canReload;
  }

  get canWrite(): boolean {
    return this.#enforcer.canWrite;
  }

  get status(): EnforcerStatus {
    return this.#enforcer.status;
  }

  list(now = Date.now()): Ban[] {
    return this.#store.list(now);
  }

  async ban(ip: string, opts: BanOpts): Promise<BanResult> {
    if (!isValidBanTarget(ip)) return { ok: false, reason: "not a valid IP or CIDR" };
    // A bare IPv6 address is widened to its /64: clients rotate privacy
    // addresses within that prefix, so a single-address ban does nothing.
    // Use an explicit "addr/128" to ban one address only. The checks below
    // run on the widened range, since that is what nginx will deny.
    const target = ipv6Subnet(ip.trim()) ?? ip.trim();

    const prefix = prefixLength(target);
    if (prefix && prefix.bits < (prefix.v6 ? MIN_PREFIX_V6 : MIN_PREFIX_V4)) {
      return { ok: false, reason: "range is too broad to ban" };
    }
    if (this.#isException(target)) {
      return { ok: false, reason: "range includes an address on the exception list" };
    }
    if (classifyIp(target) === "private" || overlapsPrivate(target)) {
      return { ok: false, reason: "refusing to ban a private address" };
    }

    let expiresTs: number | null;
    let strikes = 1;
    if (opts.auto) {
      const prev = this.#store.strikes(target);
      const remembered = prev && opts.now - prev.lastTs < STRIKE_MEMORY_MS;
      strikes = (remembered ? prev.strikes : 0) + 1;
      const hours = this.#durationsHours()[strikes - 1];
      expiresTs = hours === undefined ? null : opts.now + hours * HOUR_MS;
    } else {
      expiresTs = opts.durationMs ? opts.now + opts.durationMs : null;
    }

    if (!this.#store.add(target, { ...opts, expiresTs, strikes })) {
      return { ok: false, reason: "not a valid IP or CIDR" };
    }
    if (opts.auto) this.#store.recordStrike(target, strikes, opts.now);
    else this.#forgetLift(target); // the operator has changed their mind
    if (!opts.deferSync) await this.sync({ urgent: !opts.auto });
    if (opts.auto) {
      this.#log("auto-banned IP", { ip: target, rule: opts.rule, strikes, expiresTs });
    }
    return { ok: true, expiresTs };
  }

  /**
   * Lift a ban. Its strike history goes too: an operator unbanning by hand is
   * usually correcting a false positive, which should not count against the
   * address next time.
   *
   * The lift is remembered so auto-ban does not put the ban straight back on
   * the strength of traffic logged before it (including the 403s nginx sent
   * the client while it was banned). New misbehaviour still counts.
   *
   * With `covering`, every ban that covers the target goes too, e.g. the /24
   * or /64 an address sits in; without it those are reported back instead.
   */
  async unban(
    ip: string,
    opts: { now?: number; covering?: boolean } = {},
  ): Promise<UnbanResult> {
    const now = opts.now ?? Date.now();
    const target = ip.trim();
    // A bare IPv6 address was stored as its /64 — remove that entry too.
    const candidates = new Set([target, ipv6Subnet(target)].filter(Boolean) as string[]);
    if (opts.covering) for (const b of this.covering(target)) candidates.add(b);

    const removed: string[] = [];
    for (const t of candidates) {
      if (this.#store.has(t, now)) removed.push(t);
      this.#store.remove(t);
      this.#store.clearStrikes(t);
    }
    for (const t of new Set([...candidates, ...removed])) this.#recordLift(t, now);
    await this.sync({ urgent: removed.length > 0 });
    return { removed, stillCoveredBy: this.covering(target) };
  }

  /** Bans in force that cover or overlap an IP or range. */
  covering(target: string): string[] {
    const t = target.trim();
    if (!isValidBanTarget(t)) return [];
    return this.#store.ips().filter((b) => b === t || rangesOverlap(t, b));
  }

  /**
   * When the operator last lifted a ban on this actor (an address or an IPv6
   * /64), or null. Auto-ban must not act on evidence older than this.
   */
  liftedAt(actor: string): number | null {
    const lifts = this.#liftMap();
    const direct = lifts.get(actor) ?? null;
    const net = ipv6Subnet(actor);
    const viaNet = net ? (lifts.get(net) ?? null) : null;
    if (direct === null) return viaNet;
    return viaNet === null ? direct : Math.max(direct, viaNet);
  }

  #liftMap(): Map<string, number> {
    this.#lifts ??= this.#store.lifts(Date.now() - LIFT_MEMORY_MS);
    return this.#lifts;
  }

  #recordLift(target: string, now: number): void {
    this.#store.recordLift(target, now);
    // Reload from the store, which also drops lifts too old to matter.
    this.#lifts = this.#store.lifts(now - LIFT_MEMORY_MS);
  }

  #forgetLift(target: string): void {
    this.#store.clearLift(target);
    this.#lifts?.delete(target);
  }

  /** Lift bans whose time is up, rewriting nginx only if any were. */
  async sweep(now = Date.now()): Promise<number> {
    const lifted = this.#store.removeExpired(now);
    if (lifted) {
      this.#log("lifted expired bans", { lifted });
      await this.sync();
    }
    return lifted;
  }

  /** See BanStore.hitsSinceBan. */
  hitsSinceBan(since24h: number) {
    return this.#store.hitsSinceBan(since24h);
  }

  /** Queue an nginx reload even if no snippet changed (e.g. after fixing a fault). */
  requestReload(): void {
    this.#enforcer.requestReload();
  }

  /** True if this exact IP/CIDR is currently banned. */
  has(ip: string): boolean {
    return this.#store.has(ip.trim());
  }

  /**
   * Build a checker that reports whether an IP is covered by the ban list
   * (exact match or within a banned CIDR). Captures the list once, so callers
   * can test many IPs cheaply within a single request.
   */
  checker(): (ip: string) => boolean {
    const ips = this.#store.ips();
    const exact = new Set(ips.filter((i) => !i.includes("/")));
    const cidrs = ips.filter((i) => i.includes("/"));
    return (ip: string) =>
      exact.has(ip) || (cidrs.length > 0 && ipMatchesAny(ip, cidrs));
  }

  /**
   * Re-materialise the nginx snippet from the current list. `urgent` (an
   * operator's own ban or unban) skips the reload rate limit, which exists
   * for bursts of automatic bans.
   */
  async sync(opts: { urgent?: boolean } = {}): Promise<void> {
    await this.#enforcer.sync(this.#store.ips(), opts);
  }

  /**
   * Wait (up to `timeoutMs`) for any queued nginx reload to finish, so an
   * operator action can report whether it has actually taken effect.
   */
  async waitForReload(timeoutMs: number): Promise<void> {
    await this.#enforcer.waitIdle(timeoutMs);
  }
}
