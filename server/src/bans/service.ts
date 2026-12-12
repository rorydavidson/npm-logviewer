import { BanStore, isValidBanTarget, type Ban } from "./store.js";
import type { BanEnforcer, EnforcerStatus } from "./enforcer.js";
import {
  classifyIp,
  ipMatchesAny,
  ipv6Subnet,
  overlapsPrivate,
  prefixLength,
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
    if (!opts.deferSync) await this.sync();
    if (opts.auto) {
      this.#log("auto-banned IP", { ip: target, rule: opts.rule, strikes, expiresTs });
    }
    return { ok: true, expiresTs };
  }

  /**
   * Lift a ban. Its strike history goes too: an operator unbanning by hand is
   * usually correcting a false positive, which should not count against the
   * address next time.
   */
  async unban(ip: string): Promise<void> {
    const target = ip.trim();
    // A bare IPv6 address was stored as its /64 — remove that entry too.
    for (const t of [target, ipv6Subnet(target)]) {
      if (!t) continue;
      this.#store.remove(t);
      this.#store.clearStrikes(t);
    }
    await this.sync();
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

  /** Re-materialise the nginx snippet from the current list. */
  async sync(): Promise<void> {
    await this.#enforcer.sync(this.#store.ips());
  }
}
