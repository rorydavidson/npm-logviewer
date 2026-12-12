import type { DB } from "../store/db.js";
import type { Settings } from "../store/settings.js";
import type { Mailer } from "../threats/mailer.js";
import type { ThreatConfig } from "../threats/types.js";
import { blockedPathsRegex, requestPath } from "../threats/blockedPaths.js";
import { likeAnyMatcher } from "../threats/likeMatch.js";
import {
  SOURCE_BY_ID,
  SOURCES,
  loadSources,
  type Fetcher,
  type Ref,
  type SourceEntry,
  type SourceState,
} from "./sources.js";

const DAY = 86_400_000;
/** Traffic examined for evidence. */
const EVIDENCE_DAYS = 7;
/**
 * Any sign in this long that a path exists here rules it out: a success, a
 * redirect, or 401/405 (an endpoint that wants a login or another method).
 * 403 is not counted because that is what nginx returns to banned clients.
 */
const SAFETY_DAYS = 14;
const RUN_EVERY_MS = DAY;
const CHECK_EVERY_MS = 60 * 60_000;
/** Pending suggestions with no fresh evidence for this long are dropped. */
const STALE_MS = 30 * DAY;
const MAX_NEW_PER_RUN = 25;
/** Rows read for evidence; bounds memory if logs are enormous. */
const MAX_PAIRS = 500_000;

/** Your-own-logs candidates need this many distinct actors... */
const LOCAL_MIN_ACTORS = 5;
/** ...of which at least this share have been banned at some point. */
const LOCAL_MIN_FLAGGED_SHARE = 0.6;

/**
 * Paths real browsers and crawlers request that often 404 on perfectly
 * healthy sites. Suggesting these would ban ordinary visitors.
 */
const ORDINARY_404 = [
  /^\/favicon\./,
  /^\/apple-touch-icon/,
  /^\/robots\.txt$/,
  /^\/sitemap[^/]*\.xml$/,
  /^\/ads\.txt$/,
  /^\/app-ads\.txt$/,
  /^\/humans\.txt$/,
  /^\/security\.txt$/,
  /^\/\.well-known\//,
  /^\/manifest\.(json|webmanifest)$/,
  /^\/site\.webmanifest$/,
  /^\/browserconfig\.xml$/,
  /^\/service-worker\.js$/,
  /^\/sw\.js$/,
];

const SAFE_PATH = /^\/[A-Za-z0-9._~\-/]{3,150}$/;

export type SuggestionStatus = "pending" | "accepted" | "dismissed";

export interface Evidence {
  hits: number;
  actors: number;
  /** Share of those actors ProxyLogs has banned at some point (local only). */
  flaggedShare?: number;
  samples: string[];
  lastTs: number;
  /** What the source says this is, e.g. the CVEs that use this path. */
  refs?: Ref[];
}

export interface Suggestion {
  id: number;
  target: "badPaths";
  pattern: string;
  source: string;
  reason: string;
  evidence: Evidence;
  status: SuggestionStatus;
  createdTs: number;
  updatedTs: number;
}

export interface RunStatus {
  ts: number;
  ok: boolean;
  error: string | null;
  added: number;
  sources: SourceState[];
}

interface Candidate {
  pattern: string;
  source: string;
  reason: string;
  evidence: Evidence;
}

interface PathStat {
  hits: number;
  actors: Set<string>;
  lastTs: number;
}

export interface SuggestionDeps {
  db: DB;
  settings: Settings;
  mailer: Mailer;
  getConfig: () => ThreatConfig;
  setConfig: (cfg: ThreatConfig) => void;
  /** Called after an accepted suggestion changes the config. */
  onConfigChanged: () => Promise<void> | void;
  siteUrl: string;
  log: (msg: string, extra?: unknown) => void;
  fetcher?: Fetcher;
}

/**
 * Once a day: cross-reference trusted lists of never-legitimate paths with
 * this instance's own traffic, and mine the traffic for paths only attackers
 * ask for. Anything that is hitting you and not yet caught becomes a pending
 * suggestion, the operator is emailed a digest, and nothing changes until a
 * suggestion is accepted in the UI.
 *
 * Accepting is deliberately not possible from the email: mail scanners open
 * links to check them, which would approve things nobody looked at.
 */
export class SuggestionService {
  #d: SuggestionDeps;
  #timer: NodeJS.Timeout | null = null;
  #running: Promise<RunStatus> | null = null;

  constructor(deps: SuggestionDeps) {
    this.#d = deps;
  }

  get lastRun(): RunStatus | null {
    return this.#d.settings.getJSON<RunStatus>("suggest_last_run");
  }

  get running(): boolean {
    return this.#running !== null;
  }

  start(): void {
    const tick = () => {
      if (!this.#d.getConfig().suggestions.enabled) return;
      const last = this.lastRun?.ts ?? 0;
      if (Date.now() - last >= RUN_EVERY_MS) void this.run();
    };
    setTimeout(tick, 5 * 60_000).unref();
    this.#timer = setInterval(tick, CHECK_EVERY_MS);
    this.#timer.unref();
  }

  stop(): void {
    if (this.#timer) clearInterval(this.#timer);
    this.#timer = null;
  }

  /** Run now (one at a time). */
  run(now = Date.now()): Promise<RunStatus> {
    this.#running ??= this.#run(now).finally(() => {
      this.#running = null;
    });
    return this.#running;
  }

  async #run(now: number): Promise<RunStatus> {
    const { settings, log } = this.#d;
    let status: RunStatus;
    try {
      const { entries, states } = await loadSources(settings, now, this.#d.fetcher);
      const candidates = this.#investigate(entries, now);
      const added = this.#store(candidates, now);
      this.#expireStale(now);
      status = {
        ts: now,
        ok: states.every((s) => !s.error),
        error: states.find((s) => s.error)?.error ?? null,
        added,
        sources: states,
      };
      log("rule suggestions run", { candidates: candidates.length, added });
      await this.#emailDigest();
    } catch (err) {
      status = {
        ts: now,
        ok: false,
        error: err instanceof Error ? err.message : String(err),
        added: 0,
        sources: [],
      };
      log("rule suggestions run failed", { err: status.error });
    }
    settings.setJSON("suggest_last_run", status);
    return status;
  }

  // --- investigation -------------------------------------------------------

  #investigate(lists: Map<string, SourceEntry[]>, now: number): Candidate[] {
    const cfg = this.#d.getConfig();
    const known = new Set((cfg.rules.badPaths?.patterns ?? []).map((p) => p.toLowerCase()));
    const decided = this.#decidedPatterns();
    const covered = this.#coverage(cfg);

    const failing = this.#failingPaths(now - EVIDENCE_DAYS * DAY);
    const served = this.#servedPaths(now - SAFETY_DAYS * DAY);
    const servedList = [...served];

    // Only paths not already caught are worth suggesting anything for.
    const open = new Map<string, PathStat>();
    for (const [path, stat] of failing) if (!covered(path)) open.set(path, stat);

    const out: Candidate[] = [];
    const claimed = new Set<string>();

    // 1. Trusted lists: a listed fragment that is hitting you uncaught.
    const openPaths = [...open.keys()];
    for (const [sourceId, list] of lists) {
      const src = SOURCE_BY_ID.get(sourceId);
      if (!src) continue;
      for (const entry of list) {
        const frag = entry.fragment;
        const pattern = `%${frag}%`;
        if (known.has(pattern) || decided.has(pattern)) continue;
        const paths = openPaths.filter((p) => p.includes(frag));
        // Nothing new: either unused here or already covered by an earlier suggestion.
        if (!paths.some((p) => !claimed.has(p))) continue;
        // Something on this instance legitimately serves it: never suggest.
        if (servedList.some((p) => p.includes(frag))) continue;
        const evidence = this.#evidence(paths, open);
        if (entry.refs?.length) evidence.refs = entry.refs.slice(0, 5);
        out.push({ pattern, source: sourceId, reason: src.describe(entry), evidence });
        for (const p of paths) claimed.add(p);
      }
    }

    // 2. Your own logs: a path many actors probe, that never succeeds, and
    //    that mostly comes from clients already banned for something else.
    const flagged = this.#flaggedActors();
    for (const [path, stat] of open) {
      if (claimed.has(path)) continue;
      if (stat.actors.size < LOCAL_MIN_ACTORS) continue;
      if (!SAFE_PATH.test(path) || ORDINARY_404.some((re) => re.test(path))) continue;
      if (served.has(path)) continue;
      let flaggedCount = 0;
      for (const a of stat.actors) if (flagged.has(a)) flaggedCount++;
      const share = flaggedCount / stat.actors.size;
      if (share < LOCAL_MIN_FLAGGED_SHARE) continue;

      const pattern = this.#localPattern(path, servedList);
      if (known.has(pattern) || decided.has(pattern)) continue;
      const matches = likeAnyMatcher([pattern]);
      const paths = [...open.keys()].filter((p) => !claimed.has(p) && matches(p));
      for (const p of paths) claimed.add(p);
      const evidence = this.#evidence(paths, open);
      out.push({
        pattern,
        source: "local",
        reason: `Requested by ${evidence.actors} different clients, never served on any host, ${Math.round(share * 100)}% of them already banned`,
        evidence: { ...evidence, flaggedShare: share },
      });
    }

    // Most widespread first; dedupe in case two routes produced one pattern.
    const seen = new Set<string>();
    return out
      .sort((a, b) => b.evidence.actors - a.evidence.actors || b.evidence.hits - a.evidence.hits)
      .filter((c) => !seen.has(c.pattern) && seen.add(c.pattern));
  }

  /**
   * A file name with an extension generalises to any directory (scanners try
   * `/phpinfo.php`, `/admin/phpinfo.php`, ...), unless something on this
   * instance serves that name somewhere; otherwise the exact path.
   */
  #localPattern(path: string, servedList: string[]): string {
    const base = path.slice(path.lastIndexOf("/") + 1);
    if (base.length >= 5 && base.includes(".") && !servedList.some((p) => p.endsWith(`/${base}`))) {
      return `%/${base}%`;
    }
    return `%${path}%`;
  }

  #evidence(paths: string[], stats: Map<string, PathStat>): Evidence {
    const actors = new Set<string>();
    let hits = 0;
    let lastTs = 0;
    for (const p of paths) {
      const s = stats.get(p);
      if (!s) continue;
      hits += s.hits;
      lastTs = Math.max(lastTs, s.lastTs);
      for (const a of s.actors) actors.add(a);
    }
    const samples = [...paths].sort((a, b) => (stats.get(b)?.hits ?? 0) - (stats.get(a)?.hits ?? 0));
    return { hits, actors: actors.size, samples: samples.slice(0, 5), lastTs };
  }

  /** Is a path already caught by the exploit-path rule or blocked paths? */
  #coverage(cfg: ThreatConfig): (path: string) => boolean {
    const bad = likeAnyMatcher(cfg.rules.badPaths?.enabled ? (cfg.rules.badPaths.patterns ?? []) : []);
    const src = blockedPathsRegex(cfg.blockedPaths.patterns);
    const blocked = src && (cfg.blockedPaths.block || cfg.blockedPaths.autoBan) ? new RegExp(src, "i") : null;
    return (path) => bad(path) || (blocked?.test(requestPath(path)) ?? false);
  }

  /** Failed requests by path (query dropped, lower-cased) and actor. */
  #failingPaths(from: number): Map<string, PathStat> {
    const rows = this.#d.db
      .prepare(
        `SELECT lower(CASE WHEN instr(uri, '?') > 0 THEN substr(uri, 1, instr(uri, '?') - 1) ELSE uri END) AS path,
                COALESCE(client_net, client) AS actor, COUNT(*) AS hits, MAX(ts) AS lastTs
           FROM access_log
          WHERE ts >= ? AND status >= 400 AND client != ''
          GROUP BY path, actor
          LIMIT ${MAX_PAIRS}`,
      )
      .all(from) as unknown as Array<{ path: string; actor: string; hits: number; lastTs: number }>;
    const out = new Map<string, PathStat>();
    for (const r of rows) {
      let s = out.get(r.path);
      if (!s) {
        s = { hits: 0, actors: new Set(), lastTs: 0 };
        out.set(r.path, s);
      }
      s.hits += r.hits;
      s.actors.add(r.actor);
      s.lastTs = Math.max(s.lastTs, r.lastTs);
    }
    return out;
  }

  /** Paths that returned a success or redirect on any host. */
  #servedPaths(from: number): Set<string> {
    const rows = this.#d.db
      .prepare(
        `SELECT DISTINCT lower(CASE WHEN instr(uri, '?') > 0 THEN substr(uri, 1, instr(uri, '?') - 1) ELSE uri END) AS path
           FROM access_log WHERE ts >= ? AND (status < 400 OR status IN (401, 405))`,
      )
      .all(from) as unknown as Array<{ path: string }>;
    return new Set(rows.map((r) => r.path));
  }

  /** Actors (IPv4 or IPv6 /64) banned now or auto-banned within strike memory. */
  #flaggedActors(): Set<string> {
    const rows = this.#d.db
      .prepare(`SELECT ip FROM banned_ip UNION SELECT ip FROM ban_strike`)
      .all() as unknown as Array<{ ip: string }>;
    return new Set(rows.map((r) => r.ip));
  }

  #decidedPatterns(): Set<string> {
    const rows = this.#d.db
      .prepare(`SELECT pattern FROM rule_suggestion WHERE status != 'pending'`)
      .all() as unknown as Array<{ pattern: string }>;
    return new Set(rows.map((r) => r.pattern.toLowerCase()));
  }

  // --- persistence ---------------------------------------------------------

  /** Upsert pending suggestions. Returns how many are new. */
  #store(candidates: Candidate[], now: number): number {
    const db = this.#d.db;
    const existing = db.prepare(`SELECT id, status FROM rule_suggestion WHERE target = 'badPaths' AND pattern = ?`);
    const insert = db.prepare(
      `INSERT INTO rule_suggestion (target, pattern, source, reason, evidence, created_ts, updated_ts)
       VALUES ('badPaths', @pattern, @source, @reason, @evidence, @now, @now)`,
    );
    const update = db.prepare(
      `UPDATE rule_suggestion SET reason = @reason, evidence = @evidence, updated_ts = @now WHERE id = @id`,
    );
    let added = 0;
    for (const c of candidates) {
      const row = existing.get(c.pattern) as { id: number; status: SuggestionStatus } | undefined;
      const params = { pattern: c.pattern, source: c.source, reason: c.reason, evidence: JSON.stringify(c.evidence), now };
      if (!row) {
        if (added >= MAX_NEW_PER_RUN) continue;
        insert.run(params);
        added++;
      } else if (row.status === "pending") {
        update.run({ reason: c.reason, evidence: params.evidence, now, id: row.id });
      }
    }
    return added;
  }

  #expireStale(now: number): void {
    this.#d.db
      .prepare(`DELETE FROM rule_suggestion WHERE status = 'pending' AND updated_ts < ?`)
      .run(now - STALE_MS);
  }

  list(status: SuggestionStatus | "all" = "pending"): Suggestion[] {
    const where = status === "all" ? "" : "WHERE status = ?";
    const rows = this.#d.db
      .prepare(
        `SELECT id, target, pattern, source, reason, evidence, status,
                created_ts AS createdTs, updated_ts AS updatedTs
           FROM rule_suggestion ${where}
          ORDER BY CASE status WHEN 'pending' THEN 0 ELSE 1 END, updated_ts DESC
          LIMIT 500`,
      )
      .all(...(status === "all" ? [] : [status])) as unknown as Array<Omit<Suggestion, "evidence"> & { evidence: string }>;
    return rows.map((r) => ({ ...r, evidence: JSON.parse(r.evidence) as Evidence }));
  }

  // --- decisions -----------------------------------------------------------

  /**
   * Apply accepted suggestions to the config in one save, and record the
   * decision for every id either way. Returns how many patterns were added.
   */
  async decide(ids: number[], action: "accept" | "dismiss", now = Date.now()): Promise<number> {
    const db = this.#d.db;
    const pick = db.prepare(`SELECT id, target, pattern FROM rule_suggestion WHERE id = ? AND status = 'pending'`);
    const mark = db.prepare(`UPDATE rule_suggestion SET status = ?, updated_ts = ? WHERE id = ?`);
    const rows = ids
      .map((id) => pick.get(id) as { id: number; target: string; pattern: string } | undefined)
      .filter((r): r is { id: number; target: string; pattern: string } => r !== undefined);
    if (!rows.length) return 0;

    let added = 0;
    if (action === "accept") {
      const cfg = this.#d.getConfig();
      const rule = cfg.rules.badPaths;
      if (rule) {
        const have = new Set((rule.patterns ?? []).map((p) => p.toLowerCase()));
        const next = [...(rule.patterns ?? [])];
        for (const r of rows) {
          if (r.target === "badPaths" && !have.has(r.pattern.toLowerCase())) {
            next.push(r.pattern);
            have.add(r.pattern.toLowerCase());
            added++;
          }
        }
        if (added) {
          this.#d.setConfig({ ...cfg, rules: { ...cfg.rules, badPaths: { ...rule, patterns: next } } });
          await this.#d.onConfigChanged();
        }
      }
    }
    const status: SuggestionStatus = action === "accept" ? "accepted" : "dismissed";
    for (const r of rows) mark.run(status, now, r.id);
    this.#d.log(`rule suggestions ${status}`, { count: rows.length, added });
    return added;
  }

  // --- email ---------------------------------------------------------------

  async #emailDigest(): Promise<void> {
    const { mailer, getConfig, db, siteUrl, log } = this.#d;
    const cfg = getConfig();
    if (!cfg.suggestions.email || !cfg.alertEmail || !mailer.configured) return;
    const fresh = this.list("pending").filter(
      (s) => (db.prepare(`SELECT notified FROM rule_suggestion WHERE id = ?`).get(s.id) as { notified: number }).notified === 0,
    );
    if (!fresh.length) return;

    const subject = `[ProxyLogs] ${fresh.length} suggested detection rule${fresh.length === 1 ? "" : "s"} to review`;
    const result = await mailer.send(
      cfg.alertEmail,
      subject,
      renderText(fresh, siteUrl),
      renderHtml(fresh, siteUrl),
    );
    if (result.ok) {
      const mark = db.prepare(`UPDATE rule_suggestion SET notified = 1 WHERE id = ?`);
      for (const s of fresh) mark.run(s.id);
      log("rule suggestion digest sent", { count: fresh.length });
    } else {
      log("rule suggestion digest failed", { error: result.error });
    }
  }
}

function plural(n: number, word: string): string {
  return `${n} ${word}${n === 1 ? "" : "s"}`;
}

function sourceLabel(id: string): string {
  return id === "local" ? "Your own logs" : (SOURCE_BY_ID.get(id)?.name ?? id);
}

function reviewLink(siteUrl: string): string | null {
  return siteUrl ? `${siteUrl}/threats#suggestions` : null;
}

function renderText(list: Suggestion[], siteUrl: string): string {
  const lines = [
    "ProxyLogs found attack paths hitting your hosts that your rules do not catch yet.",
    "Nothing has been changed. Review and accept or dismiss them in the dashboard.",
    "",
  ];
  for (const s of list) {
    lines.push(`• ${s.pattern}   (${sourceLabel(s.source)})`);
    lines.push(`    ${plural(s.evidence.hits, "request")} from ${plural(s.evidence.actors, "client")} in the last ${EVIDENCE_DAYS} days`);
    lines.push(`    e.g. ${s.evidence.samples.slice(0, 3).join(", ")}`);
    for (const r of s.evidence.refs ?? []) lines.push(`    ${r.id}: ${r.name}  ${r.url}`);
    lines.push(`    ${s.reason}`);
    lines.push("");
  }
  const link = reviewLink(siteUrl);
  lines.push(link ? `Review: ${link}` : "Open Threats → Suggestions in ProxyLogs to review. (Set SITE_URL for a direct link.)");
  lines.push("", `Sources: ${SOURCES.map((s) => `${s.name} (${s.licence}, ${s.homepage})`).join("; ")}`);
  return lines.join("\n");
}

function esc(s: string): string {
  return s.replace(/&/g, "&amp;").replace(/</g, "&lt;").replace(/>/g, "&gt;").replace(/"/g, "&quot;");
}

function refsHtml(refs: Ref[] | undefined): string {
  if (!refs?.length) return "";
  const links = refs
    .map((r) => `<a href="${esc(r.url)}" style="color:#2563eb;" title="${esc(r.name)}">${esc(r.id)}</a>`)
    .join(", ");
  return `<div style="margin-top:4px;font-family:-apple-system,Segoe UI,Roboto,Helvetica,Arial,sans-serif;">${links}</div>`;
}

function renderHtml(list: Suggestion[], siteUrl: string): string {
  const rows = list
    .map(
      (s) => `<tr>
        <td style="padding:8px 10px;border-bottom:1px solid #e5e7eb;font-family:monospace;font-size:13px;">${esc(s.pattern)}</td>
        <td style="padding:8px 10px;border-bottom:1px solid #e5e7eb;font-size:12px;color:#374151;">${esc(sourceLabel(s.source))}</td>
        <td style="padding:8px 10px;border-bottom:1px solid #e5e7eb;font-size:12px;color:#374151;white-space:nowrap;">${plural(s.evidence.hits, "request")} · ${plural(s.evidence.actors, "client")}</td>
        <td style="padding:8px 10px;border-bottom:1px solid #e5e7eb;font-family:monospace;font-size:11px;color:#6b7280;word-break:break-all;">${esc(s.evidence.samples.slice(0, 3).join(", "))}${refsHtml(s.evidence.refs)}</td>
      </tr>`,
    )
    .join("");
  const link = reviewLink(siteUrl);
  const button = link
    ? `<a href="${esc(link)}" style="display:inline-block;background:#2563eb;color:#fff;text-decoration:none;padding:9px 16px;border-radius:6px;font-size:14px;">Review suggestions</a>`
    : `<span style="color:#6b7280;font-size:13px;">Open Threats → Suggestions in ProxyLogs. Set SITE_URL for a direct link.</span>`;
  return `<!doctype html><html><body style="margin:0;background:#f3f4f6;font-family:-apple-system,Segoe UI,Roboto,Helvetica,Arial,sans-serif;color:#111827;">
  <table role="presentation" width="100%" cellpadding="0" cellspacing="0" style="padding:24px 0;"><tr><td align="center">
    <table role="presentation" width="680" cellpadding="0" cellspacing="0" style="max-width:680px;width:100%;background:#fff;border-radius:10px;padding:24px;"><tr><td>
      <h1 style="margin:0 0 4px;font-size:18px;">Suggested detection rules</h1>
      <p style="margin:0 0 16px;color:#6b7280;font-size:13px;">These attack paths hit your hosts in the last ${EVIDENCE_DAYS} days and are not caught by your rules yet. Nothing has been changed: accept or dismiss each one in the dashboard.</p>
      <table role="presentation" width="100%" cellpadding="0" cellspacing="0" style="border-collapse:collapse;">
        <tr style="text-align:left;font-size:11px;color:#6b7280;text-transform:uppercase;"><th style="padding:6px 10px;">Pattern</th><th style="padding:6px 10px;">Source</th><th style="padding:6px 10px;">Evidence</th><th style="padding:6px 10px;">Example paths</th></tr>
        ${rows}
      </table>
      <div style="margin-top:16px;">${button}</div>
      <p style="margin:20px 0 0;color:#9ca3af;font-size:11px;">Sources: ${SOURCES.map((s) => `${esc(s.name)} (${esc(s.licence)})`).join("; ")} and your own access logs. Turn these emails off in Threats → Settings.</p>
    </td></tr></table>
  </td></tr></table>
</body></html>`;
}
