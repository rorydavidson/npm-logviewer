import { describe, it, expect, beforeEach, afterEach } from "vitest";
import fs from "node:fs";
import os from "node:os";
import path from "node:path";
import { DatabaseSync } from "../src/store/db.js";
import { Store } from "../src/store/store.js";
import { BanStore } from "../src/bans/store.js";
import { BanEnforcer } from "../src/bans/enforcer.js";
import { BanService } from "../src/bans/service.js";
import { BlockedPaths } from "../src/threats/blockedPaths.js";
import { InstantBanner } from "../src/threats/instantBan.js";
import { likeMatch } from "../src/threats/likeMatch.js";
import { defaultConfig } from "../src/threats/detectors.js";
import { sanitizeThreatConfig } from "../src/threats/validate.js";
import { rangesOverlap } from "../src/ingest/networks.js";
import type { ThreatConfig } from "../src/threats/types.js";
import type { AccessEntry } from "../src/types.js";

const HOUR = 3_600_000;
const DAY = 24 * HOUR;

describe("likeMatch", () => {
  it("follows SQLite LIKE semantics", () => {
    expect(likeMatch("/app/.env", "%/.env%")).toBe(true);
    expect(likeMatch("/APP/.ENV.bak", "%/.env%")).toBe(true);
    expect(likeMatch("/environment", "%/.env%")).toBe(false);
    expect(likeMatch("/dump.sql", "%.sql")).toBe(true);
    expect(likeMatch("/dump.sql?x=1", "%.sql")).toBe(false);
    expect(likeMatch("/sign-in", "%/sign_in%")).toBe(true); // _ is one character
    expect(likeMatch("/signin", "%/sign_in%")).toBe(false);
    expect(likeMatch("/q?a=1 UNION all SELECT 2", "%union%select%")).toBe(true);
    expect(likeMatch("/q?select union", "%union%select%")).toBe(false);
    expect(likeMatch("abc", "abc")).toBe(true);
    expect(likeMatch("abcd", "abc")).toBe(false);
    expect(likeMatch("anything", "%")).toBe(true);
  });

  it("does not overlap the first and last segments", () => {
    expect(likeMatch("ab", "ab%ab")).toBe(false);
    expect(likeMatch("abab", "ab%ab")).toBe(true);
  });

  it("stays fast on long hostile input", () => {
    const evil = "/" + "union".repeat(20_000);
    const start = performance.now();
    expect(likeMatch(evil, "%union%select%")).toBe(false);
    expect(performance.now() - start).toBeLessThan(200);
  });
});

function entry(over: Partial<AccessEntry>): AccessEntry {
  return {
    hostId: 1,
    source: "proxy-host-1_access.log",
    ts: Date.now(),
    status: 404,
    upstreamStatus: null,
    cacheStatus: null,
    method: "GET",
    scheme: "https",
    host: "example.com",
    uri: "/.env",
    client: "198.51.100.40",
    bytes: 0,
    gzip: null,
    sentTo: null,
    userAgent: "Mozilla/5.0",
    referer: "",
    ...over,
  };
}

function setup(durationsHours: number[] = []) {
  const store = new Store(":memory:");
  const dir = fs.mkdtempSync(path.join(os.tmpdir(), "instant-"));
  const cfg: ThreatConfig = defaultConfig();
  cfg.autoBan.durationsHours = durationsHours;
  const enforcer = new BanEnforcer({
    customDir: dir,
    dockerSocket: "/nonexistent.sock",
    npmContainer: "",
    log: () => {},
  });
  const bans = new BanService(
    new BanStore(store.db),
    enforcer,
    (t) => cfg.exceptions.some((e) => rangesOverlap(t, e)),
    () => {},
    () => cfg.autoBan.durationsHours,
  );
  const blocked = new BlockedPaths(() => cfg, enforcer);
  const instant = new InstantBanner(store.db, () => cfg, bans, blocked);
  return { store, dir, cfg, bans, instant };
}

describe("InstantBanner rules", () => {
  let t: ReturnType<typeof setup>;
  beforeEach(() => {
    t = setup();
  });
  afterEach(() => {
    t.instant.stop();
    t.store.close();
    fs.rmSync(t.dir, { recursive: true, force: true });
  });

  it("bans on the first known exploit path by default", async () => {
    expect(t.instant.activeRules).toEqual(["badPaths", "headerInjection"]);
    t.instant.handle(entry({}));
    await t.instant.flush();
    const [ban] = t.bans.list();
    expect(ban?.ip).toBe("198.51.100.40");
    expect(ban?.rule).toBe("badPaths");
    expect(ban?.reason).toBe("instant: Known exploit paths: /.env");
  });

  it("bans on an exploit payload in a header", async () => {
    t.instant.handle(entry({ uri: "/", userAgent: "${jndi:ldap://x/a}" }));
    await t.instant.flush();
    expect(t.bans.list()[0]?.rule).toBe("headerInjection");
  });

  it("leaves rules without instant ban to the engine", async () => {
    t.instant.handle(entry({ uri: "/search?q=1 union select 2" }));
    await t.instant.flush();
    expect(t.bans.list()).toHaveLength(0);
  });

  it("needs auto-ban to be enabled", async () => {
    t.cfg.autoBan.enabled = false;
    t.instant.refresh();
    t.instant.handle(entry({}));
    await t.instant.flush();
    expect(t.bans.list()).toHaveLength(0);
  });

  it("waits for the rule threshold within the window", async () => {
    t.cfg.rules.badPaths!.threshold = 3;
    t.instant.refresh();
    t.instant.handle(entry({ uri: "/.git/config" }));
    t.instant.handle(entry({ uri: "/.env" }));
    await t.instant.flush();
    expect(t.bans.list()).toHaveLength(0);
    t.instant.handle(entry({ uri: "/wp-login.php" }));
    await t.instant.flush();
    expect(t.bans.list()).toHaveLength(1);
  });

  it("groups IPv6 clients by /64 and bans the prefix", async () => {
    t.instant.handle(entry({ client: "2001:db8:1:2::a" }));
    t.instant.handle(entry({ client: "2001:db8:1:2::b" }));
    await t.instant.flush();
    expect(t.bans.list().map((b) => b.ip)).toEqual(["2001:db8:1:2::/64"]);
  });

  it("spares a client with an established good history", async () => {
    const now = Date.now();
    const ins = t.store.db.prepare(
      `INSERT INTO access_log (source, ts, status, method, scheme, host, uri, client, client_net)
       VALUES ('x', ?, 200, 'GET', 'https', 'example.com', '/', '198.51.100.40', '198.51.100.40')`,
    );
    for (let i = 0; i < 30; i++) ins.run(now - 2 * HOUR - i);
    t.instant.handle(entry({}), now);
    await t.instant.flush(now);
    expect(t.bans.list()).toHaveLength(0);
  });

  it("fills instantBan for rules saved before it existed", () => {
    const old = defaultConfig();
    delete old.rules.badPaths!.instantBan;
    delete old.rules.injection!.instantBan;
    const clean = sanitizeThreatConfig(old);
    expect(clean.rules.badPaths?.instantBan).toBe(true);
    expect(clean.rules.injection?.instantBan).toBe(false);
    // Rules that cannot match a single line get no flag at all.
    expect(clean.rules.flood?.instantBan).toBeUndefined();
  });

  it("sanitises ban durations", () => {
    const raw = defaultConfig();
    raw.autoBan.durationsHours = [0, -5, 12.7, 999_999, "x" as unknown as number];
    expect(sanitizeThreatConfig(raw).autoBan.durationsHours).toEqual([12, 87_600]);
  });
});

describe("ban expiry and escalation", () => {
  let t: ReturnType<typeof setup>;
  beforeEach(() => {
    t = setup([24, 168]);
  });
  afterEach(() => {
    t.instant.stop();
    t.store.close();
    fs.rmSync(t.dir, { recursive: true, force: true });
  });

  const IP = "198.51.100.77";

  it("lengthens each repeat auto-ban, then makes it permanent", async () => {
    let now = Date.now();
    await t.bans.ban(IP, { auto: true, now });
    expect(t.bans.list(now)[0]).toMatchObject({ strikes: 1, expiresTs: now + 24 * HOUR });

    now += 25 * HOUR;
    expect(await t.bans.sweep(now)).toBe(1);
    expect(t.bans.list(now)).toHaveLength(0);
    expect(fs.readFileSync(path.join(t.dir, "proxylogs-bans.conf"), "utf8")).not.toContain(IP);

    await t.bans.ban(IP, { auto: true, now });
    expect(t.bans.list(now)[0]).toMatchObject({ strikes: 2, expiresTs: now + 168 * HOUR });

    now += 169 * HOUR;
    await t.bans.sweep(now);
    await t.bans.ban(IP, { auto: true, now });
    expect(t.bans.list(now)[0]).toMatchObject({ strikes: 3, expiresTs: null });
  });

  it("forgets strikes after 90 quiet days", async () => {
    let now = Date.now();
    await t.bans.ban(IP, { auto: true, now });
    now += 91 * DAY;
    await t.bans.sweep(now);
    await t.bans.ban(IP, { auto: true, now });
    expect(t.bans.list(now)[0]?.strikes).toBe(1);
  });

  it("clears strikes on a manual unban", async () => {
    const now = Date.now();
    await t.bans.ban(IP, { auto: true, now });
    await t.bans.unban(IP);
    await t.bans.ban(IP, { auto: true, now });
    expect(t.bans.list(now)[0]?.strikes).toBe(1);
  });

  it("does not treat an expired ban as in force before the sweep", async () => {
    const now = Date.now();
    await t.bans.ban(IP, { auto: true, now: now - 25 * HOUR });
    expect(t.bans.list(now)).toHaveLength(0);
    expect(t.bans.checker()(IP)).toBe(false);
  });

  it("keeps manual bans permanent unless given a duration", async () => {
    const now = Date.now();
    await t.bans.ban("198.51.100.1", { now });
    await t.bans.ban("198.51.100.2", { now, durationMs: 2 * HOUR });
    const byIp = new Map(t.bans.list(now).map((b) => [b.ip, b]));
    expect(byIp.get("198.51.100.1")?.expiresTs).toBeNull();
    expect(byIp.get("198.51.100.2")?.expiresTs).toBe(now + 2 * HOUR);
  });

  it("keeps the start of a ban still in force when it is changed", async () => {
    const now = Date.now();
    await t.bans.ban(IP, { auto: true, now: now - HOUR });
    await t.bans.ban(IP, { now, durationMs: null }); // "Keep": make it permanent
    expect(t.bans.list(now)[0]).toMatchObject({ createdTs: now - HOUR, expiresTs: null, auto: false });
  });

  it("counts requests turned away since the ban", async () => {
    const now = Date.now();
    await t.bans.ban(IP, { auto: true, now: now - HOUR });
    const ins = t.store.db.prepare(
      `INSERT INTO access_log (source, ts, status, method, scheme, host, uri, client, client_net)
       VALUES ('x', ?, 403, 'GET', 'https', 'example.com', '/', ?, ?)`,
    );
    ins.run(now - 2 * HOUR, IP, IP); // before the ban: not counted
    ins.run(now - 30 * 60_000, IP, IP);
    ins.run(now - 10 * 60_000, IP, IP);
    const hits = t.bans.hitsSinceBan(now - DAY).get(IP);
    expect(hits).toMatchObject({ hits: 2, hits24h: 2, lastHitTs: now - 10 * 60_000 });
  });
});

describe("ban expiry migration", () => {
  it("gives existing auto-bans an expiry and a strike, leaving manual ones permanent", () => {
    const dir = fs.mkdtempSync(path.join(os.tmpdir(), "ban-migrate-"));
    const file = path.join(dir, "state.db");
    const db = new DatabaseSync(file);
    db.exec(`CREATE TABLE banned_ip (
      ip TEXT PRIMARY KEY, reason TEXT NOT NULL DEFAULT '', rule TEXT,
      auto INTEGER NOT NULL DEFAULT 0, created_ts INTEGER NOT NULL)`);
    const now = Date.now();
    const ins = db.prepare(`INSERT INTO banned_ip (ip, auto, created_ts) VALUES (?, ?, ?)`);
    ins.run("198.51.100.1", 1, now - 60 * DAY); // old: gets a day of grace
    ins.run("198.51.100.2", 1, now - DAY); // recent: 30 days from its ban
    ins.run("198.51.100.3", 0, now - 60 * DAY); // manual: stays permanent
    db.close();

    const store = new Store(file);
    const bans = new BanStore(store.db);
    const byIp = new Map(bans.list(now).map((b) => [b.ip, b]));
    expect(byIp.get("198.51.100.1")!.expiresTs! - now).toBeGreaterThanOrEqual(DAY - 5_000);
    expect(byIp.get("198.51.100.1")!.expiresTs! - now).toBeLessThanOrEqual(DAY + 5_000);
    expect(byIp.get("198.51.100.2")?.expiresTs).toBe(now - DAY + 30 * DAY);
    expect(byIp.get("198.51.100.3")?.expiresTs).toBeNull();
    expect(bans.strikes("198.51.100.1")?.strikes).toBe(1);
    expect(bans.strikes("198.51.100.3")).toBeNull();
    store.close();
    // Opening again is a no-op.
    const again = new Store(file);
    again.close();
    fs.rmSync(dir, { recursive: true, force: true });
  });
});
