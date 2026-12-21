import { describe, it, expect, beforeEach, afterEach, vi } from "vitest";
import fs from "node:fs";
import http from "node:http";
import os from "node:os";
import path from "node:path";
import { Store } from "../src/store/store.js";
import { Settings } from "../src/store/settings.js";
import { Mailer } from "../src/threats/mailer.js";
import { ThreatEngine } from "../src/threats/engine.js";
import { BanStore } from "../src/bans/store.js";
import { BanEnforcer } from "../src/bans/enforcer.js";
import { BanService } from "../src/bans/service.js";
import { BlockedPaths } from "../src/threats/blockedPaths.js";
import { InstantBanner } from "../src/threats/instantBan.js";
import { defaultConfig } from "../src/threats/detectors.js";
import type { ThreatConfig } from "../src/threats/types.js";
import type { AccessEntry } from "../src/types.js";

const MIN = 60_000;

function entry(over: Partial<AccessEntry>): AccessEntry {
  return {
    hostId: 1, source: "proxy-host-1_access.log", ts: Date.now() - MIN, status: 404,
    upstreamStatus: 404, cacheStatus: null, method: "GET", scheme: "https",
    host: "example.com", uri: "/", client: "45.137.21.50", bytes: 0, gzip: null,
    sentTo: null, userAgent: "Mozilla/5.0", referer: "-", ...over,
  };
}

/** Enough for the default detectors to raise two findings (404 scan + exploit path). */
function attack(client: string, ts = Date.now() - MIN): AccessEntry[] {
  const rows: AccessEntry[] = [];
  for (let i = 0; i < 35; i++) rows.push(entry({ client, ts, uri: `/m-${i}` }));
  rows.push(entry({ client, ts, uri: "/.env" }));
  return rows;
}

function service(store: Store, dir: string) {
  const enforcer = new BanEnforcer({ customDir: dir, dockerSocket: "/nonexistent.sock", npmContainer: "", log: () => {} });
  return new BanService(new BanStore(store.db), enforcer, () => false);
}

describe("unban sticks against auto-ban", () => {
  let store: Store;
  let dir: string;
  let bans: BanService;
  let engine: ThreatEngine;

  beforeEach(() => {
    vi.useFakeTimers({ toFake: ["Date"] });
    store = new Store(":memory:");
    dir = fs.mkdtempSync(path.join(os.tmpdir(), "unban-"));
    bans = service(store, dir);
    engine = new ThreatEngine(store.db, new Settings(store.db), new Mailer({ apiKey: "", from: "x@y.z" }));
    engine.setBanService(bans);
    const cfg = engine.getConfig();
    cfg.autoBan = { ...cfg.autoBan, enabled: true, minSeverity: "high", minFindings: 2, minScore: 12 };
    engine.setConfig(cfg);
  });
  afterEach(() => {
    vi.useRealTimers();
    store.close();
    fs.rmSync(dir, { recursive: true, force: true });
  });

  it("does not re-ban on the next cycle from evidence logged before the unban", async () => {
    const ip = "45.137.21.50";
    store.insertAccessBatch(attack(ip));
    await engine.evaluate();
    expect(bans.has(ip)).toBe(true);

    const r = await bans.unban(ip);
    expect(r.removed).toEqual([ip]);
    // While banned, nginx answered it with 403s; those are logged too.
    store.insertAccessBatch(attack(ip, Date.now()).map((e) => ({ ...e, status: 403 })));
    vi.setSystemTime(Date.now() + MIN);
    await engine.evaluate();
    expect(bans.has(ip)).toBe(false);
  });

  it("bans again for fresh misbehaviour once the window is past the unban", async () => {
    const ip = "45.137.21.51";
    store.insertAccessBatch(attack(ip));
    await engine.evaluate();
    await bans.unban(ip);

    const windowMs = engine.getConfig().windowMinutes * MIN;
    vi.setSystemTime(Date.now() + windowMs + MIN);
    store.insertAccessBatch(attack(ip, Date.now() - 1000));
    await engine.evaluate();
    expect(bans.has(ip)).toBe(true);
  });

  it("forgets the unban when the operator bans by hand again", async () => {
    const ip = "45.137.21.52";
    await bans.ban(ip, { now: Date.now() });
    await bans.unban(ip);
    expect(bans.liftedAt(ip)).not.toBeNull();
    await bans.ban(ip, { now: Date.now() });
    expect(bans.liftedAt(ip)).toBeNull();
  });

  it("remembers the unban across a restart", async () => {
    const ip = "45.137.21.53";
    await bans.ban(ip, { now: Date.now() });
    await bans.unban(ip);
    expect(service(store, dir).liftedAt(ip)).not.toBeNull();
  });
});

describe("unban targets", () => {
  let store: Store;
  let dir: string;
  let bans: BanService;
  beforeEach(() => {
    store = new Store(":memory:");
    dir = fs.mkdtempSync(path.join(os.tmpdir(), "unban-"));
    bans = service(store, dir);
  });
  afterEach(() => {
    store.close();
    fs.rmSync(dir, { recursive: true, force: true });
  });
  const denyFile = () => fs.readFileSync(path.join(dir, "proxylogs-bans.conf"), "utf8");

  it("reports a range ban that still covers the address, and lifts it on request", async () => {
    await bans.ban("203.0.113.0/24", { now: Date.now() });
    const plain = await bans.unban("203.0.113.5");
    expect(plain.removed).toEqual([]);
    expect(plain.stillCoveredBy).toEqual(["203.0.113.0/24"]);
    expect(denyFile()).toContain("deny 203.0.113.0/24;");

    const all = await bans.unban("203.0.113.5", { covering: true });
    expect(all.removed).toEqual(["203.0.113.0/24"]);
    expect(all.stillCoveredBy).toEqual([]);
    expect(denyFile()).not.toContain("203.0.113.0/24");
  });

  it("lifts the /64 a bare IPv6 address was banned as", async () => {
    await bans.ban("2a00:23c5:1234:5678::9", { now: Date.now() });
    const r = await bans.unban("2a00:23c5:1234:5678::9");
    expect(r.removed).toEqual(["2a00:23c5:1234:5678::/64"]);
    expect(denyFile()).not.toContain("2a00:23c5");
    // Any address in that /64 counts as forgiven.
    expect(bans.liftedAt("2a00:23c5:1234:5678:aaaa::1")).not.toBeNull();
  });
});

describe("instant bans after an unban", () => {
  let store: Store;
  let dir: string;
  let bans: BanService;
  let instant: InstantBanner;
  beforeEach(() => {
    store = new Store(":memory:");
    dir = fs.mkdtempSync(path.join(os.tmpdir(), "unban-"));
    const cfg: ThreatConfig = defaultConfig();
    const enforcer = new BanEnforcer({ customDir: dir, dockerSocket: "/nonexistent.sock", npmContainer: "", log: () => {} });
    bans = new BanService(new BanStore(store.db), enforcer, () => false);
    instant = new InstantBanner(store.db, () => cfg, bans, new BlockedPaths(() => cfg, enforcer));
  });
  afterEach(() => {
    instant.stop();
    store.close();
    fs.rmSync(dir, { recursive: true, force: true });
  });

  it("drops a ban queued before the unban and ignores late-ingested older lines", async () => {
    const ip = "198.51.100.40";
    await bans.ban(ip, { now: Date.now() });
    const before = Date.now() - 1000;
    instant.handle(entry({ client: ip, uri: "/.env", ts: before }));
    await bans.unban(ip);
    await instant.flush();
    expect(bans.has(ip)).toBe(false);

    instant.handle(entry({ client: ip, uri: "/.env", ts: before }));
    await instant.flush();
    expect(bans.has(ip)).toBe(false);

    // New exploit traffic after the unban is still acted on.
    instant.handle(entry({ client: ip, uri: "/.env", ts: Date.now() + 1000 }));
    await instant.flush();
    expect(bans.has(ip)).toBe(true);
  });
});

describe("urgent reloads", () => {
  let dir: string;
  let server: http.Server;
  let reloads: number[];
  beforeEach(async () => {
    dir = fs.mkdtempSync(path.join(os.tmpdir(), "urg-"));
    reloads = [];
    let n = 0;
    server = http.createServer((req, res) => {
      req.resume();
      req.on("end", () => {
        const url = req.url ?? "";
        if (url === "/containers/json") return res.end(JSON.stringify([{ Id: "abc", Names: ["/npm-app"] }]));
        if (/\/containers\/[^/]+\/exec$/.test(url)) return res.end(JSON.stringify({ Id: `e${++n}` }));
        if (/\/exec\/[^/]+\/start$/.test(url)) {
          reloads.push(Date.now());
          return res.end("nginx: configuration file /etc/nginx/nginx.conf test is successful\n");
        }
        res.statusCode = 404;
        res.end("{}");
      });
    });
    await new Promise<void>((r) => server.listen(path.join(dir, "d.sock"), r));
  });
  afterEach(async () => {
    server.closeAllConnections();
    await new Promise((r) => server.close(r));
    fs.rmSync(dir, { recursive: true, force: true });
  });

  it("skips the reload gap for an operator's change but not for automatic ones", async () => {
    const enforcer = new BanEnforcer({
      customDir: path.join(dir, "c"), dockerSocket: path.join(dir, "d.sock"),
      npmContainer: "npm-app", log: () => {}, minReloadGapMs: 60_000,
    });
    await enforcer.sync(["198.51.100.1"]);
    await enforcer.waitIdle(2_000);
    const first = reloads.length;
    expect(first).toBeGreaterThan(0);

    await enforcer.sync(["198.51.100.1", "198.51.100.2"]); // automatic: waits out the gap
    await enforcer.waitIdle(300);
    expect(enforcer.status.pending).toBe(true);
    expect(reloads.length).toBe(first);

    await enforcer.sync(["198.51.100.1"], { urgent: true }); // operator unban: now
    await enforcer.waitIdle(2_000);
    expect(enforcer.status.pending).toBe(false);
    expect(enforcer.status.ok).toBe(true);
    expect(reloads.length).toBeGreaterThan(first);
    await enforcer.settle();
  });
});
