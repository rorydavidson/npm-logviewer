import fs from "node:fs";
import Fastify from "fastify";
import cookie from "@fastify/cookie";
import fastifyStatic from "@fastify/static";
import { loadConfig } from "./config.js";
import { Store } from "./store/store.js";
import { NpmDb } from "./npm/npmDb.js";
import { HostMap } from "./npm/hostMap.js";
import { Watcher } from "./ingest/watcher.js";
import { Settings } from "./store/settings.js";
import { Mailer } from "./threats/mailer.js";
import { BlockedPaths } from "./threats/blockedPaths.js";
import { InstantBanner } from "./threats/instantBan.js";
import { SuggestionService } from "./suggestions/service.js";
import { ThreatEngine } from "./threats/engine.js";
import { BanStore } from "./bans/store.js";
import { BanEnforcer } from "./bans/enforcer.js";
import { BanService } from "./bans/service.js";
import { rangesOverlap } from "./ingest/networks.js";
import { geoDataDate } from "./ingest/geo.js";
import { registerRoutes, type AppCtx } from "./api/routes.js";
import { registerSecurityHeaders } from "./security/headers.js";

async function main(): Promise<void> {
  const config = loadConfig();
  const app = Fastify({
    logger: { level: process.env.LOG_LEVEL ?? "info" },
    // Behind NPM the real client IP comes via X-Forwarded-For; trusting NPM
    // (and only NPM) lets the login rate limiter key on the actual client.
    trustProxy: config.trustProxy,
  });

  registerSecurityHeaders(app, { hsts: config.secureCookie });
  await app.register(cookie);

  const store = new Store(config.stateDbPath);
  const npm = new NpmDb(config.npmDbPath);
  const hosts = new HostMap(npm);
  hosts.startAutoRefresh();

  const watcher = new Watcher(store, config.logsDir, config.backfillDays);

  const settings = new Settings(store.db);
  const mailer = new Mailer({ apiKey: config.resendApiKey, from: config.alertFrom });
  const engine = new ThreatEngine(
    store.db,
    settings,
    mailer,
    (msg, extra) => app.log.info({ ...(extra as object) }, msg),
    config.siteUrl,
    (id) => hosts.label(id),
  );

  // Ban list: detection feeds it, an nginx deny snippet enforces it.
  const banStore = new BanStore(store.db);
  const banEnforcer = new BanEnforcer({
    customDir: config.nginxCustomDir,
    dockerSocket: config.dockerSocket,
    npmContainer: config.npmContainer,
    log: (msg, extra) => app.log.info({ ...(extra as object) }, msg),
  });
  const bans = new BanService(
    banStore,
    banEnforcer,
    (target) => (engine.getConfig().exceptions ?? []).some((e) => rangesOverlap(target, e)),
    (msg, extra) => app.log.info({ ...(extra as object) }, msg),
    () => engine.getConfig().autoBan.durationsHours,
  );
  engine.setBanService(bans);
  // Reconcile the nginx snippet with the full stored list on boot, then
  // periodically. The reconcile is a no-op (no write, no reload) when the file
  // already matches, so it cheaply self-heals a stale or unwritten file once
  // permissions are corrected.
  bans.sync().catch((err) => app.log.warn({ err }, "initial ban sync failed"));
  const banReconcile = setInterval(() => {
    bans.sync().catch((err) => app.log.warn({ err }, "ban reconcile failed"));
  }, 5 * 60_000);
  banReconcile.unref();
  // Lift expired bans promptly; a no-op (no write, no reload) when none are due.
  const banSweep = setInterval(() => {
    bans.sweep().catch((err) => app.log.warn({ err }, "ban expiry sweep failed"));
  }, 60_000);
  banSweep.unref();

  // Never-served paths: an nginx 444 snippet. Instant bans: clients that hit
  // a blocked path or an instant-ban rule are banned as their lines arrive.
  const blockedPaths = new BlockedPaths(() => engine.getConfig(), banEnforcer);
  blockedPaths.apply().catch((err) => app.log.warn({ err }, "blocked paths sync failed"));
  const instantBans = new InstantBanner(
    store.db,
    () => engine.getConfig(),
    bans,
    blockedPaths,
    (msg, extra) => app.log.info({ ...(extra as object) }, msg),
  );
  watcher.on("access-entry", (e) => instantBans.handle(e));

  // Daily rule suggestions: opt-in, emailed, applied only when accepted.
  const suggestions = new SuggestionService({
    db: store.db,
    settings,
    mailer,
    getConfig: () => engine.getConfig(),
    setConfig: (cfg) => engine.setConfig(cfg),
    onConfigChanged: () => {
      instantBans.refresh();
      void engine.evaluate();
    },
    siteUrl: config.siteUrl,
    log: (msg, extra) => app.log.info({ ...(extra as object) }, msg),
  });
  suggestions.start();

  const ctx: AppCtx = {
    config,
    store,
    npm,
    hosts,
    watcher,
    engine,
    mailer,
    bans,
    blockedPaths,
    instantBans,
    suggestions,
  };
  await registerRoutes(app, ctx);

  // Serve the built frontend if present (single-container deployment).
  if (fs.existsSync(config.webDir)) {
    await app.register(fastifyStatic, { root: config.webDir, wildcard: false });
    // SPA fallback: anything not matched and not an API call returns index.html.
    app.setNotFoundHandler((req, reply) => {
      if (req.url.startsWith("/api/")) {
        return reply.code(404).send({ error: "not found" });
      }
      return reply.sendFile("index.html");
    });
  }

  // Kick off ingestion (backfill + watch) without blocking server start.
  watcher.start().catch((err) => app.log.error({ err }, "watcher failed to start"));
  watcher.on("ingest-error", ({ file, err }) =>
    app.log.warn({ file, err }, "ingest error"),
  );

  // Background threat detection: evaluates a rolling window every minute and
  // emails alerts (via Resend) when findings reach the configured severity.
  engine.start();

  // Daily retention prune to the configured backfill window.
  if (config.backfillDays > 0) {
    const prune = setInterval(() => {
      const removed = store.pruneBefore(Date.now() - config.backfillDays * 86_400_000);
      if (removed) app.log.info({ removed }, "pruned old rows");
    }, 86_400_000);
    prune.unref();
  }

  const shutdown = async (signal: string) => {
    app.log.info({ signal }, "shutting down");
    hosts.stop();
    engine.stop();
    suggestions.stop();
    await watcher.stop();
    // Ban anything still queued so a restart does not let it slip through.
    await instantBans.flush().catch(() => {});
    await banEnforcer.settle().catch(() => {});
    await app.close();
    store.close();
    npm.close();
    process.exit(0);
  };
  process.on("SIGTERM", () => void shutdown("SIGTERM"));
  process.on("SIGINT", () => void shutdown("SIGINT"));

  await app.listen({ port: config.port, host: config.host });
  app.log.info(
    {
      logsDir: config.logsDir,
      npmDb: config.npmDbPath,
      siteUrl: config.siteUrl || "(unset)",
      emailAlerts: config.resendApiKey ? "enabled" : "disabled",
      // File write date: the refresh date when built with a MaxMind licence
      // key, otherwise just when the image was built.
      geoipDataWritten: geoDataDate() ?? "(unknown)",
    },
    "nginx-logviewer ready",
  );
  if (config.resendApiKey && !config.siteUrl) {
    app.log.warn(
      "SITE_URL is not set, so alert emails will not include dashboard links. " +
        "Add SITE_URL to the container environment (not just .env).",
    );
  }
}

main().catch((err) => {
  console.error("fatal startup error", err);
  process.exit(1);
});
