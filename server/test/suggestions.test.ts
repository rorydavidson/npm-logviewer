import { describe, it, expect, beforeEach, afterEach } from "vitest";
import { Store } from "../src/store/store.js";
import { Settings } from "../src/store/settings.js";
import { defaultConfig } from "../src/threats/detectors.js";
import { parseCrsRestrictedFiles, type Fetcher } from "../src/suggestions/sources.js";
import { SuggestionService } from "../src/suggestions/service.js";
import type { Mailer } from "../src/threats/mailer.js";
import type { ThreatConfig } from "../src/threats/types.js";

const CRS = `# Apache
.htaccess
# comment line
.dockerenv
.boto
weird entry with spaces
%bad
.terraform/
`;

describe("parseCrsRestrictedFiles", () => {
  it("keeps plain fragments and drops comments and unsafe lines", () => {
    expect(parseCrsRestrictedFiles(CRS)).toEqual([".htaccess", ".dockerenv", ".boto", ".terraform/"]);
  });
});

function okFetcher(body: string, etag = '"v1"'): Fetcher & { calls: number } {
  const f = (async () => {
    f.calls++;
    return { status: 200, headers: { get: () => etag }, text: async () => body };
  }) as unknown as Fetcher & { calls: number };
  f.calls = 0;
  return f;
}

const failingFetcher: Fetcher = async () => {
  throw new Error("network down");
};

class FakeMailer {
  sent: Array<{ to: string; subject: string; text: string }> = [];
  configured = true;
  async send(to: string, subject: string, text: string) {
    this.sent.push({ to, subject, text });
    return { ok: true };
  }
}

describe("SuggestionService", () => {
  let store: Store;
  let settings: Settings;
  let cfg: ThreatConfig;
  let mailer: FakeMailer;
  let changed: number;
  const now = Date.now();

  const log = (uri: string, client: string, status = 404, ago = 60_000) =>
    store.db
      .prepare(
        `INSERT INTO access_log (source, ts, status, method, scheme, host, uri, client, client_net)
         VALUES ('x', ?, ?, 'GET', 'https', 'example.com', ?, ?, ?)`,
      )
      .run(now - ago, status, uri, client, client);

  const ban = (ip: string) =>
    store.db.prepare(`INSERT INTO ban_strike (ip, strikes, last_ts) VALUES (?, 1, ?)`).run(ip, now);

  function service(fetcher: Fetcher = okFetcher(CRS)) {
    return new SuggestionService({
      db: store.db,
      settings,
      mailer: mailer as unknown as Mailer,
      getConfig: () => cfg,
      setConfig: (c) => {
        cfg = c;
      },
      onConfigChanged: () => {
        changed++;
      },
      siteUrl: "https://logs.example.test",
      log: () => {},
      fetcher,
    });
  }

  beforeEach(() => {
    store = new Store(":memory:");
    settings = new Settings(store.db);
    cfg = defaultConfig();
    cfg.suggestions = { enabled: true, email: true };
    cfg.alertEmail = "ops@example.test";
    mailer = new FakeMailer();
    changed = 0;
  });
  afterEach(() => store.close());

  it("suggests a trusted-list fragment that is hitting you uncaught", async () => {
    log("/app/.dockerenv", "198.51.100.1");
    log("/.dockerenv?x=1", "198.51.100.2");
    const svc = service();
    const run = await svc.run(now);
    expect(run.ok).toBe(true);
    const [s] = svc.list();
    expect(s).toMatchObject({ pattern: "%.dockerenv%", source: "crs-restricted-files", status: "pending" });
    expect(s?.evidence).toMatchObject({ hits: 2, actors: 2 });
  });

  it("ignores list entries nobody has requested and ones your rules already catch", async () => {
    log("/.env", "198.51.100.1"); // caught by the default exploit-path rule
    log("/.htaccess", "198.51.100.1"); // not in the defaults
    const svc = service();
    await svc.run(now);
    expect(svc.list().map((s) => s.pattern)).toEqual(["%.htaccess%"]);
  });

  it("never suggests something an app on this instance serves", async () => {
    log("/.boto", "198.51.100.1");
    log("/static/.boto", "203.0.113.9", 200, 3 * 86_400_000);
    const svc = service();
    await svc.run(now);
    expect(svc.list()).toHaveLength(0);
  });

  it("mines paths that only banned clients probe", async () => {
    for (let i = 1; i <= 6; i++) {
      log("/cgi-mod/phpinfo.php", `198.51.100.${i}`);
      ban(`198.51.100.${i}`);
    }
    const svc = service();
    await svc.run(now);
    const [s] = svc.list();
    expect(s).toMatchObject({ pattern: "%/phpinfo.php%", source: "local" });
    expect(s?.evidence.flaggedShare).toBe(1);
  });

  it("does not mine ordinary 404s or paths mostly hit by unflagged clients", async () => {
    for (let i = 1; i <= 8; i++) {
      log("/favicon.ico", `198.51.100.${i}`);
      ban(`198.51.100.${i}`);
      log("/old-blog-post", `203.0.113.${i}`); // ordinary visitors with a dead link
    }
    const svc = service();
    await svc.run(now);
    expect(svc.list()).toHaveLength(0);
  });

  it("emails a digest of new suggestions once", async () => {
    log("/.dockerenv", "198.51.100.1");
    const svc = service();
    await svc.run(now);
    await svc.run(now + 1);
    expect(mailer.sent).toHaveLength(1);
    expect(mailer.sent[0]?.subject).toContain("1 suggested detection rule");
    expect(mailer.sent[0]?.text).toContain("https://logs.example.test/threats#suggestions");
    expect(mailer.sent[0]?.text).toContain("Nothing has been changed");
  });

  it("applies an accepted suggestion and never re-suggests a decided one", async () => {
    log("/.dockerenv", "198.51.100.1");
    log("/.htaccess", "198.51.100.1");
    const svc = service();
    await svc.run(now);
    const byPattern = new Map(svc.list().map((s) => [s.pattern, s.id]));

    expect(await svc.decide([byPattern.get("%.dockerenv%")!], "accept")).toBe(1);
    await svc.decide([byPattern.get("%.htaccess%")!], "dismiss");
    expect(cfg.rules.badPaths?.patterns).toContain("%.dockerenv%");
    expect(cfg.rules.badPaths?.patterns).not.toContain("%.htaccess%");
    expect(changed).toBe(1);

    await svc.run(now + 1);
    expect(svc.list()).toHaveLength(0);
    expect(svc.list("all").map((s) => s.status).sort()).toEqual(["accepted", "dismissed"]);
  });

  it("falls back to the last good list when a fetch fails", async () => {
    log("/.dockerenv", "198.51.100.1");
    await service().run(now - 86_400_000); // caches the list
    store.db.exec(`DELETE FROM rule_suggestion`);
    const svc = service(failingFetcher);
    const run = await svc.run(now);
    expect(run.ok).toBe(false);
    expect(run.sources[0]).toMatchObject({ error: "network down", entries: 4 });
    expect(svc.list().map((s) => s.pattern)).toEqual(["%.dockerenv%"]);
  });

  it("rejects a list that suddenly parses to nothing", async () => {
    const svc = service(okFetcher("<html>error page</html>"));
    const run = await svc.run(now);
    expect(run.sources[0]?.error).toContain("format may have changed");
  });
});
