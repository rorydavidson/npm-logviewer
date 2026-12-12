import { describe, it, expect, beforeEach, afterEach } from "vitest";
import { Store } from "../src/store/store.js";
import { Settings } from "../src/store/settings.js";
import { defaultConfig } from "../src/threats/detectors.js";
import { parseCrsRestrictedFiles, type Fetcher } from "../src/suggestions/sources.js";
import { extractTemplatePaths, isSpecificPath, normalisePath, TEMPLATES_PER_RUN } from "../src/suggestions/kev.js";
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

const KEV = JSON.stringify({
  vulnerabilities: [
    { cveID: "CVE-2024-0001", vulnerabilityName: "Acme Widget Command Injection", dateAdded: "2024-02-01" },
    { cveID: "CVE-2024-0002", vulnerabilityName: "Other Product Bug", dateAdded: "2024-03-01" },
    { cveID: "not-a-cve", vulnerabilityName: "junk" },
  ],
});
const NUCLEI_INDEX = [
  '{"ID":"CVE-2024-0001","Info":{},"file_path":"http/cves/2024/CVE-2024-0001.yaml"}',
  '{"ID":"CVE-2024-0003","Info":{},"file_path":"http/cves/2024/CVE-2024-0003.yaml"}',
  "not json",
].join("\n");
const TEMPLATE = `id: CVE-2024-0001
http:
  - method: GET
    path:
      - "{{BaseURL}}/acme/widget.cgi?cmd={{cmd}}"
      - "{{BaseURL}}/"
  - raw:
      - |
        POST /api/v1/users HTTP/1.1
        Host: {{Hostname}}
`;

type Body = string | Error;

/** Answers each known URL; `over` replaces a body (or makes it fail) by URL substring. */
function webFetcher(over: Record<string, Body> = {}): Fetcher & { urls: string[] } {
  const base: Record<string, Body> = {
    "restricted-files.data": CRS,
    "known_exploited_vulnerabilities.json": KEV,
    "nuclei-templates/main/cves.json": NUCLEI_INDEX,
    "CVE-2024-0001.yaml": TEMPLATE,
  };
  const f = (async (url: string) => {
    f.urls.push(url);
    const key = Object.keys(over).find((k) => url.includes(k)) ?? Object.keys(base).find((k) => url.includes(k));
    const body = key ? (over[key] ?? base[key]) : undefined;
    if (body instanceof Error) throw body;
    if (body === undefined) return { status: 404, headers: { get: () => null }, text: async () => "" };
    return { status: 200, headers: { get: () => '"v1"' }, text: async () => body };
  }) as unknown as Fetcher & { urls: string[] };
  f.urls = [];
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

  function service(fetcher: Fetcher = webFetcher()) {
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
    const svc = service(webFetcher({ "restricted-files.data": "<html>error page</html>" }));
    const run = await svc.run(now);
    expect(run.sources[0]?.error).toContain("format may have changed");
  });

  it("suggests a KEV exploit path that is hitting you, with its CVE", async () => {
    log("/acme/widget.cgi?cmd=id", "198.51.100.7");
    log("/api/v1/users", "198.51.100.7"); // generic, never suggested
    const svc = service();
    const run = await svc.run(now);
    expect(run.ok).toBe(true);
    const list = svc.list();
    expect(list.map((s) => s.pattern)).toEqual(["%/acme/widget.cgi%"]);
    expect(list[0]?.source).toBe("kev-nuclei");
    expect(list[0]?.reason).toContain("CVE-2024-0001");
    expect(list[0]?.evidence.refs?.[0]).toMatchObject({
      id: "CVE-2024-0001",
      name: "Acme Widget Command Injection",
      url: "https://nvd.nist.gov/vuln/detail/CVE-2024-0001",
    });
    expect(mailer.sent[0]?.text).toContain("CVE-2024-0001: Acme Widget Command Injection");
  });

  it("only fetches templates for CVEs in both lists, and caches them", async () => {
    const f = webFetcher();
    await service(f).run(now);
    // Everything comes from GitHub; cisa.gov blocks many hosting providers.
    expect(f.urls.every((u) => u.startsWith("https://raw.githubusercontent.com/"))).toBe(true);
    expect(f.urls.filter((u) => u.endsWith(".yaml"))).toEqual([
      "https://raw.githubusercontent.com/projectdiscovery/nuclei-templates/main/http/cves/2024/CVE-2024-0001.yaml",
    ]);
    const again = webFetcher();
    await service(again).run(now + 1);
    expect(again.urls.filter((u) => u.endsWith(".yaml"))).toHaveLength(0);
  });

  it("keeps cached exploit paths when CISA is unreachable", async () => {
    log("/acme/widget.cgi", "198.51.100.7");
    await service().run(now - 86_400_000);
    store.db.exec(`DELETE FROM rule_suggestion`);
    const svc = service(webFetcher({ "known_exploited_vulnerabilities.json": new Error("timeout") }));
    const run = await svc.run(now);
    expect(run.sources.find((s) => s.id === "kev-nuclei")?.error).toContain("CISA KEV: timeout");
    expect(svc.list().map((s) => s.pattern)).toEqual(["%/acme/widget.cgi%"]);
  });

  it("treats 401 and 405 as the path existing here", async () => {
    log("/acme/widget.cgi", "198.51.100.7");
    log("/acme/widget.cgi", "203.0.113.9", 401, 86_400_000);
    log("/.dockerenv", "198.51.100.7");
    log("/.dockerenv", "203.0.113.9", 405, 86_400_000);
    const svc = service();
    await svc.run(now);
    expect(svc.list()).toHaveLength(0);
  });

  it("fills a large template backlog over several runs", async () => {
    const n = TEMPLATES_PER_RUN + 10;
    const ids = Array.from({ length: n }, (_, i) => `CVE-2025-${String(10000 + i)}`);
    const kev = JSON.stringify({ vulnerabilities: ids.map((cveID) => ({ cveID, vulnerabilityName: cveID, dateAdded: "2025-01-01" })) });
    const index = ids.map((id) => JSON.stringify({ ID: id, file_path: `http/cves/2025/${id}.yaml` })).join("\n");
    const over = { "known_exploited_vulnerabilities.json": kev, "nuclei-templates/main/cves.json": index, ".yaml": TEMPLATE };
    const first = await service(webFetcher(over)).run(now);
    expect(first.sources.find((s) => s.id === "kev-nuclei")?.note).toContain(`${TEMPLATES_PER_RUN} of ${n}`);
    const second = await service(webFetcher(over)).run(now + 1);
    expect(second.sources.find((s) => s.id === "kev-nuclei")?.note).toBeNull();
  });
});

describe("Nuclei template paths", () => {
  it("normalises request targets and drops incomplete segments", () => {
    expect(normalisePath("/Zabbix/index_sso.php?x=1")).toBe("/zabbix/index_sso.php");
    expect(normalisePath("/photo/{{id}}.php")).toBeNull();
    expect(normalisePath("/wls-wsat/CoordinatorPortType/")).toBe("/wls-wsat/coordinatorporttype");
    expect(normalisePath("/jmx-console/.;/HtmlAdaptor")).toBeNull();
    expect(normalisePath("/a/../../etc/passwd")).toBeNull();
    expect(normalisePath("/./restapi/connection")).toBeNull();
  });

  it("rejects paths that ordinary apps also use", () => {
    for (const p of ["/", "/api/content", "/autodiscover", "/v1/api", "/rest/v0/users", "/index.php", "/wp-content/plugins", "/admin/login"]) {
      expect(isSpecificPath(p), p).toBe(false);
    }
    for (const p of ["/xml.cgi", "/geoserver/wfs", "/api/timelion/run", "/+cscot+/translation-table"]) {
      expect(isSpecificPath(p), p).toBe(true);
    }
  });

  it("reads both BaseURL paths and raw requests", () => {
    expect(extractTemplatePaths(TEMPLATE)).toEqual(["/acme/widget.cgi"]);
    expect(extractTemplatePaths("      GET /forms/taint.jsp HTTP/1.1\n      - '{{RootURL}}/geoserver/wfs?a=b'")).toEqual([
      "/geoserver/wfs",
      "/forms/taint.jsp",
    ]);
  });
});
