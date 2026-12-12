import { fetchText, type LoadCtx, type LoadResult, type Ref, type SourceEntry } from "./sources.js";

/**
 * Exploit paths for CVEs that CISA has confirmed are exploited in the wild.
 *
 * CISA's KEV catalogue says which CVEs matter; it has no request details.
 * ProjectDiscovery's Nuclei templates hold the HTTP requests that exercise
 * each CVE, so the paths come from there. Only CVEs in both are used.
 *
 * Templates are fetched one by one, so they are cached for good and only
 * missing or old ones are fetched, a limited number per run. The first fill
 * therefore takes a few days; after that a run fetches only newly listed CVEs.
 */

// CISA's own GitHub copy of the catalogue. Same data as the cisa.gov feed, but
// cisa.gov's CDN refuses many hosting-provider IP ranges with a 403.
const KEV_URL = "https://raw.githubusercontent.com/cisagov/kev-data/main/known_exploited_vulnerabilities.json";
const NUCLEI_RAW = "https://raw.githubusercontent.com/projectdiscovery/nuclei-templates/main/";
const NUCLEI_INDEX_URL = `${NUCLEI_RAW}cves.json`;

const MAX_LIST_BYTES = 8_000_000;
const MAX_TEMPLATE_BYTES = 256_000;
/** Template fetches per run; politeness towards GitHub and a bounded run time. */
export const TEMPLATES_PER_RUN = 250;
const CONCURRENCY = 6;
/** Re-check a cached template after this long in case it was fixed upstream. */
const TEMPLATE_TTL_MS = 90 * 86_400_000;

interface KevInfo {
  name: string;
  added: string;
}

interface TemplateInfo {
  paths: string[];
  ts: number;
}

interface KevCache {
  kevEtag: string | null;
  indexEtag: string | null;
  /** CISA KEV entries, by CVE id. */
  kev: Record<string, KevInfo>;
  /** Nuclei HTTP template file, by CVE id. */
  nuclei: Record<string, string>;
  /** Paths extracted from each fetched template, by CVE id. */
  templates: Record<string, TemplateInfo>;
  fetchedTs: number | null;
}

function emptyCache(): KevCache {
  return { kevEtag: null, indexEtag: null, kev: {}, nuclei: {}, templates: {}, fetchedTs: null };
}

const CVE_ID = /^CVE-\d{4}-\d{4,}$/;
const TEMPLATE_FILE = /^http\/[A-Za-z0-9._\-/]+\.yaml$/;

export function parseKev(text: string): Record<string, KevInfo> {
  const json = JSON.parse(text) as { vulnerabilities?: Array<Record<string, unknown>> };
  const out: Record<string, KevInfo> = {};
  for (const v of json.vulnerabilities ?? []) {
    const id = typeof v.cveID === "string" ? v.cveID : "";
    if (!CVE_ID.test(id)) continue;
    out[id] = {
      name: String(v.vulnerabilityName ?? `${v.vendorProject ?? ""} ${v.product ?? ""}`).slice(0, 200),
      added: /^\d{4}-\d{2}-\d{2}$/.test(String(v.dateAdded)) ? String(v.dateAdded) : "",
    };
  }
  return out;
}

/** Nuclei cves.json: one JSON object per line with ID and file_path. HTTP templates only. */
export function parseNucleiIndex(text: string): Record<string, string> {
  const out: Record<string, string> = {};
  for (const line of text.split("\n")) {
    if (!line.trim()) continue;
    try {
      const row = JSON.parse(line) as { ID?: unknown; file_path?: unknown };
      if (typeof row.ID === "string" && CVE_ID.test(row.ID) && typeof row.file_path === "string" && TEMPLATE_FILE.test(row.file_path)) {
        out[row.ID] = row.file_path;
      }
    } catch {
      // A malformed line loses one CVE, not the list.
    }
  }
  return out;
}

/**
 * Path segments that say nothing about the target on their own. A path made
 * only of these (`/api/v1/users`, `/admin/login`) would also match ordinary
 * traffic to apps you run, so it is never suggested.
 */
const GENERIC_SEGMENTS = new Set(
  (
    "api rest admin administrator login logout signin auth oauth account accounts user users " +
    "index home main default content contents static assets public resources js css img images " +
    "app apps web www data service services upload uploads file files cgi-bin bin mobile include " +
    "includes search test portal console dashboard config settings system manager management " +
    "wp-content wp-includes wp-admin plugins plugin themes theme modules module components " +
    "graphql json xml query action actions servlet webservices ajax configs status health info " +
    "version metrics debug"
  ).split(" "),
);

const PATH_CHARS = /^\/[a-z0-9._~\-/+]+$/;

/**
 * Is a request path distinctive enough to mean "this exploit" by itself?
 * Needs at least one non-generic segment of 4+ characters, and a lone segment
 * must look like a file (`/xml.cgi`), since `/autodiscover` and the like are
 * real endpoints on plenty of servers.
 */
export function isSpecificPath(path: string): boolean {
  if (path.length < 6 || path.length > 150 || !PATH_CHARS.test(path)) return false;
  if (path.includes("..") || path.includes("//") || path.includes("/./")) return false;
  const segs = path.split("/").filter(Boolean);
  if (segs.length === 1 && !/\.[a-z0-9]{2,5}$/.test(segs[0]!)) return false;
  return segs.some(
    (s) =>
      s.length >= 4 &&
      !GENERIC_SEGMENTS.has(s) &&
      !/^v\d+$/.test(s) &&
      !/^(index|default|home|main|login)\.[a-z0-9]+$/.test(s),
  );
}

/** Reduce a template's request target to a plain path we can match on. */
export function normalisePath(raw: string): string | null {
  let p = raw;
  let cutAtVariable = false;
  for (let i = 0; i < p.length; i++) {
    const c = p[i]!;
    if (c === "?" || c === "#" || c === '"' || c === "'" || c === " " || c === "\t") {
      p = p.slice(0, i);
      break;
    }
    if (c === "{" && p[i + 1] === "{") {
      p = p.slice(0, i);
      cutAtVariable = true;
      break;
    }
  }
  // `/x/{{rand}}.jsp` or `/x/abc{{n}}`: the segment is incomplete, so drop it.
  if (cutAtVariable && !p.endsWith("/")) p = p.slice(0, p.lastIndexOf("/") + 1);
  p = p.toLowerCase().replace(/\/+$/, "");
  return isSpecificPath(p) ? p : null;
}

const BASE_URL_LINE = /\{\{(?:BaseURL|RootURL)\}\}(\/[^\s"']*)/g;
const RAW_REQUEST_LINE = /^\s*(?:GET|POST|PUT|HEAD|DELETE|PATCH|OPTIONS)\s+(\/\S*)\s+HTTP\/\d/gm;

/** Request paths from a Nuclei template, both `{{BaseURL}}/…` and raw requests. */
export function extractTemplatePaths(yaml: string): string[] {
  const out = new Set<string>();
  for (const re of [BASE_URL_LINE, RAW_REQUEST_LINE]) {
    re.lastIndex = 0;
    for (const m of yaml.matchAll(re)) {
      const p = normalisePath(m[1]!);
      if (p) out.add(p);
    }
  }
  return [...out].slice(0, 20);
}

async function pool<T>(items: T[], size: number, fn: (item: T) => Promise<void>): Promise<void> {
  let next = 0;
  const worker = async () => {
    while (next < items.length) await fn(items[next++]!);
  };
  await Promise.all(Array.from({ length: Math.min(size, items.length) }, worker));
}

export async function loadKevNuclei({ settings, now, fetcher, cacheKey }: LoadCtx): Promise<LoadResult> {
  const cache: KevCache = { ...emptyCache(), ...settings.getJSON<KevCache>(cacheKey) };
  const errors: string[] = [];

  // 1. The two indexes. Either failing keeps its last good copy.
  try {
    const res = await fetchText(fetcher, KEV_URL, cache.kevEtag, MAX_LIST_BYTES);
    if (res) {
      const kev = parseKev(res.text);
      if (!Object.keys(kev).length) throw new Error("KEV catalogue parsed to nothing; format may have changed");
      cache.kev = kev;
      cache.kevEtag = res.etag;
    }
  } catch (err) {
    errors.push(`CISA KEV: ${err instanceof Error ? err.message : String(err)}`);
  }
  try {
    const res = await fetchText(fetcher, NUCLEI_INDEX_URL, cache.indexEtag, MAX_LIST_BYTES);
    if (res) {
      const nuclei = parseNucleiIndex(res.text);
      if (!Object.keys(nuclei).length) throw new Error("Nuclei index parsed to nothing; format may have changed");
      cache.nuclei = nuclei;
      cache.indexEtag = res.etag;
    }
  } catch (err) {
    errors.push(`Nuclei index: ${err instanceof Error ? err.message : String(err)}`);
  }

  // 2. Templates for KEV CVEs, newest listings first, a limited number per run.
  const wanted = Object.keys(cache.kev)
    .filter((id) => cache.nuclei[id])
    .sort((a, b) => (cache.kev[b]!.added || "").localeCompare(cache.kev[a]!.added || ""));
  const due = wanted
    .filter((id) => {
      const t = cache.templates[id];
      return !t || now - t.ts > TEMPLATE_TTL_MS;
    })
    .slice(0, TEMPLATES_PER_RUN);

  let failed = 0;
  await pool(due, CONCURRENCY, async (id) => {
    try {
      const res = await fetchText(fetcher, NUCLEI_RAW + cache.nuclei[id], null, MAX_TEMPLATE_BYTES, 15_000);
      if (res) cache.templates[id] = { paths: extractTemplatePaths(res.text), ts: now };
    } catch {
      failed++;
    }
  });
  if (failed) errors.push(`${failed} exploit templates could not be fetched; retrying next run`);

  // Drop templates for CVEs that left either list.
  const keep = new Set(wanted);
  for (const id of Object.keys(cache.templates)) if (!keep.has(id)) delete cache.templates[id];

  const anyIndexOk = errors.every((e) => !e.startsWith("CISA") && !e.startsWith("Nuclei index"));
  if (anyIndexOk) cache.fetchedTs = now;
  settings.setJSON(cacheKey, cache);

  // 3. One entry per path, listing every CVE that uses it.
  const byPath = new Map<string, Ref[]>();
  for (const id of wanted) {
    const t = cache.templates[id];
    if (!t) continue;
    const info = cache.kev[id]!;
    const ref: Ref = { id, name: info.name, url: `https://nvd.nist.gov/vuln/detail/${id}`, added: info.added };
    for (const p of t.paths) {
      const refs = byPath.get(p) ?? [];
      refs.push(ref);
      byPath.set(p, refs);
    }
  }
  const entries: SourceEntry[] = [...byPath].map(([fragment, refs]) => ({ fragment, refs }));

  const cached = wanted.filter((id) => cache.templates[id]).length;
  return {
    entries,
    state: {
      fetchedTs: cache.fetchedTs,
      error: errors.length ? errors.join("; ") : null,
      note:
        cached < wanted.length
          ? `${cached} of ${wanted.length} exploit templates downloaded so far; the rest follow over the next runs`
          : null,
      entries: entries.length,
    },
  };
}
