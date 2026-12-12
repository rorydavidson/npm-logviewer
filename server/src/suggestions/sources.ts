import type { Settings } from "../store/settings.js";
import { loadKevNuclei } from "./kev.js";

/**
 * Trusted, machine-readable lists the daily job cross-references against
 * your own traffic. Fixed here on purpose: the URLs are not configurable, so
 * nothing in a saved setting can point the job at an arbitrary host.
 *
 * Only public lists are ever fetched; nothing about this instance is sent.
 */

/** Something an entry is evidence of, e.g. a CVE. */
export interface Ref {
  id: string;
  name: string;
  url: string;
  /** When it was published or listed, YYYY-MM-DD. */
  added?: string;
}

/** One request-path fragment a source says attackers use. */
export interface SourceEntry {
  fragment: string;
  refs?: Ref[];
}

export interface SourceState {
  id: string;
  /** Last successful fetch (or unchanged-check), epoch ms. */
  fetchedTs: number | null;
  /** Last attempt's error, if it failed. The last good copy was used. */
  error: string | null;
  /** Informational, e.g. progress of a first-time download. */
  note?: string | null;
  entries: number;
}

export interface LoadResult {
  entries: SourceEntry[];
  state: Omit<SourceState, "id">;
}

export interface LoadCtx {
  settings: Settings;
  now: number;
  fetcher: Fetcher;
  /** Settings key this source may keep its cache under. */
  cacheKey: string;
}

export interface SourceDef {
  id: string;
  name: string;
  homepage: string;
  licence: string;
  /** Hosts contacted, for the docs and the UI. */
  hosts: string[];
  load: (ctx: LoadCtx) => Promise<LoadResult>;
  /** One-line reason shown with a suggestion from this source. */
  describe: (entry: SourceEntry) => string;
}

export type Fetcher = (
  url: string,
  init: { headers: Record<string, string>; signal: AbortSignal },
) => Promise<{ status: number; headers: { get(name: string): string | null }; text(): Promise<string> }>;

const TIMEOUT_MS = 20_000;

/**
 * GET a text resource with an optional ETag. Returns null when unchanged.
 * Throws on any failure, including a body over `maxBytes`.
 */
export async function fetchText(
  fetcher: Fetcher,
  url: string,
  etag: string | null,
  maxBytes: number,
  timeoutMs = TIMEOUT_MS,
): Promise<{ text: string; etag: string | null } | null> {
  const headers: Record<string, string> = { Accept: "text/plain, application/json" };
  if (etag) headers["If-None-Match"] = etag;
  const res = await fetcher(url, { headers, signal: AbortSignal.timeout(timeoutMs) });
  if (res.status === 304 && etag) return null;
  if (res.status !== 200) throw new Error(`HTTP ${res.status} from ${new URL(url).host}`);
  const text = await res.text();
  if (text.length > maxBytes) throw new Error("list is larger than expected");
  return { text, etag: res.headers.get("etag") };
}

/** Path fragments we can safely turn into LIKE patterns: no wildcards, no spaces. */
const SAFE_FRAGMENT = /^[A-Za-z0-9._~\-/]{3,100}$/;

/**
 * OWASP CRS restricted-files.data: one file or path fragment per line, `#`
 * comments. CRS matches each as a case-insensitive substring of the request
 * path, which is exactly a `%fragment%` LIKE pattern.
 */
export function parseCrsRestrictedFiles(text: string): string[] {
  const out = new Set<string>();
  for (const raw of text.split("\n")) {
    const line = raw.trim();
    if (!line || line.startsWith("#")) continue;
    if (!SAFE_FRAGMENT.test(line)) continue;
    out.add(line.toLowerCase());
  }
  return [...out];
}

interface CachedList {
  etag: string | null;
  body: string;
  fetchedTs: number;
}

/** A single plain-text list, cached whole, falling back to the last good copy. */
function singleList(url: string, parse: (text: string) => string[], maxBytes = 1_000_000) {
  return async ({ settings, now, fetcher, cacheKey }: LoadCtx): Promise<LoadResult> => {
    const cached = settings.getJSON<CachedList>(cacheKey);
    let error: string | null = null;
    let body = cached?.body ?? null;
    let fetchedTs = cached?.fetchedTs ?? null;
    try {
      const res = await fetchText(fetcher, url, cached?.etag ?? null, maxBytes);
      if (res === null && cached) {
        fetchedTs = now;
        settings.setJSON(cacheKey, { ...cached, fetchedTs: now });
      } else if (res) {
        if (!parse(res.text).length) throw new Error("list parsed to nothing; format may have changed");
        body = res.text;
        fetchedTs = now;
        settings.setJSON(cacheKey, { etag: res.etag, body: res.text, fetchedTs: now });
      }
    } catch (err) {
      error = err instanceof Error ? err.message : String(err);
    }
    const list = body ? parse(body) : [];
    return { entries: list.map((fragment) => ({ fragment })), state: { fetchedTs, error, entries: list.length } };
  };
}

export const SOURCES: SourceDef[] = [
  {
    id: "crs-restricted-files",
    name: "OWASP CRS restricted files",
    homepage: "https://github.com/coreruleset/coreruleset",
    licence: "Apache-2.0",
    hosts: ["raw.githubusercontent.com"],
    load: singleList(
      "https://raw.githubusercontent.com/coreruleset/coreruleset/main/rules/restricted-files.data",
      parseCrsRestrictedFiles,
    ),
    describe: () => "Listed by OWASP CRS as a file no site should serve, and requested here",
  },
  {
    id: "kev-nuclei",
    name: "Actively exploited CVEs",
    homepage: "https://www.cisa.gov/known-exploited-vulnerabilities-catalog",
    licence: "CISA KEV, public; Nuclei templates, MIT",
    hosts: ["www.cisa.gov", "raw.githubusercontent.com"],
    load: loadKevNuclei,
    describe: (e) => {
      const ids = (e.refs ?? []).map((r) => r.id);
      const named = ids.slice(0, 3).join(", ") + (ids.length > 3 ? ` and ${ids.length - 3} more` : "");
      return `Exploit path for ${named || "a known exploited CVE"} (CISA KEV), and requested here`;
    },
  },
];

export const SOURCE_BY_ID = new Map(SOURCES.map((s) => [s.id, s]));

/**
 * Load every source. A failing source falls back to its last good copy, so
 * an outage means stale suggestions rather than none.
 */
export async function loadSources(
  settings: Settings,
  now: number,
  fetcher: Fetcher = fetch as unknown as Fetcher,
): Promise<{ entries: Map<string, SourceEntry[]>; states: SourceState[] }> {
  const entries = new Map<string, SourceEntry[]>();
  const states: SourceState[] = [];
  for (const src of SOURCES) {
    const ctx = { settings, now, fetcher, cacheKey: `suggest_source:${src.id}` };
    let result: LoadResult;
    try {
      result = await src.load(ctx);
    } catch (err) {
      result = {
        entries: [],
        state: { fetchedTs: null, error: err instanceof Error ? err.message : String(err), entries: 0 },
      };
    }
    entries.set(src.id, result.entries);
    states.push({ id: src.id, ...result.state });
  }
  return { entries, states };
}
