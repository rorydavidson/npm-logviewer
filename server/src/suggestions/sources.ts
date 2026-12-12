import type { Settings } from "../store/settings.js";

/**
 * Trusted, machine-readable lists the daily job cross-references against
 * your own traffic. Fixed here on purpose: the URLs are not configurable, so
 * nothing in a saved setting can point the job at an arbitrary host.
 *
 * Only list text is ever fetched; nothing about this instance is sent.
 */
export interface SourceDef {
  id: string;
  name: string;
  url: string;
  /** Page to credit in the UI and emails. */
  homepage: string;
  licence: string;
  /** Turn the fetched text into candidate path fragments. */
  parse: (text: string) => string[];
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

export const SOURCES: SourceDef[] = [
  {
    id: "crs-restricted-files",
    name: "OWASP CRS restricted files",
    url: "https://raw.githubusercontent.com/coreruleset/coreruleset/main/rules/restricted-files.data",
    homepage: "https://github.com/coreruleset/coreruleset",
    licence: "Apache-2.0",
    parse: parseCrsRestrictedFiles,
  },
];

export const SOURCE_BY_ID = new Map(SOURCES.map((s) => [s.id, s]));

export interface SourceState {
  id: string;
  /** Last successful fetch (or unchanged-check), epoch ms. */
  fetchedTs: number | null;
  /** Last attempt's error, if it failed. */
  error: string | null;
  entries: number;
}

interface CachedSource {
  etag: string | null;
  body: string;
  fetchedTs: number;
}

export type Fetcher = (
  url: string,
  init: { headers: Record<string, string>; signal: AbortSignal },
) => Promise<{ status: number; headers: { get(name: string): string | null }; text(): Promise<string> }>;

const MAX_BYTES = 1_000_000;
const TIMEOUT_MS = 20_000;

/**
 * Fetch every source, falling back to the last good copy when a fetch fails,
 * so a GitHub outage means stale suggestions rather than none. Uses ETags, so
 * an unchanged list costs one small request.
 */
export async function loadSources(
  settings: Settings,
  now: number,
  fetcher: Fetcher = fetch as unknown as Fetcher,
): Promise<{ fragments: Map<string, string[]>; states: SourceState[] }> {
  const fragments = new Map<string, string[]>();
  const states: SourceState[] = [];
  for (const src of SOURCES) {
    const key = `suggest_source:${src.id}`;
    const cached = settings.getJSON<CachedSource>(key);
    let error: string | null = null;
    let body = cached?.body ?? null;
    let fetchedTs = cached?.fetchedTs ?? null;
    try {
      const headers: Record<string, string> = { Accept: "text/plain" };
      if (cached?.etag) headers["If-None-Match"] = cached.etag;
      const res = await fetcher(src.url, { headers, signal: AbortSignal.timeout(TIMEOUT_MS) });
      if (res.status === 304 && cached) {
        fetchedTs = now;
        settings.setJSON(key, { ...cached, fetchedTs: now });
      } else if (res.status === 200) {
        const text = await res.text();
        if (text.length > MAX_BYTES) throw new Error("list is larger than expected");
        if (!src.parse(text).length) throw new Error("list parsed to nothing; format may have changed");
        body = text;
        fetchedTs = now;
        settings.setJSON(key, { etag: res.headers.get("etag"), body: text, fetchedTs: now });
      } else {
        throw new Error(`HTTP ${res.status}`);
      }
    } catch (err) {
      error = err instanceof Error ? err.message : String(err);
    }
    const list = body ? src.parse(body) : [];
    fragments.set(src.id, list);
    states.push({ id: src.id, fetchedTs, error, entries: list.length });
  }
  return { fragments, states };
}
