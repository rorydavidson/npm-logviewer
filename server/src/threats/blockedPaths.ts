import type { BanEnforcer } from "../bans/enforcer.js";
import type { ThreatConfig } from "./types.js";

/**
 * Paths that are never served on this instance. A request for one is blocked
 * by nginx (444) on every proxy host and, optionally, gets the client banned
 * within seconds of the log line arriving, without waiting for the threat
 * engine's score gate.
 *
 * Pattern format (case-insensitive, matched against the path, not the query):
 *   wp-trackback.php   a file name, in any directory
 *   *.php              an extension, in any directory (`*` stays within one segment)
 *   /wp-admin/*        a path from the root (`*` matches anything, including `/`)
 */

export const DEFAULT_BLOCKED_PATTERNS = ["*.php", "*.asp", "*.aspx", "*.jsp", "*.cgi"];

// Deliberately narrow: these characters cannot break out of the nginx
// `location` regex they are compiled into, and cannot express an
// nginx-config directive.
const ALLOWED = /^[A-Za-z0-9._~\-/*]+$/;
const MAX_LEN = 200;

export function isValidBlockedPattern(p: string): boolean {
  if (!p || p.length > MAX_LEN || !ALLOWED.test(p)) return false;
  // A pattern made only of wildcards and slashes would block every request.
  return /[^*/]/.test(p);
}

/** Compile one pattern to a regex source (no flags). */
export function patternToRegex(p: string): string {
  const rooted = p.startsWith("/");
  const body = p
    .replace(/\./g, "\\.")
    .replace(/\*/g, rooted ? ".*" : "[^/]*");
  return rooted ? `^${body}$` : `/${body}$`;
}

/** Combined regex source for a list of patterns, or null if none are valid. */
export function blockedPathsRegex(patterns: string[]): string | null {
  const parts = patterns.filter(isValidBlockedPattern).map(patternToRegex);
  return parts.length ? `(?:${parts.join("|")})` : null;
}

/**
 * The path nginx would match a location against: query dropped, percent
 * decoding applied, dot segments resolved and repeated slashes merged.
 */
export function requestPath(uri: string): string {
  let p: string;
  try {
    // A leading "//" would otherwise parse as a protocol-relative host.
    p = new URL(uri.replace(/^\/{2,}/, "/"), "http://localhost").pathname;
  } catch {
    p = uri.split("?")[0] ?? uri;
  }
  try {
    p = decodeURIComponent(p);
  } catch {
    // Malformed escapes: match against the raw path.
  }
  return p.replace(/\/{2,}/g, "/");
}

/**
 * Keeps the nginx block snippet in step with the config, and answers whether a
 * request is for a blocked path (InstantBanner uses this to ban on ingest).
 */
export class BlockedPaths {
  #getConfig: () => ThreatConfig;
  #enforcer: BanEnforcer;
  #match: RegExp | null = null;

  constructor(getConfig: () => ThreatConfig, enforcer: BanEnforcer) {
    this.#getConfig = getConfig;
    this.#enforcer = enforcer;
    this.#compile();
  }

  /**
   * Re-read the config (call after it is saved) and rewrite the nginx
   * snippet. The compiled pattern is cached because matches() runs per line.
   */
  async apply(): Promise<void> {
    this.#compile();
    const { block, patterns } = this.#getConfig().blockedPaths;
    await this.#enforcer.syncBlockedPaths(block ? blockedPathsRegex(patterns) : null);
  }

  #compile(): void {
    const src = blockedPathsRegex(this.#getConfig().blockedPaths.patterns);
    this.#match = src ? new RegExp(src, "i") : null;
  }

  matches(uri: string): boolean {
    return this.#match?.test(requestPath(uri)) ?? false;
  }

  /** The normalised path a match was made against, for ban reasons. */
  pathOf(uri: string): string {
    return requestPath(uri);
  }
}
