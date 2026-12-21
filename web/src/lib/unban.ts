import type { UnbanResponse } from "./types";

/** One-line, honest summary of what an unban did and whether it is live yet. */
export function unbanMessage(ip: string, r: UnbanResponse): string {
  if (!r.removed.length) {
    return r.stillCoveredBy.length
      ? `${ip} has no ban of its own; it is blocked by ${r.stillCoveredBy.join(", ")}`
      : `${ip} was not banned`;
  }
  const what = r.removed.length === 1 && r.removed[0] === ip ? ip : r.removed.join(", ");
  const still = r.stillCoveredBy.length
    ? ` — but still blocked by ${r.stillCoveredBy.join(", ")}`
    : "";
  if (r.applied) return `Unbanned ${what}; nginx reloaded, so it applies now${still}`;
  if (!r.canReload) {
    return `Unbanned ${what}, but automatic reload is off: it applies on NPM's next reload${still}`;
  }
  if (r.reload.pending) return `Unbanned ${what}; nginx reload still running, applies in seconds${still}`;
  return `Unbanned ${what}, but the nginx reload failed: ${r.reload.message ?? "see the Bans tab"}${still}`;
}
