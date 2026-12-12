/**
 * Match a string against an SQL LIKE pattern the way SQLite does by default:
 * `%` is any run of characters, `_` is exactly one, and ASCII letters compare
 * case-insensitively. Lets the ingest path apply detector patterns to single
 * log lines with the same meaning they have in the detectors' SQL.
 *
 * Deliberately not compiled to a RegExp: a pattern like `%union%select%` as
 * `^.*union.*select.*$` backtracks badly on a long attacker-chosen URI. This
 * walks the literal segments between `%`s left to right instead, which is
 * linear in the input for each segment.
 */
export function likeMatch(value: string, pattern: string): boolean {
  const s = value.toLowerCase();
  const parts = pattern.toLowerCase().split("%");
  if (parts.length === 1) return s.length === parts[0]!.length && segAt(s, parts[0]!, 0);

  const first = parts[0]!;
  const last = parts[parts.length - 1]!;
  if (!segAt(s, first, 0)) return false;
  let pos = first.length;

  for (let i = 1; i < parts.length - 1; i++) {
    const seg = parts[i]!;
    if (!seg) continue;
    const at = indexOfSeg(s, seg, pos);
    if (at === -1) return false;
    pos = at + seg.length;
  }

  const lastStart = s.length - last.length;
  return lastStart >= pos && segAt(s, last, lastStart);
}

/** Compile a list of LIKE patterns into one predicate (any match). */
export function likeAnyMatcher(patterns: string[]): (value: string) => boolean {
  const list = patterns.filter(Boolean);
  return (value) => list.some((p) => likeMatch(value, p));
}

/** Does `seg` (which may contain `_`) match `s` starting at `at`? */
function segAt(s: string, seg: string, at: number): boolean {
  if (at + seg.length > s.length) return false;
  for (let j = 0; j < seg.length; j++) {
    const c = seg[j];
    if (c !== "_" && c !== s[at + j]) return false;
  }
  return true;
}

function indexOfSeg(s: string, seg: string, from: number): number {
  if (!seg.includes("_")) return s.indexOf(seg, from);
  for (let i = from; i + seg.length <= s.length; i++) if (segAt(s, seg, i)) return i;
  return -1;
}
