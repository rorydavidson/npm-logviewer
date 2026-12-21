import { useCallback, useEffect, useMemo, useState } from "react";
import { api } from "../lib/api";
import { ErrorBox, Kpi, Panel, Spinner } from "../components/ui";
import { flag, hoursLabel, num, relTime, time } from "../lib/format";
import { unbanMessage } from "../lib/unban";
import type { Ban, BansResponse } from "../lib/types";

const PAGE = 100;

const DURATIONS: Array<{ label: string; hours: number | null }> = [
  { label: "1 hour", hours: 1 },
  { label: "1 day", hours: 24 },
  { label: "7 days", hours: 168 },
  { label: "30 days", hours: 720 },
  { label: "Permanent", hours: null },
];

type View = "all" | "auto" | "manual" | "expiring" | "permanent" | "repeat";
type Sort = "newest" | "hits" | "expiry";

const VIEWS: Array<{ id: View; label: string }> = [
  { id: "all", label: "All" },
  { id: "auto", label: "Auto" },
  { id: "manual", label: "Manual" },
  { id: "expiring", label: "Expiring < 24h" },
  { id: "permanent", label: "Permanent" },
  { id: "repeat", label: "Repeat offenders" },
];

/** Short label for what triggered a ban, from its rule id(s). */
function triggerLabel(b: Ban): { text: string; tone: string } {
  if (!b.auto) return { text: "manual", tone: "bg-gray-700/40 text-gray-300" };
  if (b.rule === "blockedPath") return { text: "blocked path", tone: "bg-purple-500/15 text-purple-300" };
  if (b.reason.startsWith("instant:")) return { text: "instant", tone: "bg-red-500/15 text-red-300" };
  return { text: "score", tone: "bg-orange-500/15 text-orange-400" };
}

function matchesView(b: Ban, view: View, now: number): boolean {
  switch (view) {
    case "auto":
      return b.auto;
    case "manual":
      return !b.auto;
    case "expiring":
      return b.expiresTs !== null && b.expiresTs - now < 86_400_000;
    case "permanent":
      return b.expiresTs === null;
    case "repeat":
      return b.strikes > 1;
    default:
      return true;
  }
}

export default function Bans() {
  const [data, setData] = useState<BansResponse | null>(null);
  const [loading, setLoading] = useState(true);
  const [error, setError] = useState<string | null>(null);
  const [newIp, setNewIp] = useState("");
  const [newHours, setNewHours] = useState<number | null>(null);
  const [msg, setMsg] = useState<string | null>(null);
  /** An address that is still blocked by a range ban after an unban. */
  const [covered, setCovered] = useState<{ ip: string; ranges: string[] } | null>(null);
  const [view, setView] = useState<View>("all");
  const [sort, setSort] = useState<Sort>("newest");
  const [query, setQuery] = useState("");
  const [shown, setShown] = useState(PAGE);

  const reload = useCallback(async () => {
    try {
      setData(await api.bans());
      setError(null);
    } catch (e) {
      setError(e instanceof Error ? e.message : "Failed to load");
    } finally {
      setLoading(false);
    }
  }, []);

  useEffect(() => {
    void reload();
    // Keep expiry countdowns, hit counts and reload status fresh.
    const t = setInterval(() => void reload(), 30_000);
    return () => clearInterval(t);
  }, [reload]);

  useEffect(() => setShown(PAGE), [view, sort, query]);

  const flash = (m: string, ms = 3000) => {
    setMsg(m);
    setTimeout(() => setMsg(null), ms);
  };

  const add = async () => {
    const ip = newIp.trim();
    if (!ip) return;
    try {
      await api.banIp(ip, "manual", newHours);
      setNewIp("");
      flash(`${ip} banned${newHours ? ` for ${hoursLabel(newHours)}` : ""}`);
      void reload();
    } catch (e) {
      flash(e instanceof Error ? `Failed: ${e.message}` : "Failed");
    }
  };

  const unban = async (ip: string, covering = false) => {
    try {
      const r = await api.unbanIp(ip.trim(), covering);
      flash(unbanMessage(ip.trim(), r), 8000);
      setCovered(r.stillCoveredBy.length ? { ip: ip.trim(), ranges: r.stillCoveredBy } : null);
      if (r.removed.length) setNewIp("");
    } catch (e) {
      flash(e instanceof Error ? `Unban failed: ${e.message}` : "Unban failed");
    }
    void reload();
  };

  const makePermanent = async (b: Ban) => {
    try {
      await api.banIp(b.ip, b.reason ? `${b.reason} (made permanent)` : "manual", null);
      flash(`${b.ip} is now banned permanently`);
      void reload();
    } catch (e) {
      flash(e instanceof Error ? `Failed: ${e.message}` : "Failed");
    }
  };

  const applyNow = async () => {
    await api.syncBans();
    flash("Ban file rewritten; nginx reload queued");
    setTimeout(() => void reload(), 2_000);
  };

  // Pinned to the last fetch, which the 30s refresh keeps current.
  const now = useMemo(() => Date.now(), [data]);
  const rows = useMemo(() => {
    if (!data) return [];
    const q = query.trim().toLowerCase();
    const list = data.bans.filter(
      (b) =>
        matchesView(b, view, now) &&
        (!q || b.ip.toLowerCase().includes(q) || b.reason.toLowerCase().includes(q)),
    );
    const byExpiry = (b: Ban) => b.expiresTs ?? Number.MAX_SAFE_INTEGER;
    if (sort === "hits") list.sort((a, b) => b.hits - a.hits);
    else if (sort === "expiry") list.sort((a, b) => byExpiry(a) - byExpiry(b));
    return list;
  }, [data, view, sort, query, now]);

  if (loading) return <Spinner />;
  if (error || !data) return <ErrorBox message={error ?? "Failed to load"} />;

  const { summary, reload: rs, canReload, canWrite } = data;
  const policy = data.durationsHours.length
    ? [...data.durationsHours.map(hoursLabel), "permanent"].join(" → ")
    : "permanent";

  return (
    <div className="space-y-4">
      {msg && (
        <div className="rounded-lg border border-teal-500/40 bg-teal-500/15 px-4 py-2 text-sm text-teal-200">
          {msg}
        </div>
      )}

      {covered && (
        <div className="flex flex-wrap items-center gap-3 rounded-lg border border-amber-900/60 bg-amber-950/30 px-4 py-2 text-sm text-amber-300">
          <span>
            {covered.ip} is still blocked by {covered.ranges.join(", ")}. Lifting{" "}
            {covered.ranges.length === 1 ? "that range" : "those ranges"} unbans every
            address in {covered.ranges.length === 1 ? "it" : "them"}.
          </span>
          <button
            onClick={() => unban(covered.ip, true)}
            className="rounded border border-amber-700 px-2 py-0.5 text-xs hover:bg-amber-900/40"
          >
            Unban {covered.ranges.length === 1 ? "range" : "ranges"} too
          </button>
          <button onClick={() => setCovered(null)} className="text-xs text-amber-400/70 hover:text-amber-200">
            Dismiss
          </button>
        </div>
      )}

      {!canWrite && (
        <div className="rounded-lg border border-red-900/60 bg-red-950/40 px-4 py-2 text-sm text-red-300">
          Can't write the nginx deny file at the custom-config dir (permission
          denied). Bans are recorded but not enforced. Run the container as root
          (<code className="mx-1">PUID=0 PGID=0</code>) or fix ownership of the
          mounted <code className="mx-1">nginx/custom</code> directory, then they
          will apply.
          <button
            onClick={applyNow}
            className="ml-2 rounded border border-red-700 px-2 py-0.5 text-xs text-red-200 hover:bg-red-900/40"
          >
            Retry now
          </button>
        </div>
      )}

      {canWrite && !canReload && (
        <div className="rounded-lg border border-amber-900/60 bg-amber-950/30 px-4 py-2 text-sm text-amber-300">
          Bans are written to the nginx deny file, but automatic reload is off.
          They apply on NPM's next reload/restart. To apply instantly, set
          <code className="mx-1">NPM_CONTAINER</code> and mount the Docker socket
          (see README).
        </div>
      )}

      {canReload && rs.ok === false && (
        <div className="rounded-lg border border-red-900/60 bg-red-950/40 px-4 py-2 text-sm text-red-300">
          <div className="font-medium">Last nginx reload had a problem</div>
          <div className="mt-1 break-words font-mono text-xs">{rs.message}</div>
          <button
            onClick={applyNow}
            className="mt-2 rounded border border-red-700 px-2 py-0.5 text-xs text-red-200 hover:bg-red-900/40"
          >
            Retry reload
          </button>
        </div>
      )}

      <div className="grid grid-cols-2 gap-3 md:grid-cols-3 xl:grid-cols-6">
        <Kpi label="Active bans" value={num(summary.active)} sub={`${num(summary.auto)} automatic`} />
        <Kpi label="New today" value={num(summary.newToday)} accent="#fb923c" />
        <Kpi
          label="Turned away · 24h"
          value={num(summary.blockedHits24h)}
          sub="requests from banned clients"
          accent="#2dd4bf"
        />
        <Kpi label="Expiring < 24h" value={num(summary.expiringSoon)} />
        <Kpi label="Repeat offenders" value={num(summary.repeatOffenders)} accent="#f87171" />
        <Kpi label="Permanent" value={num(summary.permanent)} />
      </div>

      <div className="flex flex-wrap items-center gap-x-4 gap-y-1 text-xs text-gray-500">
        <span>
          Auto-ban length by offence: <span className="text-gray-300">{policy}</span>
        </span>
        <span>
          Instant-ban rules:{" "}
          <span className="text-gray-300">
            {data.instantRules.length ? data.instantRules.join(", ") : "none"}
          </span>
        </span>
        {canReload && (
          <span>
            nginx:{" "}
            {rs.pending ? (
              <span className="text-amber-300">reload queued</span>
            ) : rs.lastReloadTs ? (
              <span className={rs.ok ? "text-teal-300" : "text-red-300"} title={rs.message ?? undefined}>
                {rs.ok ? "reloaded" : "reload failed"} {relTime(rs.lastReloadTs, now)}
              </span>
            ) : (
              <span className="text-gray-400">no reload yet this session</span>
            )}
          </span>
        )}
      </div>

      <Panel
        title={`Banned IPs · ${num(rows.length)}${rows.length !== summary.active ? ` of ${num(summary.active)}` : ""}`}
        action={
          <div className="flex flex-wrap items-center gap-2">
            <input
              value={newIp}
              onChange={(e) => setNewIp(e.target.value)}
              onKeyDown={(e) => e.key === "Enter" && add()}
              placeholder="IP or CIDR"
              aria-label="IP or CIDR to ban or unban"
              className="w-36 rounded-md border border-gray-700 bg-gray-900 px-2 py-1 text-xs text-gray-200 outline-none focus:border-blue-500"
            />
            <select
              value={newHours ?? ""}
              onChange={(e) => setNewHours(e.target.value ? Number(e.target.value) : null)}
              className="rounded-md border border-gray-700 bg-gray-900 px-2 py-1 text-xs text-gray-200"
              aria-label="Ban length"
            >
              {DURATIONS.map((d) => (
                <option key={d.label} value={d.hours ?? ""}>
                  {d.label}
                </option>
              ))}
            </select>
            <button
              onClick={add}
              className="rounded-lg bg-red-600/80 px-3 py-1.5 text-xs font-medium text-white hover:bg-red-600"
            >
              Ban
            </button>
            <button
              onClick={() => newIp.trim() && unban(newIp)}
              title="Lift any ban on this address now, wherever it is in the list"
              className="rounded-lg border border-gray-600 px-3 py-1.5 text-xs font-medium text-gray-200 hover:bg-gray-800"
            >
              Unban
            </button>
          </div>
        }
      >
        <div className="mb-3 flex flex-wrap items-center gap-2">
          {VIEWS.map((v) => (
            <button
              key={v.id}
              onClick={() => setView(v.id)}
              className={`rounded-md px-2.5 py-1 text-xs ${
                view === v.id ? "bg-blue-600 text-white" : "bg-gray-800 text-gray-300 hover:bg-gray-700"
              }`}
            >
              {v.label}
            </button>
          ))}
          <input
            value={query}
            onChange={(e) => setQuery(e.target.value)}
            placeholder="Search IP or reason…"
            className="ml-auto w-48 rounded-md border border-gray-700 bg-gray-900 px-2 py-1 text-xs text-gray-200 outline-none focus:border-blue-500"
          />
          <select
            value={sort}
            onChange={(e) => setSort(e.target.value as Sort)}
            className="rounded-md border border-gray-700 bg-gray-900 px-2 py-1 text-xs text-gray-200"
            aria-label="Sort"
          >
            <option value="newest">Newest first</option>
            <option value="hits">Most turned away</option>
            <option value="expiry">Expiring soonest</option>
          </select>
        </div>

        <div className="overflow-x-auto">
          <table className="w-full text-left text-sm">
            <thead className="text-xs uppercase text-gray-500">
              <tr className="border-b border-gray-800">
                <th className="py-2 pr-3 font-medium">IP / CIDR</th>
                <th className="py-2 pr-3 font-medium">Trigger</th>
                <th className="py-2 pr-3 font-medium">Reason</th>
                <th className="hidden py-2 pr-3 font-medium md:table-cell">Banned</th>
                <th className="py-2 pr-3 font-medium">Expires</th>
                <th className="py-2 pr-3 text-right font-medium" title="Requests logged from this client since the ban">
                  Turned away
                </th>
                <th className="py-2 pr-3 font-medium"></th>
              </tr>
            </thead>
            <tbody className="divide-y divide-gray-800/60">
              {rows.slice(0, shown).map((b) => {
                const trig = triggerLabel(b);
                return (
                  <tr key={b.ip} className="hover:bg-gray-800/30">
                    <td className="whitespace-nowrap py-2 pr-3 font-mono text-gray-200">
                      {flag(b.country)} {b.ip}
                      {b.strikes > 1 && (
                        <span
                          className="ml-2 rounded bg-red-500/15 px-1.5 py-0.5 font-sans text-xs text-red-300"
                          title={`Auto-banned ${b.strikes} times`}
                        >
                          ×{b.strikes}
                        </span>
                      )}
                    </td>
                    <td className="py-2 pr-3">
                      <span className={`whitespace-nowrap rounded px-1.5 py-0.5 text-xs ${trig.tone}`} title={b.rule ?? undefined}>
                        {trig.text}
                      </span>
                    </td>
                    <td className="max-w-[10rem] truncate py-2 pr-3 text-gray-400 lg:max-w-xs" title={b.reason}>
                      {b.reason || "—"}
                    </td>
                    <td
                      className="hidden whitespace-nowrap py-2 pr-3 text-gray-500 md:table-cell"
                      title={time(b.createdTs)}
                    >
                      {relTime(b.createdTs, now)}
                    </td>
                    <td
                      className="whitespace-nowrap py-2 pr-3 text-gray-500"
                      title={b.expiresTs ? time(b.expiresTs) : "Never expires"}
                    >
                      {b.expiresTs ? relTime(b.expiresTs, now) : <span className="text-gray-300">permanent</span>}
                    </td>
                    <td
                      className="whitespace-nowrap py-2 pr-3 text-right tabular-nums text-gray-300"
                      title={b.lastHitTs ? `Last attempt ${time(b.lastHitTs)}` : undefined}
                    >
                      {b.hits ? num(b.hits) : <span className="text-gray-600">0</span>}
                    </td>
                    <td className="whitespace-nowrap py-2 pr-3 text-right">
                      {b.expiresTs !== null && (
                        <button
                          onClick={() => makePermanent(b)}
                          className="mr-1 rounded border border-gray-700 px-2 py-0.5 text-xs text-gray-300 hover:bg-gray-800"
                          title="Keep this ban for good"
                        >
                          Keep
                        </button>
                      )}
                      <button
                        onClick={() => unban(b.ip)}
                        className="rounded border border-gray-700 px-2 py-0.5 text-xs text-gray-300 hover:bg-gray-800"
                      >
                        Unban
                      </button>
                    </td>
                  </tr>
                );
              })}
              {rows.length === 0 && (
                <tr>
                  <td colSpan={7} className="py-10 text-center text-gray-600">
                    {summary.active ? "No bans match." : "No banned IPs."}
                  </td>
                </tr>
              )}
            </tbody>
          </table>
        </div>
        {rows.length > shown && (
          <div className="mt-3 text-center">
            <button
              onClick={() => setShown((s) => s + PAGE * 5)}
              className="rounded-lg border border-gray-700 px-3 py-1.5 text-xs text-gray-300 hover:bg-gray-800"
            >
              Show more ({num(rows.length - shown)} hidden)
            </button>
          </div>
        )}
      </Panel>
    </div>
  );
}
