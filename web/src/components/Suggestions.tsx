import { useCallback, useEffect, useRef, useState } from "react";
import { api } from "../lib/api";
import { num, relTime, time } from "../lib/format";
import type { Suggestion, SuggestionsResponse } from "../lib/types";
import { Panel } from "./ui";

function sourceLabel(data: SuggestionsResponse, id: string): string {
  if (id === "local") return "Your logs";
  return data.sources.find((s) => s.id === id)?.name ?? id;
}

/**
 * Detection patterns proposed by the daily job. Nothing is applied until
 * accepted here; accepting adds the pattern to "Known exploit paths".
 */
export function SuggestionsPanel({
  onEnable,
  onApplied,
}: {
  /** Turn the daily job on (saves the threat config). */
  onEnable: () => Promise<void>;
  /** Called after accepting, so the page can reload the config. */
  onApplied: () => void;
}) {
  const [data, setData] = useState<SuggestionsResponse | null>(null);
  const [showDecided, setShowDecided] = useState(false);
  const [busy, setBusy] = useState(false);
  const [note, setNote] = useState<string | null>(null);
  const ref = useRef<HTMLDivElement>(null);

  const load = useCallback(async () => {
    try {
      setData(await api.suggestions(showDecided ? "all" : "pending"));
    } catch {
      setData(null);
    }
  }, [showDecided]);

  useEffect(() => {
    void load();
  }, [load]);

  // Email links land on /threats#suggestions.
  useEffect(() => {
    if (data && window.location.hash === "#suggestions") {
      ref.current?.scrollIntoView({ behavior: "smooth", block: "start" });
    }
  }, [data]);

  const decide = async (ids: number[], action: "accept" | "dismiss") => {
    if (!ids.length) return;
    setBusy(true);
    try {
      const r = await api.decideSuggestions(ids, action);
      setNote(
        action === "accept"
          ? `Added ${r.added} pattern${r.added === 1 ? "" : "s"} to Known exploit paths`
          : `Dismissed ${ids.length}; they won't be suggested again`,
      );
      if (action === "accept") onApplied();
      await load();
    } finally {
      setBusy(false);
    }
  };

  const runNow = async () => {
    setBusy(true);
    setNote("Checking sources and your logs…");
    try {
      await api.runSuggestions();
      setNote(null);
      await load();
    } catch (e) {
      setNote(e instanceof Error ? `Run failed: ${e.message}` : "Run failed");
    } finally {
      setBusy(false);
    }
  };

  if (!data) return null;
  const pending = data.suggestions.filter((s) => s.status === "pending");
  const last = data.lastRun;

  if (!data.enabled) {
    return (
      <div
        ref={ref}
        id="suggestions"
        className="flex flex-wrap items-center gap-3 rounded-lg border border-gray-800 bg-gray-900/50 px-4 py-3 text-sm text-gray-400"
      >
        <span>
          <span className="font-medium text-gray-200">Rule suggestions are off.</span> Once a day,
          ProxyLogs can check trusted lists of attack paths against your own traffic and email
          you new patterns to approve. Nothing is applied without your OK.
        </span>
        <button
          onClick={() => void onEnable().then(load)}
          className="rounded-lg bg-blue-600 px-3 py-1.5 text-xs font-medium text-white hover:bg-blue-500"
        >
          Turn on
        </button>
      </div>
    );
  }

  return (
    <div ref={ref} id="suggestions">
      <Panel
        title={`Suggested rules${pending.length ? ` · ${pending.length} to review` : ""}`}
        action={
          <div className="flex flex-wrap items-center gap-2">
            {pending.length > 1 && (
              <>
                <button
                  disabled={busy}
                  onClick={() => void decide(pending.map((s) => s.id), "accept")}
                  className="rounded-lg bg-teal-600/80 px-3 py-1.5 text-xs font-medium text-white hover:bg-teal-600 disabled:opacity-40"
                >
                  Accept all
                </button>
                <button
                  disabled={busy}
                  onClick={() => void decide(pending.map((s) => s.id), "dismiss")}
                  className="rounded-lg border border-gray-700 px-3 py-1.5 text-xs text-gray-300 hover:bg-gray-800 disabled:opacity-40"
                >
                  Dismiss all
                </button>
              </>
            )}
            <button
              disabled={busy || data.running}
              onClick={() => void runNow()}
              className="rounded-lg border border-gray-700 px-3 py-1.5 text-xs text-gray-300 hover:bg-gray-800 disabled:opacity-40"
            >
              {busy || data.running ? "Checking…" : "Check now"}
            </button>
          </div>
        }
      >
        <div className="mb-3 flex flex-wrap items-center gap-x-4 gap-y-1 text-xs text-gray-500">
          <span>
            Last checked:{" "}
            {last ? (
              <span className={last.ok ? "text-gray-300" : "text-amber-300"} title={time(last.ts)}>
                {relTime(last.ts)}
              </span>
            ) : (
              <span className="text-gray-300">not yet; the first check runs within the hour</span>
            )}
          </span>
          <span>
            Sources: your logs
            {data.sources.map((s) => (
              <span key={s.id}>
                {", "}
                <a href={s.homepage} target="_blank" rel="noreferrer" className="text-blue-400 hover:underline">
                  {s.name}
                </a>{" "}
                ({s.licence}
                {s.state ? `, ${num(s.state.entries)} entries` : ""})
              </span>
            ))}
          </span>
          {(last?.sources ?? [])
            .filter((st) => st.error)
            .map((st) => (
              <span key={`${st.id}-error`} className="text-amber-300">
                {sourceLabel(data, st.id)}: {st.error};{" "}
                {st.fetchedTs
                  ? `using the copy from ${relTime(st.fetchedTs)}`
                  : "nothing loaded from it yet, so it adds no suggestions"}
              </span>
            ))}
          {data.sources
            .filter((s) => s.state?.note)
            .map((s) => (
              <span key={`${s.id}-note`}>
                {s.name}: {s.state?.note}
              </span>
            ))}
          {data.email && !data.emailReady && (
            <span className="text-amber-300">Digest emails need RESEND_API_KEY and an alert email.</span>
          )}
          <label className="ml-auto flex items-center gap-1">
            <input type="checkbox" checked={showDecided} onChange={(e) => setShowDecided(e.target.checked)} />
            show decided
          </label>
        </div>

        {note && <div className="mb-3 rounded border border-teal-500/30 bg-teal-500/10 px-3 py-1.5 text-xs text-teal-200">{note}</div>}

        {data.suggestions.length === 0 ? (
          <div className="py-6 text-center text-sm text-gray-600">
            Nothing to review. Your rules already catch every known attack path that has hit you.
          </div>
        ) : (
          <div className="space-y-2">
            {data.suggestions.map((s) => (
              <SuggestionRow
                key={s.id}
                s={s}
                source={sourceLabel(data, s.source)}
                busy={busy}
                onDecide={(a) => void decide([s.id], a)}
              />
            ))}
          </div>
        )}
      </Panel>
    </div>
  );
}

function SuggestionRow({
  s,
  source,
  busy,
  onDecide,
}: {
  s: Suggestion;
  source: string;
  busy: boolean;
  onDecide: (action: "accept" | "dismiss") => void;
}) {
  const e = s.evidence;
  return (
    <div className="rounded-lg border border-gray-800 px-3 py-2">
      <div className="flex flex-wrap items-center gap-2">
        <code className="text-sm text-gray-100">{s.pattern}</code>
        <span
          className={`rounded px-1.5 py-0.5 text-xs ${
            s.source === "local"
              ? "bg-purple-500/15 text-purple-300"
              : s.source === "kev-nuclei"
                ? "bg-red-500/15 text-red-300"
                : "bg-blue-500/15 text-blue-300"
          }`}
        >
          {source}
        </span>
        <span className="text-xs text-gray-400">
          {num(e.hits)} request{e.hits === 1 ? "" : "s"} · {num(e.actors)} client{e.actors === 1 ? "" : "s"}
          {e.flaggedShare !== undefined ? ` · ${Math.round(e.flaggedShare * 100)}% already banned` : ""}
          {e.lastTs ? ` · last ${relTime(e.lastTs)}` : ""}
        </span>
        <div className="ml-auto flex gap-1">
          {s.status === "pending" ? (
            <>
              <button
                disabled={busy}
                onClick={() => onDecide("accept")}
                className="rounded border border-teal-700 px-2 py-0.5 text-xs text-teal-200 hover:bg-teal-900/40 disabled:opacity-40"
              >
                Accept
              </button>
              <button
                disabled={busy}
                onClick={() => onDecide("dismiss")}
                className="rounded border border-gray-700 px-2 py-0.5 text-xs text-gray-300 hover:bg-gray-800 disabled:opacity-40"
              >
                Dismiss
              </button>
            </>
          ) : (
            <span className="text-xs text-gray-500">{s.status}</span>
          )}
        </div>
      </div>
      <p className="mt-1 text-xs text-gray-500">{s.reason}</p>
      {e.samples.length > 0 && (
        <p className="mt-1 break-all font-mono text-xs text-gray-500">e.g. {e.samples.slice(0, 3).join("  ·  ")}</p>
      )}
      {e.refs && e.refs.length > 0 && (
        <div className="mt-1 flex flex-wrap gap-x-3 gap-y-1 text-xs">
          {e.refs.map((r) => (
            <a
              key={r.id}
              href={r.url}
              target="_blank"
              rel="noreferrer"
              title={r.added ? `${r.name} (listed ${r.added})` : r.name}
              className="text-blue-400 hover:underline"
            >
              {r.id}
              <span className="ml-1 text-gray-500">{r.name}</span>
            </a>
          ))}
        </div>
      )}
    </div>
  );
}
