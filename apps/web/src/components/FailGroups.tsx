// The failed calls of a server (its page, "Failed APIs"): why they fail, one row per place: when, the cause, what happened on the server then that shows it, and a switch to
// leave a place out on purpose. An ignored place is counted again by itself once it works.
import { Fragment } from "react";
import { Link } from "react-router-dom";
import { useMutation, useQuery, useQueryClient } from "@tanstack/react-query";
import clsx from "clsx";
import { api, isAdmin } from "../lib/api";
import { ago, num } from "../lib/format";
import { Pager, usePaged } from "./Pager";
import { Toggle } from "./ui";

export interface FailGroup {
  id: number; server: { id: number; name: string }; site: string; address: string; status: string; whole: boolean; n: number; total: number;
  cause: { kind: string; text: string; check: string; likely: boolean; steps: { at: number | null; text: string; n: number; server?: string }[]; items?: Items | null } | null; over: boolean; times: { from: number | null; to: number; count: number } | null;
  state: "open" | "ignored" | "kept" | "back"; by: string | null; at: number | null; ignored: number; note: string | null; service: { id: number; name: string } | null;
}

interface Items {
  slots: { slot: string; distinct: number; total: number; top: { value: string; n: number; ok: number | null }[] }[];
  repeats: { ip: string; path: string; n: number; from: number; to: number }[];
  took: { n: number; avgMs: number; maxMs: number; atLimit: number; okAvgMs: number | null } | null;
}
const secs = (ms: number) => (ms >= 10000 ? `${Math.round(ms / 1000)} s` : ms >= 1000 ? `${Math.round(ms / 100) / 10} s` : `${ms} ms`);
const span = (s: number) => (s < 90 ? `${Math.max(1, s)} s` : s < 5400 ? `${Math.round(s / 60)} min` : `${Math.round(s / 360) / 10} h`);
/** Which item fails (map unit, tile, search text, route), who keeps asking, and whether a time limit cut the calls. */
function ItemLines({ it }: { it: Items }) {
  return (
    <div className="mt-1.5 grid grid-cols-[auto_1fr] gap-x-3 gap-y-0.5 text-xs">
      {it.slots.slice(0, 2).map((s) => <Fragment key={s.slot}>
        <span className="text-muted">Fails for {s.slot.replace(/^\?/, "")}</span>
        <span className="[overflow-wrap:anywhere]">{s.top.map((x, i) => <span key={x.value}>{i > 0 && " · "}<span className="font-mono">{x.value}</span> ×{num(x.n)}{x.ok === 0 ? <span className="text-crit"> no success seen</span> : x.ok ? <span className="text-muted"> works {num(x.ok)}×</span> : null}</span>)}{s.distinct > s.top.length && <span className="text-muted"> · {num(s.distinct - s.top.length)} more</span>}</span>
      </Fragment>)}
      {it.repeats.slice(0, 3).map((r) => <Fragment key={r.ip + r.path}>
        <span className="text-muted">Keeps retrying</span>
        <span className="[overflow-wrap:anywhere]"><span className="font-mono">{r.ip}</span> → <span className="font-mono">{r.path}</span> ×{num(r.n)}{r.to > r.from && <span className="text-muted"> in {span(r.to - r.from)}</span>}</span>
      </Fragment>)}
      {it.took && <>
        <span className="text-muted">Took</span>
        <span>{secs(it.took.avgMs)} on average, up to {secs(it.took.maxMs)}{it.took.atLimit >= Math.max(3, it.took.n / 2) && <span className="text-crit"> · {num(it.took.atLimit)} of {num(it.took.n)} cut at a time limit</span>}{it.took.okAvgMs != null && <span className="text-muted"> · working calls {secs(it.took.okAvgMs)}</span>}</span>
      </>}
    </div>
  );
}

export const useFailGroups = (serverId: number) => useQuery<FailGroup[]>({ queryKey: ["failures", serverId], queryFn: () => api(`/api/failures?server=${serverId}`), refetchInterval: 30_000, enabled: serverId > 0 }).data ?? [];

const clock = (at: number, sec = false) => { const d = new Date(at); return `${d.toDateString() === new Date().toDateString() ? "" : `${d.toLocaleDateString(undefined, { day: "numeric", month: "short" })} `}${d.toLocaleTimeString(undefined, { hour: "2-digit", minute: "2-digit", ...(sec ? { second: "2-digit" } : {}) })}`; };
/** "since 14:02", "14:02 – 14:31", "14:02 – 14:31, and 2 times before" */
const period = (g: FailGroup) => (!g.times ? "" : g.over ? ` · ${g.times.from ? `${clock(g.times.from)} – ` : "until "}${clock(g.times.to)}` : g.times.from ? ` · since ${clock(g.times.from)}` : "") + (g.times && g.times.count > 1 ? `, ${g.times.count} times` : "");

export function FailGroups({ serverId }: { serverId: number }) {
  const qc = useQueryClient(), admin = isAdmin(), data = useFailGroups(serverId);
  const pg = usePaged([...data].sort((a, b) => Number(a.over) - Number(b.over)));
  const act = useMutation({ mutationFn: (g: FailGroup) => api(`/api/failures/${g.id}`, { method: "PUT", body: { ignore: g.state !== "ignored" }, confirm: false }),
    onSettled: () => { for (const k of ["failures", "ai-top", "alerts"]) qc.invalidateQueries({ queryKey: [k] }); } });
  if (!data.length) return null;
  return (
    <section className="rounded-lg border border-line">
      <h2 className="px-4 py-2.5 border-b border-line text-sm font-semibold">Why calls fail <span className="text-xs text-muted font-normal">last 24 h</span></h2>
      <div className="divide-y divide-line">
        {pg.rows.map((g) => (
          <div key={g.id} className="px-4 py-3 flex gap-3 text-sm">
            <span className={clsx("h-fit rounded px-1.5 py-0.5 text-[11px] font-semibold tabular-nums shrink-0 max-w-[4.5rem] text-center", g.state === "ignored" || g.state === "back" || g.over ? "bg-panel2 text-muted" : g.status.startsWith("5") ? "bg-crit/10 text-crit" : "bg-warn/10 text-warn")}>{g.status}</span>
            <div className="min-w-0 flex-1 [overflow-wrap:anywhere]">
              <div className="flex flex-wrap items-baseline gap-x-2">
                <span className={clsx("font-mono text-[13px]", g.state === "ignored" && "text-muted")}>{g.site}{g.address}{g.whole && "/…"}</span>
                {g.service && <Link to={`/api-viz/${g.service.id}`} className="text-xs text-accent hover:underline">{g.service.name}</Link>}
              </div>
              {g.state === "ignored" ? <div className="text-xs text-muted mt-0.5">Ignored by {g.by} {ago(g.at)} · {num(g.ignored)} calls left out. Counted again when it works.</div>
                : g.state === "back" ? <div className="text-xs text-good mt-0.5">{g.note} · counted again since {ago(g.at)}</div>
                : <div className="text-xs text-muted mt-0.5">{g.n === g.total ? `All ${num(g.n)}` : `${num(g.n)} of ${num(g.total)}`} calls {g.over ? "failed" : "fail"}{period(g)}</div>}
              {g.state !== "back" && g.cause && <div className="mt-1">{g.cause.likely && "Most likely: "}{g.cause.text}</div>}
              {g.state !== "back" && g.state !== "ignored" && !!g.cause?.steps.length && (
                <ol className="mt-1.5 mb-1 border-l border-line pl-3 space-y-1 text-xs">
                  {g.cause.steps.map((s, i) => <li key={i} className="flex gap-2"><span className="text-muted tabular-nums shrink-0 min-w-[4.5rem]">{s.at ? clock(s.at, true) : ""}</span><span>{s.server && <b className="font-medium">{s.server}: </b>}{s.text}{s.n > 1 && <span className="text-muted"> ×{s.n}</span>}</span></li>)}
                </ol>)}
              {g.state !== "back" && g.state !== "ignored" && g.cause?.items && <ItemLines it={g.cause.items} />}
              {g.state !== "back" && g.state !== "ignored" && (g.cause ? <div className="text-xs mt-0.5"><span className="text-muted">Check: </span>{g.cause.check}</div> : <div className="text-xs text-muted mt-1">Looking for the cause…</div>)}
            </div>
            {admin && g.state !== "back" && !(g.over && g.state === "open") && <label className="flex items-center gap-2 h-fit text-xs text-muted shrink-0">Ignore<Toggle checked={g.state === "ignored"} onChange={() => act.mutate(g)} /></label>}
          </div>))}
      </div>
      {act.error && <div className="px-4 pb-3 text-xs text-crit">{String((act.error as any).message)}</div>}
      {pg.total > 10 && <Pager page={pg.page} total={pg.total} onPage={pg.setPage} noun="places" />}
    </section>
  );
}
