// Security: who attacks SSH, databases, logins, APIs or copies data, what was done about it, and the switch for automatic
// blocking. (Attack requests in the web logs, with their paths and replies, are on the Web attacks page.)
import { Fragment, useState } from "react";
import { Link, useSearchParams } from "react-router-dom";
import { useMutation, useQuery, useQueryClient } from "@tanstack/react-query";
import clsx from "clsx";
import { Ban, ChevronDown, ChevronRight, Database, KeyRound, Plus, RefreshCw, ShieldAlert, ShieldCheck, UserCheck, X } from "lucide-react";
import { api, isAdmin } from "../lib/api";
import { isCancelled } from "../lib/confirm";
import { ago, dateTime, num } from "../lib/format";
import { Empty, Segmented, Spinner, Toggle } from "../components/ui";
import { Pager } from "../components/Pager";
import { ServerPicker } from "../components/ServerPicker";

type State = "watch" | "suggested" | "blocked" | "cloudflare" | "ok";
interface Threat { id: number; server_id: number; server: string; kind: string; kindText: string; ip: string; target: string; ports: string; hits: number; facts: string[]; state: State; note: string | null;
  verdict: string | null; verdict_by: string | null; verdict_why: string | null; first: number; last: number }
interface Block { id: number; server_id: number; server: string; ip: string; ports: string; reason: string; by_user: string; from: number; until: number; removed: number | null; removed_by: string | null; error: string | null; active: boolean }
interface Srv { id: number; name: string; at: number | null; error: string | null; sshPorts: number[]; ssh: { ips: number; tries: number; top: { ip: string; tries: number; users: string[] }[] } | null;
  db: { port: number; name: string; addr: string; local: boolean; outside: string[]; access?: { reach: "anyone" | "listed" | "private" | "closed" | "unknown"; allowed: string[]; why: string; by: "config" | "model" } }[]; via: string | null }
/** shared on purpose: only listed addresses, a private network, or nobody from outside (read from the server's own config) */
const kept = (d: Srv["db"][number]) => !!d.access && ["listed", "private", "closed"].includes(d.access.reach);
interface View { settings: { auto: boolean; servers: Record<string, boolean>; allow: string[] }; threats: Threat[]; blocks: Block[]; servers: Srv[] }
interface Req { path: string; method?: string; body: unknown; confirm?: string | false }
type Act = (r: Req) => void;
type Tab = "open" | "blocked" | "ended" | "normal" | "servers" | "history";
const PS = 15;
/** A certain attacker whose block ran out (or was lifted): still an attacker, not judged normal. */
const ended = (t: Threat) => t.state === "watch" && t.verdict === "malicious";
/** Tick servers to see only their rows (none ticked: all). Shown when the list spans more than one server. */
function useServerChecks<T extends { server_id: number; server: string }>(rows: T[]) {
  const [only, setOnly] = useState<number[]>([]);
  const count = new Map<number, { name: string; n: number }>();
  for (const r of rows) { const c = count.get(r.server_id) ?? count.set(r.server_id, { name: r.server, n: 0 }).get(r.server_id)!; c.n++; }
  const live = only.filter((id) => count.has(id));
  const list = [...count].sort((a, b) => b[1].n - a[1].n);
  const ui = list.length > 1 ? (
    <div className="px-4 pb-2 flex flex-wrap gap-1.5 text-xs">{list.map(([id, c]) => (
      <label key={id} className={clsx("inline-flex items-center gap-1.5 rounded-full border px-2 py-0.5 cursor-pointer", live.includes(id) ? "border-accent bg-accent/15" : "border-line text-muted hover:text-ink")}>
        <input type="checkbox" className="accent-[rgb(var(--accent))]" checked={live.includes(id)} onChange={(e) => setOnly(e.target.checked ? [...live, id] : live.filter((x) => x !== id))} />
        {c.name} <span className="tabular-nums">{num(c.n)}</span></label>))}
      {live.length > 0 && <button className="text-accent hover:underline" onClick={() => setOnly([])}>All servers</button>}
    </div>) : null;
  return { rows: live.length ? rows.filter((r) => live.includes(r.server_id)) : rows, ui, key: live.join(",") };
}
const Tag = ({ name }: { name: string }) => <span className="inline-block rounded bg-panel2 border border-line px-1.5 text-[11px] font-medium whitespace-nowrap">{name}</span>;

export default function SecurityPage() {
  // ?server=1,3: the servers ticked (none: all)
  const [sp, setSp] = useSearchParams(), admin = isAdmin(), qc = useQueryClient();
  const picked = (sp.get("server") ?? "").split(",").map(Number).filter((n) => n > 0), server = picked.join(",");
  const pick = (ids: number[]) => { const p = new URLSearchParams(sp); if (ids.length) p.set("server", ids.join(",")); else p.delete("server"); setSp(p, { replace: true }); };
  const [tab, setTab] = useState<Tab>("open");
  const { data, isLoading, error } = useQuery<View>({ queryKey: ["security"], queryFn: () => api("/api/security"), refetchInterval: 30_000 });
  const act = useMutation({
    mutationFn: (r: Req) => api(r.path, { method: r.method ?? "POST", body: r.body, confirm: r.confirm ?? false }),
    onSettled: () => { for (const k of ["security", "ai-top", "alerts", "ai-insights", "ai-hardening"]) qc.invalidateQueries({ queryKey: [k] }); },
  });
  if (isLoading) return <Spinner />;
  if (error || !data) return <div className="card p-4 text-sm text-crit">{String((error as any)?.message ?? "No data")}</div>;
  const here = (id: number) => !picked.length || picked.includes(id), day = Date.now() - 86400_000;
  const threats = data.threats.filter((t) => here(t.server_id)), blocks = data.blocks.filter((b) => here(b.server_id)), servers = data.servers.filter((s) => here(s.id));
  const open = threats.filter((t) => (t.state === "suggested" || t.state === "cloudflare") && t.last > day), normal = threats.filter((t) => t.state === "ok" || (t.state === "watch" && !ended(t))), over = threats.filter(ended);
  const active = blocks.filter((b) => b.active), tries = servers.reduce((a, s) => a + (s.ssh?.tries ?? 0), 0);
  const exposed = servers.flatMap((s) => s.db.filter((d) => !d.local && !kept(d))), connected = servers.flatMap((s) => s.db).filter((d) => d.outside.length).length;
  return (
    <div className="space-y-4 min-w-0">
      <div className="flex flex-wrap items-center gap-3">
        <h1 className="text-2xl font-semibold flex items-center gap-2"><ShieldCheck size={22} />Security</h1>
        <div className="ml-auto"><ServerPicker servers={data.servers} value={picked} onChange={pick} /></div>
      </div>
      <AutoBlock v={data} picked={picked} admin={admin} busy={act.isPending} save={(body, confirm) => act.mutate({ path: "/api/security/settings", method: "PUT", body, confirm })} />
      {act.error && !isCancelled(act.error) && <div className="rounded-lg bg-crit/10 text-crit text-sm px-3 py-2">{String((act.error as any).message)}</div>}
      <div className="grid grid-cols-2 lg:grid-cols-4 gap-3">
        <Tile label="Need a decision" value={open.length} bad={open.some((t) => t.state === "suggested")} sub="last 24 h, not blocked" on={tab === "open"} onClick={() => setTab("open")} />
        <Tile label="Blocked now" value={active.length} sub={`${num(blocks.filter((b) => !b.error).length)} in 30 days`} on={tab === "blocked"} onClick={() => setTab("blocked")} />
        <Tile label="Failed SSH logins, 24 h" value={tries} sub={`on ${num(servers.filter((s) => s.ssh?.tries).length)} server(s)`} on={tab === "servers"} onClick={() => setTab("servers")} />
        <Tile label="Databases open to the network" value={exposed.length} bad={connected > 0} sub={connected ? `${connected} connected from the internet now` : "none connected from the internet"} on={tab === "servers"} onClick={() => setTab("servers")} />
      </div>
      <div className="card">
        <div className="px-4 py-3 overflow-x-auto"><Segmented value={tab} onChange={setTab} options={[{ id: "open", label: `Need a decision · ${num(open.length)}` }, { id: "blocked", label: `Blocked · ${num(active.length)}` },
          { id: "ended", label: `Block ended · ${num(over.length)}` }, { id: "normal", label: `Judged normal · ${num(normal.length)}` }, { id: "servers", label: "SSH and databases" }, { id: "history", label: "Block history" }]} /></div>
        {tab === "open" ? <Threats key={`o${server}`} rows={open} admin={admin} act={act.mutate} busy={act.isPending} empty="No attackers right now" />
          : tab === "ended" ? <Threats key={`e${server}`} rows={over} admin={admin} act={act.mutate} busy={act.isPending} empty="No block has ended" />
          : tab === "normal" ? <Threats key={`n${server}`} rows={normal} admin={admin} act={act.mutate} busy={act.isPending} empty="Nothing judged yet" />
          : tab === "servers" ? <Servers key={`s${server}`} rows={servers} admin={admin} act={act.mutate} busy={act.isPending} />
          : <Blocks key={tab + server} rows={tab === "blocked" ? active : blocks} admin={admin} act={act.mutate} busy={act.isPending} />}
      </div>
    </div>
  );
}

function Tile({ label, value, sub, bad, on, onClick }: { label: string; value: number; sub: string; bad?: boolean; on: boolean; onClick: () => void }) {
  return (
    <button onClick={onClick} className={clsx("card px-4 py-3 text-left hover:border-accent/60", on && "border-accent/60", bad && "border-crit/60")}>
      <div className="text-xs text-muted">{label}</div>
      <div className={clsx("text-2xl font-semibold tabular-nums", bad && "text-crit")}>{num(value)}</div>
      <div className="text-[11px] text-muted mt-0.5">{sub}</div>
    </button>
  );
}

/** The switch, for all servers or for the one that is picked, and the addresses never blocked. */
function AutoBlock({ v, picked, admin, busy, save }: { v: View; picked: number[]; admin: boolean; busy: boolean; save: (body: unknown, confirm?: string | false) => void }) {
  const [list, setList] = useState(false), [text, setText] = useState("");
  const s = v.settings, server = picked.length > 0, of = (id: number) => s.servers[id] ?? s.auto;
  const names = v.servers.filter((x) => picked.includes(x.id)).map((x) => x.name), name = names.join(", ") || undefined;
  // the switch is on only when it is on for every server in view (the ticked ones, or all of them)
  const inView = server ? v.servers.filter((x) => picked.includes(x.id)) : v.servers;
  const onList = inView.filter((x) => of(x.id)), offList = inView.filter((x) => !of(x.id));
  const on = inView.length > 0 && !offList.length;
  const names2 = (l: Srv[]) => l.map((x) => x.name).join(", ");
  const where = !onList.length ? "Off" : !offList.length ? "On" : onList.length <= offList.length ? `On for ${names2(onList)} only` : `On, except on ${names2(offList)}`;
  const flip = (val: boolean) => save(server ? { servers: { ...s.servers, ...Object.fromEntries(picked.map((id) => [id, val])) } } : { auto: val, servers: {} },
    val ? `Block attackers automatically on ${name ?? "every server"}? Only addresses that are certainly attacking, only on the attacked ports, for 1 hour the first time.`
      : `Stop blocking automatically on ${name ?? "every server"}? Running blocks end by themselves.`);
  const one1 = (x: Srv) => save({ servers: { ...s.servers, [x.id]: !of(x.id) } }, `${of(x.id) ? "Stop blocking" : "Block attackers"} automatically on ${x.name}?`);
  const add = () => { const e = text.trim(); if (e) { save({ allow: [...new Set([...s.allow, e])] }); setText(""); } };
  return (
    <div className="card px-4 py-3">
      <div className="flex flex-wrap items-center gap-3">
        <Toggle checked={on} disabled={!admin || busy} onChange={flip} title="Block attackers automatically" />
        <div className="text-sm"><span className="font-medium">Block attackers automatically</span>{name && <span className="text-muted"> on {name}</span>}
          <div className={clsx("text-xs", onList.length ? "text-good" : "text-muted")}>{where}</div></div>
        <button className="ml-auto text-xs text-accent hover:underline inline-flex items-center gap-1" onClick={() => setList(!list)}>{list ? <ChevronDown size={13} /> : <ChevronRight size={13} />}Never block ({s.allow.length})</button>
      </div>
      {!server && inView.length > 1 && (
        <div className="mt-2 flex flex-wrap gap-1.5 text-xs">{inView.map((x) => (
          <button key={x.id} disabled={!admin || busy} onClick={() => one1(x)} title={of(x.id) ? "On: click to turn off" : "Off: click to turn on"}
            className={clsx("inline-flex items-center gap-1 rounded-full border px-2 py-0.5", of(x.id) ? "border-good/60 text-good" : "border-line text-muted", admin && "hover:border-accent")}>
            <span className={clsx("h-1.5 w-1.5 rounded-full", of(x.id) ? "bg-good" : "bg-muted/50")} />{x.name}</button>))}</div>)}
      {list && (
        <div className="mt-3 flex flex-wrap items-center gap-2">
          {s.allow.map((a) => <span key={a} className="inline-flex items-center gap-1 rounded-full border border-line px-2.5 py-1 text-xs font-mono">{a}
            {admin && <button title="Remove" className="text-muted hover:text-crit" disabled={busy} onClick={() => save({ allow: s.allow.filter((x) => x !== a) })}><X size={12} /></button>}</span>)}
          {admin && <form className="flex gap-1" onSubmit={(e) => { e.preventDefault(); add(); }}>
            <input className="input text-xs py-1 w-52" value={text} onChange={(e) => setText(e.target.value)} placeholder="203.0.113.4 or 203.0.113.0/24" />
            <button className="btn text-xs px-2" disabled={busy || !text.trim()}><Plus size={13} />Add</button></form>}
          {!s.allow.length && !admin && <span className="text-xs text-muted">None.</span>}
        </div>)}
    </div>
  );
}

const STATE: Record<State, [string, string]> = { suggested: ["Not blocked", "text-crit"], blocked: ["Blocked", "text-good"], cloudflare: ["Through Cloudflare", "text-warn"], ok: ["Normal", "text-muted"], watch: ["Watched", "text-muted"] };
const judge = (t: Threat) => (!t.verdict_by ? "" : t.verdict_by === "rule" ? "certain" : t.verdict_by === "model" ? "judged by AI" : `decided by ${t.verdict_by}`);

function Threats({ rows: all, admin, act, busy, empty }: { rows: Threat[]; admin: boolean; act: Act; busy: boolean; empty: string }) {
  const [page, setPage] = useState(1), [open, setOpen] = useState<number | null>(null);
  const pick = useServerChecks(all), rows = pick.rows, pg = Math.min(page, Math.max(1, Math.ceil(rows.length / PS)));
  if (!all.length) return <Empty icon={ShieldCheck} title={empty} />;
  const shown = [...rows].sort((a, b) => b.hits - a.hits).slice((pg - 1) * PS, pg * PS);
  const say = (t: Threat, verdict: "legitimate" | "malicious") => act({ path: `/api/security/threats/${t.id}/verdict`, body: { verdict },
    confirm: verdict === "legitimate" ? `${t.ip} is yours? It is not shown as an attacker on ${t.server} any more.` : `Treat ${t.ip} as an attacker on ${t.server}?` });
  return (
    <div>{pick.ui}
      <div className="overflow-x-auto"><table className="w-full text-sm">
        <thead><tr className="text-xs text-muted"><th className="th w-6" /><th className="th text-left">Address</th><th className="th text-left">Server</th><th className="th text-left">What it does</th>
          <th className="th text-right">Times</th><th className="th text-left">State</th><th className="th text-right">Last</th>{admin && <th className="th" />}</tr></thead>
        <tbody>{shown.map((t) => (
          <Fragment key={t.id}>
            <tr className="cursor-pointer hover:bg-panel2" onClick={() => setOpen(open === t.id ? null : t.id)}>
              <td className="td text-muted align-top">{open === t.id ? <ChevronDown size={13} /> : <ChevronRight size={13} />}</td>
              <td className="td font-mono text-xs align-top">{t.ip}</td>
              <td className="td align-top"><Tag name={t.server} /></td>
              <td className="td text-xs max-w-[32rem]"><span className="font-medium text-sm">{t.kindText}</span> <span className="text-muted">{t.target}</span><div className="text-muted [overflow-wrap:anywhere]">{t.facts[0]}</div></td>
              <td className="td text-right tabular-nums align-top">{num(t.hits)}</td>
              <td className="td text-xs whitespace-nowrap align-top">{ended(t) ? <span className="text-warn">Block ended</span> : <span className={STATE[t.state][1]}>{STATE[t.state][0]}</span>}<div className="text-muted">{judge(t)}</div></td>
              <td className="td text-right text-xs text-muted whitespace-nowrap align-top" title={dateTime(t.last)}>{ago(t.last)}</td>
              {admin && <td className="td align-top" onClick={(e) => e.stopPropagation()}><div className="flex justify-end gap-1">
                {(t.state === "suggested" || ended(t)) && <button className="btn text-xs px-2" disabled={busy} onClick={() => act({ path: `/api/security/threats/${t.id}/block`, body: {}, confirm: `Block ${t.ip} on ${t.server}? Only port ${t.ports.replace(/,/g, ", ")}, and it ends by itself.` })}><Ban size={13} />Block</button>}
                {(t.state === "suggested" || t.state === "cloudflare" || t.state === "watch") && <button className="btn text-xs px-2" disabled={busy} onClick={() => say(t, "legitimate")}><UserCheck size={13} />Ours</button>}
                {(t.state === "ok" || (t.state === "watch" && !ended(t))) && <button className="btn text-xs px-2" disabled={busy} onClick={() => say(t, "malicious")}><ShieldAlert size={13} />Attacker</button>}
              </div></td>}
            </tr>
            {open === t.id && <tr><td colSpan={admin ? 8 : 7} className="bg-panel2/50 px-4 py-3 text-xs">
              <ul className="list-disc pl-4 space-y-0.5">{t.facts.map((f, i) => <li key={i} className="[overflow-wrap:anywhere]">{f}</li>)}</ul>
              {t.verdict_why && !t.facts.includes(t.verdict_why) && <div className="mt-2"><span className="text-muted">{judge(t)}: </span>{t.verdict_why}</div>}
              {t.note && <div className="mt-2 text-warn">{t.note}</div>}
              <div className="mt-2 text-muted">First seen {dateTime(t.first)}{t.kind !== "ssh" && t.kind !== "db" && <> · <Link className="text-accent hover:underline" to={`/attacks?server=${t.server_id}`}>Web attacks of this server</Link></>}</div>
            </td></tr>}
          </Fragment>))}</tbody>
      </table></div>
      <Pager page={pg} pageSize={PS} total={rows.length} onPage={setPage} noun="addresses" />
    </div>
  );
}

function Blocks({ rows: all, admin, act, busy }: { rows: Block[]; admin: boolean; act: Act; busy: boolean }) {
  const [page, setPage] = useState(1);
  const pick = useServerChecks(all), rows = pick.rows, pg = Math.min(page, Math.max(1, Math.ceil(rows.length / PS)));
  if (!all.length) return <Empty icon={Ban} title="Nothing blocked" />;
  return (
    <div>{pick.ui}
      <div className="overflow-x-auto"><table className="w-full text-sm">
        <thead><tr className="text-xs text-muted"><th className="th text-left">Address</th><th className="th text-left">Server</th><th className="th text-left">Why</th><th className="th text-left">Ports</th><th className="th text-left">By</th>
          <th className="th text-right">From</th><th className="th text-right">Until</th>{admin && <th className="th" />}</tr></thead>
        <tbody>{rows.slice((pg - 1) * PS, pg * PS).map((b) => (
          <tr key={b.id}>
            <td className="td font-mono text-xs">{b.ip}</td><td className="td"><Tag name={b.server} /></td>
            <td className="td text-xs [overflow-wrap:anywhere]">{b.reason}{b.error && <div className="text-crit">Failed: {b.error}</div>}</td>
            <td className="td text-xs tabular-nums">{b.ports.replace(/,/g, ", ")}</td><td className="td text-xs">{b.by_user === "auto" ? "automatic" : b.by_user}</td>
            <td className="td text-right text-xs text-muted whitespace-nowrap">{dateTime(b.from)}</td>
            <td className="td text-right text-xs whitespace-nowrap">{b.error ? "—" : b.removed ? <span className="text-muted" title={dateTime(b.removed)}>unblocked by {b.removed_by}</span> : dateTime(b.until)}</td>
            {admin && <td className="td text-right">{b.active && <button className="btn text-xs px-2" disabled={busy} onClick={() => act({ path: `/api/security/blocks/${b.id}/unblock`, body: {}, confirm: `Unblock ${b.ip} on ${b.server}?` })}>Unblock</button>}</td>}
          </tr>))}</tbody>
      </table></div>
      <Pager page={pg} pageSize={PS} total={rows.length} onPage={setPage} noun="blocks" />
    </div>
  );
}

const VIA: Record<string, string> = { direct: "directly", cloudflare: "through Cloudflare", both: "both ways" };
function Servers({ rows, admin, act, busy }: { rows: Srv[]; admin: boolean; act: Act; busy: boolean }) {
  const [page, setPage] = useState(1);
  const sorted = [...rows].sort((a, b) => (b.ssh?.tries ?? 0) - (a.ssh?.tries ?? 0));
  return (
    <div><div className="overflow-x-auto"><table className="w-full text-sm">
      <thead><tr className="text-xs text-muted"><th className="th text-left">Server</th><th className="th text-left">SSH</th><th className="th text-left">Most tries from</th><th className="th text-left">Databases</th>
        <th className="th text-left">Web traffic arrives</th><th className="th text-right">Checked</th>{admin && <th className="th" />}</tr></thead>
      <tbody>{sorted.slice((page - 1) * PS, page * PS).map((s) => (
        <tr key={s.id}>
          <td className="td align-top"><Link to={`/servers/${s.id}`}><Tag name={s.name} /></Link></td>
          <td className="td text-xs align-top whitespace-nowrap">{s.ssh ? <>
            <span className="inline-flex items-center gap-1"><KeyRound size={12} className="text-muted" />port <span className={s.sshPorts.includes(22) && s.ssh.tries > 0 ? "text-warn font-medium" : ""}>{s.sshPorts.join(", ")}</span></span>
            <div className={s.ssh.tries ? "" : "text-muted"}>{num(s.ssh.tries)} failed login{s.ssh.tries === 1 ? "" : "s"}, {num(s.ssh.ips)} address{s.ssh.ips === 1 ? "" : "es"}</div></> : "—"}</td>
          <td className="td text-xs font-mono align-top">{s.ssh?.top.slice(0, 3).map((t) => <div key={t.ip}>{t.ip} <span className="text-muted">×{num(t.tries)}</span></div>)}</td>
          <td className="td text-xs align-top">{s.db.length ? s.db.map((d) => (
            <div key={d.port} className="flex items-start gap-1"><Database size={12} className={clsx("shrink-0 mt-0.5", d.outside.length ? "text-crit" : d.local || kept(d) ? "text-good" : "text-warn")} />
              <span>{d.name} {d.port} · {d.local ? "this server only"
                : d.outside.length ? <span className="text-crit">connected from {d.outside.slice(0, 3).join(", ")}</span>
                : d.access?.reach === "listed" ? <span title={d.access.why}>shared with {d.access.allowed.slice(0, 3).join(", ")}{d.access.allowed.length > 3 && ` +${d.access.allowed.length - 3}`}</span>
                : d.access?.reach === "private" ? <span title={d.access.why}>private network only</span>
                : d.access?.reach === "closed" ? <span title={d.access.why}>closed to other machines</span>
                : "open to the network"}
                {d.access && d.access.reach !== "unknown" && !d.local && <div className="text-muted">{d.access.why}</div>}</span></div>)) : <span className="text-muted">none seen</span>}</td>
          <td className="td text-xs align-top">{s.via ? VIA[s.via] : "—"}</td>
          <td className="td text-right text-xs text-muted whitespace-nowrap align-top">{s.error ? <span className="text-crit" title={s.error}>failed</span> : s.at ? ago(s.at) : "not yet"}</td>
          {admin && <td className="td text-right align-top"><button className="btn text-xs px-2 whitespace-nowrap" disabled={busy}
            title="Read SSH, the databases and who they are shared with now; then the full check (AI insights and the hardening checklist) runs in the background"
            onClick={() => act({ path: `/api/security/servers/${s.id}/check`, body: {}, confirm: `Check ${s.name} now? Read-only; the full check takes a few minutes.` })}>
            <RefreshCw size={13} />Check now</button></td>}
        </tr>))}</tbody>
    </table></div>
    <Pager page={page} pageSize={PS} total={sorted.length} onPage={setPage} noun="servers" /></div>
  );
}
