import { Fragment, useRef, useState } from "react";
import { useQuery } from "@tanstack/react-query";
import { useSearchParams } from "react-router-dom";
import clsx from "clsx";
import { ShieldAlert, ShieldCheck, ChevronDown, ChevronRight } from "lucide-react";
import { api } from "../lib/api";
import { Spinner, Empty, Segmented } from "../components/ui";
import { Pager } from "../components/Pager";
import { num, dateTime } from "../lib/format";

type Kind = "secrets" | "admin" | "traversal" | "injection" | "script";
type Ok = { site: string; server: string; path: string; status: number; bytes: number; hits: number; ips: string[]; kind: Kind; last: number; defaultPage: boolean;
  why: "normal" | "catchall" | null; sameAs: number;
  response: { ts: number; contentType: string | null; body: string; truncated: boolean } | null; capture: boolean };
interface View {
  from: number; to: number;
  totals: { requests: number; ips: number; ok: number; sites: number };
  kinds: { kind: Kind; requests: number; ips: number }[];
  ok: Ok[];
  sites: { site: string; server: string; requests: number; ips: number; paths: number; ok: number; last: number }[];
  ips: { ip: string; requests: number; kinds: Kind[]; paths: number; codes: [number, number][]; sites: string[]; servers: string[]; first: number; last: number; ok: number; ua: string | null;
    items: { path: string; status: number; hits: number; kind: Kind; served?: boolean }[] }[];
  paths: { path: string; kind: Kind; requests: number; ips: number; codes: [number, number][]; sites: string[]; servers: string[]; last: number; served: boolean }[];
  servers: { id: number; name: string }[];
}
const RANK: Record<string, number> = { ok: 0, watch: 1, ended: 2, cloudflare: 3, suggested: 4, blocked: 5 };
const VERDICT: Record<string, [string, string]> = { ok: ["normal", "text-muted"], blocked: ["blocked", "text-good"], ended: ["block ended", "text-warn"], suggested: ["attacker", "text-crit"], cloudflare: ["attacker", "text-crit"] };
type Range = "24h" | "3d" | "7d";
type Tab = "ips" | "paths" | "sites";
/** what each kind of attack asks for, in plain words */
const KIND: Record<Kind, [string, string]> = {
  secrets: ["Secret files", ".env, .git, keys, backups, database dumps"],
  admin: ["Admin / login pages", "wp-admin, phpMyAdmin, cgi-bin, actuator, router logins"],
  traversal: ["Path tricks (../)", "trying to read files outside the site, such as /etc/passwd"],
  injection: ["Code injection", "code or SQL hidden in the URL"],
  script: ["Script probes", ".php / .asp / .jsp pages this site does not have"],
};
const size = (b: number) => (b >= 1048576 ? `${(b / 1048576).toFixed(1)} MB` : b >= 1024 ? `${Math.round(b / 1024)} KB` : `${b} B`);
const PS = 15;

/** The server a row belongs to: always shown, many servers have a log of the same name. */
const Srv = ({ name }: { name: string }) => <span className="inline-block rounded bg-panel2 border border-line px-1.5 text-[11px] font-medium whitespace-nowrap">{name}</span>;
/** A site; a log with no domain shows as its file name, muted. */
const Site = ({ site }: { site: string }) => (/\.log(\.\d+)?$/.test(site) ? <span className="text-muted" title="This log has no domain name">{site}</span> : <span>{site}</span>);
const Where = ({ server, site }: { server: string; site: string }) => <span className="inline-flex flex-wrap items-center gap-1.5 text-xs"><Srv name={server} /><Site site={site} /></span>;

/** Attacks seen in the access logs: what was answered OK, the attacker IPs, the paths they asked for, the sites they hit. */
export default function AttacksPage() {
  const [params, setParams] = useSearchParams();
  const [range, setRange] = useState<Range>("7d");
  const [kind, setKind] = useState<Kind | "all">("all");
  const [tab, setTab] = useState<Tab>("ips");
  const [showHarmless, setShowHarmless] = useState(false);
  const okRef = useRef<HTMLDivElement>(null), listRef = useRef<HTMLDivElement>(null);
  const server = params.get("server") ?? "";
  const setServer = (id: string) => { const p = new URLSearchParams(params); if (id) p.set("server", id); else p.delete("server"); setParams(p, { replace: true }); };
  const { data, isLoading } = useQuery<View>({ queryKey: ["attacks", range, server], queryFn: () => api(`/api/attacks?range=${range}${server ? `&server=${server}` : ""}`), refetchInterval: 120_000 });
  // what was decided about each address (Security page): the ones judged normal are folded away
  const { data: sec } = useQuery<{ threats: { ip: string; state: string; verdict: string | null; verdict_by: string | null; server_id: number; last: number }[] }>({ queryKey: ["security"], queryFn: () => api("/api/security"), refetchInterval: 60_000 });
  const verdicts = new Map<string, string>();
  for (const t of sec?.threats ?? []) if (!server || String(t.server_id) === server) { const st = t.state === "watch" && t.verdict === "malicious" ? "ended" : t.state, was = verdicts.get(t.ip); if (!was || RANK[st] > RANK[was]) verdicts.set(t.ip, st); }
  const [showNormal, setShowNormal] = useState(false);
  const allIps = (data?.ips ?? []).filter((v) => kind === "all" || v.kinds.includes(kind));
  const isNormal = (ip: string) => verdicts.get(ip) === "ok", ips = allIps.filter((v) => showNormal || !isNormal(v.ip)), nNormal = allIps.filter((v) => isNormal(v.ip)).length;
  const paths = (data?.paths ?? []).filter((p) => kind === "all" || p.kind === kind);
  const exposed = (data?.ok ?? []).filter((o) => !o.defaultPage), harmless = (data?.ok ?? []).filter((o) => o.defaultPage);
  const harmlessReq = harmless.reduce((a, o) => a + o.hits, 0);
  const scrollTo = (el: HTMLElement | null) => setTimeout(() => el?.scrollIntoView({ behavior: "smooth", block: "start" }), 0);
  const go = (t: Tab) => { setTab(t); setKind("all"); scrollTo(listRef.current); };
  const goOk = () => { if (!exposed.length) setShowHarmless(true); scrollTo(exposed.length || harmless.length ? okRef.current : listRef.current); };
  return (
    <div className="space-y-4">
      <div className="flex flex-wrap items-center gap-3">
        <h1 className="text-2xl font-semibold flex items-center gap-2"><ShieldAlert size={22} />Web attacks</h1>
        <div className="ml-auto flex flex-wrap items-center gap-2">
          <select className="input text-sm py-1" value={server} onChange={(e) => setServer(e.target.value)}>
            <option value="">All servers</option>
            {data?.servers.map((s) => <option key={s.id} value={s.id}>{s.name}</option>)}
          </select>
          <Segmented value={range} onChange={setRange} options={[{ id: "24h", label: "24 h" }, { id: "3d", label: "3 days" }, { id: "7d", label: "7 days" }]} />
        </div>
      </div>
      {isLoading ? <Spinner /> : !data?.totals.requests ? <div className="card"><Empty icon={ShieldCheck} title="No attacks seen" /></div> : <>
        <div className="grid grid-cols-2 lg:grid-cols-4 gap-3">
          <Tile label="Answered 200" value={exposed.length} bad={exposed.length > 0} onClick={goOk}
            sub={exposed.length ? "may have served what was asked for" : harmless.length ? `none · ${num(harmless.length)} got the site's default page` : "every attack was refused"} />
          <Tile label="Attack requests" value={data.totals.requests} onClick={() => go("paths")} sub={`${num(data.paths.length)} different paths`} />
          <Tile label="Attacker IPs" value={data.totals.ips} onClick={() => go("ips")} sub="what each one asked for" />
          <Tile label="Sites attacked" value={data.totals.sites} onClick={() => go("sites")} sub={`on ${num(new Set(data.sites.map((s) => s.server)).size)} server(s)`} />
        </div>

        {(exposed.length > 0 || harmless.length > 0) && <div ref={okRef} className="space-y-3 scroll-mt-4">
          {exposed.length > 0 && <OkList rows={exposed} />}
          {harmless.length > 0 && (
            <div className="card">
              <button className="w-full px-4 py-2.5 flex flex-wrap items-center gap-2 text-sm text-left" onClick={() => setShowHarmless(!showHarmless)}>
                {showHarmless ? <ChevronDown size={14} /> : <ChevronRight size={14} />}<ShieldCheck size={14} className="text-good" />
                <span>Got the site's default page, not counted as answered: <b>{num(harmless.length)}</b> path{harmless.length > 1 ? "s" : ""}, {num(harmlessReq)} request{harmlessReq > 1 ? "s" : ""}</span>
                <span className="text-muted">· nothing served</span>
              </button>
              {showHarmless && <OkList rows={harmless} harmless />}
            </div>
          )}
        </div>}

        <div ref={listRef} className="card scroll-mt-4">
          <div className="flex flex-wrap items-center gap-2 px-4 pt-3 pb-2">
            <Segmented value={tab} onChange={setTab} options={[{ id: "ips", label: `IPs · ${num(ips.length)}` }, { id: "paths", label: `Paths · ${num(paths.length)}` }, { id: "sites", label: `Sites · ${num(data.sites.length)}` }]} />
            {tab !== "sites" && <div className="ml-auto flex flex-wrap gap-1.5 text-xs">
              <Chip on={kind === "all"} onClick={() => setKind("all")}>All</Chip>
              {data.kinds.map((k) => <Chip key={k.kind} on={kind === k.kind} title={KIND[k.kind][1]} onClick={() => setKind(k.kind)}>{KIND[k.kind][0]} · {num(k.requests)}</Chip>)}
            </div>}
          </div>
          {tab !== "sites" && kind !== "all" && <div className="px-4 pb-2 text-xs text-muted">{KIND[kind][0]}: {KIND[kind][1]}</div>}
          {tab === "ips" && nNormal > 0 && <button className="px-4 pb-2 text-xs text-accent hover:underline" onClick={() => setShowNormal(!showNormal)}>{showNormal ? "Hide" : "Show"} {num(nNormal)} judged normal</button>}
          {tab === "ips" ? <IpTable verdicts={verdicts} rows={ips} key={`i${kind}${range}${server}`} />
            : tab === "paths" ? <PathTable rows={paths} key={`p${kind}${range}${server}`} />
            : <SiteTable rows={data.sites} key={`s${range}${server}`} onServer={(name) => { const s = data.servers.find((x) => x.name === name); if (s) setServer(String(s.id)); }} />}
        </div>
      </>}
    </div>
  );
}

function Tile({ label, value, sub, bad, onClick }: { label: string; value: number; sub?: string; bad?: boolean; onClick: () => void }) {
  return (
    <button onClick={onClick} className={clsx("card px-4 py-3 text-left hover:border-accent/60 transition-colors", bad && "border-crit/60")}>
      <div className="text-xs text-muted">{label}</div>
      <div className={clsx("text-2xl font-semibold tabular-nums", bad && "text-crit")}>{num(value)}</div>
      {sub && <div className="text-[11px] text-muted mt-0.5">{sub}</div>}
    </button>
  );
}

function Chip({ on, onClick, title, children }: { on: boolean; onClick: () => void; title?: string; children: React.ReactNode }) {
  return <button onClick={onClick} title={title} className={clsx("rounded-full border px-2 py-0.5", on ? "border-accent bg-accent/15 text-ink" : "border-line text-muted hover:text-ink")}>{children}</button>;
}

/** `served`: a 2xx here may have served what was asked for; else a 2xx was the site's default page (not shown as a risk) */
function Codes({ codes, served }: { codes: [number, number][]; served: boolean }) {
  return <span className="whitespace-nowrap">{codes.slice(0, 3).map(([c, n], i) => (
    <span key={c}>{i > 0 && " · "}<span className={c < 300 ? (served ? "text-crit font-semibold" : "") : c < 400 ? "" : "text-muted"} title={c < 300 && !served ? "the site's default page, nothing else served" : undefined}>{c}</span>{n > 1 && <span className="text-muted"> ×{num(n)}</span>}</span>
  ))}{codes.length > 3 && <span className="text-muted"> …</span>}</span>;
}

/** Why a 200 to an attack served nothing: the access log keeps an answer's size, not its content, so the size is the evidence. */
const why = (o: Ok) => o.why === "normal" ? `${size(o.bytes)}, the size of this page's usual answer or of the site's home page: the site ignored the attack text or sent it on to its home page.`
  : o.why === "catchall" ? `${size(o.bytes)}, the same size as the answer to ${num(o.sameAs)} other attack path${o.sameAs > 1 ? "s" : ""}: the page this site shows for any unknown URL.`
  : "";

/** The reply the attacker got, when the server's audit log keeps replies to attacks (masked); else why it is not here. */
function Reply({ o }: { o: Ok }) {
  if (o.response) return (
    <div>
      <div className="text-xs text-muted mb-1">Reply{o.response.contentType && <> · {o.response.contentType}</>} · {dateTime(o.response.ts)}{o.response.truncated && " · first 8 KB"} · secret values masked</div>
      <pre className="bg-black/85 text-[#d4d4d4] rounded p-2 text-[11px] whitespace-pre-wrap break-all max-h-80 overflow-auto">{o.response.body || "(empty)"}</pre>
    </div>
  );
  return <div className="text-xs text-muted">{o.capture ? "No reply recorded for this request: replies are kept from the time reply capture was set up."
    : "Reply not captured: Apache logs only the status and size. To keep the replies to attacks on this server, see “Replies to attacks” in docs/request-bodies.md."}</div>;
}

/** Attacks answered 2xx: what may have been served (or, `harmless`, the normal page and why). */
function OkList({ rows, harmless }: { rows: Ok[]; harmless?: boolean }) {
  const [page, setPage] = useState(1);
  const [open, setOpen] = useState<number | null>(null);
  return (
    <div className={harmless ? "border-t border-line" : "card border-crit/50"}>
      {!harmless && <div className="px-4 pt-3 text-sm font-medium text-crit">Answered 200: may have served what was asked for <span className="text-xs text-muted font-normal">· click a row for the reply</span></div>}
      <div className="overflow-x-auto">
        <table className="w-full text-sm">
          <thead><tr className="text-xs text-muted">
            <th className="th w-6" /><th className="th text-left">Where</th><th className="th text-left">Path</th><th className="th text-right">Answer</th><th className="th text-right">Size</th>
            <th className="th text-left">IPs</th><th className="th text-right">Last</th>
          </tr></thead>
          <tbody>
            {rows.slice((page - 1) * PS, page * PS).map((o, j) => { const i = (page - 1) * PS + j; return (
              <Fragment key={i}>
              <tr className="cursor-pointer hover:bg-panel2" onClick={() => setOpen(open === i ? null : i)}>
                <td className="td text-muted align-top">{open === i ? <ChevronDown size={13} /> : <ChevronRight size={13} />}</td>
                <td className="td whitespace-nowrap align-top"><Where server={o.server} site={o.site} /></td>
                <td className="td font-mono text-xs break-all max-w-[40rem]">{o.path}
                  <div className="font-sans text-muted mt-0.5">{KIND[o.kind][0]}{harmless && <> · {why(o)}</>}</div></td>
                <td className={clsx("td text-right font-semibold align-top", harmless ? "text-muted" : "text-crit")}>{o.status}{o.hits > 1 && <span className="text-muted font-normal"> ×{num(o.hits)}</span>}</td>
                <td className="td text-right tabular-nums whitespace-nowrap align-top">{size(o.bytes)}</td>
                <td className="td font-mono text-xs align-top">{o.ips.slice(0, 3).join(", ")}{o.ips.length > 3 && ` +${o.ips.length - 3}`}</td>
                <td className="td text-right text-xs text-muted whitespace-nowrap align-top">{dateTime(o.last)}</td>
              </tr>
              {open === i && <tr><td colSpan={7} className="bg-panel2/60 px-4 py-2"><Reply o={o} /></td></tr>}
              </Fragment>
            ); })}
          </tbody>
        </table>
      </div>
      <Pager page={page} pageSize={PS} total={rows.length} onPage={setPage} noun="paths" />
    </div>
  );
}

function IpTable({ rows, verdicts }: { rows: View["ips"]; verdicts: Map<string, string> }) {
  const [page, setPage] = useState(1);
  const [open, setOpen] = useState<string | null>(null);
  return (
    <div>
      <div className="overflow-x-auto">
        <table className="w-full text-sm">
          <thead><tr className="text-xs text-muted">
            <th className="th w-6" /><th className="th text-left">IP</th><th className="th text-right">Requests</th><th className="th text-left">Looking for</th>
            <th className="th text-right">Paths</th><th className="th text-left">Answers</th><th className="th text-left">Where</th><th className="th text-right">Last seen</th>
          </tr></thead>
          <tbody>
            {rows.slice((page - 1) * PS, page * PS).map((v) => (
              <Fragment key={v.ip}>
                <tr className="cursor-pointer hover:bg-panel2" onClick={() => setOpen(open === v.ip ? null : v.ip)}>
                  <td className="td text-muted">{open === v.ip ? <ChevronDown size={13} /> : <ChevronRight size={13} />}</td>
                  <td className="td font-mono text-xs">{v.ip}{VERDICT[verdicts.get(v.ip) ?? ""] && <div className={clsx("font-sans", VERDICT[verdicts.get(v.ip)!][1])}>{VERDICT[verdicts.get(v.ip)!][0]}</div>}</td>
                  <td className="td text-right tabular-nums">{num(v.requests)}</td>
                  <td className="td text-xs">{v.kinds.map((k) => KIND[k][0]).join(", ")}</td>
                  <td className="td text-right tabular-nums">{num(v.paths)}</td>
                  <td className="td text-xs"><Codes codes={v.codes} served={v.ok > 0} /></td>
                  <td className="td text-xs max-w-[18rem]"><div className="flex flex-wrap items-center gap-1">{v.servers.map((s) => <Srv key={s} name={s} />)}
                    <span className="truncate" title={v.sites.join(", ")}>{v.sites.map((s, i) => <Fragment key={s}>{i > 0 && ", "}<Site site={s} /></Fragment>)}</span></div></td>
                  <td className="td text-right text-xs text-muted whitespace-nowrap">{dateTime(v.last)}</td>
                </tr>
                {open === v.ip && (
                  <tr><td colSpan={8} className="bg-panel2/40 px-4 py-3"><IpRequests v={v} /></td></tr>
                )}
              </Fragment>
            ))}
          </tbody>
        </table>
      </div>
      <Pager page={page} pageSize={PS} total={rows.length} onPage={setPage} noun="IPs" />
    </div>
  );
}

/** A URL as a person reads it: %-escapes decoded (twice at most, as attackers double-encode); the raw one if it does not decode. */
const readable = (p: string) => { let s = p; for (let i = 0; i < 2; i++) { try { const d = decodeURIComponent(s); if (d === s) break; s = d; } catch { break; } } return s; };
const IP_PS = 10;

/** One attacker IP's requests: its user agent, then each path as its own block, 10 a page. A block opens to the full and raw URL. */
function IpRequests({ v }: { v: View["ips"][number] }) {
  const [page, setPage] = useState(1);
  const [open, setOpen] = useState<number | null>(null);
  const shown = v.items.slice((page - 1) * IP_PS, page * IP_PS);
  return (
    <div className="space-y-2">
      {v.ua && <div className="text-xs"><span className="text-muted">User agent </span><span className="font-mono break-all">{v.ua}</span></div>}
      {shown.map((it, j) => {
        const i = (page - 1) * IP_PS + j, full = open === i, text = readable(it.path);
        return (
          <div key={i} className={clsx("rounded-lg border bg-panel px-3 py-2 cursor-pointer", it.served ? "border-crit/50" : "border-line hover:border-accent/40")} onClick={() => setOpen(full ? null : i)}>
            <div className="flex flex-wrap items-center gap-2 text-xs mb-1">
              <span className="text-muted tabular-nums">#{num(i + 1)}</span>
              <span className="rounded-full border border-line px-2 py-px">{KIND[it.kind][0]}</span>
              <span className={clsx("font-semibold", it.served ? "text-crit" : "text-muted")} title={it.status < 300 && !it.served ? "the site's default page, nothing else served" : undefined}>{it.status}</span>
              {it.hits > 1 && <span className="text-muted">× {num(it.hits)}</span>}
              <span className="ml-auto text-muted">{full ? "less" : "full URL"}</span>
            </div>
            <div className={clsx("font-mono text-xs break-all whitespace-pre-wrap", !full && "line-clamp-2")}>{text}</div>
            {full && text !== it.path && <div className="mt-2"><div className="text-[11px] text-muted mb-0.5">As sent (encoded)</div>
              <div className="font-mono text-[11px] text-muted break-all">{it.path}</div></div>}
          </div>
        );
      })}
      <div className="flex flex-wrap items-center gap-2">
        {v.paths > v.items.length && <span className="text-xs text-muted">The {num(v.items.length)} most repeated of its {num(v.paths)} paths are listed.</span>}
        <div className="ml-auto"><Pager page={page} pageSize={IP_PS} total={v.items.length} onPage={(p) => { setPage(p); setOpen(null); }} noun="paths" /></div>
      </div>
    </div>
  );
}

function PathTable({ rows }: { rows: View["paths"] }) {
  const [page, setPage] = useState(1);
  return (
    <div>
      <div className="overflow-x-auto">
        <table className="w-full text-sm">
          <thead><tr className="text-xs text-muted">
            <th className="th text-left">Path</th><th className="th text-left">Looking for</th><th className="th text-right">Requests</th><th className="th text-right">IPs</th>
            <th className="th text-left">Answers</th><th className="th text-left">Servers</th><th className="th text-right">Last</th>
          </tr></thead>
          <tbody>
            {rows.slice((page - 1) * PS, page * PS).map((p) => (
              <tr key={p.path}>
                <td className="td font-mono text-xs break-all max-w-[36rem]">{p.path}</td>
                <td className="td text-xs whitespace-nowrap">{KIND[p.kind][0]}</td>
                <td className="td text-right tabular-nums">{num(p.requests)}</td>
                <td className="td text-right tabular-nums">{num(p.ips)}</td>
                <td className="td text-xs"><Codes codes={p.codes} served={p.served} /></td>
                <td className="td"><div className="flex flex-wrap gap-1" title={p.sites.join(", ")}>{p.servers.slice(0, 4).map((s) => <Srv key={s} name={s} />)}
                  {p.servers.length > 4 && <span className="text-xs text-muted">+{p.servers.length - 4}</span>}</div></td>
                <td className="td text-right text-xs text-muted whitespace-nowrap">{dateTime(p.last)}</td>
              </tr>
            ))}
          </tbody>
        </table>
      </div>
      <Pager page={page} pageSize={PS} total={rows.length} onPage={setPage} noun="paths" />
    </div>
  );
}

/** Per server and site: how much it was attacked. A row narrows the page to that server. */
function SiteTable({ rows, onServer }: { rows: View["sites"]; onServer: (name: string) => void }) {
  const [page, setPage] = useState(1);
  return (
    <div>
      <div className="overflow-x-auto">
        <table className="w-full text-sm">
          <thead><tr className="text-xs text-muted">
            <th className="th text-left">Server</th><th className="th text-left">Site</th><th className="th text-right">Attack requests</th><th className="th text-right">IPs</th>
            <th className="th text-right">Paths</th><th className="th text-right">Answered OK</th><th className="th text-right">Last</th>
          </tr></thead>
          <tbody>
            {rows.slice((page - 1) * PS, page * PS).map((s) => (
              <tr key={`${s.server}|${s.site}`} className="cursor-pointer hover:bg-panel2" onClick={() => onServer(s.server)} title={`Show only ${s.server}`}>
                <td className="td"><Srv name={s.server} /></td>
                <td className="td text-xs"><Site site={s.site} /></td>
                <td className="td text-right tabular-nums">{num(s.requests)}</td>
                <td className="td text-right tabular-nums">{num(s.ips)}</td>
                <td className="td text-right tabular-nums">{num(s.paths)}</td>
                <td className={clsx("td text-right tabular-nums", s.ok ? "text-crit font-semibold" : "text-muted")}>{num(s.ok)}</td>
                <td className="td text-right text-xs text-muted whitespace-nowrap">{dateTime(s.last)}</td>
              </tr>
            ))}
          </tbody>
        </table>
      </div>
      <Pager page={page} pageSize={PS} total={rows.length} onPage={setPage} noun="sites" />
    </div>
  );
}
