import { useState } from "react";
import { useQuery } from "@tanstack/react-query";
import { Link } from "react-router-dom";
import { ArrowLeft, Gauge, ShieldAlert, ChevronDown, ChevronRight } from "lucide-react";
import { api } from "../lib/api";
import { Spinner, Empty, Segmented } from "../components/ui";
import { num, dateTime } from "../lib/format";

interface Lim { limit: number; ips: number; scanners: number }
interface Spread { typical: number; p95: number; p99: number; max: number; maxIp: string | null }
interface Visitor { ip: string; maxMin: number; max10s: number; requests: number; minutes: number; urls: number; url: string; last: number }
interface Scans {
  ips: number; requests: number; maxMin: number; max10s: number; caught: number; p90Min: number;
  paths: { path: string; hits: number; ips: number; status: number }[];
  top: { ip: string; requests: number; probes: number; paths: number; maxMin: number; last: number }[];
  rule: string;
}
interface DomainRates {
  key: string; title: string; names: string[]; servers: string[]; logs: string[]; minutes: number; from: number; to: number;
  requests: { typical: number; p95: number; peak: number; peakAt: number };
  users: { typical: number; p95: number; peak: number; peakAt: number };
  visitors: number; perMin: Spread; per10s: Spread;
  bots: { ipsPeak: number; requests: number; maxMin: number; max10s: number };
  share: { cloudflare: number; internal: number; bots: number };
  suggest: { perMin: number; per10s: number; overMin: number; over10s: number };
  above: Visitor[]; aboveCount: number; scans: Scans;
  limitsMin: Lim[]; limits10s: Lim[];
}
type Range = "24h" | "3d" | "7d";
const at = (s: number) => dateTime(s * 1000);

/** Rate-limit numbers per domain: real visitors per minute, and how many requests one IP makes (per minute, per 10 s). */
export default function RateLimitsPage() {
  const [range, setRange] = useState<Range>("7d");
  const { data, isLoading } = useQuery<DomainRates[]>({ queryKey: ["rate-limits", range], queryFn: () => api(`/api/rate-limits?range=${range}`), refetchInterval: 300_000 });
  return (
    <div className="space-y-4">
      <div className="flex flex-wrap items-center gap-3">
        <Link to="/api-viz" className="btn text-xs px-2 py-1"><ArrowLeft size={13} />API Visualization</Link>
        <h1 className="text-2xl font-semibold flex items-center gap-2"><Gauge size={22} />Rate limits</h1>
        <div className="ml-auto"><Segmented value={range} onChange={setRange} options={[{ id: "24h", label: "24 h" }, { id: "3d", label: "3 days" }, { id: "7d", label: "7 days" }]} /></div>
      </div>
      {isLoading ? <Spinner /> : !data?.length ? <div className="card"><Empty icon={Gauge} title="No data yet" /></div>
        : data.map((d) => <DomainCard key={d.key} d={d} />)}
    </div>
  );
}

function DomainCard({ d }: { d: DomainRates }) {
  const [open, setOpen] = useState(false);
  const others = d.names.filter((n) => n !== d.title);
  const s = d.scans;
  return (
    <div className="card p-4 space-y-3">
      <div className="flex flex-wrap items-baseline gap-x-3 gap-y-1">
        <h2 className="text-lg font-semibold">{d.title}</h2>
        {others.map((n) => <span key={n} className="text-xs rounded-full border border-line px-2 py-0.5">{n}</span>)}
        <span className="ml-auto text-xs text-muted">{num(d.visitors)} visitors{s.ips > 0 && ` · ${num(s.ips)} scanners`}</span>
      </div>

      {d.suggest.perMin > 0 && (
        <div className="rounded-lg border border-accent/40 bg-accent/5 px-4 py-3 flex flex-wrap items-end gap-x-8 gap-y-2">
          <div>
            <div className="text-xs text-muted">Rate limit per IP</div>
            <div className="text-2xl font-semibold tabular-nums">{num(d.suggest.perMin)} <span className="text-sm font-normal text-muted">/ minute</span>
              <span className="text-muted text-base font-normal mx-2">or</span>{num(d.suggest.per10s)} <span className="text-sm font-normal text-muted">/ 10 seconds</span></div>
          </div>
          <div className="text-sm flex flex-wrap gap-x-6 gap-y-1">
            <span>Real IPs blocked: <b className={d.aboveCount ? "text-warn" : "text-good"}>{num(d.aboveCount)}</b></span>
            {s.ips > 0 && <span>Scanners stopped: <b>{num(s.caught)}</b> of {num(s.ips)}</span>}
          </div>
        </div>
      )}
      {d.suggest.perMin > 0 && <Verdict d={d} />}

      {d.above.length > 0 && (
        <div className="overflow-x-auto">
          <div className="text-sm font-medium mb-1">Real IPs over the limit</div>
          <table className="w-full text-sm">
            <thead><tr className="text-xs text-muted">
              <th className="th text-left">IP</th><th className="th text-right">Busiest minute</th><th className="th text-right">Busiest 10 s</th><th className="th text-left">Main URL</th><th className="th text-right">Last seen</th>
            </tr></thead>
            <tbody>
              {d.above.map((v) => (
                <tr key={v.ip}>
                  <td className="td font-mono text-xs">{v.ip}</td>
                  <td className={`td text-right tabular-nums ${v.maxMin > d.suggest.perMin ? "text-warn" : ""}`}>{num(v.maxMin)}</td>
                  <td className={`td text-right tabular-nums ${v.max10s > d.suggest.per10s ? "text-warn" : ""}`}>{num(v.max10s)}</td>
                  <td className="td font-mono text-xs max-w-[24rem] truncate" title={v.url}>{v.url || "—"}</td>
                  <td className="td text-right text-xs text-muted whitespace-nowrap">{at(v.last)}</td>
                </tr>
              ))}
            </tbody>
          </table>
          {d.aboveCount > d.above.length && <div className="text-xs text-muted mt-1">+{num(d.aboveCount - d.above.length)} more</div>}
        </div>
      )}


      <button className="text-xs text-muted hover:text-ink inline-flex items-center gap-1" onClick={() => setOpen(!open)}>
        {open ? <ChevronDown size={13} /> : <ChevronRight size={13} />}Other limits
      </button>
      {open && (
        <div className="space-y-3">
          <div className="text-xs text-muted">Real users per minute: {num(d.users.typical)} typical · {num(d.users.peak)} peak ({at(d.users.peakAt)}) · {at(d.from)} – {at(d.to)}</div>
          <div className="grid md:grid-cols-2 gap-4">
            <Limits title="Per minute" rows={d.limitsMin} pick={d.suggest.perMin} />
            <Limits title="Per 10 seconds" rows={d.limits10s} pick={d.suggest.per10s} />
          </div>
        </div>
      )}
    </div>
  );
}

/** One line: what the suggested limit is good for on this domain, and what to do about the scanners it does not stop. */
function Verdict({ d }: { d: DomainRates }) {
  const s = d.scans, real = d.aboveCount;
  const block = real ? ` It would also block ${num(real)} real IP${real > 1 ? "s" : ""}: check ${real > 1 ? "them" : "it"} below first.` : "";
  const rule = <><Link to="/ai-insights" className="text-accent hover:underline">AI insights → Security</Link> · <Link to="/attacks" className="text-accent hover:underline">Web attacks →</Link></>;
  const [tone, text, link] = !s.ips ? ["text-good", `No scanners seen. This limit only guards against floods.${block}`, null]
    : s.caught === 0 ? ["text-warn", `This limit stops none of the ${num(s.ips)} scanners: they send at most ${num(s.p90Min)} requests a minute. Stop them with the attack rule; set this limit only against floods.${block}`, rule]
    : s.caught < s.ips ? ["text-warn", `This limit stops ${num(s.caught)} of ${num(s.ips)} scanners; most send at most ${num(s.p90Min)} requests a minute. Stop the rest with the attack rule.${block}`, rule]
    : ["text-good", `This limit stops every scanner seen.${block}`, null];
  return (
    <div className="text-sm flex flex-wrap items-center gap-x-2 gap-y-1">
      <ShieldAlert size={14} className={tone} /><span>{text}</span>{link}
    </div>
  );
}

function Limits({ title, rows, pick }: { title: string; rows: Lim[]; pick: number }) {
  const picked = rows.find((x) => x.limit >= pick)?.limit;
  return (
    <table className="w-full text-sm">
      <thead><tr className="text-xs text-muted"><th className="th text-left">{title}</th><th className="th text-right">Real IPs blocked</th><th className="th text-right">Scanners stopped</th></tr></thead>
      <tbody>
        {rows.map((r) => (
          <tr key={r.limit} className={r.limit === picked ? "bg-accent/10" : undefined}>
            <td className="td tabular-nums">{num(r.limit)}</td>
            <td className={`td text-right tabular-nums ${r.ips ? "text-warn" : "text-muted"}`}>{num(r.ips)}</td>
            <td className="td text-right tabular-nums">{num(r.scanners)}</td>
          </tr>
        ))}
      </tbody>
    </table>
  );
}
