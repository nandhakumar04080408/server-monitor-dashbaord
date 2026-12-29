import { useEffect, useState, lazy, Suspense, Fragment } from "react";
import { Routes, Route, NavLink, Navigate, useNavigate, useParams } from "react-router-dom";
import { useQueryClient, useQuery } from "@tanstack/react-query";
import clsx from "clsx";
import { LayoutDashboard, Server, Activity, BellRing, SlidersHorizontal, Smartphone, Settings, LogOut, Cloud, Sun, Moon, Menu, Wifi, WifiOff, Sparkles, ShieldAlert, ShieldCheck } from "lucide-react";
import { tokenStore, currentUser, api } from "./lib/api";
import { confirmDialog } from "./lib/confirm";
import { connectLive, disconnectLive, useConnectionStatus, onAlertToast } from "./lib/live";
import type { Alert, Product } from "./lib/types";
import { useActiveAlerts, AlertDetail, alertTarget } from "./components/alerts";
import { AiChatPane } from "./components/AiChatPane";
import { onAsk } from "./lib/ask";
import { Severity, STATUS_META, ConfirmHost } from "./components/ui";
import Login from "./pages/Login";
import Overview, { useOmnSummary, omnStatus, SERVICE_ICONS } from "./pages/Overview";
import { Spinner } from "./components/ui";
// Secondary pages are split into their own chunks and loaded on first visit
const ServersPage = lazy(() => import("./pages/Servers"));
const ServerDetail = lazy(() => import("./pages/ServerDetail"));
const ProcessDetail = lazy(() => import("./pages/ProcessDetail"));
const ServicesPage = lazy(() => import("./pages/Services"));
const ServiceDetail = lazy(() => import("./pages/ServiceDetail"));
const ComparePage = lazy(() => import("./pages/Compare"));
const RateLimitsPage = lazy(() => import("./pages/RateLimits"));
const AttacksPage = lazy(() => import("./pages/Attacks"));
const SecurityPage = lazy(() => import("./pages/Security"));
const AlertsPage = lazy(() => import("./pages/AlertsPage"));
const RulesPage = lazy(() => import("./pages/Rules"));
const NotificationsPage = lazy(() => import("./pages/Notifications"));
const SettingsPage = lazy(() => import("./pages/Settings"));
const CloudCostPage = lazy(() => import("./pages/CloudCost"));
const AIInsightsPage = lazy(() => import("./pages/AIInsights"));

const NAV = [
  { to: "/", label: "Overview", Icon: LayoutDashboard, end: true },
  { to: "/servers", label: "Servers & groups", Icon: Server },
  { to: "/api-viz", label: "API Visualization", Icon: Activity },
  { to: "/security", label: "Security", Icon: ShieldCheck },
  { to: "/attacks", label: "Web attacks", Icon: ShieldAlert },
  { to: "/cloud-cost", label: "Cloud cost", Icon: Cloud },
  { to: "/ai-insights", label: "AI insights", Icon: Sparkles },
  { to: "/alerts", label: "Alert history", Icon: BellRing },
  { to: "/rules", label: "Alert rules", Icon: SlidersHorizontal },
  { to: "/notifications", label: "Notifications", Icon: Smartphone },
  { to: "/settings", label: "Settings", Icon: Settings },
];

export default function App() {
  const [authed, setAuthed] = useState(!!tokenStore.get());
  const qc = useQueryClient();
  useEffect(() => {
    const h = () => { setAuthed(false); disconnectLive(); };
    window.addEventListener("sm:logout", h);
    return () => window.removeEventListener("sm:logout", h);
  }, []);
  useEffect(() => { if (authed) connectLive(qc); }, [authed, qc]);
  if (!authed) return <Login onLogin={() => setAuthed(true)} />;
  return <><Shell /><ConfirmHost /></>;
}

function Shell() {
  // the AI chat on the right: open by default on wide screens, then as the user left it
  const [pane, setPaneState] = useState(() => { const v = localStorage.getItem("sm_chat_open"); return v == null ? window.innerWidth > 1280 : v === "1"; });
  const setPane = (v: boolean) => { setPaneState(v); localStorage.setItem("sm_chat_open", v ? "1" : "0"); };
  useEffect(() => onAsk((path) => { if (path) navigate(path); setPane(true); }), []); // eslint-disable-line
  const [nav, setNav] = useState(false);
  const [dark, setDark] = useState(document.documentElement.classList.contains("dark"));
  const connectionStatus = useConnectionStatus();
  const connected = connectionStatus === "connected";
  const { data: alerts = [] } = useActiveAlerts();
  const openCount = alerts.length; // active = not acknowledged yet, same number everywhere
  const navigate = useNavigate();
  const user = currentUser();
  const [toasts, setToasts] = useState<Alert[]>([]);
  const [detail, setDetail] = useState<number | null>(null);
  const { data: omn = [] } = useOmnSummary();
  const { data: products = [] } = useQuery<Product[]>({ queryKey: ["products"], queryFn: () => api("/api/products") });
  // nav tree: APIs grouped by product (APIs without a product last)
  const omnTree = [...products.map((p) => ({ p: p as Product | null, list: omn.filter((s) => s.product_id === p.id) })),
    { p: null, list: omn.filter((s) => !s.product_id || !products.some((p) => p.id === s.product_id)) }].filter((g) => g.list.length);
  const omnProblems = omn.filter((s) => ["critical", "offline"].includes(omnStatus(s))).length;

  useEffect(() => onAlertToast((a) => {
    setToasts((t) => [a, ...t].slice(0, 4));
    setTimeout(() => setToasts((t) => t.filter((x) => x.id !== a.id)), 9000);
  }), []);
  useEffect(() => { document.title = openCount ? `(${openCount}) Server Monitor` : "Server Monitor"; }, [openCount]);

  const toggleTheme = () => {
    const d = !dark; setDark(d);
    document.documentElement.classList.toggle("dark", d);
    localStorage.setItem("sm_theme", d ? "dark" : "light");
  };
  const logout = async () => {
    if (!(await confirmDialog("Sign out?"))) return;
    tokenStore.set(null); window.dispatchEvent(new Event("sm:logout")); navigate("/");
  };

  return (
    <div className="flex h-full">
      <nav className={clsx("fixed lg:static z-40 inset-y-0 left-0 w-60 bg-panel border-r border-line flex flex-col transition-transform", nav ? "translate-x-0" : "-translate-x-full lg:translate-x-0")}>
        <div className="px-5 py-4 flex items-center gap-2.5 border-b border-line">
          <div className="h-8 w-8 rounded-lg bg-accent flex items-center justify-center"><Activity size={18} className="text-white" /></div>
          <div><div className="font-semibold leading-tight">Server Monitor</div><div className="text-[11px] text-muted">OMN operations</div></div>
        </div>
        <div className="flex-1 p-3 space-y-0.5 overflow-y-auto">
          {NAV.map((n) => (
            <Fragment key={n.to}>
            <NavLink to={n.to} end={n.end} onClick={() => setNav(false)}
              className={({ isActive }) => clsx("flex items-center gap-2.5 rounded-lg px-3 py-2 text-sm", isActive ? "bg-accent/10 text-ink font-medium" : "text-muted hover:text-ink hover:bg-panel2")}>
              <n.Icon size={16} />{n.label}
              {n.to === "/alerts" && openCount > 0 && <span className="ml-auto rounded-full bg-crit text-white text-[10px] px-1.5">{openCount}</span>}
              {n.to === "/api-viz" && omnProblems > 0 && <span className="ml-auto rounded-full bg-crit text-white text-[10px] px-1.5">{omnProblems}</span>}
            </NavLink>
            {n.to === "/api-viz" && omnTree.length > 0 && (
              <div className="ml-5 pl-2 border-l border-line space-y-0.5 py-0.5">
                {omnTree.map(({ p, list }) => <Fragment key={p?.id ?? "none"}>
                {omnTree.length > 1 || p ? <div className="flex items-center gap-1.5 px-2 pt-1.5 text-[10px] uppercase tracking-wide text-muted"><span className="h-1.5 w-1.5 rounded-sm" style={{ background: p?.color ?? "#9c9c9c" }} />{p?.name ?? "No product"}</div> : null}
                {list.map((s) => {
                  const I = SERVICE_ICONS[s.icon] ?? SERVICE_ICONS[s.kind] ?? Activity;
                  const st = omnStatus(s);
                  return (
                    <NavLink key={s.id} to={`/api-viz/${s.id}`} onClick={() => setNav(false)} title={`${s.name} · ${STATUS_META[st].label}`}
                      className={({ isActive }) => clsx("flex items-center gap-2 rounded-md px-2 py-1.5 text-[13px]", isActive ? "bg-accent/10 text-ink font-medium" : "text-muted hover:text-ink hover:bg-panel2")}>
                      <I size={14} /><span className="truncate">{s.name}</span>
                      <span className="ml-auto h-2 w-2 rounded-full shrink-0" style={{ background: STATUS_META[st].color }} />
                    </NavLink>
                  );
                })}
                </Fragment>)}
              </div>
            )}
            </Fragment>
          ))}
        </div>
        <div className="p-3 border-t border-line text-xs text-muted flex items-center gap-2">
          <div className="h-7 w-7 rounded-full bg-panel2 flex items-center justify-center font-semibold text-ink uppercase">{user?.username?.[0]}</div>
          <div className="flex-1"><div className="text-ink">{user?.username}</div><div>{user?.role}</div></div>
          <button onClick={logout} title="Sign out" className="hover:text-ink"><LogOut size={15} /></button>
        </div>
      </nav>
      {nav && <div className="fixed inset-0 z-30 bg-black/40 lg:hidden" onClick={() => setNav(false)} />}

      <div className="flex-1 flex flex-col min-w-0">
        <header className="h-14 border-b border-line bg-panel flex items-center gap-3 px-4 shrink-0">
          <button className="lg:hidden text-muted" onClick={() => setNav(true)}><Menu size={20} /></button>
          <div className={clsx("flex items-center gap-1.5 text-xs", connected ? "text-good" : "text-serious")} title={connected ? "Receiving live updates" : connectionStatus === "connecting" ? "Connecting to live updates" : "Reconnecting to live updates"}>
            {connected ? <Wifi size={14} /> : <WifiOff size={14} />}{connected ? "Live" : connectionStatus === "connecting" ? "Connecting…" : "Reconnecting…"}
          </div>
          <div className="ml-auto flex items-center gap-2">
            <button className="btn px-2" onClick={toggleTheme} title="Light / dark">{dark ? <Sun size={15} /> : <Moon size={15} />}</button>
            <NavLink to="/alerts" className={clsx("btn", openCount && "border-crit/50 text-crit")} title="Alert history">
              <BellRing size={15} className={openCount ? "animate-pulse" : ""} />{openCount ? `${openCount} active alert${openCount > 1 ? "s" : ""}` : "Alerts"}
            </NavLink>
            <button className={clsx("btn", pane && "border-accent/60 text-accent")} onClick={() => setPane(!pane)} title="Ask AI about this page">
              <Sparkles size={15} />Ask AI
            </button>
          </div>
        </header>
        <div className="flex flex-1 min-h-0">
          <main className="flex-1 overflow-y-auto">
            <div className="max-w-[1500px] mx-auto p-4 md:p-6">
              <Suspense fallback={<Spinner />}>
              <Routes>
                <Route path="/" element={<Overview />} />
                <Route path="/servers" element={<ServersPage />} />
                <Route path="/servers/:id" element={<ServerDetail />} />
                <Route path="/servers/:id/processes/:processId" element={<ProcessDetail />} />
                <Route path="/api-viz" element={<ServicesPage />} />
                <Route path="/api-viz/rate-limits" element={<RateLimitsPage />} />
                <Route path="/security" element={<SecurityPage />} />
                <Route path="/attacks" element={<AttacksPage />} />
                <Route path="/api-viz/:id" element={<ServiceDetail />} />
                <Route path="/api-viz/:id/compare" element={<ComparePage />} />
                <Route path="/services" element={<Navigate to="/api-viz" replace />} />
                <Route path="/services/:id" element={<LegacyServiceRedirect />} />
                <Route path="/alerts" element={<AlertsPage />} />
                <Route path="/rules" element={<RulesPage />} />
                <Route path="/notifications" element={<NotificationsPage />} />
                <Route path="/settings" element={<SettingsPage />} />
                <Route path="/cloud-cost" element={<CloudCostPage />} />
                <Route path="/ai-insights" element={<AIInsightsPage />} />
              </Routes>
              </Suspense>
            </div>
          </main>
          {pane && <div className="fixed xl:static right-0 inset-y-0 xl:inset-auto z-30 pt-14 xl:pt-0 h-full"><AiChatPane onClose={() => setPane(false)} /></div>}
        </div>
      </div>

      <div className="fixed bottom-4 left-1/2 -translate-x-1/2 z-50 space-y-2 w-[min(440px,92vw)]">
        {toasts.map((t) => (
          <button key={t.id} title="Open where it happened" onClick={() => { const to = alertTarget(t); setToasts((x) => x.filter((y) => y.id !== t.id)); if (to) navigate(to); else setDetail(t.id); }} className="card w-full text-left shadow-2xl p-3 border-l-4 animate-[fadeIn_.2s]" style={{ borderLeftColor: t.severity === "critical" ? "#dc3c3d" : "#fbb315" }}>
            <Severity s={t.severity} /><div className="text-sm font-medium mt-0.5">{t.title}</div>
            <div className="text-xs text-muted line-clamp-2">{t.message}</div>
          </button>
        ))}
      </div>
      {detail && <AlertDetail id={detail} onClose={() => setDetail(null)} />}
    </div>
  );
}

/** Old /services/:id links (alerts, bookmarks) → API Visualization. */
function LegacyServiceRedirect() { return <Navigate to={`/api-viz/${useParams().id}`} replace />; }
