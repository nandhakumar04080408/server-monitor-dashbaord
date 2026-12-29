// Disk use and what can be switched off, from the daily scans and the stored process history (no extra work on the server):
//   - the largest files and folders, all of them;
//   - what grew when a disk filled up: two scans compared, the folders / files that explain it, and the hour it happened;
//   - what looks unused: processes without CPU use or requests, folders and large files nobody changed or read for long.
// Nothing here deletes anything: the findings name the candidates, a person decides.
import { q, nowS } from "../db/index.js";
import { type ScanData } from "./scan.js";
import type { Finding } from "./insights.js";

/** One row of a finding's list: a file, a folder or a process. */
export interface Item { name: string; kb?: number | null; /** unix s: last changed / last used */ at?: number | null; note?: string }
type Find = (f: Omit<Finding, "facts"> & { facts?: string[] }) => void;

const DAY = 86400, MB = 1024, GB = 1048576;
const r1 = (v: number) => Math.round(v * 10) / 10;
export const sizeText = (kb: number) => (kb >= GB ? `${r1(kb / GB)} GB` : `${Math.round(kb / MB)} MB`);
const day = (s: number) => new Date(s * 1000).toISOString().slice(0, 10);
/** "a 4 GB, b 2 GB and 15 more" — the whole list is in the finding's detail */
export const topOf = (items: Item[], n = 3) => items.slice(0, n).map((i) => `${i.name}${i.kb ? ` ${sizeText(i.kb)}` : ""}`).join(", ") + (items.length > n ? ` and ${items.length - n} more` : "");

/** Data a program manages itself (databases, containers, disks of virtual machines, swap): never suggested for deletion,
 *  however old its files look. */
const MANAGED = /^\/var\/lib\/(?!jenkins\/workspace)|\/(mysql|mariadb|postgres(ql)?|pgdata|mongo(db)?|redis|elasticsearch|opensearch|docker|containerd|kafka|zookeeper|influxdb|clickhouse|etcd|minio)\/|swap|\.(ibd|frm|myd|myi|wt|mdb|ldf|mdf|db|sqlite3?|qcow2|vmdk|vhdx?|vdi)$/i;

// ---------------- scans ----------------
interface Scan { ts: number; data: ScanData }
const parsed = (r: { ts: number; data: unknown }): Scan | null => {
  try { return { ts: Math.floor(Number(r.ts) / 1000), data: (typeof r.data === "string" ? JSON.parse(r.data) : r.data) as ScanData }; } catch { return null; }
};
/** The scans kept of a server, newest first, that hold folder and file sizes (they are left out while a server is busy). */
export function diskScans(serverId: number): Scan[] {
  return q<{ ts: number; data: unknown }>("SELECT ts, data FROM ai_scans WHERE server_id=$1 AND ok ORDER BY id DESC", [serverId])
    .map(parsed).filter((s): s is Scan => !!s && (s.data.du?.length ?? 0) > 0);
}

const SECTIONS = ["du", "big", "rotate", "oldlogs"] as const;
/** left out (server busy) or cut short (time limit) */
const missing = (s: ScanData, sec: string) => !!(s.busy?.includes(sec) || s.cut?.includes(sec));

/** A scan taken while the server was busy has no folder, file and log lists: those of the last complete scan are used. */
export function withDiskLists(serverId: number, scan: ScanData | null): ScanData | null {
  if (!scan || !SECTIONS.some((s) => missing(scan, s))) return scan;
  const scans = diskScans(serverId).map((s) => s.data);
  const from = (sec: string) => (missing(scan, sec) ? scans.find((s) => !missing(s, sec)) ?? scan : scan);
  const big = from("big");
  // "in use" and "last read" are judged with the scan they come from
  return { ...scan, info: { ...scan.info, scan_v: big.info?.scan_v ?? "1" }, du: from("du").du, big: big.big, rotate: from("rotate").rotate ?? [], oldLogs: from("oldlogs").oldLogs, idle: from("du").idle };
}

// ---------------- what grew ----------------
export interface Grown { path: string; kind: "folder" | "file"; kb: number; /** size before; null = not there (or too small to be listed) */ was: number | null }
const MIN_GROWTH = 100 * MB;
/** The folders and files that grew by 100 MB or more between two scans. A folder whose growth is explained by folders or
 *  files inside it is left out: what remains is where the growth happened. */
export function grownBetween(prev: ScanData, cur: ScanData): Grown[] {
  const v = (s: ScanData) => Number(s.info?.scan_v ?? 1);
  const sameDepth = v(prev) >= 2 && v(cur) >= 2;   // older scans listed one folder level only: a deeper folder is not "new"
  const was = new Map(prev.du.map((d) => [d.path, d.kb])), wasFile = new Map(prev.big.map((b) => [b.path, b.kb]));
  const fileCap = v(prev) >= 2 ? 100 : 20, smallest = prev.big.length >= fileCap ? Math.min(...prev.big.map((b) => b.kb)) : 0;
  // a list that was cut short says nothing about what is missing from it (older scans did not say so: an empty one counts as cut)
  const files = !missing(prev, "big") && !missing(cur, "big") && (v(prev) >= 2 || prev.big.length > 0);
  const all: Grown[] = [];
  if (files) for (const b of cur.big) {
    const w = wasFile.get(b.path);
    if (w == null && b.kb <= smallest * 1.05) continue;   // the earlier list was full: it may have been there already
    all.push({ path: b.path, kind: "file", kb: b.kb, was: w ?? null });
  }
  for (const d of cur.du) {
    const w = was.get(d.path);
    if (w == null && (!sameDepth || missing(prev, "du"))) continue;
    all.push({ path: d.path, kind: "folder", kb: d.kb, was: w ?? null });
  }
  const by = (g: Grown) => g.kb - (g.was ?? 0);
  const depth = (p: string) => p.split("/").length;
  const kept: Grown[] = [];
  for (const g of all.filter((x) => by(x) >= MIN_GROWTH).sort((a, b) => depth(b.path) - depth(a.path) || (a.kind === "file" ? -1 : 1))) {
    if (g.kind === "folder") {
      const inside = kept.filter((k) => k.path.startsWith(`${g.path.replace(/\/$/, "")}/`));
      const top = inside.filter((k) => !inside.some((o) => o !== k && k.path.startsWith(`${o.path}/`)));
      if (top.reduce((a, k) => a + by(k), 0) >= by(g) * 0.7) continue;
    }
    kept.push(g);
  }
  return kept.sort((a, b) => by(b) - by(a));
}

export interface Jump { mount: string; byKb: number; sinceTs: number; pct: number; share: number; hour: number | null; items: Grown[] }
/** A disk that filled up quickly: since the last scan at least half a day earlier, or over the last week. */
export function diskJumps(serverId: number): Jump[] {
  const scans = diskScans(serverId), cur = scans[0];
  if (!cur) return [];
  const older = scans.filter((s) => s.ts <= cur.ts - 12 * 3600 && s.ts >= cur.ts - 8 * DAY);
  if (!older.length) return [];
  const mountOf = (path: string) => cur.data.df.map((d) => d.mount).filter((m) => m === "/" || path === m || path.startsWith(`${m}/`)).sort((a, b) => b.length - a.length)[0] ?? "/";
  const out: Jump[] = [];
  for (const d of cur.data.df) {
    if (!d.sizeKb) continue;
    for (const [prev, minKb, minShare] of [[older[0], 2 * GB, 0.03], [older[older.length - 1], 5 * GB, 0.05]] as const) {
      const p = prev.data.df.find((x) => x.mount === d.mount);
      if (!p) continue;
      const by = d.usedKb - p.usedKb;
      if (by < minKb || by < d.sizeKb * minShare) continue;
      out.push({ mount: d.mount, byKb: by, sinceTs: prev.ts, pct: (d.usedKb / d.sizeKb) * 100, share: by / d.sizeKb,
        hour: d.mount === "/" ? jumpHour(serverId, prev.ts, cur.ts) : null, items: grownBetween(prev.data, cur.data).filter((g) => mountOf(g.path) === d.mount) });
      break;
    }
  }
  return out;
}

/** The hour (unix s) the main disk's use rose most between two moments, when one hour stands out; null otherwise. */
function jumpHour(serverId: number, from: number, to: number): number | null {
  const h = q<{ h: number; v: number }>("SELECT ts/3600 AS h, avg(disk_sum*1.0/n)/10 AS v FROM server_metrics_5m WHERE server_id=$1 AND ts >= $2 AND ts <= $3 AND n > 0 GROUP BY 1 ORDER BY 1", [serverId, from, to]);
  let best = 0, at: number | null = null;
  for (let i = 1; i < h.length; i++) if (h[i].h - h[i - 1].h <= 2 && h[i].v - h[i - 1].v > best) { best = h[i].v - h[i - 1].v; at = h[i].h * 3600; }
  return best >= 1.5 ? at : null;
}

export const grownItem = (g: Grown): Item => ({ name: g.path, kb: g.kb, note: g.was == null ? "new" : `+${sizeText(g.kb - g.was)}` });
const grownText = (g: Grown) => `${g.path} ${g.was == null ? `${sizeText(g.kb)} (new)` : `+${sizeText(g.kb - g.was)}`}`;

// ---------------- unused ----------------
const UNUSED_DAYS = 7;
/** Processes that did nothing for a week: stopped PM2 apps, and apps / tmux sessions without CPU use whose APIs (if any are
 *  linked) got no request. System services are judged only by an API linked to them. */
export function unusedProcesses(serverId: number): Item[] {
  const since = nowS() - UNUSED_DAYS * DAY;
  const rows = q<{ id: number; name: string; kind: string; status: string; first_seen: number; mem: number | null; peak: number | null; n: number; start: number | null; last_run: number | null; apis: number; req: number }>(
    `SELECT p.id, p.display_name AS name, p.kind, p.status, p.first_seen, m.mem, m.peak, COALESCE(m.n, 0) AS n, m.start, m.last_run,
       (SELECT count(*) FROM omn_services o WHERE o.process_id = p.id AND NOT o.deleting) AS apis,
       (SELECT COALESCE(sum(s.total), 0) FROM omn_services o JOIN api_stats s ON s.service_id = o.id WHERE o.process_id = p.id AND s.bucket >= $2) AS req
     FROM processes p LEFT JOIN (SELECT process_id, avg(mem_sum*1.0/n) AS mem, max(cpu_sum*1.0/n)/10 AS peak, count(*) AS n, min(ts) AS start, max(CASE WHEN mem_sum > 0 THEN ts END) AS last_run
       FROM process_metrics_5m WHERE ts >= $2 AND n > 0 GROUP BY process_id) m ON m.process_id = p.id
     WHERE p.server_id = $1 AND NOT p.hidden AND p.status <> 'missing' AND (p.kind <> 'systemd' OR p.monitored)`, [serverId, since]);
  const out: (Item & { mem: number })[] = [];
  for (const p of rows) {
    // a week of history is needed, most of it recorded
    if (p.n < UNUSED_DAYS * 288 * 0.5 || (p.start ?? Infinity) > since + DAY) continue;
    const mem = Math.round(p.mem ?? 0), idle = (p.peak ?? 0) < 0.5 && p.req === 0;
    const stopped = p.kind === "pm2" && p.status === "stopped" && p.last_run == null;
    if (!stopped && (!idle || p.status === "failed" || (p.kind === "systemd" && !p.apis) || (p.kind === "pm2" && p.status === "stopped"))) continue;
    out.push({ name: p.name, kb: mem ? mem * MB : null, mem, note: stopped ? "PM2, stopped" : p.status === "idle" ? `${p.kind}, nothing running in it` : p.apis ? `${p.kind}, no requests, no CPU use` : `${p.kind}, no CPU use` });
  }
  return out.sort((a, b) => b.mem - a.mem).map(({ mem: _, ...i }) => i);
}

/** copies that no program works with, wherever they lie */
const COPY = /\.(bak|old|orig|backup|dump|sql|tar|tgz|tbz2?|zip|7z|rar|gz|bz2|xz|zst)(\.\d+)?$|\.log[.-]\d|~$/i;
/** Files of 100 MB or more not changed and not read for 30 days, not open, and not in a folder a running program or site
 *  uses (there only copies: .bak, dumps, archives). `known`: whether the scan could tell — older scans, and scans without
 *  sudo, only know when a file was changed. `skip`: named by another finding. */
export function unusedFiles(scan: ScanData, skip: Set<string>): { items: Item[]; known: boolean; n: number } {
  const old = nowS() - 30 * DAY, known = Number(scan.info.scan_v ?? 1) >= 2 && scan.info.root !== "no";
  const files = scan.big.filter((b) => b.mtime < old && !((b.atime ?? 0) >= old) && b.use !== 1 && (b.use !== 2 || COPY.test(b.path)) && !skip.has(b.path) && !MANAGED.test(b.path) && !NOT_DATA.test(b.path));
  // why each is named: what it is, and since when nothing opened (or changed) it
  const since = (b: (typeof files)[number]) => Math.max(b.mtime, b.atime ?? 0);
  const why = (b: (typeof files)[number]) => [COPY.test(b.path) ? (/\.log/i.test(b.path) ? "old log" : "archive or backup copy") : "", `${known ? "not opened" : "not changed"} since ${day(since(b))}`].filter(Boolean).join(", ");
  // many files of one folder are one item: the folder, with how many files and their size
  const by = new Map<string, typeof files>();
  for (const b of files) { const d = b.path.slice(0, b.path.lastIndexOf("/")) || "/"; (by.get(d) ?? by.set(d, []).get(d)!).push(b); }
  const items: Item[] = [];
  for (const [d, l] of by) {
    if (l.length >= 4) items.push({ name: `${d}/ (${l.length} files)`, kb: l.reduce((a, b) => a + b.kb, 0), at: Math.max(...l.map(since)), note: `${l.length} files, none ${known ? "opened" : "changed"} since ${day(Math.max(...l.map(since)))}` });
    else for (const b of l) items.push({ name: b.path, kb: b.kb, at: since(b), note: why(b) });
  }
  return { known, n: files.length, items: items.sort((a, b) => (b.kb ?? 0) - (a.kb ?? 0)) };
}
/** Files that belong to installed software, a package manager's cache or a code repository: never "unused data". Caches
 *  are counted as a whole under Caches (emptied with their own command), the rest is removed with the software. */
const NOT_DATA = /\/\.cache\/|^\/var\/cache\/|\/node_modules\/|\/\.(npm|yarn|pnpm-store|cargo|rustup|m2|gradle|nuget|conda|pyenv|nvm|vscode-server|local\/lib|local\/share\/(Trash|containers))\/|\/(site|dist)-packages\/|\/\.git\/|^\/(usr|lib|lib32|lib64|bin|sbin|boot|snap|etc|proc|sys)\/|^\/var\/lib\/(snapd|apt|dpkg)\/|\/(anaconda|miniconda)\d?\/(pkgs|lib)\//i;

/** Findings about disk growth and what can be removed. */
export function storageFindings(serverId: number, scan: ScanData | null, staleLogs: Set<string>, fact: (text: string) => string, find: Find) {
  for (const j of diskJumps(serverId)) {
    const since = day(j.sinceTs), hour = j.hour ? `, most of it on ${day(j.hour)} around ${new Date(j.hour * 1000).toISOString().slice(11, 16)} UTC` : "";
    const id = fact(`Disk ${j.mount} grew ${sizeText(j.byKb)} since ${since}${hour}: ${j.items.slice(0, 6).map(grownText).join(", ") || "not in the folders checked"}`);
    const held = (scan?.open ?? []).reduce((a, o) => a + o.kb, 0);
    const top = j.items[0];
    find({ role: "capacity", key: `disk-jump:${j.mount}`, severity: j.pct >= 80 || j.share >= 0.1 ? "warning" : "info", title: `Disk ${j.mount} grew ${sizeText(j.byKb)} since ${since}`,
      evidence: (j.items.length ? j.items.slice(0, 3).map(grownText).join(", ") + (j.items.length > 3 ? ` and ${j.items.length - 3} more` : "") : held >= GB ? "deleted files still held open by a program" : "outside the folders checked") + hour,
      action: top ? `Check what writes to ${top.path}${/log/i.test(top.path) ? ", and rotate it" : ""}.` : "Run sudo du -xh --max-depth=2 / | sort -rh | head -30 to find it.",
      facts: [id], detail: { items: j.items.map(grownItem) } });
  }
  if (!scan) return;
  if (scan.open?.length) {
    const total = scan.open.reduce((a, o) => a + o.kb, 0);
    const id = fact(`Deleted files still held open: ${scan.open.slice(0, 5).map((o) => `${o.path} ${sizeText(o.kb)} (${o.proc})`).join(", ")}`);
    find({ role: "capacity", key: "open-deleted", severity: total >= 5 * GB ? "warning" : "info", title: `${sizeText(total)} held by deleted files`,
      evidence: scan.open.slice(0, 3).map((o) => `${o.proc}: ${o.path} ${sizeText(o.kb)}`).join(", "), action: "Restart the program in a quiet hour: the space is freed then.", facts: [id],
      detail: { items: scan.open.map((o) => ({ name: o.path, kb: o.kb, note: o.proc })) } });
  }
  const { items: files, known, n } = unusedFiles(scan, staleLogs);
  if (files.length) {
    const total = files.reduce((a, f) => a + (f.kb ?? 0), 0);
    const what = known ? "unused" : "not changed";
    const id = fact(`Large files ${what} for 30+ days: ${n}, ${sizeText(total)}: ${topOf(files, 6)}`);
    find({ role: "capacity", key: "big-files", severity: known && total >= 20 * GB ? "warning" : "info", title: `${n} large file(s) ${what} for 30+ days (${sizeText(total)})`,
      evidence: topOf(files), action: known ? "Delete the ones no longer needed, or move them off the server." : "Check whether anything still uses them before deleting any.", facts: [id], detail: { items: files } });
  }
  const caches = scan.cache ?? [], cacheKb = caches.reduce((a, c) => a + c.kb, 0);
  if (cacheKb >= GB) {
    const items: Item[] = caches.map((c) => ({ name: c.path, kb: c.kb, note: EMPTY[c.kind] })).sort((a, b) => (b.kb ?? 0) - (a.kb ?? 0));
    const id = fact(`Caches and journals that can be emptied: ${sizeText(cacheKb)}: ${topOf(items, 6)}`);
    find({ role: "capacity", key: "caches", severity: cacheKb >= 10 * GB ? "warning" : "info", title: `${sizeText(cacheKb)} in caches and system journals`, evidence: topOf(items),
      action: "Empty them: nothing that runs needs them.", facts: [id], detail: { items, verify: "The next scan shows the space free." } });
  }
  const dirs = (scan.idle ?? []).filter((d) => !MANAGED.test(`${d.path}/`));
  if (dirs.length) {
    const items: Item[] = dirs.map((d) => ({ name: d.path, kb: d.kb, at: d.mtime })), total = dirs.reduce((a, d) => a + d.kb, 0);
    const id = fact(`Folders nobody changed or used for 90+ days: ${topOf(items, 6)}`);
    find({ role: "capacity", key: "unused-dirs", severity: total >= 20 * GB ? "warning" : "info", title: `${dirs.length} folder(s) unused for 90+ days (${sizeText(total)})`,
      evidence: topOf(items), action: "Ask their owner, keep a copy, then delete them.", facts: [id], detail: { items } });
  }
}

/** What can be removed on a server, with the exact paths, most space first; each group says how (the safe way for its kind). */
export interface Cleanup { title: string; how: string; kb: number; items: Item[] }
const EMPTY: Record<string, string> = { journal: "sudo journalctl --vacuum-size=500M", apt: "sudo apt-get clean", dnf: "sudo dnf clean all", yum: "sudo yum clean all", snap: "sudo rm /var/lib/snapd/cache/*",
  npm: "npm cache clean --force (as that user)", pip: "pip cache purge (as that user)", yarn: "yarn cache clean (as that user)", playwright: "delete only if no browser tests run here" };
export function cleanup(serverId: number, scan: ScanData | null): Cleanup[] {
  const out: Cleanup[] = [];
  const add = (title: string, how: string, items: Item[]) => { if (items.length) out.push({ title, how, kb: items.reduce((a, i) => a + (i.kb ?? 0), 0), items }); };
  if (scan) {
    const stale = scan.rotate.filter((r) => r.mtime > 0 && r.mtime < nowS() - 30 * DAY), staleSet = new Set(stale.map((r) => r.path));
    add("Old log files nothing writes any more", "check with sudo lsof <file>, then delete", stale.map((r) => ({ name: r.path, kb: r.kb, at: r.mtime })));
    const u = unusedFiles(scan, staleSet);
    add(u.known ? "Large files nobody used for 30+ days" : "Large files not changed for 30+ days", u.known ? "copy off the server if still wanted, then delete" : "check whether something still reads them first", u.items);
    add("Folders nobody used for 90+ days", "ask the owner, keep a copy, then delete", (scan.idle ?? []).filter((d) => !MANAGED.test(`${d.path}/`)).map((d) => ({ name: d.path, kb: d.kb, at: d.mtime })));
    add("Caches", "safe to empty any time", (scan.cache ?? []).map((c) => ({ name: c.path, kb: c.kb, note: EMPTY[c.kind] ?? "" })));
    add("Deleted files still held open", "the space is freed when the program restarts, at a quiet hour", (scan.open ?? []).map((o) => ({ name: o.path, kb: o.kb, note: o.proc })));
    add("Growing logs that are never rotated", "add log rotation (AI insights, Capacity)", scan.rotate.filter((r) => r.by === "none" && !staleSet.has(r.path)).map((r) => ({ name: r.path, kb: r.kb, at: r.mtime })));
    if (scan.oldLogs && scan.oldLogs.kb >= 100 * MB) add("Rotated old logs", "keep fewer rotations, or delete the oldest", [{ name: "/var/log", kb: scan.oldLogs.kb, note: `${scan.oldLogs.count} files` }]);
  }
  const procs = unusedProcesses(serverId);
  return [...out.sort((a, b) => b.kb - a.kb), ...(procs.length ? [{ title: "Processes unused for a week", how: "ask the owner, then stop them in PM2 / tmux / systemd (frees memory, not disk)", kb: 0, items: procs }] : [])];
}

export function processFindings(serverId: number, fact: (text: string) => string, find: Find) {
  const items = unusedProcesses(serverId);
  if (!items.length) return;
  const mem = items.reduce((a, i) => a + (i.kb ?? 0), 0);
  const id = fact(`Processes unused for ${UNUSED_DAYS} days: ${items.slice(0, 10).map((i) => `${i.name} (${i.note})`).join(", ")}`);
  find({ role: "capacity", key: "unused-procs", severity: "info", title: `${items.length} process(es) unused for ${UNUSED_DAYS} days${mem >= 50 * MB ? ` (${sizeText(mem)} memory)` : ""}`,
    evidence: items.slice(0, 5).map((i) => i.name).join(", ") + (items.length > 5 ? ` and ${items.length - 5} more` : ""), action: "Stop and remove the ones no longer needed.", facts: [id], detail: { items } });
}

// ---------------- the page ----------------
/** The disk lists of a server for the Capacity tab: every large file, the largest folders, and what grew over the week. */
export function storageView(serverId: number) {
  const scans = diskScans(serverId), cur = scans[0];
  if (!cur) return null;
  const ts = cur.ts, du = cur.data.du;
  // a folder that is little more than one of its own subfolders is left out: the subfolder is the one to look at
  const folders = du.filter((d) => !du.some((o) => o.path !== d.path && o.path.startsWith(`${d.path.replace(/\/$/, "")}/`) && o.kb >= d.kb * 0.9));
  const week = [...scans].reverse().find((s) => s.ts >= ts - 8 * DAY && s.ts <= ts - 12 * 3600);
  return {
    ts: ts * 1000,
    disks: cur.data.df.map((d) => ({ mount: d.mount, usedKb: d.usedKb, sizeKb: d.sizeKb })),
    files: cur.data.big.map((b): Item => ({ name: b.path, kb: b.kb, at: b.mtime })),
    folders: folders.map((d): Item => ({ name: d.path, kb: d.kb })),
    grown: week ? { since: week.ts * 1000, items: grownBetween(week.data, cur.data).map(grownItem) } : null,
  };
}
