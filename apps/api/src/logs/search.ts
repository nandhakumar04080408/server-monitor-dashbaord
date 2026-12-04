import { shQuote } from "../ssh/transport.js";
import { maskSecrets, parseAccessLine } from "../omn/tailer.js";

/** grep-like search over log files on the monitored server. The files never leave the server:
 *  step 1 greps every file for matching line numbers (latest 5 000 matches per file),
 *  step 2 reads only the context lines of the matches on the requested page (sed line ranges).
 *  Streams without a file (journalctl, tmux screen) are grepped with -B/-A context in one pass. */

export type Mode = "phrase" | "word" | "regex";
export interface SearchFile { path: string; label: string; type: string; filter?: (line: string) => boolean }
export interface SearchReq {
  q: string; mode: Mode; caseSensitive: boolean;
  from?: number | null; to?: number | null;          // epoch ms; lines whose own timestamp is outside are skipped
  page: number; pageSize: number; before?: number; after?: number;
}
export interface Ctx { n: number; text: string; match: boolean }
export interface Block { file: string; label: string; type: string; line: number; time: number | null; lines: Ctx[]; skipped?: number }
export interface SearchResult { total: number; truncated: boolean; page: number; pageSize: number; blocks: Block[]; errors: string[] }

type Exec = (cmd: string, timeoutMs: number) => Promise<{ stdout: string; stderr: string; code: number | null }>;

const MAX_MATCHES_PER_FILE = 5000;
const MONTHS: Record<string, number> = { Jan: 0, Feb: 1, Mar: 2, Apr: 3, May: 4, Jun: 5, Jul: 6, Aug: 7, Sep: 8, Oct: 9, Nov: 10, Dec: 11 };

/** Timestamp written in a log line (ISO / journal short-iso / PM2 / Apache), epoch ms; null when the line has none. */
export function lineTime(text: string): number | null {
  const ap = text.match(/\[(\d{2})\/(\w{3})\/(\d{4}):(\d{2}):(\d{2}):(\d{2}) ([+-])(\d{2})(\d{2})\]/);
  if (ap) return Date.UTC(+ap[3], MONTHS[ap[2]] ?? 0, +ap[1], +ap[4], +ap[5], +ap[6]) - (+ap[8] * 60 + +ap[9]) * 60000 * (ap[7] === "+" ? 1 : -1);
  const iso = text.match(/(\d{4}-\d{2}-\d{2})[T ](\d{2}:\d{2}:\d{2})(\.\d+)?(Z|[+-]\d{2}:?\d{2})?/);
  if (iso) { const t = Date.parse(`${iso[1]}T${iso[2]}${iso[3] ?? ""}${iso[4] ? iso[4].replace(/^([+-]\d{2})(\d{2})$/, "$1:$2") : ""}`); if (Number.isFinite(t)) return t; }
  return null;
}

/** Validate the query; returns an error message or null. Regexes must compile and stay small (no catastrophic input). */
export function validateQuery(q: string, mode: Mode): string | null {
  if (!q.trim()) return "Type something to search for";
  if (q.length > 200) return "Search text is limited to 200 characters";
  if (/[\r\n]/.test(q)) return "Search text must be one line";
  if (mode === "regex") {
    try { new RegExp(q); } catch (e: any) { return `Invalid regular expression: ${e.message}`; }
    if (/\(\?<?[=!]|\\[1-9]/.test(q)) return "Look-arounds and back-references are not supported";
  }
  return null;
}

const grepFlags = (r: SearchReq) => `-a -n ${r.caseSensitive ? "" : "-i"} ${r.mode === "regex" ? "$G" : r.mode === "word" ? "-F -w" : "-F"}`;
// -P (PCRE, same syntax as the dashboard's JavaScript regex) when grep supports it, else -E
const PICK_GREP = `grep -P '' /dev/null 2>/dev/null; [ $? -eq 2 ] && G=-E || G=-P;`;

export async function searchFiles(exec: Exec, files: SearchFile[], r: SearchReq): Promise<SearchResult> {
  const errors: string[] = [];
  const before = r.before ?? 5, after = r.after ?? 10;
  // ---- step 1: matching line numbers per file ----
  const step1 = PICK_GREP + files.map((f, i) =>
    `echo "@@F ${i}"; timeout 25 grep ${grepFlags(r)} -e ${shQuote(r.q)} -- ${shQuote(f.path)} 2>&1 | cut -c1-3000 | tail -n ${MAX_MATCHES_PER_FILE + 1}`).join("; ");
  const res = await exec(step1, 40000);
  type M = { f: number; n: number; text: string; t: number | null };
  const matches: M[] = [];
  let truncated = false, cur = -1, perFile = 0;
  const flushCount = () => { if (perFile > MAX_MATCHES_PER_FILE) truncated = true; };
  for (const line of res.stdout.split("\n")) {
    const fm = line.match(/^@@F (\d+)$/);
    if (fm) { flushCount(); cur = Number(fm[1]); perFile = 0; continue; }
    if (cur < 0 || !line) continue;
    const m = line.match(/^(\d+):(.*)$/s);
    if (!m) { if (/^grep:|^timeout:|No such file|Permission denied/.test(line)) errors.push(`${files[cur].label}: ${line.replace(/^grep: /, "")}`); continue; }
    perFile++;
    const text = m[2], f = files[cur];
    if (f.filter && !f.filter(text)) continue;
    const t = lineTime(text);
    if (t != null && ((r.from && t < r.from) || (r.to && t > r.to))) continue;
    matches.push({ f: cur, n: Number(m[1]), text, t });
  }
  flushCount();
  if (res.code === null && !res.stdout) errors.push("The search timed out on the server");
  // newest first
  matches.sort((a, b) => (b.t ?? 0) - (a.t ?? 0) || b.n - a.n);
  const pageSize = Math.min(50, Math.max(1, r.pageSize));
  const pages = Math.max(1, Math.ceil(matches.length / pageSize));
  const page = Math.min(pages, Math.max(1, r.page));
  const pageM = matches.slice((page - 1) * pageSize, page * pageSize);
  if (!pageM.length) return { total: matches.length, truncated, page, pageSize, blocks: [], errors };

  // ---- step 2: context lines for this page only ----
  // filtered files (an API's requests inside a shared access log) read a wider window and keep only that API's lines
  const ranges = new Map<number, [number, number][]>();
  for (const m of pageM) {
    const wide = files[m.f].filter ? 8 : 1;
    (ranges.get(m.f) ?? ranges.set(m.f, []).get(m.f)!).push([Math.max(1, m.n - before * wide), m.n + after * wide]);
  }
  const merged = new Map<number, [number, number][]>();
  for (const [f, rs] of ranges) {
    rs.sort((a, b) => a[0] - b[0]);
    const out: [number, number][] = [];
    for (const x of rs) { const last = out[out.length - 1]; if (last && x[0] <= last[1] + 1) last[1] = Math.max(last[1], x[1]); else out.push([...x]); }
    merged.set(f, out);
  }
  const step2 = [...merged.entries()].map(([f, rs]) => {
    const maxLine = Math.max(...rs.map((x) => x[1]));
    return `echo "@@F ${f}"; sed -n ${rs.map(([a, b]) => `-e ${shQuote(`${a},${b}{=;p}`)}`).join(" ")} -e ${shQuote(`${maxLine}q`)} -- ${shQuote(files[f].path)} 2>&1 | cut -c1-3000`;
  }).join("; ");
  const ctx = await exec(step2, 40000);
  const text = new Map<number, Map<number, string>>();
  cur = -1;
  const lines = ctx.stdout.split("\n");
  for (let i = 0; i < lines.length; i++) {
    const fm = lines[i].match(/^@@F (\d+)$/);
    if (fm) { cur = Number(fm[1]); text.set(cur, new Map()); continue; }
    if (cur >= 0 && /^\d+$/.test(lines[i]) && i + 1 < lines.length) { text.get(cur)!.set(Number(lines[i]), lines[i + 1]); i++; }
  }
  const blocks: Block[] = pageM.map((m) => {
    const f = files[m.f], all = text.get(m.f) ?? new Map<number, string>();
    let ctxLines: Ctx[];
    let skipped = 0;
    if (f.filter) {
      const pre: Ctx[] = [], post: Ctx[] = [];
      for (let n = m.n - 1; n >= Math.max(1, m.n - before * 8) && pre.length < before; n--) { const t = all.get(n); if (t == null) continue; if (f.filter(t)) pre.unshift({ n, text: t, match: false }); else skipped++; }
      for (let n = m.n + 1; n <= m.n + after * 8 && post.length < after; n++) { const t = all.get(n); if (t == null) continue; if (f.filter(t)) post.push({ n, text: t, match: false }); else skipped++; }
      ctxLines = [...pre, { n: m.n, text: all.get(m.n) ?? m.text, match: true }, ...post];
    } else {
      ctxLines = [];
      for (let n = Math.max(1, m.n - before); n <= m.n + after; n++) { const t = all.get(n); if (t != null || n === m.n) ctxLines.push({ n, text: t ?? m.text, match: n === m.n }); }
    }
    return { file: f.path, label: f.label, type: f.type, line: m.n, time: m.t, lines: ctxLines.map((c) => ({ ...c, text: maskSecrets(c.text) })), skipped };
  });
  return { total: matches.length, truncated, page, pageSize, blocks, errors };
}

/** Search the output of a command (journalctl / tmux capture) — grep -B/-A in one pass, latest 20 000 output lines. */
export async function searchStream(exec: Exec, producer: string, label: string, type: string, r: SearchReq): Promise<SearchResult> {
  const before = r.before ?? 5, after = r.after ?? 10;
  const cmd = `${PICK_GREP} ${producer} 2>&1 | timeout 25 grep ${grepFlags(r)} -B${before} -A${after} -e ${shQuote(r.q)} | cut -c1-3000 | tail -n 20000`;
  const res = await exec(cmd, 40000);
  const out = new Map<number, string>(), isMatch = new Set<number>();
  for (const line of res.stdout.split("\n")) {
    const m = line.match(/^(\d+)([:-])(.*)$/s);
    if (!m) continue;
    out.set(Number(m[1]), m[3]);
    if (m[2] === ":") isMatch.add(Number(m[1]));
  }
  let ms = [...isMatch].map((n) => ({ n, t: lineTime(out.get(n) ?? "") }))
    .filter((m) => m.t == null || !((r.from && m.t < r.from) || (r.to && m.t > r.to)));
  ms.sort((a, b) => b.n - a.n);
  const pageSize = Math.min(50, Math.max(1, r.pageSize));
  const pages = Math.max(1, Math.ceil(ms.length / pageSize));
  const page = Math.min(pages, Math.max(1, r.page));
  const total = ms.length;
  ms = ms.slice((page - 1) * pageSize, page * pageSize);
  const blocks: Block[] = ms.map((m) => {
    const lines: Ctx[] = [];
    for (let n = Math.max(1, m.n - before); n <= m.n + after; n++) if (out.has(n)) lines.push({ n, text: maskSecrets(out.get(n)!), match: n === m.n });
    return { file: label, label, type, line: m.n, time: m.t, lines };
  });
  return { total, truncated: false, page, pageSize, blocks, errors: res.stdout || res.code !== 2 ? [] : [res.stderr.trim().slice(0, 300)] };
}

/** For an API: keep only access-log lines that are that API's requests. */
export function accessLineFilter(match: (path: string, vhost: string) => boolean) {
  return (line: string) => { const a = parseAccessLine(line); return !!a && match(a.path, a.vhost); };
}
