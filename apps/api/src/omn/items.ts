// What failing calls ask for: the item in their address (a map unit, a tile, a search text, a route), the client that keeps
// asking the same thing, and how long they took (a time limit cuts them all at the same length). Pure functions over the
// stored calls: causes.ts keeps the result for the page, why.ts turns it into facts for the model.
import { normalizeEndpoint } from "./endpoint.js";

/** One value of one slot: how often it failed, and how often it was answered well (null: not known). */
export interface ItemCount { value: string; n: number; ok: number | null }
/** A place in the address that varies between calls: "bundle" in /offline/bundle/AB12.zip, or "?q" for a query value. */
export interface Slot { slot: string; distinct: number; total: number; top: ItemCount[] }
export interface Repeat { ip: string; path: string; n: number; from: number; to: number }
export interface Took { n: number; avgMs: number; maxMs: number; atLimit: number; okAvgMs: number | null }
export interface Items { slots: Slot[]; repeats: Repeat[]; took: Took | null }

/** Query keys whose values are never shown: logins, keys, personal data. */
const SECRET = /token|key|secret|pass|auth|sig|session|jwt|bearer|cookie|otp|pin|code|email|phone|mobile|user|login|card/i;
const dec = (s: string) => { try { return decodeURIComponent(s.replace(/\+/g, " ")); } catch { return s; } };
const cut = (s: string) => (s.length > 80 ? `${s.slice(0, 79)}…` : s);
/** An address with the values of secret query keys hidden. */
export const cleanPath = (path: string) => String(path ?? "").replace(/([?&])([^=&]*)=([^&]*)/g, (m, sep: string, k: string) => (SECRET.test(dec(k)) ? `${sep}${k}=…` : m));

/** The varying parts of one address, as [slot, value]. Ids next to each other are one value: /tiles/14/7044/10672.png → tiles = 14/7044/10672.png */
export function slotsOf(path: string): [string, string][] {
  const [p, query = ""] = String(path ?? "").split("?");
  const raw = p.split("/").filter(Boolean), norm = normalizeEndpoint(p).split("/").filter(Boolean), out: [string, string][] = [];
  let name = "", run: string[] = [];
  const end = () => { if (run.length) out.push([name || "address", cut(dec(run.join("/")))]); run = []; };
  for (let i = 0; i < raw.length; i++) {
    // coordinates (55.2,25.1;55.3,25.2) are values too, though the endpoint names keep them
    if (norm[i]?.startsWith(":") || (/\d/.test(raw[i]) && /[,;]/.test(raw[i]))) run.push(raw[i]);
    else { end(); name = dec(raw[i]).slice(0, 40); }
  }
  end();
  for (const kv of query.split("&")) {
    if (!kv) continue;
    const [k, v = ""] = kv.split("="), key = dec(k).slice(0, 40);
    if (key && !SECRET.test(key) && v) out.push([`?${key}`, cut(dec(v))]);
  }
  return out;
}

/** Which values fail, and which of them also work. `oks`: addresses answered well at the same place (null: not known). */
export function failingItems(fails: string[], oks: string[] | null, maxSlots = 3, maxValues = 6): Slot[] {
  const count = (list: string[]) => {
    const m = new Map<string, Map<string, number>>();
    for (const p of list) for (const [s, v] of new Map(slotsOf(p))) { const vm = m.get(s) ?? m.set(s, new Map()).get(s)!; vm.set(v, (vm.get(v) ?? 0) + 1); }
    return m;
  };
  const bad = count(fails), good = oks ? count(oks) : null, out: Slot[] = [];
  for (const [slot, vm] of bad) {
    const total = [...vm.values()].reduce((a, b) => a + b, 0);
    // a value that comes with almost every call says nothing about which item fails (e.g. ?lang=en): only if it differs
    const top = [...vm].sort((a, b) => b[1] - a[1]).slice(0, maxValues).map(([value, n]) => ({ value, n, ok: good ? (good.get(slot)?.get(value) ?? 0) : null }));
    out.push({ slot, distinct: vm.size, total, top });
  }
  // the slots that tell most: the ones every failing call has, and where few values carry most of the failures
  const share = (s: Slot) => s.total / Math.max(1, fails.length) + (s.top[0].n / s.total) * (s.distinct > 1 ? 1 : 0.5) + (s.top.some((x) => x.ok === 0) && s.top.some((x) => (x.ok ?? 0) > 0) ? 1 : 0);
  // the same value on every call, also in calls that work (?lang=en): it is not what fails
  return out.filter((s) => s.total >= Math.max(2, fails.length * 0.5) && !(s.distinct === 1 && (s.top[0].ok ?? 0) > 0)).sort((a, b) => share(b) - share(a)).slice(0, maxSlots);
}

/** Clients that ask for the same address again and again while it fails (at least `min` times). `ts` in unix s. */
export function repeatsOf(calls: { ip: string | null; path: string; ts: number }[], min = 5, max = 5): Repeat[] {
  const m = new Map<string, Repeat>();
  for (const c of calls) {
    if (!c.ip) continue;
    const k = `${c.ip} ${c.path}`, r = m.get(k);
    if (r) { r.n++; r.from = Math.min(r.from, c.ts); r.to = Math.max(r.to, c.ts); } else m.set(k, { ip: c.ip, path: cut(cleanPath(c.path)), n: 1, from: c.ts, to: c.ts });
  }
  return [...m.values()].filter((r) => r.n >= min).sort((a, b) => b.n - a.n).slice(0, max);
}

/** How long the failing calls took. atLimit: how many ended within 5% of the longest, when that is 5 s or more: a time limit cut them. */
export function tookOf(failMs: number[], okMs: number[] = []): Took | null {
  const l = failMs.filter((x) => Number.isFinite(x) && x >= 0);
  if (l.length < 3) return null;
  const maxMs = Math.max(...l), avgMs = Math.round(l.reduce((a, b) => a + b, 0) / l.length);
  const atLimit = maxMs >= 5000 ? l.filter((x) => x >= maxMs * 0.95).length : 0;
  const ok = okMs.filter((x) => Number.isFinite(x) && x >= 0);
  return { n: l.length, avgMs, maxMs, atLimit, okAvgMs: ok.length >= 3 ? Math.round(ok.reduce((a, b) => a + b, 0) / ok.length) : null };
}

const sec = (ms: number) => (ms >= 10000 ? `${Math.round(ms / 1000)} s` : ms >= 1000 ? `${Math.round(ms / 100) / 10} s` : `${ms} ms`);
const mins = (s: number) => (s < 90 ? `${Math.max(1, Math.round(s))} s` : s < 5400 ? `${Math.round(s / 60)} min` : `${Math.round(s / 360) / 10} h`);
/** The same, as plain sentences without a conclusion: facts for the model. */
export function itemSentences(it: Items): string[] {
  const out: string[] = [];
  for (const s of it.slots.slice(0, 2)) {
    const name = s.slot.startsWith("?") ? `value of ${s.slot.slice(1)}` : `${s.slot} asked for`;
    const vals = s.top.slice(0, 4).map((x) => `${x.value} (${x.n}×${x.ok == null ? "" : x.ok ? `; also answered well ${x.ok}×` : "; not seen answered well"})`).join(", ");
    out.push(s.distinct === 1 ? `Every failing call has the same ${name}: ${vals}`
      : s.top[0].n >= s.total * 0.5 ? `${Math.round((s.top[0].n / s.total) * 100)}% of the failing calls have the same ${name}; most: ${vals}`
      : `The failing calls have ${s.distinct} different ${s.slot.startsWith("?") ? `values of ${s.slot.slice(1)}` : `${s.slot} values`}, none stands out; most: ${vals}`);
  }
  for (const r of it.repeats.slice(0, 2)) out.push(`${r.ip} asked for ${r.path} ${r.n} times${r.to > r.from ? ` within ${mins(r.to - r.from)}` : ""}, and it failed every time`);
  const t = it.took;
  if (t) out.push(`The failing calls took ${sec(t.avgMs)} on average, the longest ${sec(t.maxMs)}${t.atLimit >= Math.max(3, t.n * 0.5) ? `; ${t.atLimit} of ${t.n} ended at about ${sec(t.maxMs)}, the same length each, as a time limit cuts them` : ""}${t.okAvgMs != null ? `. Calls answered well there take ${sec(t.okAvgMs)} on average` : ""}`);
  return out;
}
