// How each client of the web sites behaves, hour by hour: map tiles apart from calls, how many different URLs, failed
// calls, login tries, attack requests. Counted from the access-log lines the dashboard reads anyway (nothing extra runs on
// the servers). Tiles never count against anyone: a map opens thousands of them in seconds.
import { q, one, run, nowS } from "../db/index.js";
import type { AccessLine } from "../omn/tailer.js";
import { isCloudflare, isInternal, ownAddress } from "../omn/rate.js";
import { normalizeEndpoint } from "../omn/endpoint.js";
import { normalRequests, type ThreatIn } from "./store.js";

const STATIC = /\.(png|jpe?g|webp|gif|svg|ico|bmp|pbf|mvt|terrain|glb|gltf|b3dm|css|js|mjs|map|woff2?|ttf|otf|eot|mp4|webm|mp3|wasm|geojson|topojson)$/i;
const TILE = /\/(tiles?|wmts|tms|xyz|raster|vector|glyphs|sprites?|basemaps?)\/|\/\d{1,2}\/\d{1,7}\/\d{1,7}(@\dx)?(\.\w{2,5})?$/i;
const TILE_QUERY = /[?&]request=get(tile|map|legendgraphic)\b/i;
/** A map tile or a static file: loaded by the hundred by every normal page view. */
export const isTile = (url: string) => { const p = url.split("?")[0]; return STATIC.test(p) || TILE.test(p) || TILE_QUERY.test(url); };
const LOGIN = /\/(log-?in|sign-?in|authenticate|auth|token|oauth2?|otp|(verify|send|resend)-?otp|verify-?(password|pin)|(forgot|reset)-?password|password-?reset)(\.\w{2,5})?\/?$/i;
/** A login try: something sent to a login address. Renewing a token is not one. */
export const isLogin = (method: string, url: string) => !["GET", "HEAD", "OPTIONS"].includes(method) && LOGIN.test(url.split("?")[0]) && !/refresh|renew|logout/i.test(url);
const SCRIPT_UA = /^(python|curl|wget|go-http|java\/|libwww|scrapy|axios|node|php|ruby|perl)|python-requests|aiohttp|scrapy|headless|phantomjs/i;

interface Cl { tile: number; calls: number; bad: number; uniq: Set<number>; login: number; loginBad: number; attack: number; sure: number; script: number; ok: number;
  ua: string | null; vhost: string; eps: Map<string, number>; last: number; dirty: boolean }
const MAX_CLIENTS = 8000, MAX_URLS = 5000;
const hash = (s: string) => { let h = 0; for (let i = 0; i < s.length; i++) h = (h * 31 + s.charCodeAt(i)) | 0; return h; };
const topOf = (m: Map<string, number>) => [...m].sort((a, b) => b[1] - a[1])[0]?.[0] ?? "";

export interface Suspect { logId: number; site: string; ip: string; threat: Omit<ThreatIn, "serverId" | "ports" | "target"> }

export class WebAcc {
  private map = new Map<string, Cl>();   // `${logId}|${hour}|${ip}`
  private n = new Map<string, number>(); // clients per `${logId}|${hour}`
  /** `attack`: the kind of attack request it is (omn/attacks.ts), or null */
  add(logId: number, a: AccessLine, attack: string | null) {
    if (isInternal(a.ip) || isCloudflare(a.ip) || ownAddress(a.ip)) return;
    const pk = `${logId}|${Math.floor(a.when / 3600000) * 3600}`, k = `${pk}|${a.ip}`;
    let c = this.map.get(k);
    if (!c) {
      const n = this.n.get(pk) ?? 0;
      if (n >= MAX_CLIENTS) return;
      this.n.set(pk, n + 1);
      c = { tile: 0, calls: 0, bad: 0, uniq: new Set(), login: 0, loginBad: 0, attack: 0, sure: 0, script: 0, ok: 0, ua: null, vhost: a.vhost, eps: new Map(), last: 0, dirty: true };
      this.map.set(k, c);
    }
    c.dirty = true; c.last = Math.max(c.last, Math.floor(a.when / 1000));
    if (a.ua && a.ua !== "-") { c.ua = a.ua.slice(0, 160); if (SCRIPT_UA.test(a.ua)) c.script++; }
    if (attack) { c.attack++; if (attack !== "script") c.sure++; return; }
    const good = a.status < 400 || !!a.retried;
    if (good) c.ok++;
    if (isTile(a.path)) { c.tile++; return; }
    c.calls++;
    if (!good) c.bad++;
    if (c.uniq.size < MAX_URLS) c.uniq.add(hash(a.path));
    const ep = normalizeEndpoint(a.path);
    if (c.eps.has(ep) || c.eps.size < 30) c.eps.set(ep, (c.eps.get(ep) ?? 0) + 1);
    if (isLogin(a.method, a.path)) { c.login++; if (!good && a.status < 500) c.loginBad++; }
  }

  /** Write the clients worth keeping (inside the caller's transaction) and forget the hours that are over. */
  write(alive: (logId: number) => boolean, nowMs = Date.now()) {
    const hourNow = Math.floor(nowMs / 3600000) * 3600, late = nowMs / 1000 - hourNow < 900;   // the hour before stays 15 minutes: late lines
    for (const [k, c] of this.map) {
      const [logId, hour] = k.split("|").map(Number), ip = k.split("|").slice(2).join("|");
      if (c.dirty && (c.calls >= 200 || c.login >= 5 || c.attack > 0) && alive(logId)) {
        run(`INSERT INTO ip_behaviour(log_id, hour, ip, tile, calls, bad, uniq, login, login_bad, attack, script, ua, endpoint) VALUES ($1,$2,$3,$4,$5,$6,$7,$8,$9,$10,$11,$12,$13)
             ON CONFLICT(log_id, hour, ip) DO UPDATE SET tile=max(tile, excluded.tile), calls=max(calls, excluded.calls), bad=max(bad, excluded.bad), uniq=max(uniq, excluded.uniq),
               login=max(login, excluded.login), login_bad=max(login_bad, excluded.login_bad), attack=max(attack, excluded.attack), script=max(script, excluded.script),
               ua=excluded.ua, endpoint=excluded.endpoint`,
          [logId, hour, ip, c.tile, c.calls, c.bad, c.uniq.size, c.login, c.loginBad, c.attack, c.script, c.ua, topOf(c.eps)]);
      }
      c.dirty = false;
      if (hour < hourNow - 3600 || (hour < hourNow && !late)) { this.map.delete(k); this.n.delete(`${logId}|${hour}`); }
    }
  }

  /** The clients that stand out right now, with what makes them stand out. Nothing is decided here. */
  suspects(now = nowS()): Suspect[] {
    const out: Suspect[] = [];
    // what is normal at each site: the different URLs its busier clients ask for in this hour
    const normal = new Map<string, number[]>();
    for (const [k, c] of this.map) if (c.calls >= 20) { const pk = k.split("|").slice(0, 2).join("|"); (normal.get(pk) ?? normal.set(pk, []).get(pk)!).push(c.uniq.size); }
    const usual = new Map([...normal].map(([k, v]) => { v.sort((a, b) => a - b); return [k, { n: v.length, v: v[Math.floor((v.length - 1) * 0.95)] }]; }));
    for (const [k, c] of this.map) {
      if (c.last < now - 1200) continue;   // over
      const pk = k.split("|").slice(0, 2).join("|"), logId = Number(pk.split("|")[0]), ip = k.split("|").slice(2).join("|");
      const add = (threat: Suspect["threat"]) => out.push({ logId, site: c.vhost, ip, threat });
      const around = [`In this hour also ${c.tile} map tiles / files and ${c.calls} calls; ${c.ok} requests answered OK`,
        c.ua ? `User agent: ${c.ua.replace(/[\r\n"`<>]/g, " ")}${c.script ? " (a script)" : ""}` : "No user agent sent"];
      if (c.attack >= 10) {
        // a page can link to a script that is gone: only requests nobody sends by accident count as certain
        add({ kind: "probe", ip, hits: c.attack, level: c.sure >= 5 && c.ok < 50 ? "high" : "medium",
          facts: [`${c.attack} requests for secret files, admin pages or code injection in an hour`, ...around] });
      }
      if (c.loginBad >= 20 || c.login >= 100) {
        // an app stuck on an old password also repeats its login: certain only when it does nothing else
        const accepted = c.login - c.loginBad;
        add({ kind: "login", ip, hits: c.loginBad || c.login, level: c.loginBad >= 50 && !accepted && c.ok < 10 ? "high" : "medium",
          facts: [`${c.login} login tries in an hour, ${c.loginBad} refused, ${accepted} accepted`, `Most called: ${topOf(c.eps)}`, ...around] });
      } else if (c.bad >= 200 && c.bad / c.calls >= 0.5)
        add({ kind: "api", ip, hits: c.bad, level: "medium", facts: [`${c.bad} of ${c.calls} calls refused or failed in an hour`, `${c.uniq.size} different URLs, most called: ${topOf(c.eps)}`, ...around] });
      const u = usual.get(pk);
      if (c.calls >= 1500 && c.uniq.size >= 1000 && u && u.n >= 10 && c.uniq.size > u.v * 5) {
        const hours = one<{ n: number }>("SELECT count(*) AS n FROM ip_behaviour WHERE log_id=$1 AND ip=$2 AND uniq >= 500", [logId, ip])?.n ?? 0;
        add({ kind: "scrape", ip, hits: c.uniq.size, level: "medium", facts: [
          `${c.uniq.size}${c.uniq.size >= MAX_URLS ? "+" : ""} different data URLs in an hour (map tiles not counted); 95 % of this site's clients stay under ${u.v}`,
          `Most called: ${topOf(c.eps)}`, hours > 1 ? `It did the same in ${hours} hours of the last 7 days` : "The first hour it does this", ...around] });
      }
    }
    return out;
  }
}

/** The suspects as threats of their server: the site's name, the web ports, and what the address did here before. */
export function webThreats(list: Suspect[]): ThreatIn[] {
  if (!list.length) return [];
  const logs = new Map(q<{ id: number; path: string; domains: string; sid: number }>(
    "SELECT l.id, l.path, l.domains, s.id AS sid FROM log_sources l JOIN servers s ON s.id=l.server_id WHERE NOT s.deleting").map((l) => [Number(l.id), l]));
  return list.flatMap((s) => {
    const l = logs.get(s.logId);
    if (!l) return [];
    let names: string[] = [];
    try { const a = JSON.parse(String(l.domains || "[]")); if (Array.isArray(a)) names = a.map(String).filter(Boolean); } catch { /* */ }
    return [{ ...s.threat, serverId: l.sid, target: s.site || names[0] || l.path.split("/").pop()!, ports: [80, 443],
      facts: [...s.threat.facts, `${normalRequests(l.sid, s.ip)} normal requests of this address answered OK on this server in 7 days`] }];
  });
}
