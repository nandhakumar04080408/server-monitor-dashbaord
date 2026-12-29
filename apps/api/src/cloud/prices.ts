// What a VM is and what the alternatives would cost:
//   - a VM's size, region, OS and disks, and each disk's tier, from Azure Resource Manager (needs the Reader role; kept 20 h)
//   - VM size names → vCPU / RAM, and the sizes worth comparing (smaller, AMD, newer generation, burstable B-series,
//     memory- or compute-optimised, larger)
//   - list prices from Azure's public retail price list (prices.azure.com: no login; only the region, size and currency
//     are sent), kept 7 days: pay-as-you-go, 1- and 3-year reserved, spot per hour; managed disks per month.
// Everything is fetched once a night (prefetchAzure) so the rules can read it without waiting.
import { q, one, run } from "../db/index.js";
import { noteVmSize } from "../ai/history.js";
import { armGet, azureMissing, AzureError } from "./azure.js";

const HOURS_MONTH = 730;
const INFO_TTL = 20 * 3600_000, PRICE_TTL = 7 * 86400_000;

// ---------------- sizes ----------------
export interface VmSpec { size: string; family: string; n: number; flags: string; version: number; vcpu: number; ramGb: number; amd: boolean; burst: boolean }
const B1: Record<string, [number, number]> = { B1ls: [1, 0.5], B1s: [1, 1], B1ms: [1, 2], B2s: [2, 4], B2ms: [2, 8], B4ms: [4, 16], B8ms: [8, 32], B12ms: [12, 48], B16ms: [16, 64], B20ms: [20, 80] };
const V2: Record<number, [number, number]> = { 1: [1, 3.5], 2: [2, 7], 3: [4, 14], 4: [8, 28], 5: [16, 56] };
const SIZES = [2, 4, 8, 16, 32, 48, 64, 96];

/** "Standard_D4s_v3" → 4 vCPU, 16 GB, general purpose, Intel; null when the size is not one of the common families */
export function parseSize(size: string): VmSpec | null {
  const s = size.replace(/^Standard_/i, "");
  const b = B1[s];
  if (b) return { size, family: "B", n: b[0], flags: s.slice(1 + String(b[0]).length), version: 1, vcpu: b[0], ramGb: b[1], amd: false, burst: true };
  const v2 = /^D(S?)(\d)_v2$/i.exec(s);
  if (v2 && V2[+v2[2]]) return { size, family: "D", n: V2[+v2[2]][0], flags: v2[1].toLowerCase(), version: 2, vcpu: V2[+v2[2]][0], ramGb: V2[+v2[2]][1], amd: false, burst: false };
  const m = /^([BDEF])(\d+)([a-z]*)_v(\d)$/.exec(s);
  if (!m) return null;
  const [, family, nn, flags, vv] = m, n = +nn;
  const ramGb = family === "E" ? 8 * n : family === "F" ? 2 * n : family === "B" ? (flags.includes("l") ? 2 * n : 4 * n) : flags.includes("l") ? 2 * n : 4 * n;
  return { size, family, n, flags, version: +vv, vcpu: n, ramGb, amd: flags.includes("a"), burst: family === "B" };
}
const flagsOf = (f: string) => [..."adlms"].filter((c) => f.includes(c)).join("");
const nameOf = (family: string, n: number, flags: string, v: number) => `Standard_${family}${n}${flagsOf(flags)}_v${v}`;
const near = (n: number, dir: -1 | 1) => (dir < 0 ? [...SIZES].reverse().find((x) => x < n) : SIZES.find((x) => x > n)) ?? null;

export interface Candidate { size: string; label: string; kind: "smaller" | "amd" | "newer" | "burstable" | "memory" | "compute" | "larger" }
/** The sizes worth pricing against a VM's current size. */
export function candidates(spec: VmSpec): Candidate[] {
  const out: Candidate[] = [];
  const add = (size: string | null, label: string, kind: Candidate["kind"]) => { if (size && size !== spec.size && !out.some((c) => c.size === size)) out.push({ size, label, kind }); };
  const half = near(spec.n, -1), double = near(spec.n, 1);
  const gen = spec.version >= 5 ? spec.version : 5;
  const keep = spec.flags.replace("a", "");   // storage / disk letters stay; AMD is chosen below
  if (spec.family === "B") {
    if (half) add(`Standard_B${half}ms`, "burstable, half the vCPUs", "smaller");
    add(nameOf("D", spec.n, "as", 5), "general purpose AMD (steady load)", "amd");
    if (double) add(`Standard_B${double}ms`, "burstable, twice the vCPUs", "larger");
    return out;
  }
  const fam = spec.family;
  if (half) add(nameOf(fam, half, spec.flags, spec.version === 2 ? gen : spec.version), "half the vCPUs, same family", "smaller");
  if (spec.version < 5) add(nameOf(fam, spec.n, keep || "s", gen), `same size, newer generation (v${gen})`, "newer");
  add(nameOf(fam, spec.n, `a${keep || "s"}`, gen), "same size, AMD", "amd");
  if (half) add(nameOf(fam, half, `a${keep || "s"}`, gen), "half the vCPUs, AMD", "smaller");
  if (fam === "D") {
    if (B1[`B${spec.n}ms`]) add(`Standard_B${spec.n}ms`, "burstable (cheap when CPU is mostly low)", "burstable");
    if (half && B1[`B${half}ms`]) add(`Standard_B${half}ms`, "burstable, half the vCPUs", "burstable");
    if (half) add(nameOf("E", half, "s", 5), "memory optimised: half the vCPUs, the same RAM", "memory");
    add(nameOf("F", spec.n, "s", 2), "compute optimised: the same vCPUs, half the RAM", "compute");
  }
  if (double) { add(nameOf(fam, double, spec.flags, spec.version === 2 ? gen : spec.version), "twice the vCPUs, same family", "larger"); add(nameOf(fam, double, `a${keep || "s"}`, gen), "twice the vCPUs, AMD", "larger"); }
  return out;
}

// ---------------- list prices ----------------
export interface VmPrice { payg: number | null; r1: number | null; r3: number | null; spot: number | null }   // per hour
const priceKey = (kind: "vm" | "disk", region: string, sku: string, currency: string, os = "linux") => `${kind}|${region}|${sku}|${currency}${kind === "vm" ? `|${os}` : ""}`;
const parseJson = (v: unknown): Record<string, unknown> | undefined => {
  if (v && typeof v === "object") return v as Record<string, unknown>;
  try { const j = JSON.parse(String(v)); return j && typeof j === "object" ? j : undefined; } catch { return undefined; }
};
function cached<T>(key: string, ttl = PRICE_TTL): T | null | undefined {
  const r = one<{ json: unknown; at: number }>("SELECT json, at FROM azure_prices WHERE key=$1", [key]);
  if (!r || Date.now() - Number(r.at) > ttl) return undefined;
  const j = parseJson(r.json);   // the db layer already parses a "json" column
  return j === undefined ? undefined : Object.keys(j).length ? (j as T) : null;
}
const store = (key: string, v: unknown) => run("INSERT INTO azure_prices(key, json, at) VALUES ($1,$2,$3) ON CONFLICT(key) DO UPDATE SET json=excluded.json, at=excluded.at", [key, JSON.stringify(v ?? {}), Date.now()]);

/** The price list refuses bursts (HTTP 429): one request at a time, GAP_MS apart; a 429 waits (its Retry-After, else
 *  5 s, 10 s, 20 s) and tries again; still refused, the rest waits for the next run (the prices read stay cached). */
const GAP_MS = 500, RETRIES = 3;
export const _pace = { last: 0, sleep: (ms: number) => new Promise<void>((r) => setTimeout(r, ms)) };
export class PriceListBusy extends Error {}
async function paced(url: string): Promise<Response> {
  for (let attempt = 0; ; attempt++) {
    const wait = _pace.last + GAP_MS - Date.now();
    if (wait > 0) await _pace.sleep(wait);
    _pace.last = Date.now();
    const res = await fetch(url, { headers: { accept: "application/json" }, signal: AbortSignal.timeout(20000) });
    if (res.status !== 429 && res.status !== 503) return res;
    if (attempt >= RETRIES) throw new PriceListBusy(`Azure price list busy (HTTP ${res.status}, too many requests): the rest is read on the next run`);
    const after = Number(res.headers.get("retry-after"));
    await _pace.sleep(Math.min(60, after > 0 ? after : 5 * 2 ** attempt) * 1000);
  }
}

async function retail(currency: string, filter: string): Promise<any[]> {
  const items: any[] = [];
  let url: string | null = `https://prices.azure.com/api/retail/prices?currencyCode='${encodeURIComponent(currency)}'&$filter=${encodeURIComponent(filter)}`;
  for (let page = 0; url && page < 5; page++) {
    const res = await paced(url);
    if (!res.ok) throw new Error(`Azure price list: HTTP ${res.status}`);
    const j: any = await res.json();
    items.push(...(j.Items ?? []));
    url = j.NextPageLink || null;
  }
  return items;
}

async function fetchVmPrice(region: string, size: string, currency: string, os: string): Promise<VmPrice | null> {
  const items = await retail(currency, `serviceName eq 'Virtual Machines' and armRegionName eq '${region}' and armSkuName eq '${size}'`);
  const win = os === "windows";
  // only "Virtual Machines …" products (the list also has Cloud Services rows for the same size), newest price first
  const vms = items.filter((i) => /^Virtual Machines/i.test(i.productName ?? "")).sort((a, b) => String(b.effectiveStartDate).localeCompare(String(a.effectiveStartDate)));
  const ok = vms.filter((i) => !/low priority/i.test(i.skuName) && /hour/i.test(i.unitOfMeasure ?? "hour") && (/windows/i.test(i.productName) === win));
  const pay = ok.find((i) => i.type === "Consumption" && !/spot/i.test(i.skuName));
  const spot = ok.find((i) => i.type === "Consumption" && /spot/i.test(i.skuName));
  // reservations are priced for the whole term and without the Windows licence
  const res = vms.filter((i) => i.type === "Reservation" && !/windows/i.test(i.productName));
  const term = (t: string, years: number) => { const r = res.find((i) => i.reservationTerm === t); return r ? Number(r.unitPrice) / (years * 12 * HOURS_MONTH) : null; };
  if (!pay) return null;
  return { payg: Number(pay.unitPrice), r1: win ? null : term("1 Year", 1), r3: win ? null : term("3 Years", 3), spot: spot ? Number(spot.unitPrice) : null };
}
async function fetchDiskPrice(region: string, sku: string, currency: string): Promise<{ month: number } | null> {
  const items = await retail(currency, `serviceName eq 'Storage' and armRegionName eq '${region}' and skuName eq '${sku}'`);
  const it = items.find((i) => i.type === "Consumption" && new RegExp(`^${sku} Disk$`, "i").test(i.meterName ?? "")) ?? items.find((i) => i.type === "Consumption" && /disk$/i.test(i.meterName ?? "") && /month/i.test(i.unitOfMeasure ?? ""));
  return it ? { month: Number(it.unitPrice) } : null;
}

/** Cached list price of a VM size (per hour), or null when it is not sold there / not read yet. */
export function vmPrice(region: string, size: string, currency: string, os = "linux"): VmPrice | null {
  return cached<VmPrice>(priceKey("vm", region, size, currency, os)) ?? null;
}
export function diskPrice(region: string, sku: string, currency: string): number | null {
  return cached<{ month: number }>(priceKey("disk", region, sku, currency))?.month ?? null;
}
export const monthly = (perHour: number | null | undefined) => (perHour == null ? null : perHour * HOURS_MONTH);

// ---------------- VM / disk properties ----------------
export interface VmInfo { kind: "vm"; size: string; location: string; os: string; power: string | null; disks: string[] }
export interface DiskInfo { kind: "disk"; sku: string; tier: string | null; sizeGb: number | null; state: string | null; managedBy: string | null; location: string }
/** a network card and the VM it is attached to */
export interface NicInfo { kind: "nic"; vm: string | null; location: string }
/** a public IP and what uses it: the id of an IP configuration (of a network card, load balancer, gateway …) or a NAT gateway */
export interface IpInfo { kind: "ip"; usedBy: string | null; location: string }
export function resInfo<T extends VmInfo | DiskInfo | NicInfo | IpInfo>(id: string): { info: T | null; error: string | null } | null {
  const r = one<{ json: unknown; error: string | null }>("SELECT json, error FROM azure_res_info WHERE resource=$1", [id.toLowerCase()]);
  if (!r) return null;
  const j = parseJson(r.json);
  return { info: j && Object.keys(j).length ? (j as T) : null, error: r.error };
}
/** `fresh`: ask Azure now, whatever was read before (a resource may have been deleted since). */
async function readInfo(id: string, fresh = false): Promise<void> {
  const key = id.toLowerCase();
  const prev = one<{ at: number }>("SELECT at FROM azure_res_info WHERE resource=$1", [key]);
  if (!fresh && prev && Date.now() - Number(prev.at) < INFO_TTL) return;
  let json: unknown = {}, error: string | null = null;
  try {
    if (/\/virtualmachines\/[^/]+$/.test(key)) {
      const j = await armGet(`${id}?$expand=instanceView`, "2024-07-01");
      const p = j.properties ?? {};
      json = { kind: "vm", size: p.hardwareProfile?.vmSize ?? "", location: j.location ?? "", os: String(p.storageProfile?.osDisk?.osType ?? "Linux").toLowerCase(),
        power: (p.instanceView?.statuses ?? []).find((s: any) => String(s.code).startsWith("PowerState/"))?.displayStatus ?? null,
        disks: [p.storageProfile?.osDisk?.managedDisk?.id, ...(p.storageProfile?.dataDisks ?? []).map((d: any) => d.managedDisk?.id)].filter(Boolean).map((x: string) => x.toLowerCase()) } satisfies VmInfo;
      if ((json as VmInfo).size) noteVmSize(key, (json as VmInfo).size);
    } else if (/\/disks\/[^/]+$/.test(key)) {
      const j = await armGet(id, "2023-10-02");
      const p = j.properties ?? {};
      json = { kind: "disk", sku: j.sku?.name ?? "", tier: p.tier ?? null, sizeGb: p.diskSizeGB ?? null, state: p.diskState ?? null,
        managedBy: j.managedBy ? String(j.managedBy).toLowerCase() : null, location: j.location ?? "" } satisfies DiskInfo;
    } else if (/\/networkinterfaces\/[^/]+$/.test(key)) {
      const j = await armGet(id, "2023-09-01");
      const p = j.properties ?? {};
      json = { kind: "nic", vm: p.virtualMachine?.id ? String(p.virtualMachine.id).toLowerCase() : null, location: j.location ?? "" } satisfies NicInfo;
    } else if (/\/publicipaddresses\/[^/]+$/.test(key)) {
      const j = await armGet(id, "2023-09-01");
      const p = j.properties ?? {};
      const by = p.ipConfiguration?.id ?? p.natGateway?.id ?? null;
      json = { kind: "ip", usedBy: by ? String(by).toLowerCase() : null, location: j.location ?? "" } satisfies IpInfo;
    } else return;   // other types are not read
  } catch (e: any) {
    error = e instanceof AzureError && e.status === 403 ? "needs the Reader role on the subscription" : e instanceof AzureError && (e.status === 404 || (e.status === 400 && /not ?found/i.test(e.message))) ? "deleted" : String(e?.message ?? e).slice(0, 200);
  }
  run("INSERT INTO azure_res_info(resource, json, error, at) VALUES ($1,$2,$3,$4) ON CONFLICT(resource) DO UPDATE SET json=excluded.json, error=excluded.error, at=excluded.at",
    [key, JSON.stringify(json), error, Date.now()]);
}

const NIC_OF = /^(.*\/networkinterfaces\/[^/]+)\/ipconfigurations\//;
/** Reads from Azure what really uses these disks / network cards / public IPs (and the VMs named), for partOwner.
 *  Always asked again (`fresh`), never from an earlier answer: one may have been deleted or attached since. They are the
 *  few suspected leftovers only. Needs the Reader role (without it each is "unknown"). */
export async function readParts(ids: string[]): Promise<void> {
  if (azureMissing().length) return;
  for (const id of ids) await readInfo(id, true).catch(() => undefined);
  for (const id of ids) {
    const i = resInfo<IpInfo>(id)?.info;
    const nic = i?.kind === "ip" && i.usedBy ? NIC_OF.exec(i.usedBy)?.[1] : null;
    if (nic) await readInfo(nic).catch(() => undefined);
  }
}

/** The Azure resource (9-segment id) an id belongs to: ".../loadbalancers/lb/frontendipconfigurations/x" → ".../loadbalancers/lb". */
const resourceOf = (id: string) => id.split("/").slice(0, 9).join("/");

export type PartState = "used" | "free" | "deleted" | "unknown";
/** Who really uses a disk, network card or public IP, from its Azure properties (read by readParts / the nightly run):
 *  used (owner: the VM, or another resource such as a load balancer), free (nothing uses it), deleted, or unknown
 *  (not read yet, another type, or no Reader role — `why`). */
export function partOwner(id: string): { state: PartState; owner: string | null; why?: string } {
  if (!/\/(disks|networkinterfaces|publicipaddresses)\/[^/]+$/.test(id)) return { state: "unknown", owner: null };
  const r = resInfo<DiskInfo | NicInfo | IpInfo>(id);
  if (!r) return { state: "unknown", owner: null };
  if (r.error === "deleted") return { state: "deleted", owner: null };
  if (r.error || !r.info) return { state: "unknown", owner: null, why: r.error ?? undefined };
  const i = r.info;
  if (i.kind === "disk") return i.managedBy ? { state: "used", owner: resourceOf(i.managedBy) } : { state: "free", owner: null };
  if (i.kind === "nic") return i.vm ? { state: "used", owner: i.vm } : { state: "free", owner: null };
  if (!i.usedBy) return { state: "free", owner: null };
  const nic = NIC_OF.exec(i.usedBy)?.[1];
  if (!nic) return { state: "used", owner: resourceOf(i.usedBy) };
  const n = partOwner(nic);   // an IP on a network card belongs to the card's VM; on a card nothing uses, it is free too
  return n.state === "used" || n.state === "free" ? n : { state: "used", owner: nic };
}

/** Disk tier of the same size in another type: P10 (Premium SSD) → E10 (Standard SSD). */
export const diskTierAs = (sku: string, tier: string | null, sizeGb: number | null, type: "P" | "E" | "S") => {
  const t = tier ?? (sizeGb != null ? tierForSize(sizeGb) : null);
  return t ? `${type}${t.replace(/^[PES]/, "")} LRS` : null;
};
function tierForSize(gb: number): string | null {
  const tiers: [number, string][] = [[4, "1"], [8, "2"], [16, "3"], [32, "4"], [64, "6"], [128, "10"], [256, "15"], [512, "20"], [1024, "30"], [2048, "40"], [4096, "50"]];
  const t = tiers.find(([s]) => gb <= s);
  return t ? `P${t[1]}` : null;
}

/** Once a night: the properties of these VMs and their disks, and the list prices of their sizes, alternatives and disk tiers. */
export async function prefetchAzure(vmIds: string[], currency: string): Promise<{ errors: string[] }> {
  const errors: string[] = [];
  if (azureMissing().length) return { errors };
  for (const id of vmIds) await readInfo(id).catch(() => undefined);
  const cur = currency || "USD";
  let busy = false;   // the price list kept refusing: no more asking this run
  const price = async (k: string, label: string, get: () => Promise<unknown>) => {
    if (busy || cached(k) !== undefined) return true;
    try { store(k, await get()); return true; } catch (e: any) {
      if (e instanceof PriceListBusy) { busy = true; errors.push(e.message); } else errors.push(`price ${label}: ${e?.message ?? e}`);
      return false;
    }
  };
  for (const id of vmIds) {
    const vm = resInfo<VmInfo>(id);
    if (vm?.error) { errors.push(`${id.split("/").pop()}: ${vm.error}`); continue; }
    const info = vm?.info;
    if (!info?.size || !info.location) continue;
    for (const d of info.disks) await readInfo(d).catch(() => undefined);
    const spec = parseSize(info.size);
    const sizes = [info.size, ...(spec ? candidates(spec).map((c) => c.size) : [])];
    for (const s of sizes) if (!(await price(priceKey("vm", info.location, s, cur, info.os), s, () => fetchVmPrice(info.location, s, cur, info.os)))) break;
    for (const d of info.disks) {
      const di = resInfo<DiskInfo>(d)?.info;
      if (!di?.sku) continue;
      for (const sku of [diskTierAs(di.sku, di.tier, di.sizeGb, "P"), diskTierAs(di.sku, di.tier, di.sizeGb, "E"), diskTierAs(di.sku, di.tier, di.sizeGb, "S")]) {
        if (!sku) continue;
        if (!(await price(priceKey("disk", di.location || info.location, sku, cur), sku, () => fetchDiskPrice(di.location || info.location, sku, cur)))) break;
      }
    }
  }
  return { errors };
}

/** Old cache rows go after 30 days. */
export function pruneAzureCache() {
  run("DELETE FROM azure_prices WHERE at < $1", [Date.now() - 30 * 86400_000]);
  run("DELETE FROM azure_res_info WHERE at < $1", [Date.now() - 30 * 86400_000]);
}
export const _price = { priceKey, store, fetchVmPrice, fetchDiskPrice, tierForSize, q };
