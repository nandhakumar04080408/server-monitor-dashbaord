import { confirmDialog, describeChange, CancelledError } from "./confirm";

const BASE = import.meta.env.BASE_URL.replace(/\/$/, "");

export const tokenStore = {
  get: () => localStorage.getItem("sm_token"),
  set: (t: string | null) => (t ? localStorage.setItem("sm_token", t) : localStorage.removeItem("sm_token")),
};

export class ApiError extends Error { constructor(msg: string, public status: number) { super(msg); } }

/** `confirm`: question shown before any change (default: derived from the request); false = the caller already asked. */
export async function api<T = any>(path: string, opts: { method?: string; body?: unknown; confirm?: string | false } = {}): Promise<T> {
  const method = opts.method ?? (opts.body !== undefined ? "POST" : "GET");
  if (method !== "GET" && opts.confirm !== false && !path.includes("/auth/login")) {
    if (!(await confirmDialog(opts.confirm ?? describeChange(method, path, opts.body)))) throw new CancelledError();
  }
  const res = await fetch(`${BASE}${path}`, {
    method,
    headers: { ...(opts.body !== undefined ? { "content-type": "application/json" } : {}), ...(tokenStore.get() ? { authorization: `Bearer ${tokenStore.get()}` } : {}) },
    body: opts.body !== undefined ? JSON.stringify(opts.body) : undefined,
  });
  if (res.status === 401 && !path.includes("/auth/login")) {
    tokenStore.set(null);
    window.dispatchEvent(new Event("sm:logout"));
  }
  const data = res.headers.get("content-type")?.includes("json") ? await res.json() : await res.text();
  if (!res.ok) throw new ApiError((data as any)?.error ?? res.statusText, res.status);
  return data as T;
}

/** Download a file the API makes (signed in: a plain link would not carry the token); its name comes from the server. */
export async function download(path: string): Promise<void> {
  const res = await fetch(`${BASE}${path}`, { headers: tokenStore.get() ? { authorization: `Bearer ${tokenStore.get()}` } : {} });
  if (!res.ok) {
    const j = await res.json().catch(() => null);
    throw new ApiError(j?.error ?? res.statusText, res.status);
  }
  const name = /filename="([^"]+)"/.exec(res.headers.get("content-disposition") ?? "")?.[1] ?? "download.txt";
  const a = document.createElement("a");
  a.href = URL.createObjectURL(await res.blob());
  a.download = name;
  document.body.appendChild(a); a.click(); a.remove();
  setTimeout(() => URL.revokeObjectURL(a.href), 2000);
}

export function wsUrl() {
  const proto = location.protocol === "https:" ? "wss" : "ws";
  return `${proto}://${location.host}${BASE}/api/ws?token=${encodeURIComponent(tokenStore.get() ?? "")}`;
}

export function currentUser(): { username: string; role: string } | null {
  const t = tokenStore.get();
  if (!t) return null;
  try { return JSON.parse(atob(t.split(".")[1].replace(/-/g, "+").replace(/_/g, "/"))); } catch { return null; }
}
export const isAdmin = () => currentUser()?.role === "admin";
