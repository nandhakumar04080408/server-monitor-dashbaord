import { useSyncExternalStore } from "react";

/** One pending confirmation at a time; <ConfirmHost/> renders it. */
type Pending = { message: string; danger: boolean; resolve: (ok: boolean) => void } | null;
let pending: Pending = null;
const listeners = new Set<() => void>();
const emit = () => listeners.forEach((l) => l());

export function confirmDialog(message: string, danger = /^(delete|remove|forget|sign out|stop)/i.test(message)): Promise<boolean> {
  pending?.resolve(false);
  return new Promise((resolve) => {
    pending = { message, danger, resolve: (ok) => { pending = null; emit(); resolve(ok); } };
    emit();
  });
}

export function usePendingConfirm(): Pending {
  return useSyncExternalStore((l) => { listeners.add(l); return () => listeners.delete(l); }, () => pending);
}

export class CancelledError extends Error {
  readonly cancelled = true;
  constructor() { super("Cancelled"); }
}
export const isCancelled = (e: unknown) => !!(e as any)?.cancelled;

/** Default question for a change request, so every button that changes something asks first. */
export function describeChange(method: string, path: string, body: any): string {
  const p = path.split("?")[0];
  if (/\/servers\/test$/.test(p)) return "Test the connection now?";
  if (/\/reconnect$/.test(p)) return "Reconnect to this server?";
  if (/\/processes\/\d+$/.test(p) && method === "PATCH") {
    if (body?.hidden === true) return "Hide it from the dashboard?";
    if (body?.hidden === false) return "Show it on the dashboard again?";
    if (body?.monitored !== undefined) return body.monitored ? "Turn monitoring on?" : "Turn monitoring off?";
  }
  if (/bulk-monitor$/.test(p)) return body?.monitored ? "Monitor everything shown?" : "Stop monitoring everything shown?";
  if (/\/alerts\/ack-all$/.test(p)) return "Acknowledge all alerts?";
  if (/\/alerts\/\d+\/ack$/.test(p)) return "Acknowledge this alert?";
  if (/\/alerts\/\d+\/resolve$/.test(p)) return "Mark this alert as resolved?";
  if (/\/alerts\/\d+\/dismiss$/.test(p)) return "Dismiss this alert? It leaves the active list and stays in the history.";
  if (/\/fcm\/test$/.test(p)) return "Send a test notification?";
  if (/\/auth\/password$/.test(p)) return "Change your password?";
  const what = /\/servers/.test(p) ? "server" : /\/groups/.test(p) ? "group" : /\/omn-services/.test(p) ? "API" : /\/products/.test(p) ? "product"
    : /\/rules/.test(p) ? "alert rule" : /\/users/.test(p) ? "user" : /\/fcm/.test(p) ? "device" : "";
  if (method === "DELETE") return `Delete this${what ? ` ${what}` : ""}?`;
  if (method === "POST") return what ? `Add this ${what}?` : "Apply this change?";
  return `Save changes${what ? ` to this ${what}` : ""}?`;
}
