import { useSyncExternalStore, useEffect } from "react";
import type { QueryClient } from "@tanstack/react-query";
import { wsUrl, tokenStore } from "./api";
import type { Live, Alert } from "./types";

type Listener = () => void;
const liveMap = new Map<number, Live>();
let liveSnapshot: Record<number, Live> = {};
const listeners = new Set<Listener>();
let connected = false;
let ws: WebSocket | null = null;
const msgHandlers = new Set<(type: string, data: any) => void>();
const toastListeners = new Set<(a: Alert) => void>();

// Coalesce bursts of updates (many servers reporting at once) into one React render every ~250 ms.
let emitTimer: ReturnType<typeof setTimeout> | null = null;
function flush() { emitTimer = null; liveSnapshot = Object.fromEntries(liveMap); listeners.forEach((l) => l()); }
function emit() { if (!emitTimer) emitTimer = setTimeout(flush, 250); }

export function connectLive(qc: QueryClient) {
  if (ws || !tokenStore.get()) return;
  let retry = 1000;
  const open = () => {
    ws = new WebSocket(wsUrl());
    ws.onopen = () => { connected = true; retry = 1000; emit(); };
    ws.onclose = () => {
      connected = false; ws = null; emit();
      if (tokenStore.get()) setTimeout(open, retry), (retry = Math.min(retry * 2, 15000));
    };
    ws.onmessage = (ev) => {
      const { type, data } = JSON.parse(ev.data);
      if (type === "server:live") { liveMap.set(data.serverId, data); emit(); }
      else if (type === "alert:new" || type === "alert:update") {
        // one source of truth: every alert count / list (top bar, overview, server cards, process rows, history) refetches
        qc.invalidateQueries({ queryKey: ["alerts"] });
        qc.invalidateQueries({ queryKey: ["overview"] });
        qc.invalidateQueries({ queryKey: ["rules"] });
        if (data?.server_id) qc.invalidateQueries({ queryKey: ["processes", data.server_id] });
        if (type === "alert:new") toastListeners.forEach((t) => t(data));
      } else if (type === "process:change") {
        qc.invalidateQueries({ queryKey: ["processes", data.serverId] });
      }
      msgHandlers.forEach((h) => h(type, data));
    };
  };
  open();
}
export function disconnectLive() { const w = ws; ws = null; w?.close(); }

export function send(msg: unknown) { if (ws?.readyState === 1) ws.send(JSON.stringify(msg)); }

export function useLive(): Record<number, Live> {
  return useSyncExternalStore((l) => { listeners.add(l); return () => listeners.delete(l); }, () => liveSnapshot);
}
/** Subscribe to ONE server: only components showing that server re-render when it updates. */
export function useServerLive(id: number): Live | undefined {
  return useSyncExternalStore((l) => { listeners.add(l); return () => listeners.delete(l); }, () => liveSnapshot[id]);
}
export function useConnected(): boolean {
  return useSyncExternalStore((l) => { listeners.add(l); return () => listeners.delete(l); }, () => connected);
}
export function useWsMessages(handler: (type: string, data: any) => void, deps: unknown[] = []) {
  useEffect(() => { msgHandlers.add(handler); return () => { msgHandlers.delete(handler); }; }, deps); // eslint-disable-line
}
export function onAlertToast(fn: (a: Alert) => void) { toastListeners.add(fn); return () => { toastListeners.delete(fn); }; }
