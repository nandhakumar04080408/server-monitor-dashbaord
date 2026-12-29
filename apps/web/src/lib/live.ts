import { useSyncExternalStore, useEffect } from "react";
import type { QueryClient } from "@tanstack/react-query";
import { wsUrl, tokenStore } from "./api";
import type { Live, Alert } from "./types";

type Listener = () => void;
const liveMap = new Map<number, Live>();
let liveSnapshot: Record<number, Live> = {};
const listeners = new Set<Listener>();
let hasConnected = false;
let ws: WebSocket | null = null;
// invalidations from WebSocket events are gathered for 1.5 s: an alert storm refetches each list once
const pendingKeys = new Map<string, unknown[]>();
let invTimer: ReturnType<typeof setTimeout> | null = null;
function invalidate(qc: QueryClient, key: unknown[]) {
  pendingKeys.set(JSON.stringify(key), key);
  if (!invTimer) invTimer = setTimeout(() => { invTimer = null; for (const k of pendingKeys.values()) qc.invalidateQueries({ queryKey: k }); pendingKeys.clear(); }, 1500);
}
let connectionStatus: "connecting" | "connected" | "reconnecting" = "connecting";
const msgHandlers = new Set<(type: string, data: any) => void>();
const toastListeners = new Set<(a: Alert) => void>();

// Coalesce bursts of updates (many servers reporting at once) into one React render every ~250 ms.
let emitTimer: ReturnType<typeof setTimeout> | null = null;
function flush() { emitTimer = null; liveSnapshot = Object.fromEntries(liveMap); listeners.forEach((l) => l()); }
function emit() { if (!emitTimer) emitTimer = setTimeout(flush, 250); }

export function connectLive(qc: QueryClient) {
  if (ws || !tokenStore.get()) return;
  let retry = 1000;
  connectionStatus = hasConnected ? "reconnecting" : "connecting";
  emit();
  const open = () => {
    ws = new WebSocket(wsUrl());
    ws.onopen = () => { hasConnected = true; connectionStatus = "connected"; retry = 1000; emit(); };
    ws.onclose = () => {
      ws = null; connectionStatus = hasConnected ? "reconnecting" : "connecting"; emit();
      if (tokenStore.get()) setTimeout(open, retry), (retry = Math.min(retry * 2, 15000));
    };
    ws.onmessage = (ev) => {
      const { type, data } = JSON.parse(ev.data);
      if (type === "server:live") { liveMap.set(data.serverId, data); emit(); }
      else if (type === "alert:new" || type === "alert:update") {
        // one source of truth: every alert count / list (top bar, overview, server cards, process rows, history) refetches
        invalidate(qc, ["alerts"]);
        invalidate(qc, ["overview"]);
        invalidate(qc, ["ai-top"]);
        if (data?.category === "security") invalidate(qc, ["security"]);
        invalidate(qc, ["rules"]);
        if (data?.server_id) invalidate(qc, ["processes", data.server_id]);
        if (type === "alert:new") toastListeners.forEach((t) => t(data));
      } else if (type === "process:change") {
        invalidate(qc, ["processes", data.serverId]);
      }
      msgHandlers.forEach((h) => h(type, data));
    };
  };
  open();
}
export function disconnectLive() {
  const w = ws;
  ws = null;
  hasConnected = false;
  connectionStatus = "connecting";
  emit();
  w?.close();
}

export function send(msg: unknown) { if (ws?.readyState === 1) ws.send(JSON.stringify(msg)); }

export function useLive(): Record<number, Live> {
  return useSyncExternalStore((l) => { listeners.add(l); return () => listeners.delete(l); }, () => liveSnapshot);
}
/** Subscribe to ONE server: only components showing that server re-render when it updates. */
export function useServerLive(id: number): Live | undefined {
  return useSyncExternalStore((l) => { listeners.add(l); return () => listeners.delete(l); }, () => liveSnapshot[id]);
}
export function useConnectionStatus(): "connecting" | "connected" | "reconnecting" {
  return useSyncExternalStore((l) => { listeners.add(l); return () => listeners.delete(l); }, () => connectionStatus);
}
export function useWsMessages(handler: (type: string, data: any) => void, deps: unknown[] = []) {
  useEffect(() => { msgHandlers.add(handler); return () => { msgHandlers.delete(handler); }; }, deps); // eslint-disable-line
}
export function onAlertToast(fn: (a: Alert) => void) { toastListeners.add(fn); return () => { toastListeners.delete(fn); }; }
