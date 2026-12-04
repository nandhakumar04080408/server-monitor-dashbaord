import type { WebSocket } from "ws";

type Client = { ws: WebSocket; user: string; subs: Map<string, () => void> };
const clients = new Set<Client>();

export const hub = {
  add(ws: WebSocket, user: string): Client {
    const c: Client = { ws, user, subs: new Map() };
    clients.add(c);
    ws.on("close", () => {
      for (const stop of c.subs.values()) stop();
      clients.delete(c);
    });
    return c;
  },
  broadcast(type: string, data: unknown) {
    const msg = JSON.stringify({ type, data });
    for (const c of clients) if (c.ws.readyState === 1) c.ws.send(msg);
  },
  send(c: Client, type: string, data: unknown) {
    if (c.ws.readyState === 1) c.ws.send(JSON.stringify({ type, data }));
  },
  count: () => clients.size,
};
export type HubClient = Client;
