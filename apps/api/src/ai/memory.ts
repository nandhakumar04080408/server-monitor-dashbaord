// What people told the AI: corrections and facts about a server ("the backup runs on Sundays", "203.0.113.4 is our office").
// Given to the model with every question about that subject; visible and removable in the chat pane.
import { q, one, run, nowS } from "../db/index.js";
import type { Scope } from "./chat.js";

export interface Memory { id: number; scope_kind: string; scope_id: number; text: string; by_user: string; at_s: number }
const KEEP = 40;   // per subject

export function memories(scope: Scope): Memory[] {
  // a process or an API also knows what was said about its server; everything knows what was said about all servers
  let server = scope.kind === "server" ? scope.id ?? 0 : 0;
  if (scope.kind === "process") server = one<{ s: number }>("SELECT server_id AS s FROM processes WHERE id=$1", [scope.id])?.s ?? 0;
  if (scope.kind === "service") server = one<{ s: number }>("SELECT server_id AS s FROM omn_services WHERE id=$1", [scope.id])?.s ?? 0;
  return q<Memory>(`SELECT * FROM ai_memory WHERE (scope_kind=$1 AND scope_id=$2) OR scope_kind='global' OR (scope_kind='server' AND scope_id=$3) ORDER BY at_s DESC LIMIT 25`,
    [scope.kind, scope.id ?? 0, server]);
}
export function addMemory(scope: Scope, text: string, by: string): Memory | null {
  const t = text.replace(/\s+/g, " ").trim().slice(0, 240);
  if (t.length < 4) return null;
  // never a password or key, whoever typed it
  if (/pass(word|wd)?\s*[:=]|secret\s*[:=]|api[_-]?key\s*[:=]|-----BEGIN|\beyJ[\w-]{10,}/i.test(t)) return null;
  const same = one<Memory>("SELECT * FROM ai_memory WHERE scope_kind=$1 AND scope_id=$2 AND lower(text)=lower($3)", [scope.kind, scope.id ?? 0, t]);
  if (same) return same;
  run("INSERT INTO ai_memory(scope_kind, scope_id, text, by_user, at_s) VALUES ($1,$2,$3,$4,$5)", [scope.kind, scope.id ?? 0, t, by, nowS()]);
  run("DELETE FROM ai_memory WHERE scope_kind=$1 AND scope_id=$2 AND id NOT IN (SELECT id FROM ai_memory WHERE scope_kind=$1 AND scope_id=$2 ORDER BY id DESC LIMIT ${KEEP})".replace("${KEEP}", String(KEEP)), [scope.kind, scope.id ?? 0]);
  return one<Memory>("SELECT * FROM ai_memory ORDER BY id DESC LIMIT 1");
}
export const forget = (id: number) => run("DELETE FROM ai_memory WHERE id=$1", [id]).changes > 0;
