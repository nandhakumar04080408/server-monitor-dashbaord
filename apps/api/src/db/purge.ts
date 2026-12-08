// Deleting a server or an API with months of stored requests in one statement (ON DELETE CASCADE) takes long and,
// SQLite being synchronous, freezes the whole dashboard meanwhile. Instead the row is marked `deleting` (hidden at once,
// nothing collected for it any more) and its data is removed here in small batches, yielding between them; the row itself
// goes last. The tables to clear are read from the database's own foreign keys, so a new table is covered by itself.
// Unfinished deletes continue after a restart.
import { db, q, one, run } from "./index.js";

type Fk = { table: string; col: string; parentCol: string };
const BATCH = 2000;
const pause = () => new Promise<void>((r) => setImmediate(r));

let fks: Map<string, Fk[]> | null = null;
/** parent table → the tables whose rows are deleted with it (ON DELETE CASCADE) */
function cascadeChildren(parent: string): Fk[] {
  if (!fks) {
    fks = new Map();
    for (const { name } of q<{ name: string }>("SELECT name FROM sqlite_master WHERE type='table' AND name NOT LIKE 'sqlite_%'")) {
      for (const fk of db.pragma(`foreign_key_list("${name}")`) as { table: string; from: string; to: string | null; on_delete: string }[]) {
        if (fk.on_delete.toUpperCase() !== "CASCADE" || fk.table === name) continue;
        const list = fks.get(fk.table) ?? [];
        list.push({ table: name, col: fk.from, parentCol: fk.to ?? "id" });
        fks.set(fk.table, list);
      }
    }
    // tables kept without a foreign key (written often, checked in code): cleared with their API / access log all the same
    for (const [parent, fk] of [["omn_services", { table: "client_stats", col: "service_id", parentCol: "id" }], ["log_sources", { table: "client_stats", col: "log_id", parentCol: "id" }]] as const) {
      if (q("SELECT 1 FROM sqlite_master WHERE type='table' AND name=$1", [fk.table]).length) fks.set(parent, [...(fks.get(parent) ?? []), { ...fk }]);
    }
  }
  return fks.get(parent) ?? [];
}

const keyCache = new Map<string, string>();
/** what identifies a row of `table` in a batch delete: rowid, or the primary key of a WITHOUT ROWID table */
function rowKey(table: string): string {
  let k = keyCache.get(table);
  if (!k) {
    try { db.prepare(`SELECT rowid FROM "${table}" LIMIT 0`); k = "rowid"; }
    catch {
      const pk = (db.pragma(`table_info("${table}")`) as { name: string; pk: number }[]).filter((c) => c.pk > 0).sort((a, b) => a.pk - b.pk).map((c) => `"${c.name}"`);
      k = pk.length === 1 ? pk[0] : `(${pk.join(", ")})`;
    }
    keyCache.set(table, k);
  }
  return k;
}

/** delete the rows of `table` where `col` = `value`, with everything that hangs off them, a batch at a time */
async function purgeWhere(table: string, col: string, value: unknown, depth: number): Promise<void> {
  const kids = cascadeChildren(table);
  if (kids.length && depth < 6) {
    // rows that are parents themselves (an API of a server, a log of a server): each one cleared first
    const keyCols = [...new Set(kids.map((k) => k.parentCol))];
    for (;;) {
      const rows = q<Record<string, unknown>>(`SELECT ${keyCols.map((c) => `"${c}"`).join(", ")} FROM "${table}" WHERE "${col}"=$1 LIMIT 50`, [value]);
      if (!rows.length) return;
      for (const r of rows) {
        for (const k of kids) await purgeWhere(k.table, k.col, r[k.parentCol], depth + 1);
        run(`DELETE FROM "${table}" WHERE "${col}"=$1 AND ${keyCols.map((c, i) => `"${c}"=$${i + 2}`).join(" AND ")}`, [value, ...keyCols.map((c) => r[c])]);
        await pause();
      }
    }
  }
  const key = rowKey(table);
  const del = db.prepare(`DELETE FROM "${table}" WHERE ${key} IN (SELECT ${key.replace(/^\(|\)$/g, "")} FROM "${table}" WHERE "${col}"=? LIMIT ${BATCH})`);
  while (del.run(value).changes > 0) await pause();
}

let chain: Promise<unknown> = Promise.resolve();
/** remove a row of `table` (servers / omn_services) and all its data in the background; one delete runs at a time */
export function purgeInBackground(table: "servers" | "omn_services", id: number, log: (m: string) => void = console.error): Promise<void> {
  const job = chain.then(async () => {
    const t0 = Date.now();
    for (const k of cascadeChildren(table)) await purgeWhere(k.table, k.col, id, 1);
    run(`DELETE FROM "${table}" WHERE id=$1`, [id]);
    if (Date.now() - t0 > 5000) log(`deleted ${table === "servers" ? "server" : "API"} ${id} and its data in ${Math.round((Date.now() - t0) / 1000)} s`);
  }).catch((e) => log(`deleting ${table} ${id}: ${e?.message ?? e}`));
  chain = job;
  return job;
}

/** continue the deletes a restart interrupted */
export function resumePurges(log?: (m: string) => void) {
  for (const { id } of q<{ id: number }>("SELECT id FROM omn_services WHERE deleting")) void purgeInBackground("omn_services", id, log);
  for (const { id } of q<{ id: number }>("SELECT id FROM servers WHERE deleting")) void purgeInBackground("servers", id, log);
}

/** is this server / API still there (not deleted or being deleted)? */
export const alive = (table: "servers" | "omn_services", id: number) => !!one(`SELECT 1 AS x FROM ${table} WHERE id=$1 AND NOT deleting`, [id]);
