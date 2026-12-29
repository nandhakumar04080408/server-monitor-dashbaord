// What can be cleared on a server: one line per kind (size, how), opening to every path.
import { useState } from "react";
import { ChevronDown, ChevronRight } from "lucide-react";
import { ItemTable, sizeOf, type Item } from "./ItemTable";

export interface Cleanup { title: string; how: string; kb: number; items: Item[] }

export function CleanupList({ groups }: { groups: Cleanup[] }) {
  const [open, setOpen] = useState(-1);
  return (
    <div className="rounded-lg border border-line divide-y divide-line text-xs">
      {groups.map((g, i) => (
        <div key={g.title}>
          <button type="button" className="w-full px-3 py-2 flex items-start gap-2 text-left hover:bg-panel2/60" onClick={() => setOpen(open === i ? -1 : i)}>
            {open === i ? <ChevronDown size={13} className="mt-0.5 shrink-0" /> : <ChevronRight size={13} className="mt-0.5 shrink-0" />}
            <span className="min-w-0 flex-1"><span className="font-medium">{g.title}</span> <span className="text-muted">({g.items.length})</span>
              <span className="block text-muted">{g.how[0].toUpperCase() + g.how.slice(1)}</span></span>
            {g.kb > 0 && <span className="tabular-nums whitespace-nowrap font-medium">{sizeOf(g.kb)}</span>}
          </button>
          {open === i && <div className="px-1 pb-1"><ItemTable items={g.items} /></div>}
        </div>))}
    </div>
  );
}
