import { useState } from "react";
import { Pager } from "./Pager";

/** A file, folder or process of a finding or of the disk lists. */
export interface Item { name: string; kb?: number | null; /** unix s */ at?: number | null; note?: string }
export const sizeOf = (kb: number) => (kb >= 1048576 ? `${(kb / 1048576).toFixed(1)} GB` : `${Math.round(kb / 1024)} MB`);

/** Every item, pages of 10, largest first as given. */
export function ItemTable({ items, noun = "items" }: { items: Item[]; noun?: string }) {
  const [page, setPage] = useState(1);
  const size = items.some((i) => i.kb), at = items.some((i) => i.at), note = items.some((i) => i.note);
  return (
    <div>
      <div className="overflow-x-auto"><table className="w-full text-xs">
        <tbody>{items.slice((page - 1) * 10, page * 10).map((i) => (
          <tr key={`${i.name}|${i.note ?? ""}`}>
            <td className="td font-mono break-all">{i.name}</td>
            {note && <td className="td whitespace-nowrap text-muted">{i.note}</td>}
            {size && <td className="td whitespace-nowrap text-right tabular-nums">{i.kb ? sizeOf(i.kb) : "—"}</td>}
            {at && <td className="td whitespace-nowrap text-right text-muted tabular-nums" title="Last changed">{i.at ? new Date(i.at * 1000).toLocaleDateString(undefined, { day: "2-digit", month: "short", year: "numeric" }) : "—"}</td>}
          </tr>))}</tbody>
      </table></div>
      {items.length > 10 && <Pager page={page} total={items.length} onPage={setPage} noun={noun} />}
    </div>
  );
}
