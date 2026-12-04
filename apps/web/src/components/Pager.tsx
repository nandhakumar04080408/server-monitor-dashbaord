import { useEffect, useMemo, useState } from "react";
import { ChevronLeft, ChevronRight } from "lucide-react";
import clsx from "clsx";
import { num } from "../lib/format";

export const PAGE_SIZE = 10;

/** Previous / page numbers / next + "x–y of N". Hidden when everything fits on one page (the count still shows). */
export function Pager({ page, pageSize = PAGE_SIZE, total, onPage, className, noun = "records" }: {
  page: number; pageSize?: number; total: number; onPage: (p: number) => void; className?: string; noun?: string;
}) {
  const pages = Math.max(1, Math.ceil(total / pageSize));
  const from = total ? (page - 1) * pageSize + 1 : 0, to = Math.min(total, page * pageSize);
  const nums = useMemo(() => {
    const out: (number | "…")[] = [];
    for (let p = 1; p <= pages; p++) {
      if (p === 1 || p === pages || Math.abs(p - page) <= 1) out.push(p);
      else if (out[out.length - 1] !== "…") out.push("…");
    }
    return out;
  }, [page, pages]);
  return (
    <div className={clsx("flex flex-wrap items-center gap-1 px-4 py-2 text-xs border-t border-line", className)}>
      <span className="text-muted mr-auto">{total ? `${num(from)}–${num(to)} of ${num(total)} ${noun}` : `0 ${noun}`}</span>
      {pages > 1 && <>
        <button className="btn text-xs px-1.5 py-1" disabled={page <= 1} onClick={() => onPage(page - 1)} title="Previous page"><ChevronLeft size={13} /></button>
        {nums.map((p, i) => p === "…" ? <span key={`e${i}`} className="px-1 text-muted">…</span> : (
          <button key={p} onClick={() => onPage(p)} className={clsx("min-w-[26px] rounded-md px-1.5 py-1", p === page ? "bg-accent text-white" : "hover:bg-panel2 text-muted")}>{p}</button>
        ))}
        <button className="btn text-xs px-1.5 py-1" disabled={page >= pages} onClick={() => onPage(page + 1)} title="Next page"><ChevronRight size={13} /></button>
      </>}
    </div>
  );
}

/** Client-side paging for short lists that are already loaded (resets to page 1 when the list's filter changes). */
export function usePaged<T>(list: T[], resetKey: unknown = null, pageSize = PAGE_SIZE) {
  const [page, setPage] = useState(1);
  useEffect(() => setPage(1), [resetKey]);
  const pages = Math.max(1, Math.ceil(list.length / pageSize));
  const p = Math.min(page, pages);
  return { rows: list.slice((p - 1) * pageSize, p * pageSize), page: p, setPage, total: list.length, pageSize };
}
