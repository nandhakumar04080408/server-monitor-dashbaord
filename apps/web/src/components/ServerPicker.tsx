// A dropdown of servers with a checkbox each: none ticked = all servers.
import { useEffect, useRef, useState } from "react";
import clsx from "clsx";
import { Check, ChevronDown } from "lucide-react";

export function ServerPicker({ servers, value, onChange }: { servers: { id: number; name: string }[]; value: number[]; onChange: (ids: number[]) => void }) {
  const [open, setOpen] = useState(false);
  const ref = useRef<HTMLDivElement>(null);
  useEffect(() => {
    if (!open) return;
    const close = (e: MouseEvent) => { if (!ref.current?.contains(e.target as Node)) setOpen(false); };
    const esc = (e: KeyboardEvent) => e.key === "Escape" && setOpen(false);
    document.addEventListener("mousedown", close); document.addEventListener("keydown", esc);
    return () => { document.removeEventListener("mousedown", close); document.removeEventListener("keydown", esc); };
  }, [open]);
  const names = servers.filter((s) => value.includes(s.id)).map((s) => s.name);
  const label = !names.length ? "All servers" : names.length <= 2 ? names.join(", ") : `${names.length} servers`;
  const toggle = (id: number) => onChange(value.includes(id) ? value.filter((x) => x !== id) : [...value, id]);
  const Box = ({ on }: { on: boolean }) => <span className={clsx("h-4 w-4 rounded border flex items-center justify-center shrink-0", on ? "bg-accent border-accent text-white" : "border-line")}>{on && <Check size={11} />}</span>;
  return (
    <div className="relative" ref={ref}>
      <button type="button" className="input text-sm py-1 w-auto min-w-[160px] flex items-center gap-2 text-left" onClick={() => setOpen(!open)}>
        <span className="truncate max-w-[260px]">{label}</span><ChevronDown size={13} className="ml-auto text-muted" />
      </button>
      {open && (
        <div className="absolute right-0 z-40 mt-1 w-64 card shadow-xl max-h-80 overflow-y-auto py-1">
          <button type="button" className="w-full text-left px-3 py-1.5 text-sm hover:bg-panel2 flex items-center gap-2" onClick={() => onChange([])}><Box on={!value.length} />All servers</button>
          <div className="border-t border-line my-1" />
          {servers.map((s) => (
            <button key={s.id} type="button" className="w-full text-left px-3 py-1.5 text-sm hover:bg-panel2 flex items-center gap-2" onClick={() => toggle(s.id)}>
              <Box on={value.includes(s.id)} /><span className="truncate">{s.name}</span>
            </button>
          ))}
        </div>
      )}
    </div>
  );
}
