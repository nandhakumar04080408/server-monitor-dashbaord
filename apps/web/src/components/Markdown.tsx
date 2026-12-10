// A small markdown renderer for AI reports: headings, paragraphs, bullet / numbered lists (nested by indent), tables,
// code blocks, quotes, rules and inline bold / italic / code / links. It builds React elements — the text is never
// inserted as HTML, so whatever a model writes (including <script>) shows as plain text.
import { Fragment, type ReactNode } from "react";

type Block =
  | { t: "h"; level: number; text: string }
  | { t: "p"; text: string }
  | { t: "list"; ordered: boolean; items: { text: string; depth: number }[] }
  | { t: "table"; head: string[]; rows: string[][] }
  | { t: "code"; text: string }
  | { t: "quote"; text: string }
  | { t: "hr" };

const cells = (line: string) => line.trim().replace(/^\|/, "").replace(/\|$/, "").split("|").map((c) => c.trim());
const isTableSep = (line: string) => /^\s*\|?\s*:?-{2,}:?\s*(\|\s*:?-{2,}:?\s*)*\|?\s*$/.test(line);
const listItem = /^(\s*)([-*+]|\d+[.)])\s+(.*)$/;

/** Small models often write a table on one line ("Top: | A | B | |---|---| | x | y |") or start it after a bullet's text:
 *  split such a line into the text before it and one line per table row, so it renders as a table. */
function fixTables(lines: string[]): string[] {
  const out: string[] = [];
  for (let i = 0; i < lines.length; i++) {
    const line = lines[i], bar = line.indexOf("|");
    const inlineSep = /\|\s*:?-{3,}:?\s*\|/.test(line) && !isTableSep(line);
    const startsAfterText = bar > 0 && line.slice(0, bar).trim() !== "" && i + 1 < lines.length && isTableSep(lines[i + 1]);
    if (!inlineSep && !startsAfterText) { out.push(line); continue; }
    const prefix = line.slice(0, bar).trimEnd();
    if (prefix.trim()) out.push(prefix);
    if (!inlineSep) { out.push(line.slice(bar)); continue; }   // header after text; the separator and rows follow on their lines
    const tokens = line.slice(bar).split("|").map((t) => t.trim());
    const di = tokens.findIndex((t) => /^:?-{3,}:?$/.test(t));
    const head = tokens.slice(0, di).filter(Boolean);
    if (head.length < 2) { out.push(line.slice(bar)); continue; }
    let j = di;
    while (j < tokens.length && (/^:?-{3,}:?$/.test(tokens[j]) || tokens[j] === "")) j++;
    const cellsLeft = tokens.slice(j).filter(Boolean);
    out.push(`| ${head.join(" | ")} |`, `|${head.map(() => "---").join("|")}|`);
    for (let k = 0; k < cellsLeft.length; k += head.length) out.push(`| ${cellsLeft.slice(k, k + head.length).join(" | ")} |`);
    out.push("");
  }
  return out;
}

function parse(src: string): Block[] {
  const lines = fixTables(src.replace(/\r\n?/g, "\n").split("\n"));
  const out: Block[] = [];
  let i = 0;
  while (i < lines.length) {
    const line = lines[i];
    if (!line.trim()) { i++; continue; }
    if (/^\s*```/.test(line)) {
      const buf: string[] = []; i++;
      while (i < lines.length && !/^\s*```/.test(lines[i])) buf.push(lines[i++]);
      i++; out.push({ t: "code", text: buf.join("\n") }); continue;
    }
    const h = /^(#{1,6})\s+(.*?)\s*#*\s*$/.exec(line);
    if (h) { out.push({ t: "h", level: h[1].length, text: h[2] }); i++; continue; }
    if (/^\s*([-*_])\s*\1\s*\1[\s\-*_]*$/.test(line)) { out.push({ t: "hr" }); i++; continue; }
    if (line.includes("|") && i + 1 < lines.length && isTableSep(lines[i + 1])) {
      const head = cells(line); i += 2;
      const rows: string[][] = [];
      while (i < lines.length && lines[i].includes("|") && lines[i].trim()) rows.push(cells(lines[i++]));
      out.push({ t: "table", head, rows }); continue;
    }
    if (/^\s*>/.test(line)) {
      const buf: string[] = [];
      while (i < lines.length && /^\s*>/.test(lines[i])) buf.push(lines[i++].replace(/^\s*>\s?/, ""));
      out.push({ t: "quote", text: buf.join(" ") }); continue;
    }
    const li = listItem.exec(line);
    if (li) {
      const ordered = /\d/.test(li[2]);
      const items: { text: string; depth: number }[] = [];
      while (i < lines.length) {
        const m = listItem.exec(lines[i]);
        if (m) { items.push({ text: m[3], depth: Math.min(3, Math.floor(m[1].replace(/\t/g, "  ").length / 2)) }); i++; continue; }
        // a wrapped continuation line of the item before
        if (lines[i].trim() && /^\s{2,}/.test(lines[i]) && !lines[i].trim().startsWith("|") && items.length) { items[items.length - 1].text += ` ${lines[i].trim()}`; i++; continue; }
        break;
      }
      out.push({ t: "list", ordered, items }); continue;
    }
    const buf: string[] = [];
    while (i < lines.length && lines[i].trim() && !/^(#{1,6}\s|\s*```|\s*>)/.test(lines[i]) && !listItem.exec(lines[i])
      && !(lines[i].includes("|") && i + 1 < lines.length && isTableSep(lines[i + 1]))) buf.push(lines[i++].trim());
    out.push({ t: "p", text: buf.join(" ") });
  }
  return out;
}

/** **bold**, *italic* / _italic_, `code`, [text](https://…) */
function inline(text: string, key = "i"): ReactNode[] {
  const out: ReactNode[] = [];
  const re = /(`[^`]+`)|(\*\*[^*]+\*\*|__[^_]+__)|(\*[^*\s][^*]*\*|_[^_\s][^_]*_)|(\[[^\]]+\]\((https?:\/\/[^)\s]+)\))/g;
  let last = 0, m: RegExpExecArray | null, n = 0;
  while ((m = re.exec(text))) {
    if (m.index > last) out.push(text.slice(last, m.index));
    const k = `${key}-${n++}`;
    if (m[1]) out.push(<code key={k} className="rounded bg-panel2 px-1 py-px text-[0.92em] font-mono">{m[1].slice(1, -1)}</code>);
    else if (m[2]) out.push(<strong key={k}>{inline(m[2].slice(2, -2), k)}</strong>);
    else if (m[3]) out.push(<em key={k}>{inline(m[3].slice(1, -1), k)}</em>);
    else if (m[4]) { const t = /^\[([^\]]+)\]/.exec(m[4])![1]; out.push(<a key={k} href={m[5]} target="_blank" rel="noreferrer noopener" className="text-accent hover:underline">{t}</a>); }
    last = m.index + m[0].length;
  }
  if (last < text.length) out.push(text.slice(last));
  return out;
}

function List({ items, ordered }: { items: { text: string; depth: number }[]; ordered: boolean }) {
  const Tag = ordered ? "ol" : "ul";
  return <Tag className={ordered ? "list-decimal pl-6 space-y-1" : "list-disc pl-5 space-y-1"}>
    {items.map((it, i) => <li key={i} style={it.depth ? { marginLeft: `${it.depth * 1.25}rem` } : undefined}>{inline(it.text, `l${i}`)}</li>)}
  </Tag>;
}

export function Markdown({ text }: { text: string }) {
  const blocks = parse(text);
  return (
    <div className="space-y-3 text-sm leading-relaxed min-w-0 [overflow-wrap:anywhere]">
      {blocks.map((b, i) => {
        switch (b.t) {
          case "h": {
            const cls = b.level <= 1 ? "text-xl font-semibold" : b.level === 2 ? "text-base font-semibold pt-2 border-b border-line pb-1" : "text-sm font-semibold pt-1";
            return <div key={i} role="heading" aria-level={b.level} className={cls}>{inline(b.text, `h${i}`)}</div>;
          }
          case "p": return <p key={i}>{inline(b.text, `p${i}`)}</p>;
          case "list": return <List key={i} items={b.items} ordered={b.ordered} />;
          case "code": return <pre key={i} className="rounded-lg bg-panel2 p-3 text-xs overflow-x-auto font-mono">{b.text}</pre>;
          case "quote": return <blockquote key={i} className="border-l-2 border-line pl-3 text-muted">{inline(b.text, `q${i}`)}</blockquote>;
          case "hr": return <hr key={i} className="border-line" />;
          case "table": return (
            <div key={i} className="overflow-x-auto rounded-lg border border-line">
              <table className="w-full text-sm [overflow-wrap:normal]">
                <thead><tr>{b.head.map((c, j) => <th key={j} className="th">{inline(c, `t${i}h${j}`)}</th>)}</tr></thead>
                <tbody>{b.rows.map((r, j) => <tr key={j}>{b.head.map((_, k) => <td key={k} className="td align-top">{inline(r[k] ?? "", `t${i}r${j}c${k}`)}</td>)}</tr>)}</tbody>
              </table>
            </div>);
          default: return <Fragment key={i} />;
        }
      })}
    </div>
  );
}
