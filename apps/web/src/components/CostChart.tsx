import ReactEChartsCore from "echarts-for-react/lib/core";
import * as echarts from "echarts/core";
import { LineChart, BarChart } from "echarts/charts";
import { GridComponent, TooltipComponent, MarkLineComponent } from "echarts/components";
import { CanvasRenderer } from "echarts/renderers";
import { useMemo, useState } from "react";
import clsx from "clsx";

echarts.use([LineChart, BarChart, GridComponent, TooltipComponent, MarkLineComponent, CanvasRenderer]);
const css = (v: string) => getComputedStyle(document.documentElement).getPropertyValue(v).trim();

export interface CostSeries { name: string; color: string; data: (number | null)[]; type?: "bar" | "line" | "area"; dashed?: boolean; stack?: boolean }

/** Cost per day / month: one money axis, a category axis of dates (no clock times), crosshair tooltip with the total,
 *  a legend that hides / shows a series, a click on a bar or point (picks that series at that date). */
export function CostChart({ dates, series, fmt, height = 280, budget, onPick, dateLabel }: {
  dates: string[]; series: CostSeries[]; fmt: (v: number) => string; height?: number;
  budget?: { value: number; label: string } | null;
  onPick?: (date: string, series: string) => void;
  /** "2026-11-03" → axis / tooltip label */
  dateLabel: (d: string, long?: boolean) => string;
}) {
  const [hidden, setHidden] = useState<Set<string>>(new Set());
  const dark = document.documentElement.classList.contains("dark");
  const option = useMemo(() => {
    const axis = css("--chart-axis"), grid = css("--chart-grid"), surface = css("--chart-surface");
    const shown = series.filter((s) => !hidden.has(s.name));
    const stacked = shown.some((s) => s.stack);
    return {
      animation: false,
      grid: { left: 8, right: 16, top: 16, bottom: 8, containLabel: true },
      tooltip: {
        trigger: "axis", axisPointer: { type: stacked ? "shadow" : "line", shadowStyle: { color: dark ? "rgba(255,255,255,.04)" : "rgba(0,0,0,.04)" }, lineStyle: { color: axis, type: "dashed" } },
        backgroundColor: surface, borderColor: grid, textStyle: { color: axis, fontSize: 12 }, confine: true,
        formatter: (ps: any[]) => {
          if (!ps?.length) return "";
          const rows = ps.filter((p) => p.value != null).sort((a, b) => (stacked ? Number(b.value) - Number(a.value) : 0));
          const total = rows.filter((p) => series.find((s) => s.name === p.seriesName)?.stack).reduce((a, p) => a + (Number(p.value) || 0), 0);
          return `<div style="font-size:11px;opacity:.8;margin-bottom:2px">${dateLabel(dates[ps[0].dataIndex], true)}</div>`
            + (stacked && rows.length > 1 ? `<div style="margin-bottom:2px"><b>${fmt(total)}</b> in total</div>` : "")
            + rows.slice(0, 12).map((p) => `<div style="display:flex;gap:6px;align-items:center"><span style="width:8px;height:8px;border-radius:2px;background:${p.color}"></span>`
              + `<span style="flex:1;max-width:260px;overflow:hidden;text-overflow:ellipsis;white-space:nowrap">${escapeHtml(p.seriesName)}</span><b style="margin-left:12px">${fmt(Number(p.value))}</b></div>`).join("")
            + (rows.length > 12 ? `<div style="opacity:.7">+${rows.length - 12} more</div>` : "");
        },
      },
      xAxis: {
        type: "category", data: dates, boundaryGap: stacked || shown.some((s) => s.type === "bar"),
        axisLine: { lineStyle: { color: grid } }, axisTick: { show: false },
        axisLabel: { color: axis, fontSize: 11, hideOverlap: true, formatter: (d: string) => dateLabel(d) },
      },
      yAxis: { type: "value", min: 0, max: budget ? (v: { max: number }) => Math.max(v.max, budget.value * 1.08) : undefined, axisLabel: { color: axis, fontSize: 11, formatter: (v: number) => fmt(v) }, splitLine: { lineStyle: { color: grid } } },
      series: shown.map((s, i) => {
        const bar = (s.type ?? "bar") === "bar";
        return {
          name: s.name, type: bar ? "bar" : "line", data: s.data, stack: s.stack ? "cost" : undefined,
          barMaxWidth: 28, symbol: "circle", symbolSize: 8, showSymbol: dates.length <= 2, connectNulls: false,
          // a thin surface-coloured edge = the 2 px gap between stacked segments and neighbouring bars
          itemStyle: { color: s.color, ...(bar ? { borderColor: surface, borderWidth: 1, borderRadius: s.stack ? 0 : [3, 3, 0, 0] } : {}) },
          lineStyle: bar ? undefined : { width: 2, color: s.color, type: s.dashed ? "dashed" : "solid" },
          areaStyle: s.type === "area" ? { color: s.color, opacity: 0.12 } : undefined,
          emphasis: { focus: "none" },
          markLine: i === 0 && budget ? {
            silent: true, symbol: "none", data: [{ yAxis: budget.value }],
            lineStyle: { color: css("--chart-axis"), type: "dashed", width: 1.5 },
            label: { formatter: budget.label, color: axis, fontSize: 11, position: "insideEndTop" },
          } : undefined,
        };
      }),
    };
  }, [dates, series, hidden, fmt, budget, dark, dateLabel]);
  const onEvents = useMemo(() => ({ click: (p: any) => onPick && p?.seriesName && onPick(dates[p.dataIndex], p.seriesName) }), [onPick, dates]);
  return (
    <div>
      <ReactEChartsCore echarts={echarts} option={option} notMerge style={{ height }} onEvents={onEvents} />
      {series.length > 1 && (
        <div className="flex flex-wrap gap-x-3 gap-y-1 px-2 pt-1 text-xs">
          {series.map((s) => (
            <button key={s.name} type="button" title={hidden.has(s.name) ? "Show" : "Hide"} onClick={() => setHidden((h) => { const n = new Set(h); n.has(s.name) ? n.delete(s.name) : n.add(s.name); return n; })}
              className={clsx("inline-flex items-center gap-1.5 max-w-[240px]", hidden.has(s.name) ? "text-muted line-through opacity-60" : "text-ink")}>
              {s.type === "line" ? <span className="w-3.5 shrink-0 border-t-2" style={{ borderColor: s.color, borderTopStyle: s.dashed ? "dashed" : "solid" }} />
                : <span className="h-2.5 w-2.5 shrink-0 rounded-sm" style={{ background: s.color }} />}
              <span className="truncate">{s.name}</span>
            </button>
          ))}
        </div>
      )}
    </div>
  );
}
const escapeHtml = (s: string) => s.replace(/[&<>"]/g, (c) => ({ "&": "&amp;", "<": "&lt;", ">": "&gt;", '"': "&quot;" }[c]!));
