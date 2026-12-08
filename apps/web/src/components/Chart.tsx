import ReactEChartsCore from "echarts-for-react/lib/core";
import * as echarts from "echarts/core";
import { LineChart, BarChart } from "echarts/charts";
import { GridComponent, TooltipComponent, LegendComponent, MarkLineComponent, GraphicComponent, DataZoomComponent } from "echarts/components";
import { CanvasRenderer } from "echarts/renderers";
import { memo, useCallback, useEffect, useMemo, useRef, useState } from "react";
import clsx from "clsx";
import { Check } from "lucide-react";

// Tree-shaken ECharts: only line + bar charts and the components we use (~60% smaller bundle)
echarts.use([LineChart, BarChart, GridComponent, TooltipComponent, LegendComponent, MarkLineComponent, GraphicComponent, DataZoomComponent, CanvasRenderer]);

const css = (v: string) => getComputedStyle(document.documentElement).getPropertyValue(v).trim();
export const seriesColor = (i: number) => css(`--series-${i}`);

export interface Series { name: string; data: [string | number, number | null][]; color?: string; type?: "line" | "bar"; stack?: string; area?: boolean; dashed?: boolean;
  /** draw only points (no line) — e.g. the moments with API requests on a CPU line */
  points?: boolean }
interface Props {
  series: Series[]; height?: number; unit?: string; yMax?: number;
  /** Y-axis scaling: "zero" = 0..yMax (default), "auto" = 0..dataMax, "tight" = fits around dataMin..dataMax so small variations stand out */
  yScale?: "zero" | "auto" | "tight";
  /** Force integer ticks on Y-axis (useful for request/error counts) */
  intY?: boolean;
  thresholds?: { value: number; label: string; color?: string }[];
  valueFormat?: (v: number) => string; legend?: boolean;
  /** The x-axis always spans exactly this window (epoch ms) — the selected 1h / 6h / … range, not just where data exists. */
  xMin?: number; xMax?: number;
  /** Click anywhere on the plot: called with the time of the nearest data point (and clicked series name when directly clicked). */
  onPick?: (t: number, seriesName?: string) => void;
  /** Mark every point that has a value above 0 with a dot (each dot = something to click on). */
  dots?: boolean;
  /** Stacked counts: the tooltip lists only the series with a value at that point, plus their total. */
  stackTotal?: boolean;
  /** Extra lines for the tooltip of a point (HTML), e.g. requests handled at that time. */
  tooltipExtra?: (t: number) => string;
  /** Draw lines across slots without a value (response time: slots without a timed request). */
  connect?: boolean;
  /** Vertical markers at moments (e.g. API requests on a process's CPU / memory graph). */
  marks?: { t: number; color: string }[];
  /** Drag across the plot to choose a time range (a short click still picks a single point). */
  onRange?: (from: number, to: number) => void;
  /** Called (debounced) when the user zooms with Ctrl+scroll, with the new visible [from, to] epoch ms window. */
  onZoom?: (from: number, to: number) => void;
  /** Called when the user double-clicks to reset zoom. */
  onResetZoom?: () => void;
}

/** Time-series chart (line or stacked bar). Single y-axis, crosshair tooltip, recessive grid.
 *  Legend = checkboxes: tick to show / hide a series, click a name to show only that one (click again: all). */
export const TimeChart = memo(function TimeChart({ series, height = 240, unit = "", yMax, yScale = "zero", intY, thresholds = [], valueFormat, legend, xMin, xMax, onPick, dots, stackTotal, tooltipExtra, connect, marks, onRange, onZoom, onResetZoom }: Props) {
  const dark = document.documentElement.classList.contains("dark");
  const pickRef = useRef(onPick);
  pickRef.current = onPick;
  const rangeRef = useRef(onRange);
  rangeRef.current = onRange;
  const zoomRef = useRef(onZoom);
  zoomRef.current = onZoom;
  const resetZoomRef = useRef(onResetZoom);
  resetZoomRef.current = onResetZoom;
  const extraRef = useRef(tooltipExtra);
  /** the window of the data drawn (from the props): the axis goes back to it when a zoom asked for brings no new data */
  const winRef = useRef<[number | undefined, number | undefined]>([undefined, undefined]);
  extraRef.current = tooltipExtra;
  const [hidden, setHidden] = useState<Set<string>>(new Set());
  const names = series.map((s) => s.name);
  // forget hidden names that no longer exist (another range / mode)
  useEffect(() => { setHidden((h) => { const n = new Set([...h].filter((x) => names.includes(x))); return n.size === h.size ? h : n; }); }, [names.join("|")]); // eslint-disable-line
  const visible = useMemo(() => series.filter((s) => !hidden.has(s.name)), [series, hidden]);
  const seriesRef = useRef(visible);
  seriesRef.current = visible;
  const showLegend = legend ?? series.length > 1;
  /** the time slot of a bar series (smallest gap between its points): a bar is drawn across [t, t + slot), not centred on t */
  const barSlot = useMemo(() => {
    let step = Infinity;
    for (const s of series) if (s.type === "bar") for (let i = 1; i < s.data.length; i++) step = Math.min(step, Number(s.data[i][0]) - Number(s.data[i - 1][0]));
    return Number.isFinite(step) && step > 0 ? step : 0;
  }, [series]);
  const slotRef = useRef(barSlot);
  slotRef.current = barSlot;

  // fit the time axis to the data: when monitoring began after the start of the range, start just before the first value
  const fitMin = useMemo(() => {
    if (xMin == null || series.some((s) => s.type === "bar")) return xMin;
    let first = Infinity, step = Infinity;
    for (const s of series) {
      for (let i = 0; i < s.data.length; i++) {
        const [t, v] = s.data[i];
        if (i > 0) step = Math.min(step, Number(t) - Number(s.data[i - 1][0]));
        if (v != null && v !== 0) { first = Math.min(first, Number(t)); break; }
      }
    }
    if (!Number.isFinite(first)) return xMin;
    const end = xMax ?? Date.now();
    const pad = Math.max(Number.isFinite(step) ? step : 0, (end - first) * 0.05);
    return first - pad > xMin + (end - xMin) * 0.1 ? first - pad : xMin;
  }, [series, xMin, xMax]);

  const option = useMemo(() => {
    const axis = css("--chart-axis"), grid = css("--chart-grid"), surface = css("--chart-surface");
    const fmt = valueFormat ?? ((v: number) => `${Math.round(v * 10) / 10}${unit}`);
    const yAxisCfg = (() => {
      if (yScale === "tight") {
        let lo = Infinity, hi = -Infinity;
        for (const s of series) {
          if (hidden.has(s.name)) continue;
          for (const [, v] of s.data) {
            if (v != null && Number.isFinite(Number(v))) {
              const n = Number(v);
              if (n < lo) lo = n;
              if (n > hi) hi = n;
            }
          }
        }
        if (Number.isFinite(lo) && Number.isFinite(hi)) {
          const span = hi - lo;
          const pad = span > 0 ? Math.max(span * 0.15, hi * 0.02) : Math.max(1, hi * 0.1);
          const minV = Math.max(0, Math.floor((lo - pad) * 10) / 10);
          const maxV = yMax != null ? Math.min(yMax, Math.ceil((hi + pad) * 10) / 10) : Math.ceil((hi + pad) * 10) / 10;
          return { type: "value" as const, min: minV, max: maxV > minV ? maxV : minV + 1, minInterval: intY ? 1 : undefined, axisLabel: { color: axis, fontSize: 11, formatter: (v: number) => fmt(v) }, splitLine: { lineStyle: { color: grid } } };
        }
      }
      return {
        type: "value" as const,
        min: 0,
        max: yScale === "auto" ? undefined : yMax,
        minInterval: intY || (valueFormat && !unit) ? 1 : undefined,
        axisLabel: { color: axis, fontSize: 11, formatter: (v: number) => fmt(v) },
        splitLine: { lineStyle: { color: grid } },
      };
    })();
    return {
      animation: false,
      grid: { left: 8, right: 16, top: 14, bottom: 8, containLabel: true },
      // Ctrl + scroll zooms at once under the cursor. With onZoom the axis is moved here (onReady) and the window then fetched again
      // with finer slots; ECharts' own zoom works within the data held, which for time-slot bars drifts away from the cursor.
      dataZoom: onZoom ? undefined : [{ type: "inside", xAxisIndex: 0, zoomOnMouseWheel: "ctrl", moveOnMouseWheel: false, moveOnMouseMove: false, filterMode: "none" }],
      // our own checkbox legend (below) decides what is drawn; ECharts' legend only carries the selection
      legend: { show: false, selected: Object.fromEntries(series.map((s) => [s.name, !hidden.has(s.name)])) },
      tooltip: {
        trigger: "axis", axisPointer: { type: "line", lineStyle: { color: axis, type: "dashed" } },
        backgroundColor: surface, borderColor: grid, textStyle: { color: axis, fontSize: 12 },
        valueFormatter: (v: number) => (v == null ? "—" : fmt(v)),
        extraCssText: onPick ? "pointer-events:none" : undefined,
        formatter: (ps: any[]) => {
          if (!ps?.length) return "";
          const tt = Number(ps[0].value[2] ?? ps[0].value[0]);   // a bar: its slot start
          const t = new Date(tt).toLocaleString(undefined, { month: "short", day: "2-digit", hour: "2-digit", minute: "2-digit" });
          const shown = stackTotal ? ps.filter((p) => Number(p.value[1]) > 0) : ps;
          const total = stackTotal ? ps.reduce((a, p) => a + (Number(p.value[1]) || 0), 0) : 0;
          return `<div style="font-size:11px;opacity:.8">${t}</div>` + (stackTotal ? `<div><b>${fmt(total)}</b> in total</div>` : "")
            + shown.map((p) => `${p.marker}${p.seriesName}: <b>${p.value[1] == null ? "—" : fmt(p.value[1])}</b>`).join("<br/>")
            + (extraRef.current ? `<div style="margin-top:4px;border-top:1px solid ${grid};padding-top:4px">${extraRef.current(tt)}</div>` : "")
            + (onPick ? `<div style="font-size:10px;opacity:.7;margin-top:4px">Click for details</div>` : "");
        },
      },
      xAxis: { type: "time", min: fitMin, max: xMax, axisLine: { lineStyle: { color: grid } }, axisLabel: { color: axis, fontSize: 11, hideOverlap: true }, splitLine: { show: false } },
      yAxis: yAxisCfg,
      series: series.map((s, i) => ({
        name: s.name, type: s.type ?? "line", stack: s.stack,
        data: s.type === "bar" && barSlot ? s.data.map(([t, v]) => [Number(t) + barSlot / 2, v, Number(t)]) : s.data,
        // dots: a marker on every non-zero point (all points kept: no down-sampling, so no dot is dropped)
        showSymbol: !!dots || !!s.points, showAllSymbol: dots || s.points ? true : undefined, symbol: "circle",
        symbolSize: s.points ? (v: any) => (Array.isArray(v) && v[1] != null ? 9 : 0) : dots ? (v: any) => (Array.isArray(v) && Number(v[1]) > 0 ? 7 : 0) : 8,
        sampling: s.type === "bar" || dots ? undefined : "lttb", connectNulls: !!connect, smooth: false, barMinWidth: 4, barMaxWidth: 18,
        color: colorOf(s, i),
        lineStyle: { width: s.points ? 0 : 2, type: s.dashed ? "dashed" : "solid" },
        itemStyle: s.type === "bar" ? { borderRadius: s.stack ? 0 : [4, 4, 0, 0] } : undefined,
        areaStyle: s.area ? { opacity: 0.14 } : undefined,
        emphasis: { focus: "series" },
        markLine: i === 0 && (thresholds.length || marks?.length) ? {
          symbol: "none", silent: true,
          data: [
            ...thresholds.map((t) => ({ yAxis: t.value, label: { formatter: t.label, color: axis, fontSize: 10, position: "insideEndTop" }, lineStyle: { color: t.color ?? "#dc3c3d", type: "dashed", width: 1 } })),
            ...(marks ?? []).map((m) => ({ xAxis: m.t, label: { show: false }, lineStyle: { color: m.color, type: "solid", width: 1.5, opacity: 0.55 } })),
          ],
        } : undefined,
      })),
    };
  }, [series, hidden, unit, yMax, yScale, intY, thresholds, valueFormat, dark, fitMin, xMax, !!onPick, !!onZoom, dots, stackTotal, connect, marks, barSlot]); // eslint-disable-line

  winRef.current = [fitMin, xMax];
  // a click anywhere on the plot area picks the nearest data point (lines draw no symbols, so series clicks alone would miss)
  const onReady = useCallback((chart: any) => {
    // drag to choose a range: shaded while dragging, reported on release; a short click stays a point pick
    let dragFrom: number | null = null, dragged = false;
    let clickedSeries: { name: string; at: number } | null = null;
    chart.on("click", (params: any) => {
      if (params?.seriesName) clickedSeries = { name: String(params.seriesName), at: Date.now() };
    });
    const gridRect = () => chart.getModel().getComponent("grid")?.coordinateSystem?.getRect?.();
    const timeAt = (x: number, y: number) => { const raw = chart.convertFromPixel({ gridIndex: 0 }, [x, y]); return Array.isArray(raw) ? Number(raw[0]) : Number(raw); };
    const shade = (x1: number | null, x2 = 0) => {
      const g = gridRect();
      chart.setOption({ graphic: x1 == null || !g ? [{ id: "sel", $action: "remove" }] : [{ id: "sel", type: "rect", silent: true, z: 100,
        shape: { x: Math.min(x1, x2), y: g.y, width: Math.abs(x2 - x1), height: g.height }, style: { fill: "rgba(37,125,224,0.15)", stroke: "rgba(37,125,224,0.6)" } }] });
    };
    chart.getZr().on("mousedown", (e: any) => {
      if (!rangeRef.current || !chart.containPixel("grid", [e.offsetX, e.offsetY])) return;
      dragFrom = e.offsetX; dragged = false;
    });
    chart.getZr().on("mousemove", (e: any) => {
      if (dragFrom == null) return;
      if (Math.abs(e.offsetX - dragFrom) > 6) { dragged = true; shade(dragFrom, e.offsetX); }
    });
    chart.getZr().on("mouseup", (e: any) => {
      if (dragFrom == null) return;
      const x1 = dragFrom; dragFrom = null;
      if (!dragged) return;
      shade(null);
      const a = timeAt(x1, e.offsetY), b = timeAt(e.offsetX, e.offsetY);
      if (Number.isFinite(a) && Number.isFinite(b) && rangeRef.current) rangeRef.current(Math.min(a, b), Math.max(a, b));
      setTimeout(() => { dragged = false; }, 0);
    });
    chart.getZr().on("click", (e: any) => {
      const pick = pickRef.current;
      if (!pick || dragged) return;
      const pt = [e.offsetX, e.offsetY];
      if (!chart.containPixel("grid", pt)) return;
      // the grid finder returns [x, y] (an axis finder returns null on a time axis)
      const raw = chart.convertFromPixel({ gridIndex: 0 }, pt);
      const x = Array.isArray(raw) ? raw[0] : raw;
      if (x == null || !Number.isFinite(Number(x))) return;
      let best: number | null = null, dist = Infinity;
      const at = Number(x) - slotRef.current / 2;   // bars span [t, t + slot): the slot start nearest to x - slot/2 is the bar under the cursor
      for (const s of seriesRef.current) for (const [t] of s.data) {
        const d = Math.abs(Number(t) - at);
        if (d < dist) { dist = d; best = Number(t); }
      }
      if (best != null) {
        const pickedT = best;
        // Defer one micro-tick so ECharts' chart.on("click") fires first and sets clickedSeries (e.g. "4xx" / "5xx")
        setTimeout(() => {
          const sName = clickedSeries && Date.now() - clickedSeries.at < 200 ? clickedSeries.name : undefined;
          clickedSeries = null;
          pick(pickedT, sName);
        }, 0);
      }
    });
    let wheelTimer: ReturnType<typeof setTimeout> | null = null;
    // the window the wheel steps not yet fetched ask for: quick steps add up from it
    let pending: [number, number] | null = null;
    chart.getZr().on("mousewheel", (e: any) => {
      if (!zoomRef.current || !e.event?.ctrlKey) return;
      e.event.preventDefault();
      const ext = pending ?? chart.getModel?.()?.getComponent?.("xAxis", 0)?.axis?.scale?.getExtent?.();
      if (!Array.isArray(ext) || !Number.isFinite(ext[0]) || !Number.isFinite(ext[1]) || ext[1] <= ext[0]) return;
      const [curFrom, curTo] = ext, span = curTo - curFrom;
      const g = chart.getModel().getComponent("grid")?.coordinateSystem?.getRect?.();
      // the time under the cursor stays under the cursor
      const ratio = g ? Math.max(0, Math.min(1, (e.offsetX - g.x) / g.width)) : 0.5;
      const anchor = curFrom + span * ratio;
      const zoomIn = (e.wheelDelta ?? -e.event.deltaY) > 0;
      const nextSpan = zoomIn ? Math.max(5 * 60_000, span * 0.8) : Math.min(7 * 86400_000, span * 1.25);
      let from = anchor - nextSpan * ratio, to = from + nextSpan;
      const now = Date.now();
      // the chart reaches now and the cursor is in its right part: the window stays pinned to now (a live view stays live)
      if (curTo >= now - Math.max(60_000, span * 0.02) && ratio >= 0.85) { to = now; from = now - nextSpan; }
      if (to > now) { from -= to - now; to = now; }   // nothing to show after now
      pending = [from, to];
      chart.setOption({ xAxis: { min: from, max: to } });   // at once, with the data loaded; finer slots follow
      if (wheelTimer) clearTimeout(wheelTimer);
      wheelTimer = setTimeout(() => {
        const w = pending!; pending = null;
        const drawn = winRef.current;
        zoomRef.current?.(Math.round(w[0]), Math.round(w[1]));
        // e.g. zoomed out to the whole range again, which is already loaded: nothing new comes, so the axis returns to the data
        setTimeout(() => { if (!pending && winRef.current[0] === drawn[0] && winRef.current[1] === drawn[1]) chart.setOption({ xAxis: { min: drawn[0], max: drawn[1] } }); }, 1500);
      }, 350);
    });
    chart.getZr().on("dblclick", () => {
      if (wheelTimer) clearTimeout(wheelTimer);
      pending = null;
      if (!zoomRef.current) chart.dispatchAction({ type: "dataZoom", start: 0, end: 100 });
      resetZoomRef.current?.();
    });
    chart.getZr().on("mousemove", (e: any) => {
      if (!pickRef.current) return;
      chart.getZr().setCursorStyle(chart.containPixel("grid", [e.offsetX, e.offsetY]) ? "pointer" : "default");
    });
  }, []);

  const toggle = (n: string) => setHidden((h) => { const x = new Set(h); if (x.has(n)) x.delete(n); else if (x.size < names.length - 1) x.add(n); return x; });
  const solo = (n: string) => setHidden((h) => (h.size === names.length - 1 && !h.has(n) ? new Set() : new Set(names.filter((x) => x !== n))));
  return (
    <div>
      {showLegend && (
        <div className="flex flex-wrap items-center gap-x-3 gap-y-1 mb-1 text-[11px] select-none">
          {series.map((s, i) => {
            const on = !hidden.has(s.name);
            return (
              <span key={s.name} className={clsx("inline-flex items-center gap-1", !on && "opacity-45")}>
                <button type="button" onClick={() => toggle(s.name)} title={on ? "Hide" : "Show"} className="h-3.5 w-3.5 rounded-[3px] border flex items-center justify-center"
                  style={{ borderColor: colorOf(s, i), background: on ? colorOf(s, i) : "transparent" }}>{on && <Check size={10} className="text-white" />}</button>
                <button type="button" onClick={() => solo(s.name)} className="text-muted hover:text-ink" title="Show only this (click again for all)">{s.name}</button>
              </span>
            );
          })}
          {hidden.size > 0 && <button type="button" onClick={() => setHidden(new Set())} className="text-accent hover:underline">Show all</button>}
        </div>
      )}
      {/* series and axes are replaced on every update, not merged: a series that went away (e.g. "Empty 200") or an axis bound
          that is no longer set must not stay drawn from the previous data */}
      <ReactEChartsCore echarts={echarts} option={option} style={{ height }} lazyUpdate replaceMerge={["series", "xAxis", "yAxis"]} onChartReady={onReady} />
    </div>
  );
});

const colorOf = (s: Series, i: number) => s.color ?? seriesColor((i % 4) + 1);
