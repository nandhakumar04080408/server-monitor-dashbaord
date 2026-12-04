import { memo } from "react";

/** Plain SVG sparkline — keeps ECharts out of the first-load bundle. */
export const Sparkline = memo(function Sparkline({ values, color, height = 28 }: { values: number[]; color?: string; height?: number }) {
  if (values.length < 2) return <div style={{ height }} className="text-[10px] text-muted flex items-end">collecting…</div>;
  const max = Math.max(...values, 1), w = 100;
  const pts = values.map((v, i) => `${(i / (values.length - 1)) * w},${height - 2 - (v / max) * (height - 4)}`).join(" ");
  return (
    <svg viewBox={`0 0 ${w} ${height}`} preserveAspectRatio="none" className="w-full" style={{ height }}>
      <polyline points={pts} fill="none" stroke={color ?? "rgb(var(--accent))"} strokeWidth={2} vectorEffect="non-scaling-stroke" strokeLinejoin="round" />
    </svg>
  );
});
