/**
 * Lightweight SVG charts (no chart library): an area chart with hover read-out and a
 * sparkline: thin strokes, soft fills, tabular read-outs.
 */
import { useId, useMemo, useRef, useState } from "react";
import { cn } from "../lib/utils";

export interface Series {
  label: string;
  /** CSS colour, e.g. "var(--series-1)" */
  color: string;
  values: number[];
}

function path(values: number[], w: number, h: number, max: number): string {
  if (values.length === 0) return "";
  const step = values.length > 1 ? w / (values.length - 1) : w;
  return values
    .map((v, i) => `${i === 0 ? "M" : "L"}${(i * step).toFixed(1)},${(h - (Math.max(0, v) / max) * h).toFixed(1)}`)
    .join(" ");
}

const clock = (at: number) => new Date(at * 1000).toLocaleTimeString("zh-CN", { hour: "2-digit", minute: "2-digit", hour12: false });

export function AreaChart({
  times,
  series,
  max,
  height = 140,
  format,
  className,
}: {
  times: number[];
  series: Series[];
  /** Fixed max (e.g. 100 for %); auto when omitted. */
  max?: number;
  height?: number;
  format: (v: number) => string;
  className?: string;
}) {
  const W = 600;
  const H = height;
  const ref = useRef<SVGSVGElement>(null);
  const uid = useId().replace(/:/g, "");
  const [hover, setHover] = useState<number | null>(null);
  const top = useMemo(() => {
    if (max) return max;
    const m = Math.max(1, ...series.flatMap((s) => s.values));
    return m * 1.15;
  }, [max, series]);
  const n = times.length;

  const onMove = (e: React.PointerEvent<SVGSVGElement>) => {
    const r = ref.current?.getBoundingClientRect();
    if (!r || n === 0) return;
    const x = ((e.clientX - r.left) / r.width) * W;
    setHover(Math.max(0, Math.min(n - 1, Math.round((x / W) * (n - 1)))));
  };

  if (n < 2) {
    return <div className={cn("grid place-items-center text-xs text-fg-3", className)} style={{ height }}>数据还不够画图</div>;
  }
  const step = W / (n - 1);
  return (
    <div className={cn("relative", className)}>
      {series.length > 1 ? (
        <div className="mb-3 flex gap-4 px-2 text-[11px] text-fg-2">
          {series.map((s) => (
            <span key={s.label} className="inline-flex items-center gap-1.5">
              <span className="h-[3px] w-3 rounded-full" style={{ background: s.color }} />
              {s.label}
            </span>
          ))}
        </div>
      ) : null}
      <svg ref={ref} viewBox={`0 0 ${W} ${H}`} preserveAspectRatio="none" className="block w-full" style={{ height }} onPointerMove={onMove} onPointerLeave={() => setHover(null)}>
        <defs>
          {series.map((s, i) => (
            <linearGradient key={i} id={`fill-${uid}-${i}`} x1="0" x2="0" y1="0" y2="1">
              <stop offset="0%" stopColor={s.color} stopOpacity={0.16} />
              <stop offset="100%" stopColor={s.color} stopOpacity={0} />
            </linearGradient>
          ))}
        </defs>
        {[0.25, 0.5, 0.75].map((f) => (
          <line key={f} x1={0} x2={W} y1={H * f} y2={H * f} stroke="var(--line)" strokeWidth={1} vectorEffect="non-scaling-stroke" />
        ))}
        {series.map((s, i) => {
          const d = path(s.values, W, H, top);
          return (
            <g key={i}>
              <path d={`${d} L${W},${H} L0,${H} Z`} fill={`url(#fill-${uid}-${i})`} />
              <path d={d} fill="none" stroke={s.color} strokeWidth={1.5} vectorEffect="non-scaling-stroke" strokeLinejoin="round" />
            </g>
          );
        })}
        {hover != null ? <line x1={hover * step} x2={hover * step} y1={0} y2={H} stroke="var(--line-strong)" strokeWidth={1} vectorEffect="non-scaling-stroke" /> : null}
      </svg>
      <div aria-hidden className="tnum mt-1.5 flex justify-between px-2 text-[11px] text-fg-3">
        <span>{clock(times[0])}</span>
        <span>现在</span>
      </div>
      {hover != null ? (
        <div
          className="satin pointer-events-none absolute top-1 z-10 rounded-[10px] px-2.5 py-2 text-[11px] whitespace-nowrap shadow-pop"
          style={{ left: `${(hover / (n - 1)) * 100}%`, transform: `translateX(${hover / (n - 1) > 0.7 ? "-105%" : "8px"})` }}
        >
          <div className="mb-0.5 text-fg-3 tnum">{clock(times[hover])}</div>
          {series.map((s) => (
            <div key={s.label} className="tnum flex items-center gap-1.5">
              <span className="size-1.5 rounded-full" style={{ background: s.color }} />
              <span className="text-fg-2">{s.label}</span>
              <span className="ml-auto pl-3 font-medium text-fg-1">{format(s.values[hover] ?? 0)}</span>
            </div>
          ))}
        </div>
      ) : null}
    </div>
  );
}

export function Sparkline({ values, color = "var(--series-1)", className }: { values: number[]; color?: string; className?: string }) {
  const W = 100;
  const H = 24;
  const max = Math.max(1, ...values);
  return (
    <svg viewBox={`0 0 ${W} ${H}`} preserveAspectRatio="none" className={cn("block h-6 w-full", className)} aria-hidden>
      <path d={path(values, W, H, max * 1.1)} fill="none" stroke={color} strokeWidth={1.25} vectorEffect="non-scaling-stroke" />
    </svg>
  );
}
