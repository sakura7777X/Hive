/**
 * World map view (plan §12.1): dotted land, devices at their rough location. Arcs are drawn
 * in screen space (a geodesic between far-apart machines runs over the pole or wraps around
 * the map's edge): by default only between pairs that are both moving data, and for the
 * device under the pointer, to every other online device. All data is bundled (no tiles, no
 * third-party requests — the web entry's CSP forbids them).
 */
import { geoGraticule10, geoNaturalEarth1, geoPath } from "d3-geo";
import { useMemo, useState } from "react";
import { feature } from "topojson-client";
import type { GeometryCollection, Topology } from "topojson-specification";
import landTopo from "world-atlas/land-110m.json";
import type { DeviceView } from "../api/types";
import { cn } from "../lib/utils";

const W = 960;
const H = 500;

const LIGHT_FILL: Record<string, string> = {
  green: "var(--ok)",
  yellow: "var(--warn)",
  red: "var(--bad)",
  gray: "var(--idle)",
};

export function WorldMap({ devices, onOpen, className }: { devices: DeviceView[]; onOpen: (id: string) => void; className?: string }) {
  const { land, graticule, projection } = useMemo(() => {
    const topo = landTopo as unknown as Topology<{ land: GeometryCollection }>;
    const landGeo = feature(topo, topo.objects.land);
    const projection = geoNaturalEarth1().fitExtent(
      [
        [10, 10],
        [W - 10, H - 10],
      ],
      { type: "Sphere" },
    );
    const p = geoPath(projection);
    return { land: p(landGeo) ?? "", graticule: p(geoGraticule10()) ?? "", projection };
  }, []);

  const located = devices.filter((d) => d.meta.location);
  const unplaced = devices.filter((d) => !d.meta.location);
  const point = (d: DeviceView): [number, number] => {
    const l = d.meta.location!;
    return [l.lon_milli / 1000, l.lat_milli / 1000];
  };

  const [focus, setFocus] = useState<string | null>(null);

  const arcs = useMemo(() => {
    const online = located.filter((d) => d.light === "green" || d.light === "yellow");
    const traffic = (x: DeviceView) => (x.metrics ? x.metrics.net_rx_bps + x.metrics.net_tx_bps : 0);
    const out: { key: string; d: string; busy: boolean; warn: boolean }[] = [];
    for (let i = 0; i < online.length; i++) {
      for (let j = i + 1; j < online.length; j++) {
        const a = online[i];
        const b = online[j];
        const busy = traffic(a) > 100_000 && traffic(b) > 100_000;
        const focused = focus !== null && (a.device_id === focus || b.device_id === focus);
        if (!busy && !focused) continue;
        const pa = projection(point(a));
        const pb = projection(point(b));
        if (!pa || !pb) continue;
        out.push({
          key: `${a.device_id}-${b.device_id}`,
          d: arcPath(pa, pb),
          busy,
          warn: a.path?.kind === "fallback" || b.path?.kind === "fallback",
        });
      }
    }
    return out;
  }, [located, projection, focus]);

  return (
    <div className={cn("relative overflow-hidden rounded-[14px] bg-surface-1 hairline", className)}>
      <svg viewBox={`0 0 ${W} ${H}`} className="block h-auto w-full" role="img" aria-label="设备分布地图">
        <defs>
          <pattern id="land-dots" width="6" height="6" patternUnits="userSpaceOnUse">
            <circle cx="3" cy="3" r="1.05" fill="var(--fg-4)" opacity="0.55" />
          </pattern>
          <radialGradient id="dot-glow">
            <stop offset="0%" stopColor="var(--accent)" stopOpacity="0.35" />
            <stop offset="100%" stopColor="var(--accent)" stopOpacity="0" />
          </radialGradient>
        </defs>
        <path d={graticule} fill="none" stroke="var(--line)" strokeWidth={0.6} />
        <path d={land} fill="url(#land-dots)" />
        {arcs.map((a) => (
          <path
            key={a.key}
            d={a.d}
            fill="none"
            stroke={a.warn ? "var(--warn)" : "var(--accent)"}
            strokeOpacity={a.busy ? 0.75 : 0.28}
            strokeWidth={a.busy ? 1.4 : 1}
            className={a.busy ? "flow-line" : undefined}
          />
        ))}
        {located.map((d) => {
          const xy = projection(point(d));
          if (!xy) return null;
          return (
            <g
              key={d.device_id}
              transform={`translate(${xy[0]},${xy[1]})`}
              className="cursor-pointer"
              onClick={() => onOpen(d.device_id)}
              onPointerEnter={() => setFocus(d.device_id)}
              onPointerLeave={() => setFocus((f) => (f === d.device_id ? null : f))}
            >
              <circle r={14} fill="url(#dot-glow)" />
              <circle r={4} fill={LIGHT_FILL[d.light]} stroke="var(--surface-1)" strokeWidth={1.5} />
              <text y={-9} textAnchor="middle" className="fill-[var(--fg-2)] text-[11px] font-medium" style={{ paintOrder: "stroke", stroke: "var(--surface-1)", strokeWidth: 3 }}>
                {d.meta.name || d.device_id}
              </text>
            </g>
          );
        })}
      </svg>
      {unplaced.length > 0 ? (
        <div className="border-t border-line px-4 py-2.5 text-xs text-fg-3">
          位置未知：{unplaced.map((d) => d.meta.name || d.device_id).join("、")}
          <span className="ml-1 text-fg-4">（在设备详情里可以设置大致位置）</span>
        </div>
      ) : null}
    </div>
  );
}

/** A gentle arc above the straight line between two screen points. */
function arcPath([x1, y1]: [number, number], [x2, y2]: [number, number]): string {
  const dx = x2 - x1;
  const dy = y2 - y1;
  const dist = Math.hypot(dx, dy) || 1;
  // Unit normal, turned so the arc bulges upwards.
  let nx = -dy / dist;
  let ny = dx / dist;
  if (ny > 0) {
    nx = -nx;
    ny = -ny;
  }
  const lift = Math.min(dist * 0.25, 90);
  const cx = (x1 + x2) / 2 + nx * lift;
  const cy = (y1 + y2) / 2 + ny * lift;
  return `M${x1.toFixed(1)},${y1.toFixed(1)} Q${cx.toFixed(1)},${cy.toFixed(1)} ${x2.toFixed(1)},${y2.toFixed(1)}`;
}
