/**
 * World map view (plan §12.1): dotted land, devices at their rough location, arcs between
 * online devices; arcs flow when there is traffic. All data is bundled (no tiles, no
 * third-party requests — the web entry's CSP forbids them).
 */
import { geoGraticule10, geoInterpolate, geoNaturalEarth1, geoPath } from "d3-geo";
import { useMemo } from "react";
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

  const arcs = useMemo(() => {
    const online = located.filter((d) => d.light === "green" || d.light === "yellow");
    const out: { key: string; d: string; busy: boolean; warn: boolean }[] = [];
    const p = geoPath(projection);
    for (let i = 0; i < online.length; i++) {
      for (let j = i + 1; j < online.length; j++) {
        const a = online[i];
        const b = online[j];
        const interp = geoInterpolate(point(a), point(b));
        const line = { type: "LineString" as const, coordinates: Array.from({ length: 24 }, (_, k) => interp(k / 23)) };
        const traffic = (x: DeviceView) => (x.metrics ? x.metrics.net_rx_bps + x.metrics.net_tx_bps : 0);
        out.push({
          key: `${a.device_id}-${b.device_id}`,
          d: p(line) ?? "",
          busy: traffic(a) > 100_000 && traffic(b) > 100_000,
          warn: a.path?.kind === "fallback" || b.path?.kind === "fallback",
        });
      }
    }
    return out;
  }, [located, projection]);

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
            <g key={d.device_id} transform={`translate(${xy[0]},${xy[1]})`} className="cursor-pointer" onClick={() => onOpen(d.device_id)}>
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
