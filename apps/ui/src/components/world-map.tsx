/**
 * World map view (plan §12.1): dotted land, devices at their rough location. Arcs are drawn
 * in screen space (a geodesic between far-apart machines runs over the pole or wraps around
 * the map's edge): by default only between pairs that are both moving data, and for the
 * device under the pointer, to every other online device. All data is bundled (no tiles, no
 * third-party requests — the web entry's CSP forbids them).
 */
import { geoGraticule10, geoNaturalEarth1, geoPath } from "d3-geo";
import { useLayoutEffect, useMemo, useRef, useState } from "react";
import { feature } from "topojson-client";
import type { GeometryCollection, Topology } from "topojson-specification";
import landTopo from "world-atlas/land-110m.json";
import type { DeviceView } from "../api/types";
import { placeName } from "../lib/places";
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
  const spots = useMemo(
    () =>
      spread(
        located.flatMap((d) => {
          const l = d.meta.location!;
          const xy = projection([l.lon_milli / 1000, l.lat_milli / 1000]);
          return xy ? [{ id: d.device_id, x: xy[0], y: xy[1] }] : [];
        }),
      ),
    [located, projection],
  );

  const [focus, setFocus] = useState<string | null>(null);

  // Where the map is wider than the screen, start in the middle of the devices.
  const scroller = useRef<HTMLDivElement>(null);
  const middle = useMemo(() => {
    const xs = [...spots.values()].map(([x]) => x);
    return xs.length ? (Math.min(...xs) + Math.max(...xs)) / 2 / W : 0.5;
  }, [spots]);
  const centred = useRef(false);
  useLayoutEffect(() => {
    const el = scroller.current;
    if (!el || centred.current || located.length === 0) return;
    centred.current = true;
    el.scrollLeft = middle * el.scrollWidth - el.clientWidth / 2;
  }, [middle, located.length]);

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
        const pa = spots.get(a.device_id);
        const pb = spots.get(b.device_id);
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
  }, [located, spots, focus]);

  const labels = useMemo(() => placeLabels(located.flatMap((d) => {
    const xy = spots.get(d.device_id);
    return xy ? [{ id: d.device_id, name: d.meta.name || d.device_id, x: xy[0], y: xy[1] }] : [];
  })), [located, spots]);

  return (
    <div className={cn("satin overflow-hidden rounded-card", className)}>
      {/* On a phone the map keeps a readable size and scrolls sideways. */}
      <div ref={scroller} className="overflow-x-auto">
        <svg viewBox={`0 0 ${W} ${H}`} className="block h-auto w-full min-w-[680px]" role="img" aria-label="设备分布地图">
          <defs>
            <pattern id="land-dots" width="6" height="6" patternUnits="userSpaceOnUse">
              <circle cx="3" cy="3" r="1.05" fill="var(--fg-4)" opacity="0.5" />
            </pattern>
            <radialGradient id="dot-glow">
              <stop offset="0%" stopColor="var(--series-1)" stopOpacity="0.35" />
              <stop offset="100%" stopColor="var(--series-1)" stopOpacity="0" />
            </radialGradient>
          </defs>
          <path d={graticule} fill="none" stroke="var(--line)" strokeWidth={0.6} />
          <path d={land} fill="url(#land-dots)" />
          {arcs.map((a) => (
            <path
              key={a.key}
              d={a.d}
              fill="none"
              stroke={a.warn ? "var(--warn)" : "var(--series-1)"}
              strokeOpacity={a.busy ? 0.6 : 0.3}
              strokeWidth={a.busy ? 1.2 : 1}
              className={a.busy ? "flow-line" : undefined}
            />
          ))}
          {located.map((d) => {
            const xy = spots.get(d.device_id);
            const label = labels.get(d.device_id);
            if (!xy || !label) return null;
            return (
              <g
                key={d.device_id}
                transform={`translate(${xy[0]},${xy[1]})`}
                className="cursor-pointer"
                onClick={() => onOpen(d.device_id)}
                onPointerEnter={() => setFocus(d.device_id)}
                onPointerLeave={() => setFocus((f) => (f === d.device_id ? null : f))}
              >
                <title>{`${d.meta.name || d.device_id} · ${placeName(d.meta.location!)}`}</title>
                <circle r={14} fill="url(#dot-glow)" />
                <circle r={4} fill={LIGHT_FILL[d.light]} stroke="var(--surface-2)" strokeWidth={1.5} />
                <text x={label.dx} y={label.dy} textAnchor={label.anchor} className={cn("pointer-events-none fill-fg-1 text-[11px] font-medium", label.hidden && focus !== d.device_id && "opacity-0")} style={{ paintOrder: "stroke", stroke: "var(--surface-2)", strokeWidth: 3 }}>
                  {label.text}
                </text>
              </g>
            );
          })}
        </svg>
      </div>
      <div className="flex flex-wrap justify-between gap-x-6 gap-y-1 border-t border-line px-4 py-2.5 text-xs leading-relaxed text-fg-3">
        {unplaced.length > 0 ? (
          <span className="wrap-anywhere">
            不知道在哪：{unplaced.map((d) => d.meta.name || d.device_id).join("、")}。点开设备，用名字旁边的铅笔可以自己选。
          </span>
        ) : (
          <span>位置只到城市，走代理的设备显示代理出口。</span>
        )}
        {/* The licence of the data asks for this line (CC BY 4.0). */}
        {located.some((d) => d.meta.location?.auto) ? <span>IP 位置数据：db-ip.com</span> : null}
      </div>
    </div>
  );
}

/** Devices in one city would cover each other: they stand in a small ring around it instead. */
function spread(dots: { id: string; x: number; y: number }[]): Map<string, [number, number]> {
  const groups: { x: number; y: number; ids: string[] }[] = [];
  for (const d of dots) {
    const near = groups.find((g) => Math.hypot(g.x - d.x, g.y - d.y) < 5);
    if (near) near.ids.push(d.id);
    else groups.push({ x: d.x, y: d.y, ids: [d.id] });
  }
  const out = new Map<string, [number, number]>();
  for (const g of groups) {
    const n = g.ids.length;
    const r = n === 1 ? 0 : Math.max(6, (n * 10) / (2 * Math.PI));
    g.ids.forEach((id, i) => {
      const a = (i / n) * 2 * Math.PI - Math.PI / 2;
      out.set(id, [g.x + r * Math.cos(a), g.y + r * Math.sin(a)]);
    });
  }
  return out;
}

type Anchor = "middle" | "start" | "end";
/** Where a name may stand, in order of preference: above its dot, below, right, left. */
const SPOTS: { dx: number; dy: number; anchor: Anchor }[] = [
  { dx: 0, dy: -10, anchor: "middle" },
  { dx: 0, dy: 18, anchor: "middle" },
  { dx: 9, dy: 4, anchor: "start" },
  { dx: -9, dy: 4, anchor: "end" },
];
const NAME_MAX = 14;

/**
 * Gives every name the first spot where it covers neither another name nor a dot. Where many
 * devices share a city some names find none; those show when the pointer is on their dot.
 */
function placeLabels(dots: { id: string; name: string; x: number; y: number }[]) {
  const taken = dots.map((d) => ({ x: d.x - 5, y: d.y - 5, w: 10, h: 10 }));
  const out = new Map<string, { dx: number; dy: number; anchor: Anchor; text: string; hidden: boolean }>();
  for (const d of dots) {
    const chars = [...d.name];
    const text = chars.length > NAME_MAX ? `${chars.slice(0, NAME_MAX - 1).join("")}…` : d.name;
    const w = [...text].reduce((sum, c) => sum + (c.charCodeAt(0) > 0x2e80 ? 11 : 6.4), 0);
    const boxOf = (s: (typeof SPOTS)[number]) => ({ x: d.x + s.dx - (s.anchor === "middle" ? w / 2 : s.anchor === "end" ? w : 0), y: d.y + s.dy - 10, w, h: 13 });
    const free = SPOTS.find((s) => {
      const b = boxOf(s);
      return !taken.some((t) => b.x < t.x + t.w && t.x < b.x + b.w && b.y < t.y + t.h && t.y < b.y + b.h);
    });
    if (free) taken.push(boxOf(free));
    out.set(d.id, { ...(free ?? SPOTS[0]), text, hidden: !free });
  }
  return out;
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
