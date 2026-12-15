/**
 * Everyone against everyone, like the distance table in a road atlas. All cells of one kind
 * are a single SVG path, so fifty devices (2,450 cells) cost a handful of elements; the
 * cell under the pointer is found by arithmetic. The list view carries the same facts for
 * screen readers and the keyboard.
 */
import { type PointerEvent, useLayoutEffect, useMemo, useRef, useState } from "react";
import { useServerName } from "../../api/hooks";
import type { DeviceView, NetworkLink } from "../../api/types";
import { type LinkWay, WAYS, wayOf } from "../../lib/network";
import { cn } from "../../lib/utils";
import { DeviceAvatar, PathChip } from "../status";
import { linkDetail } from "./peers";

/** Up to this many devices the cells are large enough to carry the latency. */
export const ROOMY_MAX = 14;

/** Small cells need the full colour; large ones carry a number and stay light. */
const FILL: Record<LinkWay, [small: string, roomy: string]> = {
  direct: ["fill-ok/75", "fill-ok/20"],
  member: ["fill-cool/75", "fill-cool/25"],
  public_relay: ["fill-warn/40", "fill-warn/15"],
  fallback: ["fill-warn", "fill-warn/80"],
  desk: ["fill-fg-4/45", "fill-fg-4/18"],
  unreachable: ["fill-bad", "fill-bad/85"],
};

/** A rounded rectangle as path data. */
const cell = (x: number, y: number, w: number, h: number, r: number) => {
  const [a, b] = [w - 2 * r, h - 2 * r];
  return `M${x + r} ${y}h${a}a${r} ${r} 0 0 1 ${r} ${r}v${b}a${r} ${r} 0 0 1 ${-r} ${r}h${-a}a${r} ${r} 0 0 1 ${-r} ${-r}v${-b}a${r} ${r} 0 0 1 ${r} ${-r}z`;
};

/** What a large cell says: the latency, or a mark where there is none. */
function cellText(way: LinkWay, ms: number | null): string {
  if (way === "unreachable") return "×";
  if (way === "desk") return "–";
  if (ms == null) return "";
  return ms > 999 ? "1s+" : String(Math.round(ms));
}

export function LinkMatrix({ devices, links, only, nameOf, onOpen }: { devices: DeviceView[]; links: NetworkLink[]; only: LinkWay | null; nameOf: (id: string) => string; onOpen: (id: string) => void }) {
  const server = useServerName();
  const roomy = devices.length <= ROOMY_MAX;
  const gap = roomy ? 3 : 2;
  const h = roomy ? 36 : 14;
  const radius = roomy ? 8 : 3;
  // Cells take the width there is, within reason; below that the table scrolls sideways.
  const frame = useRef<HTMLDivElement>(null);
  const [room, setRoom] = useState(0);
  useLayoutEffect(() => {
    const el = frame.current!;
    const measure = () => setRoom(el.clientWidth);
    measure();
    const ro = new ResizeObserver(measure);
    ro.observe(el);
    return () => ro.disconnect();
  }, []);
  const w = Math.max(roomy ? 30 : 13, Math.min(roomy ? 58 : 22, Math.floor(room / devices.length) - gap));
  const [stepX, stepY] = [w + gap, h + gap];
  const [width, height] = [devices.length * stepX, devices.length * stepY];
  const [at, setAt] = useState<{ row: number; col: number } | null>(null);

  const { cellsOf, labels, cells } = useMemo(() => {
    const index = new Map(devices.map((d, i) => [d.device_id, i]));
    const cellsOf: Partial<Record<LinkWay, string>> = {};
    const labels: { x: number; y: number; text: string; way: LinkWay }[] = [];
    const cells = new Map<string, NetworkLink>();
    for (const l of links) {
      const [i, j] = [index.get(l.a), index.get(l.b)];
      if (i === undefined || j === undefined) continue;
      const way = wayOf(l.path);
      for (const [row, col] of [[i, j], [j, i]]) {
        cells.set(`${row},${col}`, l);
        cellsOf[way] = (cellsOf[way] ?? "") + cell(col * stepX, row * stepY, w, h, radius);
        if (roomy) labels.push({ x: col * stepX + w / 2, y: row * stepY + h / 2, text: cellText(way, l.latency_ms), way });
      }
    }
    return { cellsOf, labels, cells };
  }, [devices, links, roomy, w, h, stepX, stepY, radius]);

  const onPoint = (e: PointerEvent<SVGSVGElement>) => {
    const r = e.currentTarget.getBoundingClientRect();
    const col = Math.floor((e.clientX - r.left) / stepX);
    const row = Math.floor((e.clientY - r.top) / stepY);
    if (row < 0 || col < 0 || row >= devices.length || col >= devices.length) return;
    setAt((old) => (old?.row === row && old.col === col ? old : { row, col }));
  };

  const link = at ? cells.get(`${at.row},${at.col}`) : undefined;
  const ends = at && link ? [devices[at.row], devices[at.col]] : null;
  const lit = (i: number) => at !== null && (at.row === i || at.col === i);
  return (
    <div className="min-w-0">
      {/* One fixed place to read the cell under the pointer: nothing jumps, nothing covers the table. */}
      <p className="mb-3 flex min-h-11 min-w-0 flex-wrap content-start items-center gap-x-2 gap-y-1 text-[13px] text-fg-2 sm:min-h-6">
        {link && ends ? (
          <>
            <span className="max-w-[40%] truncate font-medium text-fg-1">{nameOf(ends[0].device_id)}</span>
            <span className="text-fg-3">和</span>
            <span className="max-w-[40%] truncate font-medium text-fg-1">{nameOf(ends[1].device_id)}</span>
            <PathChip path={link.path?.kind === "member" ? { kind: "member", via: null } : link.path} deskOnly={!link.path} />
            <span className="tnum truncate text-xs text-fg-3">{linkDetail(link, nameOf, server)}</span>
          </>
        ) : (
          <span className="text-fg-3">{roomy ? "数字是延迟（毫秒），空着的两台本来就不互通。指到或点一下格子看详情。" : "每一格是一对设备。指到或点一下格子看详情。"}</span>
        )}
      </p>
      <div className="flex">
        <ol className={cn("shrink-0", roomy ? "w-[76px] sm:w-[148px]" : "w-[92px] sm:w-[168px]")} style={{ paddingTop: roomy ? stepY : 0 }}>
          {devices.map((d, i) => (
            <li key={d.device_id} style={{ height: stepY }}>
              <button
                type="button"
                onClick={() => onOpen(d.device_id)}
                title={nameOf(d.device_id)}
                style={{ height: h }}
                className={cn("flex w-full items-center gap-2 rounded-[6px] pr-3 text-left hover:text-accent-text", roomy ? "text-[13px]" : "text-[10px] leading-none", lit(i) ? "font-medium text-fg-1" : "text-fg-2")}
              >
                {roomy ? <DeviceAvatar device={d} size={26} className="rounded-[8px] text-[11px] max-sm:hidden" /> : null}
                <span className="truncate leading-normal">{nameOf(d.device_id)}</span>
              </button>
            </li>
          ))}
        </ol>
        <div ref={frame} className="min-w-0 flex-1 overflow-x-auto pb-1">
          {roomy ? (
            <div className="flex" style={{ height: stepY, width }} aria-hidden>
              {devices.map((d, i) => (
                <span key={d.device_id} title={nameOf(d.device_id)} style={{ width: stepX, paddingRight: gap }} className={cn("grid shrink-0 place-items-center transition-opacity duration-150", at && !lit(i) && "opacity-45")}>
                  <DeviceAvatar device={d} size={26} className="rounded-[8px] text-[11px]" />
                </span>
              ))}
            </div>
          ) : null}
          <svg
            width={width}
            height={height}
            role="img"
            aria-label="两两连接一览。切换到“按设备”可以逐条读到同样的内容。"
            className="block"
            onPointerMove={onPoint}
            onPointerDown={onPoint}
            onPointerLeave={(e) => e.pointerType === "mouse" && setAt(null)}
          >
            <defs>
              {/* Borrowed from somebody else: hatched, so that colour is not the only sign. */}
              <pattern id="way-hatch" width="6" height="6" patternUnits="userSpaceOnUse" patternTransform="rotate(45)">
                <rect width="2" height="6" className="fill-warn/35" />
              </pattern>
            </defs>
            <path d={devices.map((_, i) => cell(i * stepX, i * stepY, w, h, radius)).join("")} className="fill-surface-4/40" />
            {WAYS.map((w) =>
              cellsOf[w] ? (
                <g key={w} className={cn("transition-opacity duration-150", only && only !== w && "opacity-15")}>
                  <path d={cellsOf[w]} className={FILL[w][roomy ? 1 : 0]} />
                  {w === "public_relay" ? <path d={cellsOf[w]} fill="url(#way-hatch)" /> : null}
                </g>
              ) : null,
            )}
            {labels.map((l, i) => (
              <text
                key={i}
                x={l.x}
                y={l.y}
                dy="0.35em"
                textAnchor="middle"
                className={cn(
                  "tnum pointer-events-none text-[11px] font-medium",
                  l.way === "fallback" || l.way === "unreachable" ? "fill-[#1f1914]" : l.way === "desk" ? "fill-fg-3" : "fill-fg-1",
                  only && only !== l.way && "opacity-15",
                )}
              >
                {l.text}
              </text>
            ))}
            {at && link ? (
              <g className="pointer-events-none fill-none" strokeWidth={1.5}>
                <path className="stroke-fg-1/70" d={cell(at.col * stepX + 0.75, at.row * stepY + 0.75, w - 1.5, h - 1.5, radius - 0.75)} />
                <path className="stroke-fg-1/30" d={cell(at.row * stepX + 0.75, at.col * stepY + 0.75, w - 1.5, h - 1.5, radius - 0.75)} />
              </g>
            ) : null}
          </svg>
        </div>
      </div>
    </div>
  );
}
