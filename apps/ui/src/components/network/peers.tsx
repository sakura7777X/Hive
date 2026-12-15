/** One device's connections, listed (the network page and the device page). */
import { useMemo } from "react";
import { useServerName } from "../../api/hooks";
import type { DeviceView } from "../../api/types";
import { type PeerLink, relayName, wayText } from "../../lib/network";
import { cn } from "../../lib/utils";
import { DeviceAvatar, PathChip } from "../status";

/** How well it goes and through whom: "183 ms · 丢包 3.2% · 经 总管". */
export function linkDetail(link: Omit<PeerLink, "peer">, nameOf: (id: string) => string, server: string): string {
  const { path } = link;
  if (!path) return wayText("desk", server).hint;
  if (path.kind === "unreachable") return wayText("unreachable", server).hint;
  return [
    link.latency_ms != null ? `${Math.round(link.latency_ms).toLocaleString("zh-CN")} ms` : "延迟未知",
    link.loss_pct != null && link.loss_pct >= 1 ? `丢包 ${link.loss_pct.toFixed(link.loss_pct < 10 ? 1 : 0)}%` : "",
    path.kind === "public_relay" ? `经 ${relayName(path)}` : path.kind === "fallback" ? `经 ${server}` : path.kind === "member" && path.via ? `经 ${nameOf(path.via)}` : "",
  ]
    .filter(Boolean)
    .join(" · ");
}

export function PeerGrid({ links, devices, nameOf, onOpen, className }: { links: PeerLink[]; devices: DeviceView[]; nameOf: (id: string) => string; onOpen: (id: string) => void; className?: string }) {
  const server = useServerName();
  const byId = useMemo(() => new Map(devices.map((d) => [d.device_id, d])), [devices]);
  return (
    <ul className={cn("grid grid-cols-[repeat(auto-fill,minmax(min(100%,270px),1fr))] gap-x-6", className)}>
      {links.map((l) => {
        const peer = byId.get(l.peer);
        const detail = linkDetail(l, nameOf, server);
        return (
          <li key={l.peer} className="border-b border-line">
            <button type="button" onClick={() => onOpen(l.peer)} className="pressable group flex w-full items-center gap-2.5 rounded-[8px] py-2.5 text-left">
              {peer ? <DeviceAvatar device={peer} size={28} className="rounded-[8px] text-[11px]" /> : <span className="size-7 shrink-0 rounded-[8px] bg-surface-4" />}
              <span className="min-w-0 flex-1">
                <span className="block truncate text-[13px] font-medium text-fg-1 group-hover:text-accent-text" title={nameOf(l.peer)}>
                  {nameOf(l.peer)}
                </span>
                <span className="tnum block truncate text-xs text-fg-3" title={detail}>
                  {detail}
                </span>
              </span>
              {/* Who passes it on is in the line below the name, so the chip stays short. */}
              <PathChip path={l.path?.kind === "member" ? { kind: "member", via: null } : l.path} deskOnly={!l.path} className="shrink-0" />
            </button>
          </li>
        );
      })}
    </ul>
  );
}
