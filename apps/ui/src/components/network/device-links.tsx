/** Every device with the mix of its connections; open one to see them one by one. */
import { ChevronDown } from "lucide-react";
import { useMemo, useState } from "react";
import { useServerName } from "../../api/hooks";
import type { DeviceView } from "../../api/types";
import { type LinkWay, type PeerLink, byUrgency, tally, tallyText, wayOf } from "../../lib/network";
import { cn } from "../../lib/utils";
import { DeviceAvatar } from "../status";
import { Button } from "../ui/primitives";
import { PeerGrid } from "./peers";
import { WayBar } from "./ways";

/** Rows before "show the rest". */
const FIRST = 12;

export function DeviceLinks({ devices, links, only, nameOf, onOpen }: { devices: DeviceView[]; links: Map<string, PeerLink[]>; only: LinkWay | null; nameOf: (id: string) => string; onOpen: (id: string) => void }) {
  const [open, setOpen] = useState<string | null>(null);
  const [all, setAll] = useState(false);
  const server = useServerName();
  const rows = useMemo(
    () =>
      devices
        .map((device) => ({ device, links: (links.get(device.device_id) ?? []).filter((l) => !only || wayOf(l.path) === only) }))
        .filter((r) => r.links.length > 0)
        .sort((a, b) => byUrgency(a.links, b.links)),
    [devices, links, only],
  );
  // The worst come first, so a long list can start short and leave the relays within reach.
  const shown = all ? rows : rows.slice(0, FIRST);
  return (
    <>
      <ul className="divide-y divide-line border-t border-line lg:border-t-0">
        {shown.map(({ device, links: own }) => {
          const id = device.device_id;
          const expanded = open === id;
          const t = tally(own);
          return (
            <li key={id}>
              <button
                type="button"
                aria-expanded={expanded}
                onClick={() => setOpen(expanded ? null : id)}
                className="flex w-full items-center gap-3 px-5 py-3 text-left tinted hover:bg-surface-3/50 focus-visible:outline-offset-[-2px]"
              >
                <DeviceAvatar device={device} size={32} />
                <span className="min-w-0 flex-1">
                  <span className="block truncate text-[13px] font-medium text-fg-1" title={nameOf(id)}>
                    {nameOf(id)}
                  </span>
                  <span className="tnum block truncate text-xs text-fg-3">{tallyText(t, server)}</span>
                </span>
                <WayBar tally={t} className="w-16 shrink-0 sm:w-40" />
                <ChevronDown className={cn("size-4 shrink-0 text-fg-4 transition-transform duration-200 ease-out", expanded && "rotate-180")} />
              </button>
              {expanded ? <PeerGrid links={own} devices={devices} nameOf={nameOf} onOpen={onOpen} className="animate-[fade-in_160ms_ease-out] px-5 pb-4 sm:pl-16" /> : null}
            </li>
          );
        })}
      </ul>
      {rows.length > shown.length ? (
        <div className="border-t border-line px-5 pt-3">
          <Button size="sm" variant="ghost" onClick={() => setAll(true)} className="w-full">
            再显示 {rows.length - shown.length} 台
          </Button>
        </div>
      ) : null}
    </>
  );
}
