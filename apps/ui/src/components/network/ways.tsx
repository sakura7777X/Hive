/** How a connection runs, in one look: the colours, and the bar and legend that count them. */
import { useServerName } from "../../api/hooks";
import { type LinkWay, type Tally, WAYS, wayText } from "../../lib/network";
import { cn } from "../../lib/utils";

/**
 * Green is direct, amber borrows a relay, red is broken; traffic that your own devices or the
 * front desk carry is neither, so it stays cool and gray.
 */
const WAY_BG: Record<LinkWay, string> = {
  direct: "bg-ok/75",
  member: "bg-cool/75",
  public_relay: "bg-warn/50",
  fallback: "bg-warn",
  desk: "bg-fg-4/50",
  unreachable: "bg-bad",
};

/** One bar split by kind of connection. */
export function WayBar({ tally, className }: { tally: Tally; className?: string }) {
  const present = WAYS.filter((w) => tally[w] > 0);
  return (
    <span aria-hidden className={cn("flex h-1.5 gap-[2px] overflow-hidden rounded-full", className)}>
      {present.length === 0 ? <span className="flex-1 bg-surface-4" /> : null}
      {present.map((w) => (
        <span key={w} className={cn("min-w-[3px] basis-0", WAY_BG[w])} style={{ flexGrow: tally[w] }} />
      ))}
    </span>
  );
}

/** The legend explains the colours and, when pressed, keeps only that kind. */
export function WayLegend({ tally, selected, onSelect, className }: { tally: Tally; selected: LinkWay | null; onSelect: (w: LinkWay | null) => void; className?: string }) {
  const server = useServerName();
  return (
    <ul className={cn("grid gap-1", className)}>
      {WAYS.filter((w) => tally[w] > 0 || w === "direct").map((w) => (
        <li key={w}>
          <button
            type="button"
            aria-pressed={selected === w}
            disabled={tally[w] === 0}
            onClick={() => onSelect(selected === w ? null : w)}
            className={cn(
              "pressable flex w-full items-start gap-2.5 rounded-[10px] px-2.5 py-2 text-left disabled:opacity-55",
              selected === w ? "raised" : "enabled:hover:bg-surface-3/70",
              selected && selected !== w && "opacity-55",
            )}
          >
            <span className={cn("mt-[5px] size-2.5 shrink-0 rounded-[3px]", WAY_BG[w])} />
            <span className="min-w-0 flex-1">
              <span className="block text-[13px] font-medium text-fg-1">{wayText(w, server).label}</span>
              <span className="block text-xs leading-relaxed text-fg-3">{wayText(w, server).hint}</span>
            </span>
            <span className="tnum text-[13px] font-semibold text-fg-1">{tally[w].toLocaleString("zh-CN")}</span>
          </button>
        </li>
      ))}
    </ul>
  );
}
