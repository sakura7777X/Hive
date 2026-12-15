import { ArrowDown, ArrowUp, Clock, Upload } from "lucide-react";
import { useState } from "react";
import { toast } from "sonner";
import { useBackend } from "../api/hooks";
import type { DeviceView } from "../api/types";
import { cn, formatBytes, formatRate, formatUptime, pct, timeAgo } from "../lib/utils";
import { DeviceAvatar, MetricBar, PathChip, StatusLabel, kindIcon } from "./status";

/**
 * One device on the dashboard (plan §12.1). Drop a file on it to put the file on its
 * public shelf — only shown when this viewer may do that (没有的功能直接不出现).
 */
export function DeviceCard({ device, onOpen, nameOf, index = 0 }: { device: DeviceView; onOpen: () => void; nameOf: (id: string) => string; index?: number }) {
  const backend = useBackend();
  const [dragging, setDragging] = useState(false);
  const canDrop = device.viewer_capabilities.includes("files.public") && device.status === "active";
  const m = device.metrics;
  const Icon = kindIcon(device.kind, device.platform);
  const offline = device.light === "red" || device.light === "gray";

  const onDrop = async (e: React.DragEvent) => {
    e.preventDefault();
    setDragging(false);
    if (!canDrop) return;
    const files = Array.from(e.dataTransfer.files);
    for (const f of files) {
      const id = toast.loading(`正在发送 ${f.name}…`);
      try {
        await backend.upload(device.device_id, { kind: "public" }, f.name, f);
        toast.success(`已放进 ${device.meta.name || device.device_id} 的公共文件夹`, { id, description: f.name });
      } catch (err) {
        toast.error("发送失败", { id, description: err instanceof Error ? err.message : String(err) });
      }
    }
  };

  return (
    <article
      role="button"
      tabIndex={0}
      onClick={onOpen}
      onKeyDown={(e) => (e.key === "Enter" || e.key === " ") && onOpen()}
      onDragOver={(e) => {
        if (canDrop) {
          e.preventDefault();
          setDragging(true);
        }
      }}
      onDragLeave={() => setDragging(false)}
      onDrop={onDrop}
      style={{ animationDelay: `${Math.min(index, 8) * 35}ms` }}
      className={cn(
        "group relative flex animate-fade-up cursor-pointer flex-col gap-4 rounded-[14px] bg-surface-2 p-4 hairline shadow-card",
        "transition-[border-color,background-color] duration-200 hover:border-line-strong hover:bg-[color-mix(in_oklab,var(--surface-2)_92%,var(--fg-1))]",
        offline && "opacity-80",
        dragging && "border-accent bg-accent-soft",
      )}
    >
      <header className="flex items-start gap-3">
        <DeviceAvatar device={device} size={38} />
        <div className="min-w-0 flex-1">
          <div className="flex items-center gap-1.5">
            <h3 className="truncate text-[14px] font-semibold text-fg-1" title={device.meta.name || device.device_id}>{device.meta.name || device.device_id}</h3>
            <Icon className="size-3.5 shrink-0 text-fg-4" aria-hidden />
          </div>
          <p className="truncate text-xs text-fg-3" title={device.meta.note || device.hostname || device.device_id}>{device.meta.note || device.hostname || device.device_id}</p>
        </div>
        {/* A long system status gives way to the name, not the other way round. */}
        <StatusLabel className="mt-0.5 max-w-[45%]" light={device.light} reason={device.light === "green" ? null : device.light_reason} />
      </header>

      <div className="grid grid-cols-3 gap-3">
        <MetricBar label="CPU" value={m ? m.cpu_pct : null} />
        <MetricBar label="内存" value={m?.mem_total ? pct(m.mem_used, m.mem_total) : null} />
        <MetricBar label="磁盘" value={m?.disk_total ? pct(m.disk_used, m.disk_total) : null} />
      </div>

      <footer className="flex flex-wrap items-center gap-x-3 gap-y-1.5 text-[11px] text-fg-3">
        <PathChip path={offline ? null : device.path} nameOf={nameOf} deskOnly={!offline && device.desk_only} />
        {m && !offline ? (
          <span className="tnum inline-flex items-center gap-2">
            <span className="inline-flex items-center gap-0.5"><ArrowDown className="size-3" />{formatRate(m.net_rx_bps)}</span>
            <span className="inline-flex items-center gap-0.5"><ArrowUp className="size-3" />{formatRate(m.net_tx_bps)}</span>
          </span>
        ) : null}
        <span className="tnum ml-auto inline-flex items-center gap-1">
          <Clock className="size-3" />
          {offline ? timeAgo(device.last_seen) : formatUptime(m?.uptime_secs)}
        </span>
      </footer>

      {device.update_available ? <span className="absolute top-3 right-3 hidden" /> : null}
      {dragging ? (
        <div className="pointer-events-none absolute inset-0 grid place-items-center rounded-[14px] bg-surface-1/70 backdrop-blur-[1px]">
          <span className="inline-flex items-center gap-2 text-[13px] font-medium text-accent-text"><Upload className="size-4" />松手放进公共文件夹</span>
        </div>
      ) : null}
      {m?.mem_total ? <span className="sr-only">内存 {formatBytes(m.mem_used)} / {formatBytes(m.mem_total)}</span> : null}
    </article>
  );
}
