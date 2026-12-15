import { ArrowDown, ArrowUp, Clock, Upload } from "lucide-react";
import { type ReactNode, useState } from "react";
import { toast } from "sonner";
import { useBackend } from "../api/hooks";
import type { DeviceView } from "../api/types";
import { cn, formatBytes, formatRate, formatUptime, formatUptimeShort, pct, timeAgo } from "../lib/utils";
import { DeviceAvatar, MetricBar, PathChip, StatusLabel, kindIcon } from "./status";

function Rate({ icon, label, bps }: { icon: ReactNode; label: string; bps: number }) {
  return (
    <span className="inline-flex min-w-[64px] items-center gap-0.5 [&>svg]:size-3" title={label}>
      {icon}
      {formatRate(bps)}
    </span>
  );
}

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
      style={{ animationDelay: `${Math.min(index, 8) * 20}ms` }}
      className={cn(
        "satin group relative flex animate-fade-up cursor-pointer flex-col gap-4 rounded-card p-4",
        // Cards off the screen cost nothing while the sky changes.
        "[contain-intrinsic-size:auto_152px] [content-visibility:auto]",
        "pressable active:scale-[0.99]! [@media(hover:hover)]:hover:border-line-strong [@media(hover:hover)]:hover:shadow-pop",
        dragging && "border-accent",
      )}
    >
      <header className="flex items-start gap-3">
        <DeviceAvatar device={device} size={38} className={cn(offline && "opacity-60 saturate-50")} />
        <div className="min-w-0 flex-1">
          <div className="flex items-center gap-1.5">
            <h3 className={cn("truncate text-sm font-semibold", offline ? "text-fg-2" : "text-fg-1")} title={device.meta.name || device.device_id}>{device.meta.name || device.device_id}</h3>
            <Icon className="size-3.5 shrink-0 text-fg-4" aria-hidden />
          </div>
          <p className="truncate text-xs text-fg-3" title={device.meta.note || device.hostname || device.device_id}>{device.meta.note || device.hostname || device.device_id}</p>
        </div>
        {/* A long system status gives way to the name, not the other way round. */}
        <StatusLabel className="mt-0.5 max-w-[45%]" light={device.light} reason={device.light === "green" ? null : device.light_reason} />
      </header>

      <div className="grid grid-cols-3 gap-3">
        <MetricBar label="CPU" value={m ? m.cpu_pct : null} stale={offline} />
        <MetricBar label="内存" value={m?.mem_total ? pct(m.mem_used, m.mem_total) : null} stale={offline} />
        <MetricBar label="磁盘" value={m?.disk_total ? pct(m.disk_used, m.disk_total) : null} stale={offline} />
      </div>

      {/* One line always: a long connection name shortens, and the rates keep their width as they tick. */}
      <footer className="flex h-5 items-center gap-2.5 text-[11px] whitespace-nowrap text-fg-3">
        {offline ? (
          <span>{device.last_seen ? `最后在线 ${timeAgo(device.last_seen)}` : "从未在线"}</span>
        ) : (
          <>
            <PathChip path={device.path} nameOf={nameOf} deskOnly={device.desk_only} />
            {m ? (
              <span className="tnum ml-auto inline-flex items-center gap-2">
                <Rate icon={<ArrowDown />} label="下载" bps={m.net_rx_bps} />
                <Rate icon={<ArrowUp />} label="上传" bps={m.net_tx_bps} />
              </span>
            ) : null}
            <span className={cn("tnum inline-flex items-center gap-1", !m && "ml-auto")} title={`已运行 ${formatUptime(m?.uptime_secs)}`}>
              <Clock className="size-3" aria-hidden />
              {formatUptimeShort(m?.uptime_secs)}
            </span>
          </>
        )}
      </footer>

      {dragging ? (
        <div className="pointer-events-none absolute inset-0 grid place-items-center rounded-card bg-surface-2/85">
          <span className="inline-flex items-center gap-2 text-[13px] font-medium text-accent-text"><Upload className="size-4" />松手放进公共文件夹</span>
        </div>
      ) : null}
      {m?.mem_total ? <span className="sr-only">内存 {formatBytes(m.mem_used)} / {formatBytes(m.mem_total)}</span> : null}
    </article>
  );
}
