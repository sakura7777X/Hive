/** Small status pieces: traffic lights, metric bars, path chips, device avatars. */
import { Cloud, HardDrive, Laptop, type LucideIcon, Monitor, Server, Smartphone } from "lucide-react";
import { type CSSProperties, useState } from "react";
import { useServerName } from "../api/hooks";
import type { DeviceKind, DeviceView, Light, PathKind, Platform } from "../api/types";
import { relayName } from "../lib/network";
import { cn, hueOf, initials } from "../lib/utils";

const LIGHT_TEXT: Record<Light, string> = {
  green: "在线",
  yellow: "注意",
  red: "离线",
  gray: "已停用",
};

const LIGHT_COLOR: Record<Light, string> = {
  green: "text-ok bg-ok",
  yellow: "text-warn bg-warn",
  red: "text-bad bg-bad",
  gray: "text-idle bg-idle",
};

/** The breathing status dot (plan §16.1: status lights breathe slowly). */
export function StatusDot({ light, className }: { light: Light; className?: string }) {
  return (
    <span
      aria-hidden
      className={cn(
        "relative inline-block size-2 shrink-0 rounded-full",
        LIGHT_COLOR[light],
        (light === "green" || light === "yellow") && "after:absolute after:inset-0 after:rounded-full after:bg-current after:content-['']",
        light === "green" && "after:animate-breathe",
        light === "yellow" && "after:animate-breathe-fast",
        className,
      )}
    />
  );
}

export function StatusLabel({ light, reason, className }: { light: Light; reason?: string | null; className?: string }) {
  const text = reason || LIGHT_TEXT[light];
  return (
    <span className={cn("inline-flex min-w-0 items-center gap-1.5 text-xs text-fg-2", className)} title={text}>
      <StatusDot light={light} />
      <span className={cn("truncate", light === "red" && "text-bad-ink", light === "yellow" && "text-warn-ink")}>{text}</span>
    </span>
  );
}

/**
 * Thin labelled bar for CPU / memory / disk. Satin metal, so that colour appears only when it
 * matters (≥ 90 %). `stale`: the last value before the device went offline.
 */
export function MetricBar({ label, value, detail, stale }: { label: string; value: number | null; detail?: string; stale?: boolean }) {
  const v = value == null ? null : Math.max(0, Math.min(100, value));
  const high = v != null && v >= 90 && !stale;
  return (
    <div className="min-w-0" title={stale ? `${label}：离线前最后一次的数值` : undefined}>
      <div className="mb-1.5 flex items-baseline justify-between gap-2 text-[11px] leading-4">
        <span className="text-fg-3">{label}</span>
        <span className={cn("tnum truncate font-medium", high ? "text-warn-ink" : stale ? "text-fg-3" : "text-fg-1")}>
          {v == null ? "—" : `${Math.round(v)}%`}
          {detail ? <span className="ml-1.5 font-normal text-fg-3">{detail}</span> : null}
        </span>
      </div>
      <div className="h-[5px] overflow-hidden rounded-full bg-surface-4/80 shadow-[inset_0_1px_1px_var(--shade-1)]">
        <div
          className={cn("h-full w-full origin-left rounded-full transition-transform duration-300 ease-out", high ? "bg-warn" : stale ? "bg-fg-4/60" : "bg-[linear-gradient(90deg,var(--meter-lo),var(--meter-hi))]")}
          style={{ transform: `translateX(${(v ?? 0) - 100}%)` }}
        />
      </div>
    </div>
  );
}

/** `server`: what the owner calls the server that carries or passes on the data. */
export function pathText(p: PathKind | null | undefined, server: string, nameOf?: (id: string) => string): string {
  if (!p) return "未知";
  switch (p.kind) {
    case "direct":
      return "直连";
    case "member":
      return p.via ? `经 ${nameOf ? nameOf(p.via) : p.via}` : "经自己的设备";
    case "public_relay":
      return `经 ${relayName(p)}`;
    case "fallback":
      return `经 ${server}`;
    case "unreachable":
      return "不通";
  }
}

export function PathChip({ path, nameOf, deskOnly, className }: { path: PathKind | null | undefined; nameOf?: (id: string) => string; deskOnly?: boolean; className?: string }) {
  const server = useServerName();
  const kind = deskOnly ? "desk" : (path?.kind ?? "unknown");
  const tone = {
    direct: "text-ok-ink bg-ok/12",
    member: "text-cool-ink bg-cool/14",
    public_relay: "text-warn-ink bg-warn/12",
    fallback: "text-warn-ink bg-warn/20",
    unreachable: "text-bad-ink bg-bad/12",
    desk: "text-fg-2 bg-surface-4/70",
    unknown: "text-fg-3 bg-surface-4/50",
  }[kind];
  const text = deskOnly ? `经 ${server}` : pathText(path, server, nameOf);
  const title = {
    direct: "直连：两台设备直接传",
    member: `${text} 中转`,
    public_relay: `${text} 中转（公益节点${path?.kind === "public_relay" && path.uri ? ` ${path.uri}` : ""}）`,
    fallback: `别的路都不通，由 ${server} 转发`,
    unreachable: text,
    desk: `不走道路，由 ${server} 传话和传小文件`,
    unknown: text,
  }[kind];
  return (
    <span className={cn("inline-flex h-5 max-w-full min-w-0 items-center rounded-full px-2 text-[11px] font-medium", tone, className)} title={title}>
      <span className="truncate">{text}</span>
    </span>
  );
}

const KIND_ICON: Record<DeviceKind, LucideIcon> = {
  computer: Laptop,
  server: Server,
  phone: Smartphone,
  browser: Monitor,
  storage: HardDrive,
};

export function kindIcon(kind: DeviceKind, platform?: Platform): LucideIcon {
  if (kind === "server" && platform === "linux") return Cloud;
  return KIND_ICON[kind] ?? Laptop;
}

/** Avatar: the uploaded image, or initials on enamel in a hue of the device's own. */
export function DeviceAvatar({ device, size = 36, className }: { device: Pick<DeviceView, "device_id" | "meta" | "kind" | "platform">; size?: number; className?: string }) {
  const name = device.meta.name || device.device_id;
  // A picture that cannot be shown falls back to initials, never a broken-image icon.
  const [broken, setBroken] = useState<string | null>(null);
  if (device.meta.avatar && broken !== device.meta.avatar) {
    const src = device.meta.avatar;
    return <img src={src} alt="" width={size} height={size} onError={() => setBroken(src)} className={cn("shrink-0 rounded-[10px] object-cover hairline", className)} style={{ width: size, height: size }} />;
  }
  return (
    <span
      aria-hidden
      className={cn("enamel grid shrink-0 place-items-center rounded-[10px] text-[13px] font-semibold", className)}
      style={{ width: size, height: size, "--hue": hueOf(device.device_id) } as CSSProperties}
    >
      {initials(name)}
    </span>
  );
}
