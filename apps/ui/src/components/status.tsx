/** Small status pieces: traffic lights, metric bars, path chips, device avatars. */
import { Cloud, HardDrive, Laptop, type LucideIcon, Monitor, Server, Smartphone } from "lucide-react";
import { useState } from "react";
import type { DeviceKind, DeviceView, Light, PathKind, Platform } from "../api/types";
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
        "inline-block size-2 shrink-0 rounded-full",
        LIGHT_COLOR[light],
        light === "green" && "animate-breathe",
        light === "yellow" && "animate-breathe-fast",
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
      <span className={cn("truncate", light === "red" && "text-bad", light === "yellow" && "text-warn")}>{text}</span>
    </span>
  );
}

/** Thin labelled bar for CPU / memory / disk. Colour shifts only when it matters (≥ 90 %). */
export function MetricBar({ label, value, detail }: { label: string; value: number | null; detail?: string }) {
  const v = value == null ? null : Math.max(0, Math.min(100, value));
  const tone = v == null ? "bg-fg-4" : v >= 90 ? "bg-warn" : "bg-accent";
  return (
    <div className="min-w-0">
      <div className="mb-1 flex items-baseline justify-between gap-2 text-[11px]">
        <span className="text-fg-3">{label}</span>
        <span className="tnum truncate text-fg-2">{v == null ? "—" : `${Math.round(v)}%`}{detail ? <span className="ml-1 text-fg-4">{detail}</span> : null}</span>
      </div>
      <div className="h-1 overflow-hidden rounded-full bg-surface-4">
        <div className={cn("h-full rounded-full transition-[width] duration-500 [transition-timing-function:var(--ease-out)]", tone)} style={{ width: `${v ?? 0}%` }} />
      </div>
    </div>
  );
}

export function pathText(p: PathKind | null | undefined, nameOf?: (id: string) => string): string {
  if (!p) return "未知";
  switch (p.kind) {
    case "direct":
      return "直连";
    case "member":
      return p.via ? `经 ${nameOf ? nameOf(p.via) : p.via} 中转` : "经成员中转";
    case "public_relay":
      return "公益中继";
    case "fallback":
      return "兜底中继";
    case "unreachable":
      return "不通";
  }
}

export function PathChip({ path, nameOf, deskOnly }: { path: PathKind | null | undefined; nameOf?: (id: string) => string; deskOnly?: boolean }) {
  const kind = path?.kind ?? "unknown";
  const tone =
    kind === "direct" ? "text-ok bg-ok/10" : kind === "member" ? "text-accent-text bg-accent-soft" : kind === "unreachable" ? "text-bad bg-bad/10" : kind === "unknown" ? "text-fg-3 bg-surface-3" : "text-warn bg-warn/10";
  const text = deskOnly ? "经前台" : pathText(path, nameOf);
  return (
    <span className={cn("inline-flex h-5 max-w-full items-center rounded-full px-2 text-[11px] font-medium", tone)} title={text}>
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

/** Avatar: the uploaded image, or initials on a soft deterministic tint. */
export function DeviceAvatar({ device, size = 36, className }: { device: Pick<DeviceView, "device_id" | "meta" | "kind" | "platform">; size?: number; className?: string }) {
  const name = device.meta.name || device.device_id;
  // A picture that cannot be shown falls back to initials, never a broken-image icon.
  const [broken, setBroken] = useState<string | null>(null);
  if (device.meta.avatar && broken !== device.meta.avatar) {
    const src = device.meta.avatar;
    return <img src={src} alt="" width={size} height={size} onError={() => setBroken(src)} className={cn("shrink-0 rounded-[10px] object-cover hairline", className)} style={{ width: size, height: size }} />;
  }
  const hue = hueOf(device.device_id);
  return (
    <span
      aria-hidden
      className={cn("grid shrink-0 place-items-center rounded-[10px] text-[13px] font-semibold", className)}
      style={{
        width: size,
        height: size,
        background: `linear-gradient(145deg, oklch(0.42 0.06 ${hue}) , oklch(0.3 0.05 ${hue}))`,
        color: `oklch(0.92 0.04 ${hue})`,
        boxShadow: "inset 0 0 0 1px rgb(255 255 255 / 0.08)",
      }}
    >
      {initials(name)}
    </span>
  );
}
