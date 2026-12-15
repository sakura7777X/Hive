/**
 * App frame: sidebar on wide screens, bottom tab bar on phones (safe areas respected),
 * a quiet top status strip. Navigation items come from the viewer's features only.
 */
import { Activity, Bell, FolderOpen, Inbox, KeyRound, LayoutGrid, Link2, type LucideIcon, Network, Send, Settings, ShieldAlert } from "lucide-react";
import { type ReactNode, useId } from "react";
import { Link, useLocation } from "wouter";
import { useDeviceName, useServerName, useSummary, useViewer } from "../api/hooks";
import type { Feature } from "../api/types";
import { fallbackReason } from "../lib/network";
import { cn, timeAgo } from "../lib/utils";
import { EclipseToggle } from "./eclipse-toggle";
import { Badge, Button, Popover, PopoverContent, PopoverTrigger, Tip } from "./ui/primitives";

interface NavItem {
  href: string;
  label: string;
  icon: LucideIcon;
  feature: Feature;
}

const NAV: NavItem[] = [
  { href: "/", label: "看板", icon: LayoutGrid, feature: "dashboard" },
  { href: "/network", label: "网络", icon: Network, feature: "dashboard" },
  { href: "/connection", label: "连接", icon: Link2, feature: "connection" },
  { href: "/files", label: "文件", icon: FolderOpen, feature: "files" },
  { href: "/inbox", label: "待办", icon: Inbox, feature: "inbox" },
  { href: "/requests", label: "申请", icon: Send, feature: "requests" },
  { href: "/activity", label: "活动", icon: Activity, feature: "activity" },
  { href: "/settings", label: "设置", icon: Settings, feature: "settings" },
];

function Logo({ compact }: { compact?: boolean }) {
  // One id per copy: the logo is drawn in the sidebar and in the phone header, and a
  // gradient referenced from a hidden copy would paint nothing.
  const gradient = `hive-mark-${useId().replace(/:/g, "")}`;
  return (
    <div className="flex items-center gap-2.5 px-1">
      <svg viewBox="0 0 32 32" className="size-7 shrink-0" aria-hidden>
        <defs>
          <linearGradient id={gradient} x1="0" y1="0" x2="1" y2="1">
            <stop offset="0" stopColor="color-mix(in srgb, var(--accent) 70%, var(--metal-hi))" />
            <stop offset="1" stopColor="color-mix(in srgb, var(--accent) 80%, var(--metal-lo))" />
          </linearGradient>
        </defs>
        <path d="M16 2.8 27.4 9.4v13.2L16 29.2 4.6 22.6V9.4z" fill="none" stroke={`url(#${gradient})`} strokeWidth="2" strokeLinejoin="round" />
        <path d="M16 10.2 21 13.1v5.8L16 21.8l-5-2.9v-5.8z" fill={`url(#${gradient})`} opacity="0.9" />
      </svg>
      {compact ? null : <span className="text-base font-semibold tracking-[-0.005em] text-fg-1">Hive</span>}
    </div>
  );
}

function useNav(): NavItem[] {
  const { data: me } = useViewer();
  const features = new Set(me?.features ?? []);
  return NAV.filter((n) => features.has(n.feature));
}

function isActive(location: string, href: string) {
  return href === "/" ? location === "/" || location.startsWith("/devices") : location.startsWith(href);
}

function Sidebar() {
  const [location] = useLocation();
  const items = useNav();
  const { data: summary } = useSummary();
  const { data: me } = useViewer();
  return (
    <aside className="sticky top-0 hidden h-dvh w-[232px] shrink-0 flex-col border-r border-line bg-surface-1 px-3 pb-4 lg:flex">
      {/* As high as the header, so that both make one bar (the desktop app has no other). */}
      <div className="flex h-14 shrink-0 items-center pl-[var(--chrome-start,0px)]">
        <Logo />
      </div>
      <nav className="mt-2 flex flex-col gap-0.5">
        {items.map((it) => {
          const active = isActive(location, it.href);
          return (
            <Link
              key={it.href}
              href={it.href}
              className={cn(
                "pressable group flex h-9 items-center gap-2.5 rounded-[10px] px-2.5 text-[13px] font-medium",
                active ? "raised text-fg-1" : "text-fg-2 hover:bg-surface-3/70 hover:text-fg-1",
              )}
            >
              <it.icon className={cn("size-4", active ? "text-accent" : "text-fg-4 group-hover:text-fg-2")} />
              {it.label}
              {it.feature === "inbox" && summary && summary.pending_inbox > 0 ? (
                <Badge tone="accent" className="ml-auto">{summary.pending_inbox}</Badge>
              ) : null}
            </Link>
          );
        })}
      </nav>
      <div className="satin mt-auto rounded-[14px] p-3">
        <p className="text-[11px] text-fg-3">当前设备</p>
        <p className="mt-0.5 truncate text-[13px] font-medium text-fg-1">{me?.name ?? "—"}</p>
        <p className="truncate text-[11px] text-fg-3">{me?.via === "browser" ? "网页入口" : "本机"}</p>
      </div>
    </aside>
  );
}

function MobileTabBar() {
  const [location] = useLocation();
  const items = useNav();
  const { data: summary } = useSummary();
  const pending = summary?.pending_inbox ?? 0;
  return (
    <nav className="glass safe-bottom fixed inset-x-0 bottom-0 z-40 border-t border-line lg:hidden">
      <div className="mx-auto flex max-w-md px-1.5 pt-1.5">
        {items.map((it) => {
          const active = isActive(location, it.href);
          return (
            <Link key={it.href} href={it.href} className={cn("pressable flex min-h-11 min-w-0 flex-1 flex-col items-center justify-center gap-0.5 rounded-[10px] py-1 text-[10px] font-medium", active ? "text-accent-text" : "text-fg-3")}>
              <span className="relative">
                <it.icon className="size-5" />
                {it.feature === "inbox" && pending > 0 ? (
                  <span className="absolute -right-1.5 -top-1 grid h-3.5 min-w-3.5 place-items-center metal rounded-full px-1 text-[9px] font-semibold leading-none tnum">
                    {pending > 9 ? "9+" : pending}
                  </span>
                ) : null}
              </span>
              {it.label}
            </Link>
          );
        })}
      </div>
    </nav>
  );
}

function Alerts() {
  const { data: summary } = useSummary();
  const nameOf = useDeviceName();
  const alerts = summary?.alerts ?? [];
  return (
    <Popover>
      <PopoverTrigger asChild>
        <Button variant="ghost" size="icon" aria-label="提醒" className="relative">
          <Bell />
          {alerts.length > 0 ? <span className="absolute top-2 right-2 size-1.5 rounded-full bg-warn" /> : null}
        </Button>
      </PopoverTrigger>
      <PopoverContent className="w-80 overflow-hidden p-0">
        <div className="border-b border-line px-4 py-3 text-[13px] font-semibold">最近提醒</div>
        <div className="max-h-80 overflow-y-auto">
          {alerts.length === 0 ? (
            <p className="px-4 py-6 text-center text-xs text-fg-3">一切正常，没有提醒</p>
          ) : (
            alerts.map((a) => (
              <div key={a.id} className="border-b border-line px-4 py-3 last:border-0">
                <p className={cn("text-[13px] font-medium", a.level === "critical" ? "text-bad-ink" : a.level === "warning" ? "text-warn-ink" : "text-fg-1")}>{a.title}</p>
                {a.body ? <p className="mt-0.5 text-xs text-fg-2">{a.body}</p> : null}
                <p className="mt-0.5 text-xs text-fg-3 [overflow-wrap:anywhere]">
                  {a.device ? `${nameOf(a.device)} · ` : ""}
                  {timeAgo(a.at, summary?.server_time)}
                </p>
              </div>
            ))
          )}
        </div>
      </PopoverContent>
    </Popover>
  );
}

/** Thin strip under the title: online count and the fallback relay (plan §12.1). */
export function StatusStrip() {
  const { data: s } = useSummary();
  const server = useServerName();
  if (!s) return null;
  return (
    <div className="flex flex-wrap items-center gap-2">
      <Badge tone={s.online === s.total ? "ok" : "neutral"} className="h-6 px-2.5">
        在线 {s.online}/{s.total}
      </Badge>
      {s.fallback.enabled ? (
        <Tip content={fallbackReason(s.fallback) ?? `别的路都不通，由 ${server} 临时转发`}>
          <Link href="/network">
            <Badge tone="warn" className="h-6 px-2.5">
              <ShieldAlert className="size-3" />{server} 正在转发
            </Badge>
          </Link>
        </Tip>
      ) : null}
      {s.road?.rekey ? (
        <Tip
          content={
            s.road.rekey.state === "waiting_for_vps"
              ? "新锁已经定好，等你的服务器先换上；在这之前其他设备照常用旧锁"
              : "所有设备正在换到新的网络名和密码，在线设备会断开几秒；离线的设备回来时会自动领新配置"
          }
        >
          <Badge tone="warn" className="h-6 px-2.5">
            <KeyRound className="size-3" />
            {s.road.rekey.state === "waiting_for_vps" ? "换锁：等服务器就位" : `正在换锁 ${s.road.rekey.moved.toLocaleString("zh-CN")}/${s.road.rekey.total.toLocaleString("zh-CN")}`}
          </Badge>
        </Tip>
      ) : null}
      {s.pending_inbox > 0 ? (
        <Link href="/inbox">
          <Badge tone="accent" className="h-6 cursor-pointer px-2.5">{s.pending_inbox} 件待办</Badge>
        </Link>
      ) : null}
    </div>
  );
}

export function PageHeader({ title, subtitle, actions }: { title: ReactNode; subtitle?: ReactNode; actions?: ReactNode }) {
  return (
    <div className="mb-6 flex flex-wrap items-end justify-between gap-4">
      <div className="min-w-0">
        <h1 className="text-[26px] leading-tight font-semibold tracking-[-0.02em] text-fg-1">{title}</h1>
        {subtitle ? <div className="mt-1.5 text-[13px] leading-relaxed text-fg-2">{subtitle}</div> : null}
      </div>
      {actions ? <div className="flex items-center gap-2">{actions}</div> : null}
    </div>
  );
}

export function AppShell({ children }: { children: ReactNode }) {
  return (
    <div className="sky flex min-h-dvh">
      <Sidebar />
      <div className="flex min-w-0 flex-1 flex-col">
        <header className="glass safe-top sticky top-0 z-30 border-b border-line">
          {/* The desktop app has no system title bar: the window is dragged by this one, and
              `--chrome-end` is the room for the window's own buttons. */}
          <div data-tauri-drag-region className="flex h-14 items-center justify-between gap-3 px-4 pr-[calc(1rem+var(--chrome-end,0px))] sm:px-6 sm:pr-[calc(1.5rem+var(--chrome-end,0px))] lg:px-8 lg:pr-[calc(2rem+var(--chrome-end,0px))]">
            <div className="pointer-events-none lg:hidden">
              <Logo />
            </div>
            <div className="hidden lg:block">
              <StatusStrip />
            </div>
            <div className="flex items-center gap-3">
              <Alerts />
              <EclipseToggle />
            </div>
          </div>
        </header>
        <main className="mx-auto w-full max-w-[1440px] flex-1 px-4 pt-7 pb-28 sm:px-6 lg:px-8 lg:pb-10">{children}</main>
      </div>
      <MobileTabBar />
    </div>
  );
}
