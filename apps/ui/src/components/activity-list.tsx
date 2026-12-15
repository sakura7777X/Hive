import { Activity, Ban, FileDown, FileUp, FileX, KeyRound, LogIn, type LucideIcon, Pencil, Power, RefreshCw, Shield, ShieldAlert, ShieldOff, Terminal, UserPlus } from "lucide-react";
import { type ReactNode, useLayoutEffect, useRef, useState } from "react";
import type { AuditEvent, AuditKind } from "../api/types";
import { cn, formatClock, formatFullClock, humanDuration } from "../lib/utils";
import { Empty } from "./ui/primitives";

const ICON: Partial<Record<AuditKind, LucideIcon>> = {
  exec: Terminal,
  shell: Terminal,
  file_put: FileUp,
  file_get: FileDown,
  file_delete: FileX,
  grant_create: KeyRound,
  grant_revoke: KeyRound,
  request_submit: UserPlus,
  request_decide: Shield,
  enroll: UserPlus,
  badge_issue: Shield,
  revoke: ShieldOff,
  restore: Shield,
  rekey: KeyRound,
  road_ports: Shield,
  disconnect: Power,
  reconnect: Power,
  update: RefreshCw,
  rollback: RefreshCw,
  fallback: ShieldAlert,
  login: LogIn,
  login_failed: LogIn,
  ban: Ban,
  unban: Ban,
  meta_set: Pencil,
  denied: Ban,
};

const RISKY: AuditKind[] = ["revoke", "ban", "denied", "login_failed", "rollback", "disconnect"];

export const KIND_LABEL: Partial<Record<AuditKind, string>> = {
  exec: "执行命令",
  shell: "终端",
  file_put: "放文件",
  file_get: "取文件",
  file_delete: "删文件",
  grant_create: "授权",
  grant_revoke: "收回授权",
  request_submit: "申请",
  request_decide: "审批",
  enroll: "入伙",
  badge_issue: "签发工牌",
  revoke: "吊销",
  restore: "恢复",
  rekey: "换锁",
  disconnect: "断开",
  reconnect: "恢复连接",
  update: "更新",
  rollback: "回滚",
  fallback: "兜底中继",
  login: "登录",
  login_failed: "登录失败",
  ban: "拉黑",
  unban: "解封",
  meta_set: "改名片",
  denied: "被拒绝",
  road_ports: "开放端口",
};

export interface ActivityEmpty {
  title: ReactNode;
  hint?: ReactNode;
  action?: ReactNode;
}

function ActivitySummary({ text, expanded, onToggle }: { text: string; expanded: boolean; onToggle: () => void }) {
  const ref = useRef<HTMLParagraphElement>(null);
  const [clipped, setClipped] = useState(false);
  useLayoutEffect(() => {
    const el = ref.current;
    if (!el || expanded) return;
    const measure = () => setClipped(el.scrollHeight > el.clientHeight + 1);
    measure();
    if (typeof ResizeObserver === "undefined") return;
    const ro = new ResizeObserver(measure);
    ro.observe(el);
    return () => ro.disconnect();
  }, [text, expanded]);
  return (
    <div className="mt-1">
      <p
        ref={ref}
        className={cn(
          "font-mono text-xs leading-relaxed wrap-anywhere",
          expanded ? "whitespace-pre-wrap text-fg-2" : "line-clamp-2 whitespace-pre-line text-fg-3",
        )}
        title={expanded ? undefined : text}
      >
        {text}
      </p>
      {clipped || expanded ? (
        <button
          type="button"
          onClick={onToggle}
          aria-expanded={expanded}
          className="mt-0.5 rounded-[4px] text-xs text-accent-text hover:underline"
        >
          {expanded ? "收起" : "展开完整内容"}
        </button>
      ) : null}
    </div>
  );
}

export function ActivityList({
  events,
  nameOf,
  empty,
}: {
  events: AuditEvent[];
  nameOf?: (id: string) => string;
  empty?: ActivityEmpty;
}) {
  const [expanded, setExpanded] = useState<Set<string>>(() => new Set());
  if (events.length === 0) {
    return <Empty icon={<Activity />} title={empty?.title ?? "还没有活动记录"} hint={empty?.hint} action={empty?.action} />;
  }
  const n = (id: string | null) => (id ? (nameOf ? nameOf(id) : id) : "系统");
  const nowMs = Date.now();
  const nowSec = Math.floor(nowMs / 1000);
  const toggle = (key: string) => {
    setExpanded((prev) => {
      const next = new Set(prev);
      if (next.has(key)) next.delete(key);
      else next.add(key);
      return next;
    });
  };
  return (
    <ol className="divide-y divide-line">
      {events.map((e) => {
        const rowKey = `${e.seq}-${e.hash.slice(0, 8)}`;
        const Icon = ICON[e.kind] ?? Activity;
        const risky = RISKY.includes(e.kind);
        const knownLabel = KIND_LABEL[e.kind];
        const actorName = n(e.actor);
        const targetName = e.target && e.target !== e.actor ? n(e.target) : null;
        const headerText = `${knownLabel ?? `其他操作 (${e.kind})`} · ${actorName}${targetName ? ` → ${targetName}` : ""}`;
        const validTime = Number.isFinite(e.at) && e.at > 0;
        const skewSecs = validTime ? Math.round(e.at - nowSec) : 0;
        const ahead = skewSecs > 60;
        const timeTitle = !validTime
          ? "这条记录缺少有效时间"
          : ahead
            ? `${formatFullClock(e.at)}（比本机快约 ${humanDuration(skewSecs)}，可能是设备时钟未同步）`
            : formatFullClock(e.at);
        const summary = e.summary.trim();
        const isExpanded = expanded.has(rowKey);
        return (
          <li key={rowKey} className="flex items-start gap-3 px-4 py-3.5 sm:px-5">
            <span className={cn("mt-0.5 grid size-8 shrink-0 place-items-center rounded-[10px]", risky ? "bg-warn/12 text-warn-ink" : "bg-surface-3 text-fg-2")}>
              <Icon className="size-3.5" />
            </span>
            <div className="min-w-0 flex-1">
              <div className="flex flex-col gap-0.5 sm:flex-row sm:items-baseline sm:justify-between sm:gap-3">
                {/* Chinese first; actor/target wrap cleanly with <bdi> isolation so long names or raw IDs never hide the target. */}
                <p className="min-w-0 text-[13px] leading-snug text-fg-1 wrap-anywhere" title={headerText}>
                  {knownLabel ? (
                    <span className="font-medium">{knownLabel}</span>
                  ) : (
                    <>
                      <span className="font-medium">其他操作</span>
                      {" "}
                      <code
                        className="rounded bg-surface-3 px-1.5 py-0.5 font-mono text-[11px] font-normal text-fg-3 wrap-anywhere"
                        title={`界面暂未识别的活动类型：${e.kind}`}
                      >
                        {e.kind}
                      </code>
                    </>
                  )}
                  <span className="text-fg-2">
                    {" · "}
                    <bdi>{actorName}</bdi>
                    {targetName ? (
                      <>
                        {" → "}
                        <bdi>{targetName}</bdi>
                      </>
                    ) : null}
                  </span>
                </p>
                <time
                  dateTime={validTime ? new Date(e.at * 1000).toISOString() : undefined}
                  title={timeTitle}
                  className={cn("tnum shrink-0 text-xs whitespace-nowrap", ahead ? "text-warn-ink" : "text-fg-3")}
                >
                  {formatClock(e.at, nowMs)}
                  {ahead ? " · 偏快" : ""}
                </time>
              </div>
              {summary ? <ActivitySummary text={summary} expanded={isExpanded} onToggle={() => toggle(rowKey)} /> : null}
            </div>
          </li>
        );
      })}
    </ol>
  );
}
