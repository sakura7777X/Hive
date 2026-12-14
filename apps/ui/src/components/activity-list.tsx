import { Activity, Ban, FileDown, FileUp, FileX, KeyRound, LogIn, type LucideIcon, Power, RefreshCw, Shield, ShieldOff, Terminal, UserPlus } from "lucide-react";
import type { AuditEvent, AuditKind } from "../api/types";
import { cn, formatClock } from "../lib/utils";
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
  login: LogIn,
  login_failed: LogIn,
  ban: Ban,
  unban: Ban,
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

export function ActivityList({ events, nameOf }: { events: AuditEvent[]; nameOf?: (id: string) => string }) {
  if (events.length === 0) return <Empty icon={<Activity />} title="还没有活动记录" />;
  const n = (id: string | null) => (id ? (nameOf ? nameOf(id) : id) : "系统");
  return (
    <ol className="divide-y divide-line">
      {events.map((e) => {
        const Icon = ICON[e.kind] ?? Activity;
        const risky = RISKY.includes(e.kind);
        return (
          <li key={`${e.seq}-${e.hash.slice(0, 8)}`} className="flex items-start gap-3 px-5 py-3">
            <span className={cn("mt-0.5 grid size-7 shrink-0 place-items-center rounded-[8px] bg-surface-3", risky ? "text-warn" : "text-fg-3")}>
              <Icon className="size-3.5" />
            </span>
            <div className="min-w-0 flex-1">
              {/* Chinese first; the raw line (command, path) stays below as detail. */}
              <p className="truncate text-[13px] text-fg-1">
                <span className="font-medium">{KIND_LABEL[e.kind] ?? e.kind}</span>
                <span className="text-fg-3">
                  {" · "}
                  {n(e.actor)}
                  {e.target && e.target !== e.actor ? ` → ${n(e.target)}` : ""}
                </span>
              </p>
              <p className="mt-0.5 truncate font-mono text-[11px] text-fg-4" title={e.summary}>
                {e.summary}
              </p>
            </div>
            <time className="tnum shrink-0 text-[11px] text-fg-4">{formatClock(e.at)}</time>
          </li>
        );
      })}
    </ol>
  );
}
