/**
 * The owner's three switches per agent (plan §11.3): 允许读取我的文件 / 允许往我这里写文件 /
 * 完全访问. Each opens with a duration (1 小时 / 今天 / 直到我关掉), shows a countdown, and
 * "全部收回" takes everything back.
 */
import { useQuery, useQueryClient } from "@tanstack/react-query";
import { KeyRound } from "lucide-react";
import { useEffect, useMemo, useState } from "react";
import { toast } from "sonner";
import { useBackend, useDevices } from "../api/hooks";
import type { Capability, GrantView } from "../api/types";
import { countdown, humanDuration } from "../lib/utils";
import { DeviceAvatar } from "./status";
import { Button, Empty, Popover, PopoverContent, PopoverTrigger, Skeleton, Switch } from "./ui/primitives";

const SWITCHES: { label: string; scopes: Capability[]; hint: string }[] = [
  { label: "允许读取我的文件", scopes: ["files.read"], hint: "可以查看和下载这台电脑上的文件" },
  { label: "允许往我这里写文件", scopes: ["files.write"], hint: "可以放入、修改、删除文件" },
  { label: "完全访问", scopes: ["shell", "files.write"], hint: "包括执行命令。只在需要时打开" },
];

function endOfToday(): number {
  const d = new Date();
  d.setHours(23, 59, 59, 0);
  return Math.max(60, Math.floor((d.getTime() - Date.now()) / 1000));
}

function useNow(every = 1000) {
  const [now, setNow] = useState(() => Date.now() / 1000);
  useEffect(() => {
    const t = setInterval(() => setNow(Date.now() / 1000), every);
    return () => clearInterval(t);
  }, [every]);
  return now;
}

function activeFor(grants: GrantView[], grantee: string, scopes: Capability[], now: number) {
  return grants.find((g) => !g.revoked && g.grant.grantee === grantee && (g.grant.expires_at == null || g.grant.expires_at > now) && scopes.every((s) => g.grant.scopes.includes(s)));
}

export function GrantSwitches({ device }: { device: string }) {
  const backend = useBackend();
  const qc = useQueryClient();
  const now = useNow();
  const { data: devices } = useDevices();
  const { data, isLoading } = useQuery({ queryKey: ["grants", device], queryFn: () => backend.grants(device) });
  const grants = data?.grants ?? [];
  // Agents that could ever be granted something: other people's agents, not the owner's devices.
  const agents = useMemo(() => (devices ?? []).filter((d) => (d.role === "A" || d.role === "B") && d.status === "active"), [devices]);

  const refresh = () => void qc.invalidateQueries({ queryKey: ["grants", device] });

  const open = async (grantee: string, scopes: Capability[], ttl: number | null) => {
    try {
      await backend.createGrant(device, { grantee, scopes, ttlSecs: ttl });
      toast.success("已授权", { description: ttl == null ? "直到你关掉" : `有效 ${humanDuration(ttl)}` });
    } catch (e) {
      toast.error("授权失败", { description: e instanceof Error ? e.message : String(e) });
    }
    refresh();
  };

  const close = async (id: string) => {
    try {
      await backend.revokeGrant(device, id);
      toast.success("已收回");
    } catch (e) {
      toast.error("收回失败", { description: e instanceof Error ? e.message : String(e) });
    }
    refresh();
  };

  if (isLoading) return <div className="p-5"><Skeleton className="h-24" /></div>;
  if (agents.length === 0) return <Empty icon={<KeyRound />} title="还没有可以授权的 agent" />;

  const live = grants.filter((g) => !g.revoked && (g.grant.expires_at == null || g.grant.expires_at > now));
  return (
    <div>
      <ul className="divide-y divide-line">
        {agents.map((a) => (
          <li key={a.device_id} className="px-5 py-4">
            <div className="mb-3 flex items-center gap-2.5">
              <DeviceAvatar device={a} size={28} />
              <span className="text-[13px] font-medium text-fg-1">{a.meta.name || a.device_id}</span>
            </div>
            <div className="grid gap-2 sm:grid-cols-3">
              {SWITCHES.map((s) => {
                const g = activeFor(grants, a.device_id, s.scopes, now);
                return (
                  <div key={s.label} className="flex items-center justify-between gap-3 rounded-[10px] bg-surface-1 px-3 py-2.5 hairline">
                    <div className="min-w-0">
                      <p className="truncate text-[13px] text-fg-1">{s.label}</p>
                      <p className="tnum truncate text-[11px] text-fg-4">
                        {g ? (g.grant.expires_at == null ? "直到你关掉" : `还剩 ${countdown(g.grant.expires_at - now)}`) : s.hint}
                      </p>
                    </div>
                    {g ? (
                      <Switch checked onCheckedChange={() => void close(g.grant.id)} aria-label={`关闭：${s.label}`} />
                    ) : (
                      <Popover>
                        <PopoverTrigger asChild>
                          <span>
                            <Switch checked={false} aria-label={`打开：${s.label}`} />
                          </span>
                        </PopoverTrigger>
                        <PopoverContent className="w-56 p-1.5">
                          <p className="px-2 py-1.5 text-[11px] text-fg-4">开多久？</p>
                          {[
                            { label: "1 小时", ttl: 3600 },
                            { label: "今天之内", ttl: endOfToday() },
                            { label: "直到我关掉", ttl: null },
                          ].map((o) => (
                            <button key={o.label} className="pressable block w-full rounded-[8px] px-2.5 py-2 text-left text-[13px] text-fg-2 hover:bg-surface-3 hover:text-fg-1" onClick={() => void open(a.device_id, s.scopes, o.ttl)}>
                              {o.label}
                            </button>
                          ))}
                        </PopoverContent>
                      </Popover>
                    )}
                  </div>
                );
              })}
            </div>
          </li>
        ))}
      </ul>
      {live.length > 0 ? (
        <div className="flex items-center justify-between border-t border-line px-5 py-3">
          <span className="text-xs text-fg-3">生效中的授权 {live.length} 项</span>
          <Button size="sm" variant="danger" onClick={() => void close("all")}>全部收回</Button>
        </div>
      ) : null}
    </div>
  );
}
