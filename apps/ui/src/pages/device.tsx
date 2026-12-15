import { ArrowDown, ArrowLeft, Cpu, ImageUp, Network, Pencil, ShieldCheck } from "lucide-react";
import { useMemo, useState } from "react";
import { Link, useLocation } from "wouter";
import { useAction, useBackend, useDevice, useDeviceName, useDevices, useNetwork, useProcesses, useServerName, useViewer } from "../api/hooks";
import type { DeviceView, MetricsPoint, Role } from "../api/types";
import { ActivityList } from "../components/activity-list";
import { AreaChart } from "../components/charts";
import { EditDevice } from "../components/edit-device";
import { FileBrowser } from "../components/file-browser";
import { GrantSwitches } from "../components/grant-switches";
import { PeerGrid } from "../components/network/peers";
import { DeviceAvatar, MetricBar, PathChip, StatusLabel } from "../components/status";
import { Button, Card, CardHeader, Empty, Skeleton, Switch, Tabs, TabsContent, TabsList } from "../components/ui/primitives";
import { linksByDevice, tally, tallyText } from "../lib/network";
import { placeName } from "../lib/places";
import { cn, formatBytes, formatRate, formatUptime, pct, portsText, timeAgo } from "../lib/utils";

function Title({ device, canEdit }: { device: DeviceView; canEdit: boolean }) {
  const [editing, setEditing] = useState(false);
  const { name, note } = device.meta;
  const avatar = <DeviceAvatar device={device} size={52} className="rounded-[14px] text-base" />;
  return (
    <div className="flex min-w-[min(100%,16rem)] flex-1 items-center gap-4">
      {canEdit ? (
        <button type="button" onClick={() => setEditing(true)} className="pressable group relative shrink-0 rounded-[14px]" aria-label="换头像">
          {avatar}
          <span className="absolute inset-0 grid place-items-center rounded-[14px] bg-black/45 text-white opacity-0 transition-opacity duration-150 group-hover:opacity-100 group-focus-visible:opacity-100">
            <ImageUp className="size-5" />
          </span>
        </button>
      ) : (
        avatar
      )}
      <div className="min-w-0 flex-1">
        <div className="flex items-start gap-2">
          {/* The detail page is where the whole name is shown: wrap (two lines at most). */}
          <h1 className="line-clamp-2 text-[26px] leading-tight font-semibold tracking-[-0.02em] wrap-anywhere" title={name || device.device_id}>
            {name || device.device_id}
          </h1>
          {canEdit ? (
            <Button variant="ghost" size="icon-sm" className="shrink-0" aria-label="修改资料" onClick={() => setEditing(true)}>
              <Pencil />
            </Button>
          ) : null}
        </div>
        <p className="mt-1 line-clamp-2 text-[13px] text-fg-2 wrap-anywhere" title={note || undefined}>
          {note || "没有备注"}
        </p>
      </div>
      <EditDevice device={device} open={editing} onOpenChange={setEditing} />
    </div>
  );
}

/** What a permission code stands for. Only the owner sees codes (decision D-26). */
const ROLE_TEXT: Record<Role, string> = {
  X: "你自己的设备",
  A: "总管",
  B: "agent",
  C: "外包机，只认它的上级",
  D: "公共仓库",
  S: "服务器",
};

/** Sends everything about this device through the server, for when a borrowed relay is slow. */
function PreferDesk({ device, server }: { device: DeviceView; server: string }) {
  const backend = useBackend();
  const set = useAction((on: boolean) => backend.setMeta(device.device_id, { prefer_desk: on }), {
    success: "已保存，几秒后生效",
    invalidate: [["devices"], ["device", device.device_id], ["network"]],
  });
  return (
    <label className="flex items-center justify-between gap-6 border-t border-line px-5 py-4">
      <span className="min-w-0">
        <span className="block text-[13px] font-medium text-fg-1 wrap-anywhere">这台设备一律经 {server}</span>
        <span className="mt-1 block text-xs leading-relaxed text-fg-3">中转太慢、太卡时打开：命令、申请和文件都不走道路，改由 {server} 转交。开着时，超过 50 MB 的文件传不了。</span>
      </span>
      <Switch checked={!!device.prefer_desk} disabled={set.isPending} onCheckedChange={(on) => set.mutate(on)} />
    </label>
  );
}

/** How it joins the road (D-24): its own pass card, or a secret it shares. */
function joinText(d: DeviceView, server: string): string {
  if (d.desk_only) return `不组网，只经 ${server}`;
  const j = d.road_join;
  if (!j) return "—";
  const how = j.card_expires != null ? `过路卡 · ${new Date(j.card_expires * 1000).toLocaleDateString("zh-CN")} 到期` : d.role === "C" ? "专线密码" : "网络密码";
  return j.current ? how : `${how} · 还没换上新锁`;
}

/** `wrap` for values that must be read in full (open ports are a security matter). */
function Fact({ label, value, wrap }: { label: string; value: React.ReactNode; wrap?: boolean }) {
  return (
    <div className="min-w-0">
      <dt className="text-xs text-fg-3">{label}</dt>
      <dd className={cn("tnum mt-0.5 text-[13px] font-medium text-fg-1", wrap ? "wrap-anywhere" : "truncate")} title={typeof value === "string" ? value : undefined}>
        {value}
      </dd>
    </div>
  );
}

function Overview({ device, history }: { device: DeviceView; history: MetricsPoint[] }) {
  const m = device.metrics;
  const times = history.map((h) => h.at);
  return (
    <div className="grid gap-4 lg:grid-cols-3">
      <Card className="lg:col-span-2">
        <CardHeader title="CPU 与内存" hint="最近 24 小时" />
        <div className="px-3 pb-4">
          <AreaChart
            times={times}
            max={100}
            height={168}
            format={(v) => `${v.toFixed(0)}%`}
            series={[
              { label: "CPU", color: "var(--series-1)", values: history.map((h) => h.cpu_pct) },
              { label: "内存", color: "var(--series-2)", values: history.map((h) => h.mem_pct) },
            ]}
          />
        </div>
      </Card>
      <Card>
        <CardHeader title="现在" />
        <div className="space-y-4 px-5 pb-5">
          <MetricBar label="CPU" value={m ? m.cpu_pct : null} />
          <MetricBar label="内存" value={m ? pct(m.mem_used, m.mem_total) : null} detail={m ? `${formatBytes(m.mem_used)} / ${formatBytes(m.mem_total)}` : undefined} />
          <MetricBar label="磁盘" value={m ? pct(m.disk_used, m.disk_total) : null} detail={m ? `${formatBytes(m.disk_used)} / ${formatBytes(m.disk_total)}` : undefined} />
          <dl className="grid grid-cols-2 gap-x-4 gap-y-3 pt-1">
            <Fact label="下载" value={formatRate(m?.net_rx_bps)} />
            <Fact label="上传" value={formatRate(m?.net_tx_bps)} />
            <Fact label="已运行" value={formatUptime(m?.uptime_secs)} />
            <Fact label="负载" value={m?.load1 != null ? m.load1.toFixed(2) : "—"} />
          </dl>
        </div>
      </Card>
      <Card className="lg:col-span-3">
        <CardHeader title="流量" hint="最近 24 小时，所有网卡合计" />
        <div className="px-3 pb-4">
          <AreaChart
            times={times}
            format={(v) => formatRate(v)}
            height={110}
            series={[
              { label: "下载", color: "var(--series-1)", values: history.map((h) => h.rx_bps) },
              { label: "上传", color: "var(--series-2)", values: history.map((h) => h.tx_bps) },
            ]}
          />
        </div>
      </Card>
    </div>
  );
}

/** A column that can be sorted; the arrow keeps its place so the numbers do not shift. */
function SortHead({ label, active, onClick }: { label: string; active: boolean; onClick: () => void }) {
  return (
    <th className="px-3 py-1 text-right font-medium" aria-sort={active ? "descending" : "none"}>
      <button type="button" onClick={onClick} className={cn("pressable inline-flex items-center gap-1 rounded-[6px] px-1.5 py-1 hover:text-fg-1", active && "text-fg-1")}>
        {label}
        <ArrowDown className={cn("size-3", !active && "opacity-0")} aria-hidden />
      </button>
    </th>
  );
}

function TaskManager({ id }: { id: string }) {
  const { data, isLoading, error } = useProcesses(id, true);
  const [sort, setSort] = useState<"cpu" | "mem">("cpu");
  const rows = useMemo(() => [...(data ?? [])].sort((a, b) => (sort === "cpu" ? b.cpu_pct - a.cpu_pct : b.mem_bytes - a.mem_bytes)), [data, sort]);
  if (error) return <Empty icon={<Cpu />} title="暂时看不到任务" hint={error instanceof Error ? error.message : undefined} />;
  return (
    <Card className="overflow-hidden">
      <CardHeader title="任务管理器" hint="只看，每 2 秒刷新" />
      <div className="max-h-[560px] overflow-auto">
        <table className="w-full text-[13px]">
          <thead className="sticky top-0 z-10 bg-surface-2 text-left text-xs text-fg-3">
            <tr className="shadow-[inset_0_1px_0_var(--line),inset_0_-1px_0_var(--line)]">
              <th className="px-5 py-2 font-medium">进程</th>
              <th className="px-3 py-2 font-medium">PID</th>
              <SortHead label="CPU" active={sort === "cpu"} onClick={() => setSort("cpu")} />
              <SortHead label="内存" active={sort === "mem"} onClick={() => setSort("mem")} />
              <th className="hidden px-5 py-2 font-medium md:table-cell">用户</th>
            </tr>
          </thead>
          <tbody>
            {isLoading
              ? Array.from({ length: 8 }, (_, i) => (
                  <tr key={i}>
                    <td colSpan={5} className="px-5 py-2">
                      <Skeleton className="h-4" />
                    </td>
                  </tr>
                ))
              : rows.map((p) => (
                  <tr key={p.pid} className="border-b border-line last:border-0 hover:bg-surface-3/50">
                    <td className="max-w-[320px] truncate px-5 py-2 text-fg-1" title={p.cmd ?? p.name}>{p.name}</td>
                    <td className="tnum px-3 py-2 text-fg-3">{p.pid}</td>
                    <td className={cn("tnum px-3 py-2 text-right", p.cpu_pct >= 50 ? "font-medium text-warn-ink" : "text-fg-2")}>{p.cpu_pct.toFixed(1)}%</td>
                    <td className="tnum px-3 py-2 text-right text-fg-2">{formatBytes(p.mem_bytes)}</td>
                    <td className="hidden truncate px-5 py-2 text-fg-3 md:table-cell">{p.user ?? "—"}</td>
                  </tr>
                ))}
          </tbody>
        </table>
      </div>
    </Card>
  );
}

export function DevicePage({ id }: { id: string }) {
  const { data, isLoading, error } = useDevice(id);
  const [tab, setTab] = useState("overview");
  const nameOf = useDeviceName();
  const server = useServerName();
  const { data: me } = useViewer();
  const { data: devices } = useDevices();
  const { data: network } = useNetwork();
  const [, navigate] = useLocation();
  const peers = useMemo(() => linksByDevice(network?.links ?? []).get(id) ?? [], [network, id]);
  if (isLoading) {
    return (
      <div className="space-y-4">
        <Skeleton className="h-16 rounded-card" />
        <Skeleton className="h-32 rounded-card" />
        <Skeleton className="h-72 rounded-card" />
      </div>
    );
  }
  if (error || !data) {
    return <Empty icon={<Cpu />} title="找不到这台设备" hint={error instanceof Error ? error.message : undefined} action={<Button asChild><Link href="/">回到看板</Link></Button>} />;
  }
  const d = data.device;
  const caps = new Set(d.viewer_capabilities);
  const canView = caps.has("view");
  const owner = me?.role === "X";
  const tabs = [
    { value: "overview", label: "概览" },
    ...(network ? [{ value: "links", label: "连接" }] : []),
    ...(canView && d.status === "active" ? [{ value: "tasks", label: "任务管理器" }] : []),
    ...(caps.has("files.public") || caps.has("files.depot") ? [{ value: "files", label: "文件" }] : []),
    { value: "activity", label: "活动" },
    ...(caps.has("grants.manage") ? [{ value: "grants", label: "授权" }] : []),
  ];
  return (
    <div className="animate-fade-up">
      <Link href="/" className="mb-4 inline-flex items-center gap-1 rounded-[6px] text-[13px] tinted text-fg-3 hover:text-fg-1">
        <ArrowLeft className="size-4" />看板
      </Link>
      <div className="mb-6 flex flex-wrap items-center gap-4">
        <Title device={d} canEdit={owner || me?.role === "A"} />
        <div className="ml-auto flex items-center gap-3">
          {d.light === "red" || d.light === "gray" ? null : <PathChip path={d.path} nameOf={nameOf} deskOnly={d.desk_only || d.prefer_desk} />}
          <StatusLabel light={d.light} reason={d.light_reason} />
        </div>
      </div>
      <dl className="satin mb-6 grid grid-cols-2 gap-x-4 gap-y-4 rounded-card px-5 py-4 sm:grid-cols-3 lg:grid-cols-5">
        <Fact label="主机名" value={d.hostname ?? "—"} />
        <Fact label="系统" value={{ linux: "Linux", windows: "Windows", macos: "macOS", ios: "iOS", web: "网页", other: "其他" }[d.platform]} />
        <Fact label="虚拟地址" value={d.ipv4 ?? "—"} />
        <Fact label="版本" value={d.agent_version ? `${d.agent_version}${d.update_available ? ` → ${d.update_available}` : ""}` : "—"} />
        <Fact label="位置" value={d.meta.location ? `${placeName(d.meta.location)}${d.meta.location.auto ? "（按 IP）" : ""}` : "不知道"} />
        <Fact label="最后心跳" value={timeAgo(d.last_seen)} />
        <Fact label="工牌有效期" value={d.badge_valid_until ? new Date(d.badge_valid_until * 1000).toLocaleDateString("zh-CN") : "—"} />
        {owner ? <Fact label="权限" value={`${d.role} · ${ROLE_TEXT[d.role]}`} wrap /> : null}
        <Fact label="入网方式" value={joinText(d, server)} wrap />
        <Fact label="道路上开放的端口" value={portsText(d.open_ports)} wrap />
      </dl>
      <Tabs value={tab} onValueChange={setTab}>
        <TabsList items={tabs} className="mb-5" />
        <TabsContent value="overview">
          <Overview device={d} history={data.history} />
        </TabsContent>
        <TabsContent value="links">
          <Card>
            <CardHeader
              title="和别的设备怎么连"
              hint={peers.length ? `${tallyText(tally(peers), server)}。没打通的会一直在后台再试，成功了自动换成直连。` : undefined}
              action={
                <Button asChild size="sm">
                  <Link href="/network">看全部设备</Link>
                </Button>
              }
            />
            {peers.length ? (
              <PeerGrid links={peers} devices={devices ?? []} nameOf={nameOf} onOpen={(peer) => navigate(`/devices/${encodeURIComponent(peer)}`)} className="px-5 pb-5" />
            ) : (
              <Empty icon={<Network />} title="现在没有连接" hint={d.light === "red" || d.light === "gray" ? "这台设备不在线。它回来以后，这里会显示它怎么连到别的设备。" : "还没有别的在线设备可以连。"} />
            )}
            {owner && me?.can_sign && !d.desk_only && d.status === "active" && d.role !== "C" && d.role !== "S" ? <PreferDesk device={d} server={server} /> : null}
          </Card>
        </TabsContent>
        <TabsContent value="tasks">{tab === "tasks" ? <TaskManager id={d.device_id} /> : null}</TabsContent>
        <TabsContent value="files">
          <FileBrowser device={d} folder={caps.has("files.depot") ? { kind: "depot" } : { kind: "public" }} nameOf={nameOf} />
        </TabsContent>
        <TabsContent value="activity">
          <Card>
            <ActivityList events={data.recent_activity} nameOf={nameOf} />
          </Card>
        </TabsContent>
        <TabsContent value="grants">
          <Card>
            <CardHeader title="谁可以动这台电脑" hint="开关由这台设备自己签名生效，前台改不了。到期自动收回。" action={<ShieldCheck className="size-4 text-fg-4" />} />
            <GrantSwitches device={d.device_id} />
          </Card>
        </TabsContent>
      </Tabs>
    </div>
  );
}
