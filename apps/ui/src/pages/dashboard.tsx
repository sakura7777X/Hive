import { Globe2, LayoutGrid, Search, ServerOff } from "lucide-react";
import { type ReactNode, lazy, Suspense, useMemo, useState } from "react";
import { Link, useLocation } from "wouter";
import { useDevices, useServerName, useSummary } from "../api/hooks";
import type { DeviceView } from "../api/types";
import { DeviceCard } from "../components/device-card";
import { PageHeader } from "../components/shell";
import { Card, Empty, Input, Segmented, Skeleton } from "../components/ui/primitives";
import { pct } from "../lib/utils";

const ORDER: Record<string, number> = { red: 0, yellow: 1, green: 2, gray: 3 };

// The map brings the world outline and the projection code: load it only when asked for.
const WorldMap = lazy(() => import("../components/world-map").then((m) => ({ default: m.WorldMap })));

/** One reading on the instrument panel; `of` is the quieter total behind it. */
function Stat({ label, value, of, hint }: { label: string; value: string; of?: number; hint: ReactNode }) {
  return (
    <div className="min-w-0 px-5 py-4">
      <p className="truncate text-xs text-fg-3">{label}</p>
      <p className="tnum mt-1 text-[28px] leading-none font-semibold tracking-[-0.03em] text-fg-1">
        {value}
        {of != null ? <span className="ml-1 text-[17px] font-medium tracking-normal text-fg-3">/ {of.toLocaleString("zh-CN")}</span> : null}
      </p>
      <p className="mt-2 truncate text-xs text-fg-3">{hint}</p>
    </div>
  );
}

export function DashboardPage() {
  const { data: devices, isLoading } = useDevices();
  const { data: summary } = useSummary();
  const server = useServerName();
  const [view, setView] = useState<"cards" | "map">(() => (localStorage.getItem("hive.dash.view") as "cards" | "map") ?? "cards");
  const [q, setQ] = useState("");
  const [, navigate] = useLocation();

  const nameOf = useMemo(() => {
    const m = new Map((devices ?? []).map((d) => [d.device_id, d.meta.name || d.device_id]));
    return (id: string) => m.get(id) ?? id;
  }, [devices]);

  const visible = useMemo(() => {
    const list = (devices ?? []).filter((d) => d.status !== "revoked");
    const needle = q.trim().toLowerCase();
    const f = needle ? list.filter((d) => `${d.meta.name} ${d.meta.note} ${d.device_id} ${d.hostname ?? ""}`.toLowerCase().includes(needle)) : list;
    // Problems first, then by name — the owner sees what needs attention at a glance.
    return f.sort((a, b) => ORDER[a.light] - ORDER[b.light] || (a.meta.name || a.device_id).localeCompare(b.meta.name || b.device_id, "zh"));
  }, [devices, q]);

  const stats = useMemo(() => {
    const on = (devices ?? []).filter((d) => d.light === "green" || d.light === "yellow");
    // Average over the devices that report the value; nothing to average is "—", not 0 %.
    const avg = (f: (d: DeviceView) => number | null) => {
      const xs = on.map(f).filter((x): x is number => x != null);
      return xs.length ? xs.reduce((a, b) => a + b, 0) / xs.length : null;
    };
    return {
      cpu: avg((d) => d.metrics?.cpu_pct ?? null),
      mem: avg((d) => (d.metrics?.mem_total ? pct(d.metrics.mem_used, d.metrics.mem_total) : null)),
      direct: on.filter((d) => d.path?.kind === "direct").length,
      on: on.length,
    };
  }, [devices]);

  const setViewPersist = (v: "cards" | "map") => {
    setView(v);
    localStorage.setItem("hive.dash.view", v);
  };

  return (
    <>
      <PageHeader
        title="看板"
        subtitle={
          summary
            ? `${summary.total} 台设备 · ${summary.online} 台在线${summary.fallback.enabled ? ` · ${server} 正在转发` : ""}${summary.road?.rekey ? " · 正在换锁" : ""}`
            : "正在载入…"
        }
        actions={
          <Segmented
            label="怎么看"
            value={view}
            onChange={setViewPersist}
            items={[
              { value: "cards", label: "卡片", icon: <LayoutGrid /> },
              { value: "map", label: "地图", icon: <Globe2 /> },
            ]}
          />
        }
      />

      <Card className="mb-5 grid grid-cols-2 overflow-hidden md:grid-cols-4 md:divide-x md:divide-line max-md:[&>*:nth-child(-n+2)]:border-b max-md:[&>*:nth-child(odd)]:border-r max-md:[&>*]:border-line">
        <Stat
          label="在线设备"
          value={summary ? summary.online.toLocaleString("zh-CN") : "—"}
          of={summary?.total}
          hint={!summary || summary.total === 0 ? "还没有设备" : summary.total > summary.online ? `${(summary.total - summary.online).toLocaleString("zh-CN")} 台不在线` : "全部在线"}
        />
        <Stat label="平均 CPU" value={stats.cpu == null ? "—" : `${Math.round(stats.cpu)}%`} hint="在线设备的平均值" />
        <Stat label="平均内存" value={stats.mem == null ? "—" : `${Math.round(stats.mem)}%`} hint="在线设备的平均值" />
        <Link href="/network" className="tinted hover:bg-surface-3/50 focus-visible:outline-offset-[-3px]">
          <Stat label="直连的设备" value={stats.on ? stats.direct.toLocaleString("zh-CN") : "—"} of={stats.on || undefined} hint={stats.on === 0 ? "还没有在线设备" : stats.direct < stats.on ? `其余靠中转或经 ${server}` : "打洞都成功了"} />
        </Link>
      </Card>

      {view === "map" ? (
        <Suspense fallback={<Skeleton className="aspect-[960/500] w-full rounded-card" />}>
          <WorldMap devices={visible} onOpen={(id) => navigate(`/devices/${encodeURIComponent(id)}`)} />
        </Suspense>
      ) : (
        <>
          {(devices?.length ?? 0) > 6 ? (
            <div className="relative mb-4 sm:max-w-xs">
              <Search className="pointer-events-none absolute top-1/2 left-3 size-4 -translate-y-1/2 text-fg-4" />
              <Input value={q} onChange={(e) => setQ(e.target.value)} placeholder="搜索设备" className="h-9 pl-9" aria-label="搜索设备" />
            </div>
          ) : null}
          {isLoading ? (
            <div className="grid grid-cols-[repeat(auto-fill,minmax(min(100%,300px),1fr))] gap-4">
              {Array.from({ length: 6 }, (_, i) => (
                <Skeleton key={i} className="h-[154px] rounded-card" />
              ))}
            </div>
          ) : visible.length === 0 ? (
            <Card>
              <Empty icon={<ServerOff />} title={q ? "没有找到匹配的设备" : "还没有设备"} hint={q ? "换个关键词试试。" : "让主 agent 发一个邀请码，新设备用它加入后会出现在这里。"} />
            </Card>
          ) : (
            <div className="grid grid-cols-[repeat(auto-fill,minmax(min(100%,300px),1fr))] gap-4">
              {visible.map((d) => (
                <DeviceCard key={d.device_id} device={d} nameOf={nameOf} onOpen={() => navigate(`/devices/${encodeURIComponent(d.device_id)}`)} />
              ))}
            </div>
          )}
        </>
      )}
    </>
  );
}
