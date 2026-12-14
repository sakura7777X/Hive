import { useMemo, useState } from "react";
import { useActivity, useDevices } from "../api/hooks";
import type { AuditKind } from "../api/types";
import { ActivityList, KIND_LABEL } from "../components/activity-list";
import { PageHeader } from "../components/shell";
import { Card, Skeleton } from "../components/ui/primitives";

const FILTERS: { label: string; kinds: AuditKind[] | null }[] = [
  { label: "全部", kinds: null },
  { label: "命令", kinds: ["exec", "shell"] },
  { label: "文件", kinds: ["file_put", "file_get", "file_delete"] },
  { label: "授权", kinds: ["grant_create", "grant_revoke", "request_submit", "request_decide"] },
  { label: "安全", kinds: ["revoke", "restore", "ban", "unban", "login_failed", "denied", "rekey", "road_ports"] },
];

export function ActivityPage() {
  const [device, setDevice] = useState("");
  const [filter, setFilter] = useState(0);
  const { data, isLoading } = useActivity({ device: device || undefined });
  const { data: devices } = useDevices();
  const nameOf = useMemo(() => {
    const m = new Map((devices ?? []).map((d) => [d.device_id, d.meta.name || d.device_id]));
    return (id: string) => m.get(id) ?? id;
  }, [devices]);
  const kinds = FILTERS[filter].kinds;
  const events = (data?.events ?? []).filter((e) => !kinds || kinds.includes(e.kind));
  return (
    <>
      <PageHeader title="活动" subtitle="谁对谁做了什么。每条记录都带上一条的指纹，删改看得出来。" />
      <div className="mb-4 flex flex-wrap items-center gap-2">
        {FILTERS.map((f, i) => (
          <button key={f.label} onClick={() => setFilter(i)} className={`pressable h-8 rounded-[10px] px-3 text-[13px] ${filter === i ? "bg-accent-soft text-accent-text" : "bg-surface-2 text-fg-2 hairline hover:bg-surface-3"}`}>
            {f.label}
          </button>
        ))}
        <select value={device} onChange={(e) => setDevice(e.target.value)} className="ml-auto h-8 rounded-[10px] bg-surface-2 px-2.5 text-[13px] text-fg-2 hairline focus:outline-none" aria-label="按设备筛选">
          <option value="">所有设备</option>
          {(devices ?? []).map((d) => (
            <option key={d.device_id} value={d.device_id}>{d.meta.name || d.device_id}</option>
          ))}
        </select>
      </div>
      <Card>{isLoading ? <div className="p-5"><Skeleton className="h-64" /></div> : <ActivityList events={events} nameOf={nameOf} />}</Card>
      <p className="mt-3 text-[11px] text-fg-4">类型：{Object.values(KIND_LABEL).slice(0, 8).join("、")}…</p>
    </>
  );
}
