import { useInfiniteQuery } from "@tanstack/react-query";
import { Activity } from "lucide-react";
import { useMemo, useState } from "react";
import { useBackend, useDevices } from "../api/hooks";
import type { AuditEvent, AuditKind } from "../api/types";
import { type ActivityEmpty, ActivityList, KIND_LABEL } from "../components/activity-list";
import { PageHeader } from "../components/shell";
import { Button, Card, Empty, Skeleton } from "../components/ui/primitives";
import { cn } from "../lib/utils";

const PAGE_SIZE = 50;

const FILTERS: { label: string; kinds: AuditKind[] | null }[] = [
  { label: "全部", kinds: null },
  { label: "命令", kinds: ["exec", "shell"] },
  { label: "文件", kinds: ["file_put", "file_get", "file_delete"] },
  { label: "授权", kinds: ["grant_create", "grant_revoke", "request_submit", "request_decide"] },
  { label: "安全", kinds: ["revoke", "restore", "ban", "unban", "login_failed", "denied", "rekey", "road_ports"] },
];

export function ActivityPage() {
  const backend = useBackend();
  const [device, setDevice] = useState("");
  const [filter, setFilter] = useState(0);
  const { data, isLoading, isError, error, fetchNextPage, hasNextPage, isFetchingNextPage, refetch } = useInfiniteQuery({
    queryKey: ["activity", { device: device || undefined }],
    initialPageParam: undefined as number | undefined,
    queryFn: ({ pageParam }) => backend.activity({ device: device || undefined, before: pageParam, limit: PAGE_SIZE }),
    getNextPageParam: (lastPage) => lastPage.next_before ?? undefined,
  });
  const { data: devices } = useDevices();
  const nameOf = useMemo(() => {
    const m = new Map((devices ?? []).map((d) => [d.device_id, d.meta.name || d.device_id]));
    return (id: string) => m.get(id) ?? id;
  }, [devices]);
  const allEvents = useMemo(() => {
    const seen = new Set<number>();
    const out: AuditEvent[] = [];
    for (const page of data?.pages ?? []) {
      for (const ev of page.events) {
        if (seen.has(ev.seq)) continue;
        seen.add(ev.seq);
        out.push(ev);
      }
    }
    return out;
  }, [data]);
  const kinds = FILTERS[filter].kinds;
  const events = useMemo(() => allEvents.filter((e) => !kinds || kinds.includes(e.kind)), [allEvents, kinds]);
  const hasFilter = filter !== 0 || device !== "";
  const clearFilters = () => {
    setFilter(0);
    setDevice("");
  };
  const selectedDeviceLabel = device ? nameOf(device) : "所有设备";
  const emptyState: ActivityEmpty | undefined = hasFilter
    ? hasNextPage
      ? {
          title: "已加载的记录里没有符合条件的活动",
          hint: `已查看最近 ${allEvents.length.toLocaleString("zh-CN")} 条记录，更早的记录中可能还有匹配项。`,
          action: (
            <div className="flex flex-wrap items-center justify-center gap-2">
              <Button size="sm" variant="secondary" disabled={isFetchingNextPage} onClick={() => void fetchNextPage()}>
                {isFetchingNextPage ? "正在加载…" : "继续加载更早的记录"}
              </Button>
              <Button size="sm" variant="ghost" onClick={clearFilters}>
                清除筛选
              </Button>
            </div>
          ),
        }
      : {
          title: "没有符合条件的活动",
          hint: allEvents.length > 0 ? "当前筛选下没有匹配的记录。" : "这台设备暂时没有活动记录。",
          action: (
            <Button size="sm" variant="secondary" onClick={clearFilters}>
              清除筛选
            </Button>
          ),
        }
    : undefined;
  const pageCount = data?.pages.length ?? 0;
  const showFooterBar = events.length > 0 && (hasNextPage || pageCount > 1);

  return (
    <>
      <PageHeader title="活动" subtitle="谁对谁做了什么。每条记录都带上一条的指纹，删改看得出来。" />
      <div className="mb-4 flex flex-wrap items-center gap-2">
        {FILTERS.map((f, i) => (
          <button
            key={f.label}
            type="button"
            aria-pressed={filter === i}
            onClick={() => setFilter(i)}
            className={cn(
              "pressable min-h-8 shrink-0 whitespace-nowrap rounded-[10px] px-3 py-1 text-[13px]",
              filter === i ? "bg-accent-soft text-accent-text" : "bg-surface-2 text-fg-2 hairline hover:bg-surface-3",
            )}
          >
            {f.label}
          </button>
        ))}
        <select
          value={device}
          onChange={(e) => setDevice(e.target.value)}
          title={selectedDeviceLabel}
          className="h-8 w-full min-w-0 max-w-full truncate rounded-[10px] bg-surface-2 px-2.5 text-[13px] text-fg-2 hairline focus:outline-none sm:ml-auto sm:w-auto sm:max-w-60"
          aria-label="按设备筛选"
        >
          <option value="">所有设备</option>
          {(devices ?? []).map((d) => (
            <option key={d.device_id} value={d.device_id}>
              {d.meta.name || d.device_id}
            </option>
          ))}
        </select>
      </div>
      <Card>
        {isLoading ? (
          <div className="p-5">
            <Skeleton className="h-64" />
          </div>
        ) : isError && allEvents.length === 0 ? (
          <Empty
            icon={<Activity />}
            title="暂时读不到活动记录"
            hint={error instanceof Error ? error.message : undefined}
            action={
              <Button size="sm" variant="secondary" onClick={() => void refetch()}>
                重试
              </Button>
            }
          />
        ) : (
          <>
            <ActivityList events={events} nameOf={nameOf} empty={emptyState} />
            {showFooterBar ? (
              <div className="flex flex-wrap items-center justify-between gap-2 border-t border-line px-4 py-3 text-xs text-fg-3 sm:px-5">
                <span className="tnum">
                  {filter === 0
                    ? `已显示 ${events.length.toLocaleString("zh-CN")} 条${hasNextPage ? "（还有更早的记录）" : "，已到最早"}`
                    : `当前筛选命中 ${events.length.toLocaleString("zh-CN")} 条（已加载 ${allEvents.length.toLocaleString("zh-CN")} 条）`}
                </span>
                {hasNextPage ? (
                  <Button size="sm" variant="secondary" disabled={isFetchingNextPage} onClick={() => void fetchNextPage()}>
                    {isFetchingNextPage ? "正在加载…" : "加载更早的记录"}
                  </Button>
                ) : null}
              </div>
            ) : null}
          </>
        )}
      </Card>
      <p className="mt-3 text-[11px] leading-relaxed text-fg-3">类型：{Object.values(KIND_LABEL).join("、")}</p>
    </>
  );
}
