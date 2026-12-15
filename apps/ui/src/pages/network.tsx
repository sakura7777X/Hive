/** Who reaches whom and how, whether the relays are alive, and the standby relay. */
import { Grid3x3, List, Network as NetworkIcon } from "lucide-react";
import { type ReactNode, useCallback, useMemo, useState } from "react";
import { useLocation } from "wouter";
import { useDeviceName, useDevices, useNetwork, useServerName } from "../api/hooks";
import type { Light } from "../api/types";
import { DeviceLinks } from "../components/network/device-links";
import { FallbackCard } from "../components/network/fallback-card";
import { LinkMatrix, ROOMY_MAX } from "../components/network/matrix";
import { RelayNodes } from "../components/network/relay-nodes";
import { WayBar, WayLegend } from "../components/network/ways";
import { PageHeader } from "../components/shell";
import { StatusDot } from "../components/status";
import { Button, Card, CardHeader, Empty, Segmented, Skeleton } from "../components/ui/primitives";
import { type LinkWay, linksByDevice, tally, verdict } from "../lib/network";
import { cn } from "../lib/utils";

type Look = "grid" | "list";
const LOOK_KEY = "hive.net.look";
/** With more devices than this the grid is an overview only, so start with the list. */
const GRID_FIRST_MAX = 20;

const LIGHT: Record<ReturnType<typeof verdict>["tone"], Light> = { ok: "green", warn: "yellow", bad: "red", idle: "gray" };

function Frame({ subtitle, children }: { subtitle: ReactNode; children: ReactNode }) {
  return (
    <>
      <PageHeader title="网络" subtitle={subtitle} />
      {children}
    </>
  );
}

export function NetworkPage() {
  const { data: view, isLoading, error, refetch } = useNetwork();
  const { data: devices } = useDevices();
  const nameOf = useDeviceName();
  const server = useServerName();
  const [, navigate] = useLocation();
  const [picked, setPicked] = useState<Look | null>(() => localStorage.getItem(LOOK_KEY) as Look | null);
  const [narrow] = useState(() => matchMedia("(max-width: 640px)").matches);
  const [only, setOnly] = useState<LinkWay | null>(null);
  const open = useCallback((id: string) => navigate(`/devices/${encodeURIComponent(id)}`), [navigate]);

  const byDevice = useMemo(() => linksByDevice(view?.links ?? []), [view]);
  const linked = useMemo(() => (devices ?? []).filter((d) => byDevice.has(d.device_id)), [devices, byDevice]);

  if (isLoading || (view && !devices)) {
    return (
      <Frame subtitle="正在载入…">
        <Skeleton className="h-96 rounded-card" />
        <div className="mt-4 grid gap-4 lg:grid-cols-2">
          <Skeleton className="h-72 rounded-card" />
          <Skeleton className="h-72 rounded-card" />
        </div>
      </Frame>
    );
  }
  if (!view) {
    return (
      <Frame subtitle="设备之间怎么连，中继是不是都在。">
        <Card>
          <Empty
            icon={<NetworkIcon />}
            title="暂时看不到网络情况"
            hint={error instanceof Error ? error.message : undefined}
            action={
              <Button size="sm" onClick={() => void refetch()}>
                重试
              </Button>
            }
          />
        </Card>
      </Frame>
    );
  }

  const says = verdict(view, server);
  const counts = tally(view.links);
  const filter = only && counts[only] > 0 ? only : null;
  const look: Look = picked ?? (linked.length > GRID_FIRST_MAX || narrow ? "list" : "grid");
  const pick = (v: Look) => {
    setPicked(v);
    localStorage.setItem(LOOK_KEY, v);
  };
  const wide = look === "grid" && linked.length > ROOMY_MAX;
  const away = (devices ?? []).filter((d) => d.status === "active" && d.light === "red").length;

  return (
    <Frame
      subtitle={
        <span className="inline-flex items-center gap-2">
          <StatusDot light={LIGHT[says.tone]} />
          {says.text}
        </span>
      }
    >
      <Card className="mb-4">
        <CardHeader
          title="设备之间"
          hint={view.links.length ? `${view.links.length.toLocaleString("zh-CN")} 对在线设备${away ? `；离线的 ${away} 台没有列出` : ""}` : undefined}
          action={
            view.links.length > 0 ? (
              <Segmented
                label="怎么看"
                value={look}
                onChange={pick}
                items={[
                  { value: "grid", label: "方格图", icon: <Grid3x3 /> },
                  { value: "list", label: "按设备", icon: <List /> },
                ]}
              />
            ) : null
          }
        />
        {view.links.length === 0 ? (
          <Empty icon={<NetworkIcon />} title="还没有连接可看" hint="至少要有两台设备同时在线，这里才会显示它们怎么连。" />
        ) : (
          <>
            <div className="px-5 pb-4">
              <WayBar tally={counts} className="h-2" />
            </div>
            {/* A big grid needs the whole width: its legend goes on top. */}
            <div className={cn("grid gap-x-8 gap-y-4 pb-4", !wide && "lg:grid-cols-[minmax(0,1fr)_272px]")}>
              <div className={cn("order-2 min-w-0", !wide && "lg:order-1")}>
                {look === "grid" ? (
                  <div className="px-5">
                    <LinkMatrix devices={linked} links={view.links} only={filter} nameOf={nameOf} onOpen={open} />
                  </div>
                ) : (
                  <DeviceLinks devices={linked} links={byDevice} only={filter} nameOf={nameOf} onOpen={open} />
                )}
              </div>
              <WayLegend tally={counts} selected={filter} onSelect={setOnly} className={cn("order-1 content-start px-2.5 sm:grid-cols-2", wide ? "lg:grid-cols-3" : "lg:order-2 lg:grid-cols-1 lg:pl-0")} />
            </div>
            <p className="border-t border-line px-5 py-3.5 text-xs leading-relaxed text-fg-3">
              设备之间会一直在后台尝试打洞（不经别人，直接相连）。一旦成功，就自动从中转换成直连，不用手动。
            </p>
          </>
        )}
      </Card>
      <div className="grid items-start gap-4 lg:grid-cols-2">
        <FallbackCard view={view} />
        <RelayNodes nodes={view.nodes} fallback={view.fallback} nameOf={nameOf} />
      </div>
    </Frame>
  );
}
