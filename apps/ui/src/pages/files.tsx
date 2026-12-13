import { FolderOpen, HardDrive } from "lucide-react";
import { useMemo, useState } from "react";
import { useDevices } from "../api/hooks";
import type { DeviceView, FolderRef } from "../api/types";
import { FileBrowser } from "../components/file-browser";
import { PageHeader } from "../components/shell";
import { DeviceAvatar, StatusDot } from "../components/status";
import { Empty, Skeleton } from "../components/ui/primitives";
import { cn } from "../lib/utils";

function shelfOf(d: DeviceView): FolderRef | null {
  if (d.viewer_capabilities.includes("files.depot")) return { kind: "depot" };
  if (d.viewer_capabilities.includes("files.public")) return { kind: "public" };
  return null;
}

/** Shelves of every device this viewer may use, side by side (plan §16.2 文件). */
export function FilesPage() {
  const { data: devices, isLoading } = useDevices();
  const shelves = useMemo(
    () =>
      (devices ?? [])
        .filter((d) => d.status === "active" && shelfOf(d))
        .sort((a, b) => Number(!!shelfOf(b) && shelfOf(b)!.kind === "depot") - Number(!!shelfOf(a) && shelfOf(a)!.kind === "depot")),
    [devices],
  );
  const [selected, setSelected] = useState<string | null>(null);
  const current = shelves.find((d) => d.device_id === selected) ?? shelves[0];
  const nameOf = useMemo(() => {
    const m = new Map((devices ?? []).map((d) => [d.device_id, d.meta.name || d.device_id]));
    return (id: string) => m.get(id) ?? id;
  }, [devices]);

  return (
    <>
      <PageHeader title="文件" subtitle="各台设备的公共文件夹和仓库。拖进来就能放；只能删自己放的。" />
      {isLoading ? (
        <Skeleton className="h-96" />
      ) : shelves.length === 0 ? (
        <Empty icon={<FolderOpen />} title="还没有可用的文件夹" />
      ) : (
        <div className="grid gap-4 lg:grid-cols-[260px_1fr]">
          <nav className="flex gap-2 overflow-x-auto pb-1 lg:flex-col lg:overflow-visible">
            {shelves.map((d) => {
              const active = current?.device_id === d.device_id;
              const shelf = shelfOf(d)!;
              return (
                <button
                  key={d.device_id}
                  onClick={() => setSelected(d.device_id)}
                  className={cn(
                    "pressable flex shrink-0 items-center gap-2.5 rounded-[12px] px-3 py-2.5 text-left hairline",
                    active ? "border-accent/40 bg-accent-soft" : "bg-surface-2 hover:bg-surface-3",
                  )}
                >
                  <DeviceAvatar device={d} size={28} />
                  <div className="min-w-0">
                    <p className="truncate text-[13px] font-medium text-fg-1">{d.meta.name || d.device_id}</p>
                    <p className="flex items-center gap-1.5 text-[11px] text-fg-3">
                      <StatusDot light={d.light} className="size-1.5" />
                      {shelf.kind === "depot" ? (
                        <>
                          <HardDrive className="size-3" />仓库
                        </>
                      ) : (
                        "公共文件夹"
                      )}
                    </p>
                  </div>
                </button>
              );
            })}
          </nav>
          {current ? <FileBrowser key={current.device_id} device={current} folder={shelfOf(current)!} nameOf={nameOf} /> : null}
        </div>
      )}
    </>
  );
}
