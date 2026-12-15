/**
 * A shelf (公共文件夹 / D 仓库 / 专属夹) on one device: list, upload by drag & drop or picker,
 * download, delete — delete only shows on files you put there yourself (铁律 9).
 */
import { useQuery } from "@tanstack/react-query";
import { ChevronRight, Download, File, Folder, FolderOpen, Trash2, Upload } from "lucide-react";
import { useRef, useState } from "react";
import { toast } from "sonner";
import { useAction, useBackend } from "../api/hooks";
import type { DeviceView, FileEntry, FolderRef } from "../api/types";
import { cn, formatBytes, timeAgo } from "../lib/utils";
import { Button, Card, Empty, Skeleton, Tip } from "./ui/primitives";

function saveBlob(blob: Blob, name: string) {
  const url = URL.createObjectURL(blob);
  const a = document.createElement("a");
  a.href = url;
  a.download = name;
  a.click();
  setTimeout(() => URL.revokeObjectURL(url), 10_000);
}

const FOLDER_NAME: Record<FolderRef["kind"], string> = {
  public: "公共文件夹",
  depot: "仓库",
  inbox: "收件箱",
  client: "专属夹",
};

export function FileBrowser({ device, folder, nameOf, title }: { device: Pick<DeviceView, "device_id" | "meta">; folder: FolderRef; nameOf?: (id: string) => string; title?: string }) {
  const backend = useBackend();
  const [dir, setDir] = useState("");
  const [drag, setDrag] = useState(false);
  const input = useRef<HTMLInputElement>(null);
  const key = ["files", device.device_id, folder, dir];
  const { data, isLoading, error, refetch } = useQuery({ queryKey: key, queryFn: () => backend.listFiles(device.device_id, folder, dir) });

  const del = useAction((e: FileEntry) => backend.deleteFile(device.device_id, folder, e.path), { success: "已删除", invalidate: [["files", device.device_id]] });

  const upload = async (files: File[]) => {
    for (const f of files) {
      const id = toast.loading(`正在上传 ${f.name}…`);
      try {
        const path = dir ? `${dir}/${f.name}` : f.name;
        const r = await backend.upload(device.device_id, folder, path, f);
        toast.success("上传完成", { id, description: r.path !== path ? `同名文件已存在，保存为 ${r.path}` : f.name });
      } catch (err) {
        toast.error("上传失败", { id, description: err instanceof Error ? err.message : String(err) });
      }
    }
    void refetch();
  };

  const download = async (e: FileEntry) => {
    const id = toast.loading(`正在下载 ${e.path}…`);
    try {
      saveBlob(await backend.download(device.device_id, folder, e.path), e.path.split("/").pop() ?? "file");
      toast.success("下载完成", { id });
    } catch (err) {
      toast.error("下载失败", { id, description: err instanceof Error ? err.message : String(err) });
    }
  };

  const crumbs = dir ? dir.split("/") : [];
  const owner = (e: FileEntry) => (e.mine ? "你" : e.owner.kind === "local" ? "机主" : nameOf ? nameOf(e.owner.id) : e.owner.id);

  return (
    <Card
      className={cn("tinted overflow-hidden", drag && "border-accent shadow-[0_0_0_3px_var(--accent-soft)]")}
      onDragOver={(e) => {
        e.preventDefault();
        setDrag(true);
      }}
      onDragLeave={() => setDrag(false)}
      onDrop={(e) => {
        e.preventDefault();
        setDrag(false);
        void upload(Array.from(e.dataTransfer.files));
      }}
    >
      <div className="flex flex-wrap items-center gap-x-3 gap-y-2 border-b border-line px-5 py-3">
        <nav className="flex min-w-0 flex-1 items-center gap-1 text-[13px]">
          <button type="button" className="truncate rounded-[6px] text-sm font-semibold text-fg-1 hover:text-accent-text" onClick={() => setDir("")}>
            {title ?? `${device.meta.name || device.device_id} · ${FOLDER_NAME[folder.kind]}`}
          </button>
          {crumbs.map((c, i) => (
            <span key={i} className="flex min-w-0 items-center gap-1">
              <ChevronRight className="size-3.5 shrink-0 text-fg-4" />
              <button className="truncate text-fg-2 hover:text-fg-1" onClick={() => setDir(crumbs.slice(0, i + 1).join("/"))}>{c}</button>
            </span>
          ))}
        </nav>
        {data?.quota ? (
          <span className="tnum text-xs text-fg-3">已用 {formatBytes(data.quota.used)} / {formatBytes(data.quota.limit)}</span>
        ) : null}
        <input ref={input} type="file" multiple hidden onChange={(e) => e.target.files && void upload(Array.from(e.target.files))} />
        <Button size="sm" variant="primary" onClick={() => input.current?.click()}>
          <Upload />上传
        </Button>
      </div>
      {isLoading ? (
        <div className="space-y-2 p-5">
          {Array.from({ length: 5 }, (_, i) => (
            <Skeleton key={i} className="h-10" />
          ))}
        </div>
      ) : error ? (
        <Empty icon={<FolderOpen />} title="暂时打不开" hint={error instanceof Error ? error.message : undefined} />
      ) : (data?.entries.length ?? 0) === 0 ? (
        <Empty icon={<FolderOpen />} title="这里还是空的" hint="把文件拖到这里，或点右上角上传。只能删除你自己放的文件。" />
      ) : (
        <ul className="@container divide-y divide-line">
          {data!.entries.map((e) => {
            const name = e.path.split("/").pop() ?? e.path;
            return (
              <li key={e.path} className="group flex h-12 items-center gap-3 px-5 tinted hover:bg-surface-3/50">
                {e.is_dir ? <Folder className="size-4 shrink-0 fill-accent-soft text-accent" /> : <File className="size-4 shrink-0 text-fg-4" />}
                {e.is_dir ? (
                  <button className="flex min-w-0 flex-1 text-left text-[13px] text-fg-1 hover:text-accent-text" onClick={() => setDir(e.path)} title={e.path}>
                    <MiddleTruncate text={name} />
                  </button>
                ) : (
                  <span className="flex min-w-0 flex-1 text-[13px] text-fg-1" title={e.path}>
                    <MiddleTruncate text={name} />
                  </span>
                )}
                <span className="hidden w-20 shrink-0 truncate text-xs text-fg-3 @lg:block">{owner(e)}</span>
                <span className="tnum hidden w-20 shrink-0 text-right text-xs text-fg-2 @sm:block">{e.is_dir ? "" : formatBytes(e.size)}</span>
                <span className="tnum hidden w-24 shrink-0 text-right text-xs text-fg-3 @xl:block">
                  {e.expires_at ? `${Math.max(0, Math.ceil((e.expires_at - Date.now() / 1000) / 86400))} 天后清理` : timeAgo(e.modified)}
                </span>
                {/* Two buttons wide on every row, so that the columns line up. */}
                <div className="flex w-[58px] shrink-0 justify-end gap-0.5 transition-opacity duration-150 [@media(hover:hover)]:opacity-0 [@media(hover:hover)]:group-focus-within:opacity-100 [@media(hover:hover)]:group-hover:opacity-100">
                  {!e.is_dir ? (
                    <Tip content="下载">
                      <Button variant="ghost" size="icon-sm" aria-label="下载" onClick={() => void download(e)}>
                        <Download />
                      </Button>
                    </Tip>
                  ) : null}
                  {e.mine ? (
                    <Tip content="删除（你放的）">
                      <Button variant="ghost" size="icon-sm" aria-label="删除" onClick={() => del.mutate(e)}>
                        <Trash2 />
                      </Button>
                    </Tip>
                  ) : null}
                </div>
              </li>
            );
          })}
        </ul>
      )}
    </Card>
  );
}

/**
 * File names differ at the end (version, extension): shorten the middle instead,
 * "Q3 Board Deck — FINAL…by legal].pdf".
 */
function MiddleTruncate({ text }: { text: string }) {
  const chars = [...text];
  if (chars.length <= 24) return <span className="truncate">{text}</span>;
  const tail = chars.slice(-14).join("");
  return (
    <>
      <span className="min-w-0 truncate">{chars.slice(0, -14).join("")}</span>
      <span className="shrink-0 whitespace-pre">{tail}</span>
    </>
  );
}
