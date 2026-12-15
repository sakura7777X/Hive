/**
 * The compact app (plan §14.3, §16.3): a complete small tool with three pages —
 * 连接, 文件, 申请. It is designed as its own product, not a cut-down dashboard; no page
 * mentions anything it cannot do.
 */
import { useQuery } from "@tanstack/react-query";
import { CircleCheck, CircleDashed, Link2, Send } from "lucide-react";
import { useState } from "react";
import { useAction, useBackend, useInbox, useViewer } from "../api/hooks";
import { FileBrowser } from "../components/file-browser";
import { PageHeader } from "../components/shell";
import { Badge, Button, Card, CardHeader, Empty, Skeleton, Textarea } from "../components/ui/primitives";
import { timeAgo } from "../lib/utils";

function useLocalStatus() {
  const backend = useBackend();
  return useQuery({ queryKey: ["local-status"], queryFn: () => backend.local!.status(), refetchInterval: 5000, enabled: !!backend.local });
}

export function ConnectionPage() {
  const { data: s, isLoading } = useLocalStatus();
  const { data: me } = useViewer();
  if (isLoading || !s) return <Skeleton className="h-64 rounded-card" />;
  const line = s.road?.networks[0];
  const connected = !!line?.running && line.peers.length > 0;
  return (
    <>
      <PageHeader title="连接" />
      <Card className="overflow-hidden">
        <div className="flex flex-col items-center gap-5 px-6 py-14 text-center">
          <span className={`grid size-[72px] place-items-center rounded-full ${connected ? "bg-ok/14 text-ok-ink" : "raised text-fg-3"}`}>
            {connected ? <CircleCheck className="size-9" strokeWidth={1.75} /> : <CircleDashed className="size-9 animate-spin-fast [animation-duration:3s]" strokeWidth={1.75} />}
          </span>
          <div className="max-w-full">
            <h2 className="text-[22px] leading-snug font-semibold tracking-[-0.015em] text-balance wrap-anywhere">{connected ? `已连接到 ${s.manager_name ?? "管理设备"}` : "正在连接…"}</h2>
            <p className="mt-1.5 text-[13px] text-fg-2">{me?.name ?? s.device_id}</p>
          </div>
        </div>
        <dl className="grid grid-cols-2 gap-4 border-t border-line px-6 py-4 text-[13px] font-medium sm:grid-cols-3">
          <div>
            <dt className="text-xs font-normal text-fg-3">本机地址</dt>
            <dd className="tnum mt-0.5">{line?.ipv4 ?? "—"}</dd>
          </div>
          <div>
            <dt className="text-xs font-normal text-fg-3">延迟</dt>
            <dd className="tnum mt-0.5">{line?.peers[0]?.latency_ms != null ? `${line.peers[0].latency_ms} ms` : "—"}</dd>
          </div>
          <div>
            <dt className="text-xs font-normal text-fg-3">版本</dt>
            <dd className="tnum mt-0.5">{s.agent_version}</dd>
          </div>
        </dl>
      </Card>
    </>
  );
}

export function CompactFilesPage() {
  const { data: me } = useViewer();
  const { data: s } = useLocalStatus();
  const managerId = s?.road?.networks[0]?.peers[0]?.device ?? null;
  if (!me) return <Skeleton className="h-64" />;
  return (
    <>
      <PageHeader title="文件" subtitle="和管理设备互相传文件。只能删除自己放的。" />
      <div className="grid gap-4">
        {managerId ? (
          <FileBrowser
            device={{ device_id: managerId, meta: { name: s?.manager_name ?? "管理设备", note: "" } }}
            folder={{ kind: "client", c: me.device_id }}
            title={`与 ${s?.manager_name ?? "管理设备"} 的共享夹`}
          />
        ) : null}
        <FileBrowser device={{ device_id: me.device_id, meta: { name: "我的收件箱", note: "" } }} folder={{ kind: "inbox" }} title="我的收件箱" />
      </div>
    </>
  );
}

export function RequestsPage() {
  const backend = useBackend();
  const { data: s } = useLocalStatus();
  const { data: history } = useInbox();
  const [text, setText] = useState("");
  const managerId = s?.road?.networks[0]?.peers[0]?.device ?? null;
  const send = useAction(() => backend.request(managerId!, { kind: "application", text: text.trim() }, ""), {
    success: "已发送",
    invalidate: [["inbox"]],
  });
  return (
    <>
      <PageHeader title="申请" subtitle="需要什么就写下来，管理设备会看到。" />
      <div className="grid max-w-2xl gap-4">
        <Card>
          <CardHeader title="新申请" hint="例如：请取走收件箱里的报告；需要更多磁盘空间；请重启我。" action={<Send className="size-4 text-fg-4" />} />
          <div className="px-5 pb-5">
            <Textarea value={text} onChange={(e) => setText(e.target.value)} placeholder="写下你的申请" maxLength={500} />
            <div className="mt-3 flex items-center justify-between">
              <span className="tnum text-xs text-fg-3">{text.length} / 500</span>
              <Button variant="primary" disabled={!managerId || text.trim().length < 2 || send.isPending} onClick={() => send.mutate(undefined, { onSuccess: () => setText("") })}>
                发送
              </Button>
            </div>
          </div>
        </Card>
        <Card>
          <CardHeader title="之前的申请" />
          {(history ?? []).length === 0 ? (
            <Empty icon={<Link2 />} title="还没有申请" />
          ) : (
            <ul className="divide-y divide-line border-t border-line">
              {(history ?? []).map((i) => (
                <li key={i.id} className="flex items-start justify-between gap-3 px-5 py-3">
                  <p className="min-w-0 text-[13px] leading-relaxed text-fg-1 wrap-anywhere">{i.request.kind.kind === "application" ? i.request.kind.text : i.request.reason}</p>
                  <div className="flex shrink-0 flex-col items-end gap-1">
                    <Badge tone={i.state === "approved" ? "ok" : i.state === "denied" ? "bad" : "neutral"}>{{ pending: "等待中", approved: "已处理", denied: "已拒绝", expired: "已过期" }[i.state]}</Badge>
                    <span className="tnum text-xs text-fg-3">{timeAgo(i.received_at)}</span>
                  </div>
                </li>
              ))}
            </ul>
          )}
        </Card>
      </div>
    </>
  );
}
