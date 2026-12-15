import { CheckCheck, Clock, Inbox as InboxIcon, ShieldAlert, X } from "lucide-react";
import { useMemo, useState } from "react";
import { toast } from "sonner";
import { useAction, useBackend, useDevices, useHolds, useInbox, useViewer } from "../api/hooks";
import type { Capability, HeldItem, InboxItem, RoadAdmission } from "../api/types";
import { PageHeader } from "../components/shell";
import { Badge, Button, Card, CardHeader, Dialog, DialogClose, DialogContent, Empty, Segmented, Skeleton, Tabs, TabsContent, TabsList } from "../components/ui/primitives";
import { humanDuration, timeAgo } from "../lib/utils";

const SCOPE_LABEL: Record<string, string> = {
  "files.read": "读文件",
  "files.write": "写文件",
  "files.public": "公共文件夹",
  exec: "执行命令",
  shell: "终端",
};

const TTLS = [
  { label: "30 分钟", secs: 1800 },
  { label: "2 小时", secs: 7200 },
  { label: "今天", secs: 12 * 3600 },
];

function deviceLabel(names: Map<string, string>, id: string | null | undefined, fallback: string): string {
  if (!id) return fallback;
  const name = names.get(id)?.trim();
  return name || id;
}

function rekeyActionText(admission: RoadAdmission | null | undefined): string {
  if (admission === "shared") return "要换锁并切换为共享密码";
  if (admission === "credential") return "要换锁并切换为过路卡";
  return "要给全网换锁";
}

function holdConfirmCopy(item: HeldItem, names: Map<string, string>): { title: string; description: string } {
  if (item.kind === "revocation") {
    const target = deviceLabel(names, item.target, "该设备");
    return {
      title: "确认放行吊销？",
      description: `放行后，${target} 会立刻失去入网和访问权限，之后只能用房产证找回。`,
    };
  }
  if (item.admission === "shared") {
    return {
      title: "确认放行换锁？",
      description: "放行后会立刻给全网换一把新锁并切换为共享密码，在线设备断开几秒后自动连回；离线设备回来时会自动领新配置。",
    };
  }
  if (item.admission === "credential") {
    return {
      title: "确认放行换锁？",
      description: "放行后会立刻给全网换一把新锁并切换为过路卡，等你的服务器先换上新锁后再给每台设备发新卡。",
    };
  }
  return {
    title: "确认放行换锁？",
    description: "放行后会立刻给全网换一把新锁，在线设备断开几秒后自动连回；离线设备回来时会自动领新配置。",
  };
}

function HeldSection() {
  const backend = useBackend();
  const { data: viewer } = useViewer();
  const isOwner = viewer?.role === "X";
  const { data: holds } = useHolds(isOwner);
  const { data: devices } = useDevices();
  const [confirming, setConfirming] = useState<HeldItem | null>(null);
  const [busyId, setBusyId] = useState<number | null>(null);

  const names = useMemo(() => {
    const m = new Map<string, string>();
    for (const d of devices ?? []) m.set(d.device_id, d.meta.name);
    return m;
  }, [devices]);

  const act = useAction(({ id, release }: { id: number; release: boolean }) => backend.releaseHold(id, release), {
    invalidate: [["holds"], ["summary"], ["devices"]],
  });

  if (!isOwner || !holds || holds.length === 0) return null;

  const submit = (item: HeldItem, release: boolean) => {
    setBusyId(item.id);
    act.mutate(
      { id: item.id, release },
      {
        onSuccess: () => {
          toast.success(release ? "已放行" : "已不放行");
          setConfirming((cur) => (cur?.id === item.id ? null : cur));
        },
        onSettled: () => setBusyId((cur) => (cur === item.id ? null : cur)),
      },
    );
  };

  const dialogCopy = confirming ? holdConfirmCopy(confirming, names) : null;
  const confirmReason = confirming?.reason?.trim();

  return (
    <Card className="mb-7">
      <CardHeader
        title={
          <span className="inline-flex items-center gap-2">
            待你放行
            <Badge tone="warn" className="shrink-0 whitespace-nowrap">{holds.length.toLocaleString("zh-CN")}</Badge>
          </span>
        }
        hint="一小时内这类操作太多，先拦下来等你确认"
        action={<ShieldAlert className="size-4 shrink-0 text-warn-ink" />}
      />
      <ul className="divide-y divide-line border-t border-line">
        {holds.map((item) => {
          const actor = deviceLabel(names, item.requested_by, "管理节点");
          const target = deviceLabel(names, item.target, "未知设备");
          const reason = item.reason?.trim();
          const pending = act.isPending && busyId === item.id;
          return (
            <li key={item.id} className="px-5 py-4">
              <div className="flex flex-col gap-3 sm:flex-row sm:items-start sm:justify-between">
                <div className="min-w-0 flex-1">
                  <p className="text-[13px] leading-relaxed text-fg-1 [overflow-wrap:anywhere]">
                    <span className="font-semibold">{actor}</span>
                    {item.kind === "revocation" ? (
                      <>
                        <span className="text-fg-3"> 要吊销 </span>
                        <span className="font-semibold">{target}</span>
                        {reason ? <span className="text-fg-2">（原因：{reason}）</span> : null}
                      </>
                    ) : (
                      <span className="text-fg-3"> {rekeyActionText(item.admission)}</span>
                    )}
                  </p>
                  <p className="tnum mt-1.5 text-xs text-fg-3">
                    #{item.id}
                    {item.held_at ? ` · ${timeAgo(item.held_at)}` : ""}
                  </p>
                </div>
                <div className="flex shrink-0 justify-end gap-2">
                  <Button size="sm" variant="ghost" onClick={() => submit(item, false)} disabled={pending}>
                    <X />不放行
                  </Button>
                  <Button size="sm" variant="primary" onClick={() => setConfirming(item)} disabled={pending}>
                    <CheckCheck />放行
                  </Button>
                </div>
              </div>
            </li>
          );
        })}
      </ul>
      <Dialog open={confirming !== null} onOpenChange={(open) => (open ? null : setConfirming(null))}>
        {confirming && dialogCopy ? (
          <DialogContent
            title={dialogCopy.title}
            description={<span className="[overflow-wrap:anywhere]">{dialogCopy.description}</span>}
          >
            {confirming.kind === "revocation" && confirmReason ? (
              <p className="mb-4 max-h-40 overflow-y-auto rounded-[10px] bg-surface-3 px-3 py-2 text-xs leading-relaxed text-fg-2 [overflow-wrap:anywhere]">
                原因：{confirmReason}
              </p>
            ) : null}
            <div className="mt-1 flex justify-end gap-2">
              <DialogClose asChild>
                <Button variant="ghost" disabled={act.isPending}>取消</Button>
              </DialogClose>
              <Button variant="primary" disabled={act.isPending} onClick={() => submit(confirming, true)}>
                确认放行
              </Button>
            </div>
          </DialogContent>
        ) : null}
      </Dialog>
    </Card>
  );
}

function Request({ item }: { item: InboxItem }) {
  const backend = useBackend();
  const req = item.request;
  const asked = req.kind.kind === "access" ? req.kind.ttl_secs : 3600;
  const [ttl, setTtl] = useState(asked);
  const decide = useAction((approve: boolean) => backend.decide(item, { approve, ttlSecs: ttl }), {
    success: "已处理",
    invalidate: [["inbox"], ["summary"]],
  });
  const pending = item.state === "pending";
  // The time asked for, and the shorter ones: the owner can give less, never more.
  const choices = req.kind.kind === "access" ? [...TTLS.filter((t) => t.secs < asked), { label: humanDuration(asked), secs: asked }].map((t) => ({ value: String(t.secs), label: t.label })) : [];
  return (
    <li className="px-5 py-4">
      <div className="flex flex-col gap-4 sm:flex-row sm:items-start">
        <div className="min-w-0 flex-1">
          <p className="text-sm text-fg-1 wrap-anywhere">
            <span className="font-semibold">{item.from_name}</span>
            <span className="text-fg-3"> 想在 </span>
            <span className="font-semibold">{item.to_name}</span>
            <span className="text-fg-3"> 上</span>
          </p>
          <div className="mt-2 flex flex-wrap items-center gap-1.5">
            {req.kind.kind === "access" ? (
              <>
                {req.kind.scopes.map((s: Capability) => (
                  <Badge key={s} tone={s === "shell" || s === "exec" ? "warn" : "accent"}>{SCOPE_LABEL[s] ?? s}</Badge>
                ))}
                <Badge>
                  <Clock className="size-3" />
                  申请 {humanDuration(req.kind.ttl_secs)}
                </Badge>
              </>
            ) : (
              <span className="text-[13px] text-fg-2">「{req.kind.text}」</span>
            )}
          </div>
          {req.reason ? <p className="mt-2.5 text-[13px] leading-relaxed text-fg-2 wrap-anywhere">理由：{req.reason}</p> : null}
          <p className="tnum mt-2 text-xs text-fg-3">
            {timeAgo(item.received_at)}
            {item.cc_owner ? " · 抄送给你" : ""}
          </p>
        </div>
        {pending ? (
          <div className="flex shrink-0 flex-col gap-3 sm:items-end">
            {choices.length > 1 ? (
              <div className="flex items-center gap-2">
                <span className="text-xs text-fg-3">批准多久</span>
                <Segmented label="批准多久" value={String(ttl)} onChange={(v) => setTtl(Number(v))} items={choices} />
              </div>
            ) : null}
            <div className="flex justify-end gap-2">
              <Button size="sm" variant="ghost" onClick={() => decide.mutate(false)} disabled={decide.isPending}>
                <X />拒绝
              </Button>
              <Button size="sm" variant="primary" onClick={() => decide.mutate(true)} disabled={decide.isPending}>
                <CheckCheck />同意
              </Button>
            </div>
          </div>
        ) : (
          <Badge className="self-start" tone={item.state === "approved" ? "ok" : item.state === "denied" ? "bad" : "neutral"}>
            {{ approved: "已同意", denied: "已拒绝", expired: "已过期", pending: "" }[item.state]}
          </Badge>
        )}
      </div>
    </li>
  );
}

export function InboxPage() {
  const { data, isLoading } = useInbox();
  const [tab, setTab] = useState("pending");
  const pending = (data ?? []).filter((i) => i.state === "pending");
  const done = (data ?? []).filter((i) => i.state !== "pending");
  return (
    <>
      <PageHeader title="待办" subtitle="别人发来的申请。目标 agent 或你，谁先点都算。" />
      <HeldSection />
      <Tabs value={tab} onValueChange={setTab}>
        <TabsList className="mb-4" items={[{ value: "pending", label: <>待处理{pending.length ? <span className="tnum ml-1.5 text-fg-3">{pending.length}</span> : null}</> }, { value: "done", label: "已处理" }]} />
        {isLoading ? (
          <Skeleton className="h-40 rounded-card" />
        ) : (
          <>
            <TabsContent value="pending">
              <Card>{pending.length ? <ul className="divide-y divide-line">{pending.map((i) => <Request key={i.id} item={i} />)}</ul> : <Empty icon={<InboxIcon />} title="没有待处理的申请" hint="有人申请访问时，这里和手机通知都会提醒你。" />}</Card>
            </TabsContent>
            <TabsContent value="done">
              <Card>{done.length ? <ul className="divide-y divide-line">{done.map((i) => <Request key={i.id} item={i} />)}</ul> : <Empty icon={<InboxIcon />} title="还没有处理过的申请" />}</Card>
            </TabsContent>
          </>
        )}
      </Tabs>
    </>
  );
}
