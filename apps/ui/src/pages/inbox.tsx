import { CheckCheck, Clock, Inbox as InboxIcon, X } from "lucide-react";
import { useState } from "react";
import { useAction, useBackend, useInbox } from "../api/hooks";
import type { Capability, InboxItem } from "../api/types";
import { PageHeader } from "../components/shell";
import { Badge, Button, Card, Empty, Skeleton, Tabs, TabsContent, TabsList } from "../components/ui/primitives";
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
  return (
    <li className="animate-fade-up px-5 py-4">
      <div className="flex flex-wrap items-start gap-3">
        <div className="min-w-0 flex-1">
          <p className="text-[13px] text-fg-1">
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
          {req.reason ? <p className="mt-2 text-[13px] leading-relaxed text-fg-2">理由：{req.reason}</p> : null}
          <p className="mt-1.5 text-[11px] text-fg-4">
            {timeAgo(item.received_at)}
            {item.cc_owner ? " · 抄送给你" : ""}
          </p>
        </div>
        {pending ? (
          <div className="flex flex-col items-end gap-2">
            {req.kind.kind === "access" ? (
              <div className="flex items-center gap-1">
                <span className="mr-1 text-[11px] text-fg-4">批准多久</span>
                {[...TTLS.filter((t) => t.secs < asked), { label: humanDuration(asked), secs: asked }].map((t) => (
                  <button
                    key={t.secs}
                    onClick={() => setTtl(t.secs)}
                    className={`pressable rounded-[8px] px-2 py-1 text-[11px] ${ttl === t.secs ? "bg-accent-soft text-accent-text" : "text-fg-3 hover:bg-surface-3"}`}
                  >
                    {t.label}
                  </button>
                ))}
              </div>
            ) : null}
            <div className="flex gap-2">
              <Button size="sm" variant="ghost" onClick={() => decide.mutate(false)} disabled={decide.isPending}>
                <X />拒绝
              </Button>
              <Button size="sm" variant="primary" onClick={() => decide.mutate(true)} disabled={decide.isPending}>
                <CheckCheck />同意
              </Button>
            </div>
          </div>
        ) : (
          <Badge tone={item.state === "approved" ? "ok" : item.state === "denied" ? "bad" : "neutral"}>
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
      <Tabs value={tab} onValueChange={setTab}>
        <TabsList className="mb-4" items={[{ value: "pending", label: `待处理${pending.length ? ` ${pending.length}` : ""}` }, { value: "done", label: "已处理" }]} />
        {isLoading ? (
          <Skeleton className="h-40" />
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
