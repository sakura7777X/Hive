/** The relays: which are alive, which devices reach them, and the owner's list of public ones. */
import { ChevronDown, Plus, Trash2 } from "lucide-react";
import { useState } from "react";
import { toast } from "sonner";
import { useAction, useBackend, useServerName, useViewer } from "../../api/hooks";
import type { FallbackState, Light, RelayConfig, RelayNode } from "../../api/types";
import { type NodeState, nodeLatency, nodeState, parseRelays } from "../../lib/network";
import { cn } from "../../lib/utils";
import { StatusDot } from "../status";
import { Button, Card, CardHeader, Dialog, DialogClose, DialogContent, Input, Switch, Textarea } from "../ui/primitives";

/** hive-proto `RELAY_NODES_MAX`. */
const RELAY_NODES_MAX = 32;

function label(node: RelayNode, server: string): { name: string; hint: string } {
  if (node.kind === "introducer") return { name: `${server} · 介绍人`, hint: "只帮设备互相找到对方，不搬数据" };
  if (node.kind === "standby") return { name: `${server} · 兜底`, hint: "别的路都不通时才搬数据" };
  return { name: node.name, hint: node.note || "公益节点，别人免费开放的中转站" };
}

const STATE: Record<NodeState, { light: Light; text: string; tone: string }> = {
  up: { light: "green", text: "正常", tone: "text-ok-ink" },
  partial: { light: "yellow", text: "有的设备连不上", tone: "text-warn-ink" },
  down: { light: "red", text: "连不上", tone: "text-bad-ink" },
  standby: { light: "gray", text: "待命", tone: "text-fg-2" },
  unused: { light: "gray", text: "没有设备在用", tone: "text-fg-3" },
  no_cards: { light: "gray", text: "现在用不上", tone: "text-fg-3" },
  off: { light: "gray", text: "已关", tone: "text-fg-3" },
};

const KIND_ORDER: RelayNode["kind"][] = ["public", "introducer", "standby"];
const STATE_ORDER: NodeState[] = ["down", "partial", "up", "unused", "standby", "no_cards", "off"];

/** "7/8 台 · 38 ms", or why there is nothing to count. */
function usage(node: RelayNode, state: NodeState): string {
  if (state === "standby") return "平时不开";
  if (state === "no_cards") return "只认共享密码";
  if (state === "unused" || state === "off") return "";
  const ms = nodeLatency(node);
  return `${node.connected}/${node.expected} 台${ms != null ? ` · ${Math.round(ms)} ms` : ""}`;
}

export function RelayNodes({ nodes, fallback, nameOf }: { nodes: RelayNode[]; fallback: FallbackState; nameOf: (id: string) => string }) {
  const backend = useBackend();
  const server = useServerName();
  const { data: me } = useViewer();
  const canSet = !!me?.can_sign && me.features.includes("security");
  const [open, setOpen] = useState<string | null>(null);
  const [adding, setAdding] = useState(false);
  const save = useAction((list: RelayConfig[]) => backend.setRelays(list), { invalidate: [["network"]] });
  const list: RelayConfig[] = nodes.filter((n) => n.kind === "public").map(({ uri, secure, enabled, note }) => ({ uri, secure, enabled, note }));
  const change = (uri: string, patch: Partial<RelayConfig> | null, done: string) =>
    save.mutate(list.flatMap((n) => (n.uri !== uri ? [n] : patch ? [{ ...n, ...patch }] : [])), {
      onSuccess: () => toast.success(done, { description: "设备的道路会断开几秒，按新名单连回去" }),
    });
  const rows = nodes
    .map((node) => ({ node, state: nodeState(node, fallback), key: `${node.kind} ${node.uri}` }))
    .sort((a, b) => KIND_ORDER.indexOf(a.node.kind) - KIND_ORDER.indexOf(b.node.kind) || STATE_ORDER.indexOf(a.state) - STATE_ORDER.indexOf(b.state));
  return (
    <Card className="overflow-hidden">
      <CardHeader
        title="中继节点"
        hint="设备靠它们互相找到对方；没打通时，也靠它们转一手。"
        action={
          canSet ? (
            <Button size="sm" onClick={() => setAdding(true)} disabled={save.isPending}>
              <Plus />
              添加
            </Button>
          ) : null
        }
      />
      {rows.length === 0 ? <p className="border-t border-line px-5 py-8 text-center text-[13px] text-fg-3">还没有设备报告过中继节点</p> : null}
      <ul className="divide-y divide-line border-t border-line">
        {rows.map(({ node, state, key }) => {
          const text = label(node, server);
          const editable = canSet && node.kind === "public";
          const expandable = editable || (node.seen.length > 0 && state !== "standby");
          const expanded = expandable && open === key;
          return (
            <li key={key}>
              <button
                type="button"
                aria-expanded={expandable ? expanded : undefined}
                disabled={!expandable}
                onClick={() => setOpen(expanded ? null : key)}
                className="flex w-full items-center gap-3 px-5 py-3 text-left tinted enabled:hover:bg-surface-3/50 focus-visible:outline-offset-[-2px]"
              >
                <StatusDot light={STATE[state].light} className="mx-0.5" />
                <span className="min-w-0 flex-1">
                  <span className={cn("block truncate text-[13px] font-medium", state === "off" ? "text-fg-3" : "text-fg-1")} title={node.uri}>
                    {text.name}
                  </span>
                  <span className="block truncate text-xs text-fg-3" title={text.hint}>
                    {text.hint}
                  </span>
                </span>
                <span className="shrink-0 text-right">
                  <span className={cn("block text-xs font-medium", STATE[state].tone)}>{STATE[state].text}</span>
                  <span className="tnum block text-xs text-fg-3">{usage(node, state)}</span>
                </span>
                <ChevronDown className={cn("size-4 shrink-0 text-fg-4 transition-transform duration-200 ease-out", expanded && "rotate-180", !expandable && "invisible")} />
              </button>
              {expanded ? (
                <div className="animate-[fade-in_160ms_ease-out] px-5 pb-4 sm:pl-[46px]">
                  <Seen node={node} nameOf={nameOf} />
                  {state === "no_cards" ? <p className="mb-3 text-xs leading-relaxed text-fg-2">设备现在凭过路卡入网，这个节点不认过路卡，所以没有设备连它。在“设置”里切换成共享密码后才用得上。</p> : null}
                  {editable ? <RelayEditor key={`${node.note} ${node.secure}`} node={node} busy={save.isPending} onChange={(patch, done) => change(node.uri, patch, done)} /> : null}
                </div>
              ) : null}
            </li>
          );
        })}
      </ul>
      <AddRelays
        open={adding}
        onOpenChange={setAdding}
        have={list}
        busy={save.isPending}
        onAdd={(more) =>
          save.mutate([...list, ...more], {
            onSuccess: () => {
              setAdding(false);
              toast.success(`加了 ${more.length.toLocaleString("zh-CN")} 个节点`, { description: "设备的道路会断开几秒，按新名单连回去" });
            },
          })
        }
      />
    </Card>
  );
}

function RelayEditor({ node, busy, onChange }: { node: RelayNode; busy: boolean; onChange: (patch: Partial<RelayConfig> | null, done: string) => void }) {
  const [note, setNote] = useState(node.note);
  return (
    <div className="space-y-3 border-t border-line pt-3">
      <label className="flex items-center justify-between gap-4 text-[13px] text-fg-1">
        让设备用这个节点
        <Switch checked={node.enabled} disabled={busy} onCheckedChange={(enabled) => onChange({ enabled }, enabled ? "已打开" : "已关掉")} />
      </label>
      <label className="flex items-center justify-between gap-4 text-[13px] text-fg-1">
        <span>
          它认过路卡
          <span className="block text-xs leading-relaxed text-fg-3">也就是节点开了安全模式。不确定就别开：开错了设备会一直连不上它。</span>
        </span>
        <Switch checked={node.secure} disabled={busy} onCheckedChange={(secure) => onChange({ secure }, "已保存")} />
      </label>
      <form
        className="flex gap-2"
        onSubmit={(e) => {
          e.preventDefault();
          onChange({ note: note.trim() }, "已保存");
        }}
      >
        <Input value={note} onChange={(e) => setNote(e.target.value)} placeholder="备注，例如：上海电信，可中转" maxLength={60} className="h-8 min-w-0 flex-1" aria-label="备注" />
        <Button type="submit" size="sm" disabled={busy || note.trim() === node.note}>
          保存
        </Button>
        <Button type="button" size="sm" variant="ghost" disabled={busy} onClick={() => onChange(null, "已删除")}>
          <Trash2 />
          删除
        </Button>
      </form>
    </div>
  );
}

function AddRelays({ open, onOpenChange, have, busy, onAdd }: { open: boolean; onOpenChange: (open: boolean) => void; have: RelayConfig[]; busy: boolean; onAdd: (more: RelayConfig[]) => void }) {
  const [text, setText] = useState("");
  const [secure, setSecure] = useState(false);
  const { nodes, bad } = parseRelays(text);
  const known = new Set(have.map((n) => n.uri));
  const fresh = nodes.filter((n) => !known.has(n.uri));
  const room = RELAY_NODES_MAX - have.length;
  const problem = bad.length
    ? `看不懂这一行：${bad[0]}`
    : fresh.length > room
      ? `最多 ${RELAY_NODES_MAX} 个节点，还能加 ${Math.max(0, room)} 个`
      : nodes.length > fresh.length
        ? `有 ${nodes.length - fresh.length} 个已经在名单里，会跳过`
        : null;
  return (
    <Dialog
      open={open}
      onOpenChange={(v) => {
        onOpenChange(v);
        if (!v) setText("");
      }}
    >
      <DialogContent title="添加公益节点" description="一行一个地址，# 后面写备注。# 开头的行会跳过。">
        <Textarea
          value={text}
          onChange={(e) => setText(e.target.value)}
          rows={7}
          autoFocus
          spellCheck={false}
          placeholder={"tcp://example.com:11010   # 上海电信，可中转\nwss://relay.example.net"}
          className="font-mono text-xs"
          aria-label="节点地址"
        />
        <p className={cn("mt-2 min-h-5 text-xs wrap-anywhere", bad.length || fresh.length > room ? "text-bad-ink" : "text-fg-3")}>{problem}</p>
        <label className="mt-2 flex items-center justify-between gap-4 text-[13px] text-fg-1">
          <span>
            这些节点认过路卡
            <span className="block text-xs text-fg-3">不确定就别开，以后可以单独改。</span>
          </span>
          <Switch checked={secure} onCheckedChange={setSecure} />
        </label>
        <div className="mt-5 flex justify-end gap-2">
          <DialogClose asChild>
            <Button variant="ghost">取消</Button>
          </DialogClose>
          <Button variant="primary" disabled={busy || fresh.length === 0 || fresh.length > room || bad.length > 0} onClick={() => onAdd(fresh.map((n) => ({ ...n, secure, enabled: true })))}>
            添加{fresh.length ? ` ${fresh.length} 个` : ""}
          </Button>
        </div>
      </DialogContent>
    </Dialog>
  );
}

/** Each device's own report about one relay, the ones that cannot reach it first. */
function Seen({ node, nameOf }: { node: RelayNode; nameOf: (id: string) => string }) {
  const seen = [...node.seen].sort((a, b) => Number(a.up) - Number(b.up) || (b.latency_ms ?? 0) - (a.latency_ms ?? 0));
  return (
    <div className="mb-3">
      <p className="mb-2 font-mono text-[11px] text-fg-3 wrap-anywhere">{node.uri}</p>
      <ul className="flex flex-wrap gap-x-5 gap-y-1.5">
        {seen.map((d) => (
          <li key={d.device} className="tnum inline-flex max-w-full min-w-0 items-center gap-1.5 text-xs text-fg-2">
            <span className={cn("size-1.5 shrink-0 rounded-full", d.up ? "bg-ok" : "bg-bad")} />
            <span className="max-w-52 truncate" title={nameOf(d.device)}>
              {nameOf(d.device)}
            </span>
            <span className={cn("shrink-0", d.up ? "text-fg-3" : "text-bad-ink")}>{!d.up ? "连不上" : d.latency_ms != null ? `${Math.round(d.latency_ms)} ms` : ""}</span>
          </li>
        ))}
      </ul>
    </div>
  );
}
