/** The relays: which are alive, and which devices reach them. */
import { ChevronDown } from "lucide-react";
import { useState } from "react";
import type { FallbackState, Light, RelayNode } from "../../api/types";
import { type NodeState, nodeLatency, nodeState } from "../../lib/network";
import { cn } from "../../lib/utils";
import { StatusDot } from "../status";
import { Card, CardHeader } from "../ui/primitives";

const KIND: Record<RelayNode["kind"], { name: string; hint: string }> = {
  public: { name: "公益节点", hint: "公益节点，别人免费开放的中转站" },
  introducer: { name: "我的服务器 · 介绍人", hint: "只帮设备互相找到对方，不搬数据" },
  standby: { name: "我的服务器 · 兜底中继", hint: "别的路都不通时才搬数据" },
};

const STATE: Record<NodeState, { light: Light; text: string; tone: string }> = {
  up: { light: "green", text: "正常", tone: "text-ok-ink" },
  partial: { light: "yellow", text: "有的设备连不上", tone: "text-warn-ink" },
  down: { light: "red", text: "连不上", tone: "text-bad-ink" },
  standby: { light: "gray", text: "待命", tone: "text-fg-2" },
  unused: { light: "gray", text: "没有设备在用", tone: "text-fg-3" },
};

const KIND_ORDER: RelayNode["kind"][] = ["public", "introducer", "standby"];
const STATE_ORDER: NodeState[] = ["down", "partial", "up", "unused", "standby"];

/** "7/8 台 · 38 ms", or why there is nothing to count. */
function usage(node: RelayNode, state: NodeState): string {
  if (state === "standby") return "平时不开";
  if (state === "unused") return "";
  const ms = nodeLatency(node);
  return `${node.connected}/${node.expected} 台${ms != null ? ` · ${Math.round(ms)} ms` : ""}`;
}

export function RelayNodes({ nodes, fallback, nameOf }: { nodes: RelayNode[]; fallback: FallbackState; nameOf: (id: string) => string }) {
  const [open, setOpen] = useState<string | null>(null);
  const rows = nodes
    .map((node) => ({ node, state: nodeState(node, fallback), key: `${node.kind} ${node.uri}` }))
    .sort((a, b) => KIND_ORDER.indexOf(a.node.kind) - KIND_ORDER.indexOf(b.node.kind) || STATE_ORDER.indexOf(a.state) - STATE_ORDER.indexOf(b.state));
  return (
    <Card className="overflow-hidden">
      <CardHeader title="中继节点" hint="设备靠它们互相找到对方；没打通时，也靠它们转一手。" />
      {rows.length === 0 ? <p className="border-t border-line px-5 py-8 text-center text-[13px] text-fg-3">还没有设备报告过中继节点</p> : null}
      <ul className="divide-y divide-line border-t border-line">
        {rows.map(({ node, state, key }) => {
          const own = node.kind !== "public";
          const expandable = node.seen.length > 0 && state !== "standby";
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
                  <span className="block truncate text-[13px] font-medium text-fg-1" title={node.uri}>
                    {own ? KIND[node.kind].name : node.name}
                  </span>
                  <span className="block truncate text-xs text-fg-3" title={KIND[node.kind].hint}>
                    {KIND[node.kind].hint}
                  </span>
                </span>
                <span className="shrink-0 text-right">
                  <span className={cn("block text-xs font-medium", STATE[state].tone)}>{STATE[state].text}</span>
                  <span className="tnum block text-xs text-fg-3">{usage(node, state)}</span>
                </span>
                <ChevronDown className={cn("size-4 shrink-0 text-fg-4 transition-transform duration-200 ease-out", expanded && "rotate-180", !expandable && "invisible")} />
              </button>
              {expanded ? <Seen node={node} nameOf={nameOf} /> : null}
            </li>
          );
        })}
      </ul>
    </Card>
  );
}

/** Each device's own report about one relay, the ones that cannot reach it first. */
function Seen({ node, nameOf }: { node: RelayNode; nameOf: (id: string) => string }) {
  const seen = [...node.seen].sort((a, b) => Number(a.up) - Number(b.up) || (b.latency_ms ?? 0) - (a.latency_ms ?? 0));
  return (
    <div className="animate-[fade-in_160ms_ease-out] px-5 pb-4 sm:pl-[46px]">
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
