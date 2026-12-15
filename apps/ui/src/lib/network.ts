/** What the network page says, worked out from the desk's `NetworkView`. No React here. */
import type { DeviceId, FallbackState, NetworkLink, NetworkView, PathKind, RelayNode } from "../api/types";

/** How two devices are connected, best first. `desk`: one of them never joins the road. */
export type LinkWay = "direct" | "member" | "public_relay" | "fallback" | "desk" | "unreachable";

export const WAYS: LinkWay[] = ["direct", "member", "public_relay", "fallback", "desk", "unreachable"];

/** Worst first: the order in which the owner wants to hear about them. */
const URGENCY: Record<LinkWay, number> = { unreachable: 0, fallback: 1, public_relay: 2, desk: 3, member: 4, direct: 5 };

/** `server`: what the owner calls the server (it may be renamed, so it is never spelled out here). */
export function wayText(way: LinkWay, server: string): { label: string; hint: string } {
  switch (way) {
    case "direct":
      return { label: "直连", hint: "打洞成功，两台设备直接传，最快" };
    case "member":
      return { label: "经自己的设备", hint: "由你的另一台设备转一手" };
    case "public_relay":
      return { label: "经公益节点", hint: "还没打通，先借免费的中转站转一下；内容加密，中转站看不到" };
    case "fallback":
      return { label: `经 ${server}`, hint: "别的路都不通，由它转发全部数据" };
    case "desk":
      return { label: `经 ${server}（不组网）`, hint: "不走道路，由它传话和传 50 MB 以内的文件" };
    case "unreachable":
      return { label: "连不上", hint: "现在没有任何一条路走得通" };
  }
}

/** The public relay in use, short: "225284.xyz". */
export function relayName(path: { node: string; uri?: string | null }): string {
  const host = path.uri?.replace(/^\w+:\/\//, "").replace(/[/?#].*$/, "");
  // Keep the brackets of an IPv6 address, drop the port.
  return host?.replace(/:\d+$/, "") || path.node;
}

export const wayOf = (path: PathKind | null): LinkWay => path?.kind ?? "desk";

export type Tally = Record<LinkWay, number>;

export function tally(links: { path: PathKind | null }[]): Tally {
  const t: Tally = { direct: 0, member: 0, public_relay: 0, fallback: 0, desk: 0, unreachable: 0 };
  for (const l of links) t[wayOf(l.path)]++;
  return t;
}

/** Links that need somebody else to carry the data. */
export const relayed = (t: Tally) => t.member + t.public_relay + t.fallback;

/** One line about a device or the whole network: "6 条直连，2 条靠中转". */
export function tallyText(t: Tally, server: string): string {
  const parts = [
    t.direct ? `${t.direct.toLocaleString("zh-CN")} 条直连` : "",
    relayed(t) ? `${relayed(t).toLocaleString("zh-CN")} 条靠中转` : "",
    t.desk ? `${t.desk.toLocaleString("zh-CN")} 条经 ${server}` : "",
    t.unreachable ? `${t.unreachable.toLocaleString("zh-CN")} 条连不上` : "",
  ].filter(Boolean);
  return parts.join("，");
}

/** A link seen from one of its two ends. */
export interface PeerLink {
  peer: DeviceId;
  path: PathKind | null;
  latency_ms: number | null;
  loss_pct: number | null;
}

/** Device → its links, the ones that need attention first, then the slowest. */
export function linksByDevice(links: NetworkLink[]): Map<DeviceId, PeerLink[]> {
  const out = new Map<DeviceId, PeerLink[]>();
  const add = (from: DeviceId, peer: DeviceId, l: NetworkLink) => {
    const list = out.get(from);
    const item: PeerLink = { peer, path: l.path, latency_ms: l.latency_ms, loss_pct: l.loss_pct };
    if (list) list.push(item);
    else out.set(from, [item]);
  };
  for (const l of links) {
    add(l.a, l.b, l);
    add(l.b, l.a, l);
  }
  for (const list of out.values()) {
    list.sort((x, y) => URGENCY[wayOf(x.path)] - URGENCY[wayOf(y.path)] || (y.latency_ms ?? -1) - (x.latency_ms ?? -1) || x.peer.localeCompare(y.peer));
  }
  return out;
}

/** Devices in the order of their worst link, then by how many links are that bad. */
export function byUrgency(a: PeerLink[], b: PeerLink[]): number {
  const rank = (links: PeerLink[]) => Math.min(...links.map((l) => URGENCY[wayOf(l.path)]));
  const count = (links: PeerLink[], r: number) => links.filter((l) => URGENCY[wayOf(l.path)] === r).length;
  const [ra, rb] = [rank(a), rank(b)];
  return ra - rb || count(b, rb) - count(a, ra);
}

/**
 * `standby`: off because nobody needs it, which is how it should be. `off`: the owner switched
 * it off. `no_cards`: it does not take devices that join with pass cards.
 */
export type NodeState = "up" | "partial" | "down" | "standby" | "unused" | "no_cards" | "off";

export function nodeState(node: RelayNode, fallback: FallbackState): NodeState {
  if (node.kind === "standby" && !fallback.enabled) return "standby";
  if (!node.enabled) return "off";
  if (node.expected === 0) return node.kind === "public" && !node.secure ? "no_cards" : "unused";
  if (node.connected === 0) return "down";
  return node.connected < node.expected ? "partial" : "up";
}

/** The middle value of what the devices measured to this node. */
export function nodeLatency(node: RelayNode): number | null {
  const xs = node.seen.flatMap((s) => (s.up && s.latency_ms != null ? [s.latency_ms] : [])).sort((a, b) => a - b);
  return xs.length ? xs[Math.floor((xs.length - 1) / 2)] : null;
}

/** Why the standby relay is as it is. The desk names the two devices, or says one word. */
export function fallbackReason(f: FallbackState): string | null {
  if (f.mode === "force_on") return "你手动设成了一直开";
  if (f.mode === "force_off") return "你手动设成了一直关";
  if (!f.reason || f.reason === "Manual") return null;
  return f.reason === "Probe" ? "刚试着关掉，正在看有没有设备断开" : f.reason;
}

/** The verdict in one sentence, for the top of the page. */
export function verdict(view: NetworkView, server: string): { tone: "ok" | "warn" | "bad" | "idle"; text: string } {
  const t = tally(view.links);
  if (view.links.length === 0) return { tone: "idle", text: "在线的设备不到两台，还没有连接可看" };
  if (t.unreachable) return { tone: "bad", text: `有 ${t.unreachable.toLocaleString("zh-CN")} 对设备现在互相连不上` };
  if (t.fallback) return { tone: "warn", text: `有 ${t.fallback.toLocaleString("zh-CN")} 对设备全靠 ${server} 转发` };
  if (t.public_relay) return { tone: "ok", text: `都连得通，其中 ${t.public_relay.toLocaleString("zh-CN")} 对还在借公益节点` };
  if (t.member || t.desk) return { tone: "ok", text: "都连得通，不用借外面的中继" };
  return { tone: "ok", text: "全部直连，打洞都成功了" };
}

const RELAY_URI = /^(tcp|udp|ws|wss|quic|txt|srv):\/\/[^\s/@#]+(\/[^\s@#]*)?$/i;

/**
 * Relay addresses as people pass them around: one per line, the remark after "#". Lines that
 * start with "#" are somebody's comments, switched-off addresses included, and are left out.
 */
export function parseRelays(text: string): { nodes: { uri: string; note: string }[]; bad: string[] } {
  const nodes = new Map<string, { uri: string; note: string }>();
  const bad: string[] = [];
  for (const line of text.split("\n").map((l) => l.trim())) {
    if (!line || line.startsWith("#")) continue;
    const [, uri, rest] = /^(\S+)\s*(.*)$/.exec(line)!;
    if (RELAY_URI.test(uri)) nodes.set(uri, { uri, note: rest.replace(/^#+\s*/, "").trim().slice(0, 60) });
    else bad.push(line);
  }
  return { nodes: [...nodes.values()], bad };
}
