/**
 * Sample network reports for the demo back end: how the sample devices reach each other, and
 * the relays. Everything is derived from the device ids, so it stays the same on every reload.
 */
import type { DeviceView, FallbackState, NetworkLink, NetworkView, PathKind, RelayNode } from "../api/types";
import { hueOf } from "../lib/utils";
import type { DemoData } from "./demo";

const now = () => Math.floor(Date.now() / 1000);

export function demoFallback(data: DemoData): [state: FallbackState, retryAt: number | null] {
  if (data !== "fallback" && data !== "worst") return [{ enabled: false, mode: "auto", since: null, reason: null }, null];
  const reason =
    data === "worst"
      ? "Konstantin's Build Server (Frankfurt, staging) — do not reboot 和 研究部门第二小组的海外数据抓取与清洗专用云电脑（新加坡二号机，按需在线） 互相连不上"
      : "写手 和 研究员 互相连不上";
  return [{ enabled: true, mode: "auto", since: now() - 60 * 8 - 12, reason }, now() + 107];
}

/** A number from 0 to 359 that belongs to this pair. */
const pairHash = (a: string, b: string) => hueOf([a, b].sort().join("|"));

function pathBetween(data: DemoData, a: DeviceView, b: DeviceView, standbyOn: boolean): PathKind {
  const h = pairHash(a.device_id, b.device_id);
  const has = (id: string) => a.device_id === id || b.device_id === id;
  const viaStandby: PathKind = standbyOn ? { kind: "fallback" } : { kind: "unreachable" };
  if (data === "direct") return { kind: "direct" };
  if (data === "worst") {
    if (h % 41 === 0) return { kind: "unreachable" };
    if (h % 7 === 0) return viaStandby;
    if (h % 5 === 0) return { kind: "public_relay", node: "WIN-JN6PUF54PQR_server", uri: "tcp://public-relay-ap-southeast-1.northwind-industries-holdings.example.com:11010" };
    if (h % 11 === 0) return { kind: "member", via: "a1-chief-7f3a" };
    return { kind: "direct" };
  }
  // 写手 sits behind a strict NAT; 研究员 reaches the owner's laptop through 总管.
  if (has("b-writer-03")) {
    if (has("a1-chief-7f3a") || has("s-vps-01")) return { kind: "direct" };
    return data === "fallback" ? viaStandby : { kind: "public_relay", node: "WIN-JN6PUF54PQR_server", uri: "tcp://225284.xyz:11010" };
  }
  if (has("b-research-02") && (has("x-laptop-1a2b") || has("d-depot-01"))) return { kind: "member", via: "a1-chief-7f3a" };
  return { kind: "direct" };
}

function links(data: DemoData, online: DeviceView[], standbyOn: boolean): NetworkLink[] {
  const out: NetworkLink[] = [];
  for (const [i, a] of online.entries()) {
    for (const b of online.slice(i + 1)) {
      // A computer on a private line only ever meets the device that manages it.
      if ((a.manager && a.manager !== b.device_id) || (b.manager && b.manager !== a.device_id)) continue;
      const h = pairHash(a.device_id, b.device_id);
      const path = a.desk_only || b.desk_only ? null : pathBetween(data, a, b, standbyOn);
      const silent = !path || path.kind === "unreachable";
      const detour = path?.kind === "direct" ? 0 : 90;
      out.push({
        a: a.device_id,
        b: b.device_id,
        path,
        latency_ms: silent ? null : data === "worst" && h % 13 === 0 ? 2384 : 8 + (h % 170) + detour,
        loss_pct: silent ? null : h % 17 === 0 ? 3.2 : 0,
      });
    }
  }
  return out;
}

export function demoNetwork(data: DemoData, devices: DeviceView[], fallback: FallbackState, retryAt: number | null): NetworkView {
  const online = devices.filter((d) => (d.light === "green" || d.light === "yellow") && d.status === "active");
  const members = online.filter((d) => !d.desk_only && !d.manager);
  const node = (kind: RelayNode["kind"], name: string, up: (d: DeviceView) => boolean, base: number): RelayNode => {
    const seen = members.map((d) => {
      const ok = up(d);
      return { device: d.device_id, up: ok, latency_ms: ok ? base + (hueOf(d.device_id + name) % 90) : null };
    });
    return { kind, name, uri: `tcp://${name}`, enabled: true, secure: true, note: "", connected: seen.filter((s) => s.up).length, expected: seen.length, seen };
  };
  const relaysDown = data === "fallback";
  const nodes: RelayNode[] = [
    node("public", "225284.xyz:11010", () => !relaysDown, 24),
    node("public", "relay.example.net:11010", (d) => !relaysDown && data !== "demo" && (data !== "worst" || hueOf(d.device_id) % 3 > 0), 60),
    ...(data === "worst"
      ? [
          node("public", "public-relay-ap-southeast-1.northwind-industries-holdings.example.com:11010", (d) => hueOf(d.device_id) % 9 > 0, 180),
          node("public", "[2001:db8:85a3:8d3:1319:8a2e:370:7348]:11010", () => false, 0),
          ...Array.from({ length: 6 }, (_, i) => node("public", `node-${i + 1}.example.org:11010`, () => i % 4 !== 1, 30 * i)),
        ]
      : []),
    { kind: "public", name: "183.230.36.171:11010", uri: "tcp://183.230.36.171:11010", enabled: true, secure: false, note: "重庆移动，可中转", connected: 0, expected: 0, seen: [] },
    { kind: "public", name: "net.vpspersonxu.xyz:11010", uri: "tcp://net.vpspersonxu.xyz:11010", enabled: false, secure: false, note: "杭州阿里云，禁中转", connected: 0, expected: 0, seen: [] },
    node("introducer", "hive.example.com:11010", () => true, 18),
    node("standby", "hive.example.com:11011", () => fallback.enabled, 18),
  ];
  return { fallback, fallback_retry_at: fallback.enabled && fallback.mode === "auto" ? retryAt : null, nodes: data === "empty" ? [] : nodes, links: links(data, online, fallback.enabled) };
}
