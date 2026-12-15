import { describe, expect, it } from "vitest";
import type { FallbackState, NetworkLink, NetworkView, PathKind, RelayNode } from "../api/types";
import { byUrgency, fallbackReason, linksByDevice, nodeLatency, nodeState, tally, tallyText, verdict } from "./network";

const link = (a: string, b: string, path: PathKind | null, latency_ms: number | null = 20): NetworkLink => ({ a, b, path, latency_ms, loss_pct: 0 });
const direct: PathKind = { kind: "direct" };
const borrowed: PathKind = { kind: "public_relay", node: "relay.example.net:11010" };
const fallback = (over: Partial<FallbackState> = {}): FallbackState => ({ enabled: false, mode: "auto", since: null, reason: null, ...over });
const view = (links: NetworkLink[]): NetworkView => ({ fallback: fallback(), fallback_retry_at: null, nodes: [], links });
const node = (over: Partial<RelayNode> = {}): RelayNode => ({ kind: "public", name: "n", uri: "tcp://n", connected: 2, expected: 2, seen: [], ...over });

describe("links", () => {
  it("counts a link without a path as going through the front desk", () => {
    const t = tally([link("a", "b", direct), link("a", "c", null), link("b", "c", { kind: "member", via: "a" })]);
    expect(t).toMatchObject({ direct: 1, desk: 1, member: 1, unreachable: 0 });
    expect(tallyText(t)).toBe("1 条直连，1 条靠中转，1 条经前台");
  });

  it("lists each link at both ends, trouble first", () => {
    const by = linksByDevice([link("a", "b", direct, 9), link("a", "c", { kind: "unreachable" }, null), link("a", "d", direct, 80), link("a", "e", borrowed)]);
    expect(by.get("a")!.map((l) => l.peer)).toEqual(["c", "e", "d", "b"]);
    expect(by.get("c")).toHaveLength(1);
  });

  it("puts the device with the worst connections on top", () => {
    const by = linksByDevice([link("a", "b", direct), link("b", "c", borrowed), link("c", "d", borrowed), link("a", "d", direct)]);
    expect([...by.keys()].sort((x, y) => byUrgency(by.get(x)!, by.get(y)!))[0]).toBe("c");
  });

  it("says the worst thing first in the verdict", () => {
    expect(verdict(view([])).tone).toBe("idle");
    expect(verdict(view([link("a", "b", direct)])).text).toContain("全部直连");
    expect(verdict(view([link("a", "b", borrowed)])).tone).toBe("ok");
    expect(verdict(view([link("a", "b", { kind: "fallback" }), link("a", "c", borrowed)])).tone).toBe("warn");
    expect(verdict(view([link("a", "b", { kind: "unreachable" }), link("a", "c", { kind: "fallback" })])).tone).toBe("bad");
  });
});

describe("relays", () => {
  it("does not call the standby relay broken while it is off", () => {
    const standby = node({ kind: "standby", connected: 0 });
    expect(nodeState(standby, fallback())).toBe("standby");
    expect(nodeState(standby, fallback({ enabled: true }))).toBe("down");
  });

  it("tells working, partly working, dead and unused relays apart", () => {
    expect(nodeState(node(), fallback())).toBe("up");
    expect(nodeState(node({ connected: 1 }), fallback())).toBe("partial");
    expect(nodeState(node({ connected: 0 }), fallback())).toBe("down");
    expect(nodeState(node({ connected: 0, expected: 0 }), fallback())).toBe("unused");
  });

  it("takes the middle latency of the devices that reach it", () => {
    const seen = [300, 20, 40].map((latency_ms, i) => ({ device: `d${i}`, up: true, latency_ms }));
    expect(nodeLatency(node({ seen: [...seen, { device: "x", up: false, latency_ms: null }] }))).toBe(40);
    expect(nodeLatency(node())).toBeNull();
  });

  it("puts the desk's one-word reasons into words", () => {
    expect(fallbackReason(fallback())).toBeNull();
    expect(fallbackReason(fallback({ reason: "Probe" }))).not.toContain("Probe");
    expect(fallbackReason(fallback({ mode: "force_on", enabled: true, reason: "Manual" }))).toContain("一直开");
    expect(fallbackReason(fallback({ enabled: true, reason: "写手 和 研究员 互相连不上" }))).toBe("写手 和 研究员 互相连不上");
  });
});
