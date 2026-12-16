import { describe, expect, it } from "vitest";
import { parsePorts, parseRanges, portsText } from "./utils";

describe("ports on the road", () => {
  it("takes single ports in any order and says which word is wrong", () => {
    expect(parsePorts("5900, 3389 3389；22")).toEqual({ ports: [22, 3389, 5900] });
    expect(parsePorts("")).toEqual({ ports: [] });
    expect(parsePorts("22, 70000")).toEqual({ error: "“70000”不是 1 到 65535 之间的端口号" });
  });
  it("takes ranges the way people type them", () => {
    expect(parseRanges("7444, 49152 - 65535")).toEqual({ ranges: ["7444", "49152-65535"] });
    expect(parseRanges("49152–65535 7444-7444")).toEqual({ ranges: ["49152-65535", "7444"] });
    expect(parseRanges(" ")).toEqual({ ranges: [] });
  });
  it("refuses ranges that make no sense", () => {
    for (const bad of ["0-5", "9-3", "1-2-3", "a", "5-", "-5", "1-70000"]) expect(parseRanges(bad)).toHaveProperty("error");
  });
  it("tells the two kinds apart", () => {
    expect(portsText(null)).toBe("只开放 Hive");
    expect(portsText({ tcp: [3389], udp: [] })).toBe("TCP 3389");
    expect(portsText({ tcp: [3389], udp: [], own_tcp: ["7444"], own_udp: ["49152-65535"] })).toBe("TCP 3389；只给自己的设备：TCP 7444 · UDP 49152-65535");
  });
});
