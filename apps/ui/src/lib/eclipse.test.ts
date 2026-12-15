import { afterEach, beforeEach, describe, expect, it, vi } from "vitest";
import { EclipseMotion, coverage, moonOffset, skyAt } from "./eclipse";

describe("the sky", () => {
  it("is plain day and plain night at the two ends", () => {
    expect(skyAt(0)).toEqual({ night: 0, dim: 0 });
    expect(skyAt(1)).toEqual({ night: 1, dim: 0 });
  });
  it("is darkest at totality, when the moon covers the whole sun", () => {
    expect(coverage(moonOffset(0.5))).toBe(1);
    expect(skyAt(0.5).dim).toBe(1);
  });
});

describe("the motion", () => {
  let queue: FrameRequestCallback[] = [];
  let now = 0;
  const frames = (n: number) => {
    for (let i = 0; i < n && queue.length; i++) {
      now += 1000 / 60;
      const due = queue;
      queue = [];
      for (const f of due) f(now);
    }
  };
  beforeEach(() => {
    queue = [];
    now = 0;
    vi.stubGlobal("performance", { now: () => now });
    vi.stubGlobal("requestAnimationFrame", (f: FrameRequestCallback) => queue.push(f));
    vi.stubGlobal("cancelAnimationFrame", () => (queue = []));
  });
  afterEach(() => vi.unstubAllGlobals());

  it("arrives exactly, tells every view the same, and then stops asking for frames", () => {
    const m = new EclipseMotion(0);
    const [a, b]: number[][] = [[], []];
    m.subscribe((x) => a.push(x.p));
    m.subscribe((x) => b.push(x.p));
    m.settle(1, true);
    frames(400);
    expect(m.p).toBe(1);
    expect(a).toEqual(b);
    expect(queue).toHaveLength(0);
  });

  it("turns around half way without a jump", () => {
    const m = new EclipseMotion(0);
    const seen: number[] = [];
    m.subscribe((x) => seen.push(x.p));
    m.settle(1, true);
    frames(40);
    m.settle(0, true);
    frames(400);
    expect(m.p).toBe(0);
    const steps = seen.slice(1).map((p, i) => Math.abs(p - seen[i]));
    expect(Math.max(...steps)).toBeLessThan(0.03);
  });

  it("changes at once when motion is not wanted", () => {
    const m = new EclipseMotion(0);
    m.settle(1, false);
    expect(m.p).toBe(1);
    expect(queue).toHaveLength(0);
  });
});
