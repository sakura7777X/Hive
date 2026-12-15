/**
 * The motion behind the eclipse theme switch: one number, `p` (0 = day, 0.5 = totality,
 * 1 = night), moved by a critically damped spring. It can be grabbed, reversed or interrupted
 * at any moment without a jump, and nothing runs while it rests. Every switch on screen and
 * the page's own colours read the same `p`, so they can never drift apart.
 */

export const clamp = (x: number, a = 0, b = 1): number => (x < a ? a : x > b ? b : x);

export const smooth = (a: number, b: number, x: number): number => {
  const t = clamp((x - a) / (b - a));
  return t * t * (3 - 2 * t);
};

/** Sun and moon inside the lens (SVG units). The moon is slightly larger: a true totality. */
export const SUN_R = 14.5;
export const MOON_R = 15.9;
/** How far the moon starts from the sun's centre. */
const FAR = 62;
/** Sun and moon stay concentric for this long around p = 0.5. */
const PLATEAU = 0.075;

/** Where the moon is, measured from the sun's centre (it arrives from the left). */
export function moonOffset(p: number): number {
  return p < 0.5 ? -FAR * clamp((0.5 - p - PLATEAU) / (0.5 - PLATEAU)) ** 1.75 : 0;
}

/** Share of the sun's disc that the moon covers (area of two overlapping circles). */
export function coverage(distance: number): number {
  const d = Math.abs(distance);
  if (d >= SUN_R + MOON_R) return 0;
  if (d <= MOON_R - SUN_R) return 1;
  const a = SUN_R ** 2 * Math.acos(clamp((d * d + SUN_R ** 2 - MOON_R ** 2) / (2 * d * SUN_R), -1, 1));
  const b = MOON_R ** 2 * Math.acos(clamp((d * d + MOON_R ** 2 - SUN_R ** 2) / (2 * d * MOON_R), -1, 1));
  const c = 0.5 * Math.sqrt(Math.max(0, (-d + SUN_R + MOON_R) * (d + SUN_R - MOON_R) * (d - SUN_R + MOON_R) * (d + SUN_R + MOON_R)));
  return clamp((a + b - c) / (Math.PI * SUN_R ** 2));
}

/** The sky at `p`: how much night there is, and how dark totality makes everything. */
export function skyAt(p: number): { night: number; dim: number } {
  return {
    night: smooth(0.28, 0.72, p),
    dim: p < 0.5 ? coverage(moonOffset(p)) ** 3 : 1 - smooth(0.6, 0.78, p),
  };
}

/** One step of a critically damped spring with a speed limit; velocity stays continuous. */
function smoothDamp(current: number, goal: number, velocity: number, time: number, maxSpeed: number, dt: number): [number, number] {
  const omega = 2 / time;
  const x = omega * dt;
  const decay = 1 / (1 + x + 0.48 * x * x + 0.235 * x * x * x);
  const change = clamp(current - goal, -maxSpeed * time, maxSpeed * time);
  const step = (velocity + omega * change) * dt;
  const next = current - change + (change + step) * decay;
  if (goal - current > 0 === next > goal) return [goal, 0];
  return [next, (velocity - omega * step) * decay];
}

/** Time runs slower around totality, so the eye can follow it. */
const pace = (p: number) => 0.4 + 0.6 * smooth(0, 0.2, Math.abs(p - 0.5));

export class EclipseMotion {
  /** Smoothed speed; the lens stretches a little with it. */
  speed = 0;
  private velocity = 0;
  private goal: number;
  private dragging = false;
  private frame = 0;
  private last = 0;
  private views = new Set<(motion: EclipseMotion) => void>();

  constructor(public p: number) {
    this.goal = p;
  }

  /** Draws the current state at once, then again on every frame that changes it. */
  subscribe(view: (motion: EclipseMotion) => void): () => void {
    this.views.add(view);
    view(this);
    return () => this.views.delete(view);
  }

  /** Go to day (0) or night (1). */
  settle(goal: number, animate: boolean): void {
    this.dragging = false;
    this.goal = goal;
    if (animate) return this.run();
    cancelAnimationFrame(this.frame);
    this.rest();
  }

  /** Follow the pointer. */
  drag(to: number): void {
    this.dragging = true;
    this.goal = clamp(to);
    this.run();
  }

  private run(): void {
    if (this.frame) return;
    this.last = performance.now();
    this.frame = requestAnimationFrame(this.tick);
  }

  private rest(): void {
    this.p = this.goal;
    this.velocity = this.speed = this.frame = 0;
    this.draw();
  }

  private draw(): void {
    for (const view of this.views) view(this);
  }

  private tick = (now: number): void => {
    let left = clamp((now - this.last) / 1000, 0.001, 0.05);
    this.last = now;
    // Small fixed steps: stable at any frame rate.
    while (left > 1e-6) {
      const dt = Math.min(left, 1 / 120);
      left -= dt;
      const rate = this.dragging ? 1 : pace(this.p);
      [this.p, this.velocity] = this.dragging
        ? smoothDamp(this.p, this.goal, this.velocity, 0.055, Infinity, dt)
        : smoothDamp(this.p, this.goal, this.velocity, 0.27, 0.82, dt * rate);
      this.speed += (this.velocity * rate - this.speed) * (1 - Math.exp(-dt * 22));
    }
    if (Math.abs(this.p - this.goal) < 0.0008 && Math.abs(this.velocity) < 0.004) return this.rest();
    this.frame = requestAnimationFrame(this.tick);
    this.draw();
  };
}
