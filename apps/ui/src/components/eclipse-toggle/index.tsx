/**
 * The day/night switch: click, drag or press Space. It only says which theme was chosen;
 * `lib/theme.tsx` owns the theme and the one motion that every switch and the page follow.
 */
import { Moon, Sun } from "lucide-react";
import { type PointerEvent, useEffect, useId, useRef, useState } from "react";
import { useTheme } from "../../lib/theme";
import { cn } from "../../lib/utils";
import { rehearse } from "./rehearse";
import { TRAVEL_SHARE, build, canPaint, paint } from "./scene";

/** A pointer that moved less than this is a click. */
const DRAG_AFTER = 5;
/** A flick counts for this many seconds of its own speed when the lens is let go. */
const FLICK = 0.12;

export function EclipseToggle({ className }: { className?: string }) {
  const { theme, setTheme, motion } = useTheme();
  const uid = useId().replace(/[^\w-]/g, "");
  const host = useRef<HTMLSpanElement>(null);
  const [pressed, setPressed] = useState(false);
  const grab = useRef<{ x: number; p: number; moved: boolean; trail: { t: number; p: number }[] } | null>(null);
  const dragged = useRef(false);
  const dark = theme === "dark";

  useEffect(() => {
    if (!host.current || !canPaint) return;
    const scene = build(host.current, uid);
    rehearse(host.current);
    return motion.subscribe((m) => paint(scene, m));
  }, [motion, uid]);

  const onPointerDown = (e: PointerEvent<HTMLButtonElement>) => {
    if (e.button !== 0 || grab.current) return;
    e.currentTarget.setPointerCapture(e.pointerId);
    grab.current = { x: e.clientX, p: motion.p, moved: false, trail: [] };
    dragged.current = false;
    setPressed(true);
  };
  const onPointerMove = (e: PointerEvent<HTMLButtonElement>) => {
    const g = grab.current;
    if (!g) return;
    const dx = e.clientX - g.x;
    if (!g.moved && Math.abs(dx) <= DRAG_AFTER) return;
    g.moved = dragged.current = true;
    const p = Math.max(0, Math.min(1, g.p + dx / (host.current!.offsetWidth * TRAVEL_SHARE)));
    g.trail = [...g.trail.slice(-7), { t: e.timeStamp, p }];
    motion.drag(p);
  };
  const release = (chosen: boolean) => {
    const g = grab.current;
    grab.current = null;
    setPressed(false);
    if (!g?.moved) return;
    const [a, b] = [g.trail[0], g.trail[g.trail.length - 1]];
    const speed = (b.p - a.p) / Math.max(0.016, (b.t - a.t) / 1000);
    const end = b.p + Math.max(-3, Math.min(3, speed)) * FLICK;
    setTheme(chosen ? (end >= 0.5 ? "dark" : "light") : theme);
  };

  return (
    <button
      type="button"
      role="switch"
      aria-checked={dark}
      aria-label="深色主题"
      title={dark ? "换成浅色" : "换成深色"}
      onPointerDown={onPointerDown}
      onPointerMove={onPointerMove}
      onPointerUp={() => release(true)}
      onPointerCancel={() => release(false)}
      onClick={(e) => {
        // The click that ends a drag has already been answered by the drag (0 = a key press).
        if (e.detail === 0 || !dragged.current) setTheme(dark ? "light" : "dark");
        dragged.current = false;
      }}
      className={cn("eclipse-toggle relative block w-[60px] shrink-0 touch-pan-y rounded-full select-none after:absolute after:-inset-x-2 after:-inset-y-3 after:content-['']", className)}
    >
      {canPaint ? (
        <span ref={host} aria-hidden data-pressed={pressed || undefined} />
      ) : (
        <span className="grid place-items-center text-fg-2">{dark ? <Moon className="size-5" /> : <Sun className="size-5" />}</span>
      )}
    </button>
  );
}
