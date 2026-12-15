/**
 * A graphics card works out how to draw the corona, the diamond ring and the crescent when it
 * first meets them, and that would hold up the first eclipse for most of a second. So, a moment
 * after the page has loaded, a copy too faint to see goes through those stages once.
 */
import { build, canPaint, paint } from "./scene";

const STAGES = [0.04, 0.12, 0.2, 0.27, 0.3, 0.33, 0.36, 0.39, 0.42, 0.45, 0.48, 0.5, 0.53, 0.56, 0.59, 0.615, 0.64, 0.68, 0.73, 0.8, 0.9, 1];
const WAIT_MS = 1500;
const STEP_MS = 90;

let done = false;

/** Once per page load; `beside` is the switch whose place and size the copy takes. */
export function rehearse(beside: HTMLElement): void {
  if (done || !canPaint || matchMedia("(prefers-reduced-motion: reduce)").matches) return;
  done = true;
  setTimeout(() => {
    const at = beside.getBoundingClientRect();
    const ghost = document.createElement("span");
    ghost.setAttribute("aria-hidden", "true");
    Object.assign(ghost.style, { position: "fixed", left: `${at.left}px`, top: `${at.top}px`, width: "60px", opacity: "0.01", pointerEvents: "none", zIndex: "60" });
    document.body.append(ghost);
    const scene = build(ghost, "rehearsal");
    let i = 0;
    const next = () => {
      if (i === STAGES.length) return ghost.remove();
      paint(scene, { p: STAGES[i++], speed: 0.2 });
      setTimeout(next, STEP_MS);
    };
    next();
  }, WAIT_MS);
}
