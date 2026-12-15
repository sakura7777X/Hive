/**
 * The one place that decides between the light and the dark theme. A change plays as an
 * eclipse (lib/eclipse.ts): while it moves, `--et-night` (0 day … 1 night) and `--et-dim`
 * (totality) are written to <html>, and every colour in globals.css is mixed from them, so the
 * whole page darkens with the sky. At rest nothing is written and nothing runs; `data-theme`
 * alone says which end it is.
 */
import { type ReactNode, createContext, useCallback, useContext, useEffect, useMemo, useState } from "react";
import { EclipseMotion, skyAt } from "./eclipse";

export type Theme = "dark" | "light";

interface ThemeState {
  theme: Theme;
  setTheme: (t: Theme) => void;
  motion: EclipseMotion;
}

const KEY = "hive.theme";
const BAR: Record<Theme, string> = { dark: "#0c0a0a", light: "#ffffff" };

const ThemeContext = createContext<ThemeState>({ theme: "dark", setTheme: () => {}, motion: new EclipseMotion(1) });

/** Draws the sky on the page. */
function paintPage({ p }: EclipseMotion) {
  const root = document.documentElement;
  const side: Theme = p >= 0.5 ? "dark" : "light";
  // The phone's status bar changes sides in the middle of totality.
  const bar = document.querySelector('meta[name="theme-color"]');
  if (bar?.getAttribute("content") !== BAR[side]) bar?.setAttribute("content", BAR[side]);
  // Also while the switch is held half way: the page shows the same half night.
  if (p > 0 && p < 1) {
    // Only the two variables move. `data-theme` restyles every element at once, so it waits
    // until the sky stands still and the hand-over cannot be seen.
    const { night, dim } = skyAt(p);
    root.dataset.eclipse = "";
    root.style.setProperty("--et-night", night.toFixed(3));
    root.style.setProperty("--et-dim", dim.toFixed(3));
    return;
  }
  root.dataset.theme = side;
  delete root.dataset.eclipse;
  root.style.removeProperty("--et-night");
  root.style.removeProperty("--et-dim");
}

/** Dark by default; remembers the choice per browser. */
export function ThemeProvider({ children }: { children: ReactNode }) {
  const [theme, setState] = useState<Theme>(() => (localStorage.getItem(KEY) === "light" ? "light" : "dark"));
  const [motion] = useState(() => new EclipseMotion(theme === "dark" ? 1 : 0));
  useEffect(() => motion.subscribe(paintPage), [motion]);
  const setTheme = useCallback(
    (t: Theme) => {
      setState(t);
      localStorage.setItem(KEY, t);
      motion.settle(t === "dark" ? 1 : 0, !matchMedia("(prefers-reduced-motion: reduce)").matches);
    },
    [motion],
  );
  const value = useMemo(() => ({ theme, setTheme, motion }), [theme, setTheme, motion]);
  return <ThemeContext.Provider value={value}>{children}</ThemeContext.Provider>;
}

export function useTheme() {
  return useContext(ThemeContext);
}
