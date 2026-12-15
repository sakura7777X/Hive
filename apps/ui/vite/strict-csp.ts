/**
 * Keeps bundled libraries from adding `<style>` tags at run time. The web entry's CSP is
 * `style-src 'self'`, so the browser blocks those tags and logs an error for each:
 * - sonner injects its stylesheet; `app.tsx` already imports the same rules as a file.
 * - react-remove-scroll-bar (under Radix dialogs) hides the page's scroll bar. Scrolling behind
 *   a dialog is stopped by event handlers anyway, so the bar can simply stay — which also
 *   keeps the page from shifting sideways when a dialog opens.
 * Used by both apps, so the desktop app and the web entry behave the same.
 */
import type { Plugin } from "vite";

const SONNER = /[\\/]sonner[\\/]dist[\\/]index\.mjs$/;
const INJECT = "function __insertCSS(code) {";
const SCROLL_BAR = "\0hive:no-scroll-bar-style";

export function strictCsp(): Plugin {
  return {
    name: "hive:strict-csp",
    apply: "build",
    enforce: "pre",
    resolveId(id) {
      return id === "react-remove-scroll-bar" ? SCROLL_BAR : undefined;
    },
    load(id) {
      return id === SCROLL_BAR ? "export const RemoveScrollBar = () => null;" : undefined;
    },
    transform(code, id) {
      if (!SONNER.test(id.split("?")[0])) return;
      // An update that injects differently must fail the build, not the user's browser.
      if (!code.includes(INJECT)) this.error("sonner changed how it injects its styles; update apps/ui/vite/strict-csp.ts");
      return { code: code.replace(INJECT, `${INJECT}\n  return;`), map: null };
    },
  };
}
