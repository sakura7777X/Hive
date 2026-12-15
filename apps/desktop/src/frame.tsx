/**
 * The window has no system title bar (tauri.windows.conf.json, tauri.macos.conf.json): the
 * app's own header is the top of the window. This adds what the system bar did: a strip to
 * drag the window by and, on Windows, the three buttons. macOS keeps its own three lights.
 *
 * The header leaves room for them by two variables on <html>: `--chrome-start`, `--chrome-end`.
 */
import { getCurrentWindow } from "@tauri-apps/api/window";
import { type ReactNode, useEffect, useState } from "react";

const MAC = navigator.userAgent.includes("Mac");
const BUTTON = 46;

const root = document.documentElement;
root.dataset.frame = "";
root.style.setProperty(MAC ? "--chrome-start" : "--chrome-end", MAC ? "72px" : `${BUTTON * 3}px`);

export function Frame({ children }: { children: ReactNode }) {
  return (
    <>
      {/* Under the header (z-30), over the sidebar's logo and the screens without a header. */}
      <div data-tauri-drag-region className="fixed inset-x-0 top-0 z-20 h-12" />
      {children}
      {MAC ? null : <Buttons />}
    </>
  );
}

function Buttons() {
  const win = getCurrentWindow();
  const [maximized, setMaximized] = useState(false);
  useEffect(() => {
    const look = () => void win.isMaximized().then(setMaximized);
    look();
    const off = win.onResized(look);
    return () => void off.then((f) => f());
  }, [win]);
  return (
    // Above dialogs: a window can always be moved out of the way or closed.
    <div className="fixed top-0 right-0 z-[70] flex h-14">
      <Button label="最小化" onClick={() => void win.minimize()}>
        <path d="M0 5h10" />
      </Button>
      <Button label={maximized ? "还原" : "最大化"} onClick={() => void win.toggleMaximize()}>
        {maximized ? <path d="M2.5 2.5v-2h7v7h-2M.5 2.5h7v7h-7z" /> : <path d="M.5.5h9v9h-9z" />}
      </Button>
      <Button label="关闭" close onClick={() => void win.close()}>
        <path d="M.5.5l9 9M9.5.5l-9 9" />
      </Button>
    </div>
  );
}

function Button({ label, close, onClick, children }: { label: string; close?: boolean; onClick: () => void; children: ReactNode }) {
  return (
    <button
      type="button"
      aria-label={label}
      title={label}
      tabIndex={-1}
      onClick={onClick}
      style={{ width: BUTTON }}
      className={`grid h-full place-items-center text-fg-2 tinted ${close ? "hover:bg-[#c42b1c] hover:text-white" : "hover:bg-fg-1/8 hover:text-fg-1"}`}
    >
      <svg viewBox="0 0 10 10" width="10" height="10" fill="none" stroke="currentColor" strokeWidth="1" aria-hidden>
        {children}
      </svg>
    </button>
  );
}
