import { RefreshCw, ServerOff } from "lucide-react";

/**
 * Shown when this computer has no running Hive agent (or its token cannot be read): the
 * desktop app is only a window onto the agent, it cannot do anything by itself.
 */
export function AgentMissing({ reason, onRetry }: { reason: string; onRetry: () => void }) {
  return (
    <div className="grid min-h-dvh place-items-center bg-surface-0 px-6">
      <div className="w-full max-w-sm animate-fade-up rounded-[16px] bg-surface-1 p-6 hairline">
        <span className="grid size-10 place-items-center rounded-[12px] bg-surface-3 text-fg-3">
          <ServerOff className="size-5" />
        </span>
        <h1 className="mt-4 text-[17px] font-semibold text-fg-1">没连上本机的 Hive 服务</h1>
        <p className="mt-2 text-[13px] leading-relaxed text-fg-2">
          这个窗口只是本机 Hive 服务的“面板”。请确认 Hive 服务已经安装并在运行，然后点重试。
        </p>
        <p className="mt-3 truncate font-mono text-[11px] text-fg-4" title={reason}>
          {reason}
        </p>
        <button
          onClick={onRetry}
          className="pressable mt-5 inline-flex h-9 w-full items-center justify-center gap-2 rounded-[10px] bg-accent text-[13px] font-medium text-accent-fg"
        >
          <RefreshCw className="size-4" />
          重试
        </button>
      </div>
    </div>
  );
}
