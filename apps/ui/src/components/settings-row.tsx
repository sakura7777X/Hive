import type { ReactNode } from "react";

/** One line of a settings card: what it is on the left, the control on the right. */
export function Row({ title, hint, children }: { title: ReactNode; hint?: ReactNode; children: ReactNode }) {
  return (
    <div className="flex items-center justify-between gap-6 border-t border-line px-5 py-4 first:border-0">
      <div className="min-w-0">
        <p className="text-[13px] font-medium text-fg-1">{title}</p>
        {hint ? <p className="mt-1 text-xs leading-relaxed text-fg-3">{hint}</p> : null}
      </div>
      <div className="shrink-0">{children}</div>
    </div>
  );
}
