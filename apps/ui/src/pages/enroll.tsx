/** Desktop first run: paste the invite code, then wait for the automatic approval. */
import { useQuery, useQueryClient } from "@tanstack/react-query";
import { CheckCircle2, Loader2, Sparkles } from "lucide-react";
import { useState } from "react";
import { toast } from "sonner";
import type { LocalApi } from "../api/backend";
import { Button, Textarea } from "../components/ui/primitives";

export function EnrollPage({ local, onReady }: { local: LocalApi; onReady: () => void }) {
  const qc = useQueryClient();
  const [code, setCode] = useState("");
  const [busy, setBusy] = useState(false);
  const { data: status } = useQuery({ queryKey: ["local-status"], queryFn: () => local.status(), refetchInterval: 3000 });

  if (status?.enrolled) {
    queueMicrotask(onReady);
  }

  const submit = async () => {
    setBusy(true);
    try {
      await local.enroll(code.trim());
      await qc.invalidateQueries({ queryKey: ["local-status"] });
    } catch (e) {
      toast.error("没有加入成功", { description: e instanceof Error ? e.message : String(e) });
    } finally {
      setBusy(false);
    }
  };

  const waiting = status?.pending_since != null && !status.enrolled;

  return (
    <div className="dot-grid grid min-h-dvh place-items-center bg-surface-0 px-5">
      <div className="w-full max-w-[460px] animate-fade-up rounded-[18px] bg-surface-2 p-7 shadow-pop hairline">
        {waiting ? (
          <div className="flex flex-col items-center gap-4 py-6 text-center">
            <Loader2 className="size-7 animate-spin-fast text-accent" />
            <div>
              <h1 className="text-[17px] font-semibold">等待批准</h1>
              <p className="mt-1 text-[13px] leading-relaxed text-fg-3">申请已经送到。负责批准的设备一上线就会自动通过，通常几秒钟；它在休眠的话会等它醒来。</p>
            </div>
          </div>
        ) : status?.enrolled ? (
          <div className="flex flex-col items-center gap-3 py-6 text-center">
            <CheckCircle2 className="size-8 text-ok" />
            <h1 className="text-[17px] font-semibold">已加入</h1>
          </div>
        ) : (
          <>
            <div className="mb-5 flex items-center gap-3">
              <span className="grid size-10 place-items-center rounded-[12px] bg-accent-soft text-accent-text">
                <Sparkles className="size-5" />
              </span>
              <div>
                <h1 className="text-[17px] font-semibold">让这台电脑加入 Hive</h1>
                <p className="text-xs text-fg-3">粘贴管理员给你的邀请码</p>
              </div>
            </div>
            <Textarea value={code} onChange={(e) => setCode(e.target.value)} placeholder="HIVE1-…" className="font-mono text-xs" spellCheck={false} />
            <Button variant="primary" size="lg" className="mt-4 w-full" disabled={busy || code.trim().length < 20} onClick={() => void submit()}>
              {busy ? <Loader2 className="animate-spin-fast" /> : null}加入
            </Button>
            <p className="mt-4 text-center text-[11px] leading-relaxed text-fg-4">邀请码只能用一次。加入后，这台电脑会出现在你的看板上。</p>
          </>
        )}
      </div>
    </div>
  );
}
