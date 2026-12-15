/** Desktop first run: paste the invite code, then wait for the automatic approval. */
import { useQuery, useQueryClient } from "@tanstack/react-query";
import { CheckCircle2, Loader2, Sparkles } from "lucide-react";
import { useEffect, useState } from "react";
import type { LocalApi } from "../api/backend";
import type { EnrollFailed } from "../api/types";
import { Button, Textarea } from "../components/ui/primitives";
import { formatClock, humanDuration } from "../lib/utils";

/** After this long, the waiting screen says what to do and offers a new code. */
const LONG_WAIT_SECS = 30 * 60;

/**
 * The code out of whatever was pasted: agents often send it inside a sentence
 * ("邀请码：HIVE1-…，24 小时内有效"). Line breaks inside the code are fine; the agent drops them.
 */
function inviteCode(raw: string): string {
  return raw.match(/HIVE(?:C|BADGE)?1-[A-Za-z0-9_\-\s]+/)?.[0].trim() ?? raw.trim();
}

/** What the desk said about the last request, while the form waits for a new code. */
function failedText(f: EnrollFailed): string {
  return f.reason === "rejected"
    ? `上次的申请被拒绝了（${formatClock(f.at)}）。如果是误会，请找给你邀请码的人重新发一个。`
    : `上次的邀请码在批准前过期了（${formatClock(f.at)}）。请找管理员重新要一个。`;
}

/** The agent answers in English (enroll.rs); say it in words the person can act on. */
function enrollError(e: unknown): string {
  // fetch() itself failed: the local service, not the desk.
  if (e instanceof TypeError) return "本机的 Hive 服务没有回应。等几秒再试；一直不行的话，在“服务”里把 Hive 重新启动。";
  const m = e instanceof Error ? e.message : String(e);
  if (/not a Hive invite code|expected prefix|bad base64|damaged invite|invalid code/i.test(m))
    return "这不是一个完整的邀请码。请把管理员发来的整段邀请码原样复制过来再试。";
  if (/rejected/i.test(m)) return "申请被拒绝了。如果是误会，请找给你邀请码的人重新发一个。";
  if (/expired/i.test(m)) return "这个邀请码已经过期了，请找管理员重新要一个。";
  if (/refused the enrollment/i.test(m)) return "前台没有接受这个邀请码：它可能已经用过、被收回或过期了。请找管理员重新要一个。";
  if (/already has a badge/i.test(m)) return "这台电脑已经加入过了。";
  if (/error sending request|connect|timed out|dns/i.test(m)) return "连不上前台。请检查网络后再试。";
  return "没有加入成功，请稍后再试；一直不行就联系管理员。";
}

export function EnrollPage({ local, onReady }: { local: LocalApi; onReady: () => void }) {
  const qc = useQueryClient();
  const [raw, setRaw] = useState("");
  const [busy, setBusy] = useState(false);
  const [error, setError] = useState<{ text: string; detail: string } | null>(null);
  // "Use another code" from the waiting screen; a new code starts a new wait.
  const [another, setAnother] = useState(false);
  const { data: status } = useQuery({ queryKey: ["local-status"], queryFn: () => local.status(), refetchInterval: 3000 });
  const code = inviteCode(raw);

  if (status?.enrolled) {
    queueMicrotask(onReady);
  }

  const submit = async () => {
    setBusy(true);
    setError(null);
    try {
      await local.enroll(code);
      setAnother(false);
      await qc.invalidateQueries({ queryKey: ["local-status"] });
    } catch (e) {
      setError({ text: enrollError(e), detail: e instanceof Error ? e.message : String(e) });
    } finally {
      setBusy(false);
    }
  };

  const waiting = status?.pending_since != null && !status.enrolled && !another;

  return (
    <div className="sky-center grid min-h-dvh place-items-center px-5 py-10">
      <div className="satin w-full max-w-[460px] animate-fade-up rounded-[22px] p-7 shadow-pop">
        {waiting ? (
          <Waiting since={status?.pending_since ?? 0} onAnother={() => setAnother(true)} />
        ) : status?.enrolled ? (
          <div className="flex flex-col items-center gap-3 py-6 text-center">
            <CheckCircle2 className="size-8 text-ok-ink" />
            <h1 className="text-[17px] font-semibold">已加入</h1>
          </div>
        ) : (
          <>
            <div className="mb-5 flex items-center gap-3.5">
              <span className="raised grid size-11 shrink-0 place-items-center rounded-[13px] text-accent-text">
                <Sparkles className="size-5" />
              </span>
              <div>
                <h1 className="text-[19px] leading-snug font-semibold tracking-[-0.01em]">让这台电脑加入 Hive</h1>
                <p className="mt-0.5 text-xs text-fg-2">粘贴管理员给你的邀请码</p>
              </div>
            </div>
            {status?.enroll_failed && !error ? (
              <p className="mb-3 rounded-[10px] bg-warn/10 px-3 py-2 text-[13px] leading-relaxed text-warn-ink">{failedText(status.enroll_failed)}</p>
            ) : null}
            {/* A code has no words to wrap at: break anywhere instead of at every "-". */}
            <Textarea
              value={raw}
              onChange={(e) => setRaw(e.target.value)}
              placeholder="HIVE1-…"
              className="resize-none font-mono text-xs break-all"
              spellCheck={false}
              autoComplete="off"
            />
            {error ? (
              <p className="mt-3 rounded-[10px] bg-bad/10 px-3 py-2 text-[13px] leading-relaxed text-bad-ink" title={error.detail}>
                {error.text}
              </p>
            ) : null}
            <Button variant="primary" size="lg" className="mt-4 w-full" disabled={busy || code.length < 20} onClick={() => void submit()}>
              {busy ? <Loader2 className="animate-spin-fast" /> : null}加入
            </Button>
            <p className="mt-4 text-center text-xs leading-relaxed text-balance text-fg-3">邀请码只能用一次。加入后，这台电脑会出现在你的看板上。</p>
            {another ? (
              <button type="button" className="mt-3 w-full rounded-[6px] py-1 text-center text-xs text-fg-2 hover:text-fg-1" onClick={() => setAnother(false)}>
                回到等待批准
              </button>
            ) : null}
          </>
        )}
      </div>
    </div>
  );
}

/** How long it has waited; after a while, what to do about it and a way out. */
function Waiting({ since, onAnother }: { since: number; onAnother: () => void }) {
  const [now, setNow] = useState(() => Date.now() / 1000);
  useEffect(() => {
    const t = setInterval(() => setNow(Date.now() / 1000), 30_000);
    return () => clearInterval(t);
  }, []);
  const waited = Math.max(0, now - since);
  const long = waited >= LONG_WAIT_SECS;
  return (
    <div className="flex flex-col items-center gap-4 py-6 text-center">
      <Loader2 className="size-7 animate-spin-fast text-accent" />
      <div>
        <h1 className="text-[19px] font-semibold tracking-[-0.01em]">等待批准</h1>
        <p className="mt-1.5 text-[13px] leading-relaxed text-balance text-fg-2">
          {long
            ? "已经等了很久。请联系给你邀请码的人，确认负责批准的设备在线。"
            : "申请已经送到。负责批准的设备一上线就会自动通过，通常几秒钟；它在休眠的话会等它醒来。"}
        </p>
        <p className="tnum mt-2.5 text-xs text-fg-3">{waited < 60 ? "刚刚送出" : `已等待 ${humanDuration(waited)}`}</p>
      </div>
      {long ? (
        <button type="button" className="rounded-[6px] text-xs text-fg-2 hover:text-fg-1" onClick={onAnother}>
          换一个邀请码重新申请
        </button>
      ) : null}
    </div>
  );
}
