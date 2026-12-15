/** The standby relay: on or off, why, when it goes back by itself, and the owner's hand on it. */
import { Undo2 } from "lucide-react";
import { useState } from "react";
import { toast } from "sonner";
import { useAction, useBackend, useServerName, useViewer } from "../../api/hooks";
import type { FallbackMode, FallbackState, NetworkView } from "../../api/types";
import { fallbackReason, tally } from "../../lib/network";
import { useNow } from "../../lib/use-now";
import { countdown, humanDuration } from "../../lib/utils";
import { StatusDot } from "../status";
import { Button, Card, CardHeader, Dialog, DialogClose, DialogContent, Segmented } from "../ui/primitives";

const MODES: { value: FallbackMode; label: string }[] = [
  { value: "auto", label: "自动" },
  { value: "force_on", label: "一直开" },
  { value: "force_off", label: "一直关" },
];

const MODE_HINT: Record<FallbackMode, string> = {
  auto: "平时关着。有设备互相连不上时自动打开，用完自动关。",
  force_on: "不会自己关。已经直连的设备照样直连，其余的可以一直走你的服务器，会用它的流量。",
  force_off: "不会自己开。直连和公益节点都不通的设备，会互相连不上。",
};

const clock = (at: number) => new Date(at * 1000).toLocaleTimeString("zh-CN", { hour: "2-digit", minute: "2-digit", hour12: false });

function why(f: FallbackState, cutOff: number): string {
  const reason = fallbackReason(f);
  if (f.enabled) return reason ? `原因：${reason}。` : "有设备需要它转一手。";
  if (f.mode === "force_off" && cutOff > 0) return `${reason}。现在有 ${cutOff.toLocaleString("zh-CN")} 对设备连不上，改回自动，它就会自己打开。`;
  if (reason) return `${reason}。`;
  return cutOff > 0 ? "有设备刚刚连不上。过一会儿还不通，就会自动打开它。" : "这是平时的样子：设备之间不靠它也连得通。";
}

export function FallbackCard({ view }: { view: NetworkView }) {
  const backend = useBackend();
  const { data: me } = useViewer();
  const server = useServerName();
  const now = useNow();
  const [confirmOff, setConfirmOff] = useState(false);
  const set = useAction((mode: FallbackMode) => backend.setFallback(mode), { invalidate: [["network"], ["summary"]] });
  const { fallback: f, fallback_retry_at: retryAt } = view;
  const canSet = !!me?.can_sign && me.features.includes("security");
  const left = retryAt ? retryAt - now : 0;

  const choose = (mode: FallbackMode) => {
    if (mode === f.mode) return;
    if (mode === "force_off") return setConfirmOff(true);
    set.mutate(mode, { onSuccess: () => toast.success(mode === "auto" ? "已改为自动" : "已改为一直开") });
  };
  // "auto" again while it is on: the desk tries to switch it off right away.
  const switchBack = () =>
    set.mutate("auto", {
      onSuccess: () => toast.success("正在试着切回去", { description: "先让它停下看看。90 秒内有设备断开的话，会马上重新打开。" }),
    });

  return (
    <Card>
      <CardHeader title={<span className="wrap-anywhere">由 {server} 转发</span>} hint="直连和公益节点都不通时，由你自己的服务器顶上（兜底中继）。" />
      <div className="px-5 pb-5">
        <p className="flex items-center gap-2.5 text-[17px] font-semibold tracking-[-0.01em] text-fg-1">
          <StatusDot light={f.enabled ? "yellow" : "gray"} className="size-2.5" />
          {f.enabled ? "正开着" : "没有开"}
          {f.enabled && f.since ? <span className="tnum text-[13px] font-normal tracking-normal text-fg-3">已经 {humanDuration(now - f.since)}</span> : null}
        </p>
        <p className="mt-1.5 text-[13px] leading-relaxed text-fg-2 wrap-anywhere">{why(f, tally(view.links).unreachable)}</p>

        {f.enabled && f.mode === "auto" ? (
          <div className="well mt-4 flex flex-wrap items-center justify-between gap-x-4 gap-y-3 rounded-[12px] px-4 py-3">
            {left > 0 ? (
              <div>
                <p className="tnum text-xs text-fg-3">{clock(retryAt!)} 自动试着关，还有</p>
                <p className="tnum mt-0.5 text-[22px] leading-tight font-semibold tracking-[-0.02em] text-fg-1">{countdown(left)}</p>
              </div>
            ) : (
              <p className="min-w-0 flex-1 basis-48 text-[13px] leading-relaxed text-fg-1">时间到了。等各设备都报告不靠它也连得通，就自动关。</p>
            )}
            {canSet ? (
              <Button size="sm" onClick={switchBack} disabled={set.isPending}>
                <Undo2 />
                现在就试着切回去
              </Button>
            ) : null}
          </div>
        ) : null}

        {canSet ? (
          <>
            <Segmented label="由服务器转发" value={f.mode} onChange={choose} items={MODES} disabled={set.isPending} className="mt-5 flex w-full" />
            <p className="mt-2.5 text-xs leading-relaxed text-fg-2">{MODE_HINT[f.mode]}</p>
          </>
        ) : null}
        <p className="mt-4 border-t border-line pt-4 text-xs leading-relaxed text-fg-3">
          自动时的规则：开满 10 分钟后，如果各设备报告说不靠它也连得通，就自动试着关。关掉后 90 秒内有设备断开，会马上重新打开，下次多等一倍时间，最多等 4 小时。
        </p>
      </div>

      <Dialog open={confirmOff} onOpenChange={setConfirmOff}>
        <DialogContent title="让它一直关着？" description="直连和公益节点都不通的设备，会互相连不上，也不会再自动打开它来救急。设备和服务器之间的联系不受影响，你随时可以在这里改回自动。">
          <div className="flex justify-end gap-2">
            <DialogClose asChild>
              <Button variant="ghost">取消</Button>
            </DialogClose>
            <Button
              variant="primary"
              disabled={set.isPending}
              onClick={() =>
                set.mutate("force_off", {
                  onSuccess: () => {
                    setConfirmOff(false);
                    toast.success("已改为一直关");
                  },
                })
              }
            >
              一直关
            </Button>
          </div>
        </DialogContent>
      </Dialog>
    </Card>
  );
}
