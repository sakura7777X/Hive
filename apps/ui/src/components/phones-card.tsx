/**
 * Phones (D-27): they join with the official EasyTier app and a config file made here. The file
 * holds the phone's pass card, so it lives only in this dialog: not in the query cache, gone when
 * the dialog closes, and a lost one is replaced by a new one.
 */
import { useQueryClient } from "@tanstack/react-query";
import { Download, Plus, RefreshCw, Smartphone, Trash2 } from "lucide-react";
import { type ReactNode, useState } from "react";
import { useBackend, usePhones } from "../api/hooks";
import type { Light, PhoneConfig, PhoneView } from "../api/types";
import { cn, saveBlob } from "../lib/utils";
import { StatusDot } from "./status";
import { Button, Card, CardHeader, Dialog, DialogClose, DialogContent, Input, Label, Tip } from "./ui/primitives";

/** hive-proto `PHONE_WARN_BEFORE_SECS`. */
const WARN_BEFORE_SECS = 14 * 86_400;

function status(p: PhoneView): { light: Light; text: string; tone: string } {
  if (p.state === "reimport") return { light: "yellow", text: "换过锁，要重新导入", tone: "text-warn-ink" };
  if (p.state === "expired") return { light: "red", text: "配置到期了", tone: "text-bad-ink" };
  return p.online ? { light: "green", text: "在线", tone: "text-ok-ink" } : { light: "gray", text: "不在线", tone: "text-fg-3" };
}

type Open = { step: "add" } | { step: "renew" | "remove"; phone: PhoneView } | { step: "file"; made: PhoneConfig };

export function PhonesCard() {
  const { data } = usePhones();
  // The last dialog stays while it fades out.
  const [dialog, setDialog] = useState<Open | null>(null);
  const [shown, setShown] = useState(false);
  // A file is on its way: closing now would lose it, and the old one is already void.
  const [busy, setBusy] = useState(false);
  const show = (d: Open) => {
    setDialog(d);
    setShown(true);
  };
  if (!data) return null;
  return (
    <Card>
      <CardHeader
        title="手机"
        hint="iPhone 装官方的 EasyTier，导入这里生成的配置文件，就能进你的网络。手机上不用装 Hive。"
        action={
          <Button size="sm" disabled={!data.available} onClick={() => show({ step: "add" })}>
            <Plus />
            添加手机
          </Button>
        }
      />
      {data.available ? null : <p className="px-5 pb-4 text-xs leading-relaxed text-warn-ink">现在用的是共享密码，手机只能用过路卡入网。先在下面的“入网方式”里切回过路卡。</p>}
      {data.phones.length ? (
        <ul className="divide-y divide-line border-t border-line">
          {data.phones.map((p) => (
            <PhoneRow key={p.id} phone={p} canRenew={data.available} onRenew={() => show({ step: "renew", phone: p })} onRemove={() => show({ step: "remove", phone: p })} />
          ))}
        </ul>
      ) : null}
      <Dialog
        open={shown}
        onOpenChange={(v) => {
          if (busy) return;
          setShown(v);
          // Do not keep a key around longer than its window.
          if (!v && dialog?.step === "file") setTimeout(() => setDialog((d) => (d === dialog ? null : d)), 200);
        }}
      >
        {dialog?.step === "add" ? (
          <AddPhone busy={busy} setBusy={setBusy} onMade={(made) => setDialog({ step: "file", made })} />
        ) : dialog?.step === "file" ? (
          <PhoneFile made={dialog.made} />
        ) : dialog ? (
          <ChangePhone key={`${dialog.step} ${dialog.phone.id}`} busy={busy} setBusy={setBusy} step={dialog.step} phone={dialog.phone} onMade={(made) => setDialog({ step: "file", made })} onRemoved={() => setShown(false)} />
        ) : null}
      </Dialog>
    </Card>
  );
}

function PhoneRow({ phone: p, canRenew, onRenew, onRemove }: { phone: PhoneView; canRenew: boolean; onRenew: () => void; onRemove: () => void }) {
  const s = status(p);
  const until = new Date(p.expires_at * 1000).toLocaleDateString("zh-CN", { year: "numeric", month: "long", day: "numeric" });
  const soon = p.state === "ready" && p.expires_at - Date.now() / 1000 < WARN_BEFORE_SECS;
  return (
    <li className="flex items-center gap-3 px-5 py-3">
      <Smartphone aria-hidden className="size-4 shrink-0 text-fg-4" />
      <div className="min-w-0 flex-1">
        <p className="truncate text-[13px] font-medium text-fg-1" title={p.name}>
          {p.name}
        </p>
        <p className="mt-0.5 flex flex-wrap items-center gap-x-2 gap-y-0.5 text-xs text-fg-3">
          <span className={cn("inline-flex items-center gap-1.5", s.tone)}>
            <StatusDot light={s.light} />
            {s.text}
          </span>
          <span className="tnum">{p.ipv4}</span>
          {p.state === "ready" ? <span className={cn("tnum", soon && "text-warn-ink")}>配置用到 {until}</span> : null}
        </p>
      </div>
      {p.state === "ready" ? (
        <Tip content="重新生成配置">
          <Button variant="ghost" size="icon-sm" disabled={!canRenew} aria-label={`重新生成“${p.name}”的配置`} onClick={onRenew}>
            <RefreshCw />
          </Button>
        </Tip>
      ) : (
        <Button size="sm" disabled={!canRenew} onClick={onRenew}>
          <RefreshCw />
          重新生成
        </Button>
      )}
      <Tip content="移除">
        <Button variant="ghost" size="icon-sm" aria-label={`移除“${p.name}”`} onClick={onRemove}>
          <Trash2 />
        </Button>
      </Tip>
    </li>
  );
}

type Waiting = { busy: boolean; setBusy: (busy: boolean) => void };

/** Runs one change; the reason it failed stays next to the button that failed. */
function useChange(setBusy: (busy: boolean) => void) {
  const qc = useQueryClient();
  const [error, setError] = useState<string | null>(null);
  const run = async (change: () => Promise<void>) => {
    setBusy(true);
    setError(null);
    try {
      await change();
    } catch (e) {
      setError(e instanceof Error ? e.message : String(e));
    }
    setBusy(false);
    void qc.invalidateQueries({ queryKey: ["phones"] });
  };
  return { error, run };
}

function Buttons({ busy, error, children }: { busy: boolean; error: string | null; children: ReactNode }) {
  return (
    <>
      {error ? (
        <p className="mt-3 text-xs text-bad-ink" role="alert">
          {error}
        </p>
      ) : null}
      <div className="mt-5 flex justify-end gap-2">
        <DialogClose asChild>
          <Button type="button" variant="ghost" disabled={busy}>
            取消
          </Button>
        </DialogClose>
        {children}
      </div>
    </>
  );
}

function AddPhone({ busy, setBusy, onMade }: Waiting & { onMade: (made: PhoneConfig) => void }) {
  const backend = useBackend();
  const { error, run } = useChange(setBusy);
  const [name, setName] = useState("");
  return (
    <DialogContent title="添加手机" description="给它起个名字，然后生成配置文件。">
      <form
        onSubmit={(e) => {
          e.preventDefault();
          void run(async () => onMade(await backend.addPhone(name.trim())));
        }}
      >
        <div className="space-y-1.5">
          <Label htmlFor="phone-name">名字</Label>
          <Input id="phone-name" value={name} onChange={(e) => setName(e.target.value)} maxLength={32} placeholder="例如：我的 iPhone" autoComplete="off" autoFocus />
        </div>
        <Buttons busy={busy} error={error}>
          <Button type="submit" variant="primary" disabled={busy || !name.trim()}>
            {busy ? "正在生成…" : "生成配置"}
          </Button>
        </Buttons>
      </form>
    </DialogContent>
  );
}

function ChangePhone({ busy, setBusy, step, phone, onMade, onRemoved }: Waiting & { step: "renew" | "remove"; phone: PhoneView; onMade: (made: PhoneConfig) => void; onRemoved: () => void }) {
  const backend = useBackend();
  const { error, run } = useChange(setBusy);
  const renew = step === "renew";
  return (
    <DialogContent
      title={<span className="wrap-anywhere">{renew ? `重新生成“${phone.name}”的配置？` : `移除“${phone.name}”？`}</span>}
      description={renew ? "旧的配置马上作废，手机要导入新的才能连回来。" : "它马上连不上你的网络。手机上的 EasyTier 和配置要你自己删。"}
    >
      <Buttons busy={busy} error={error}>
        {renew ? (
          <Button variant="primary" disabled={busy} onClick={() => void run(async () => onMade(await backend.renewPhone(phone.id)))}>
            {busy ? "正在生成…" : "重新生成"}
          </Button>
        ) : (
          <Button
            variant="danger"
            disabled={busy}
            onClick={() =>
              void run(async () => {
                await backend.removePhone(phone.id);
                onRemoved();
              })
            }
          >
            移除
          </Button>
        )}
      </Buttons>
    </DialogContent>
  );
}

function PhoneFile({ made }: { made: PhoneConfig }) {
  const backend = useBackend();
  const [saved, setSaved] = useState(false);
  const steps: ReactNode[] = [
    <>
      在 App Store 装 <b className="font-medium text-fg-1">EasyTier</b>。中国区没有，要用外区 Apple ID，iOS 16 以上。
    </>,
    backend.kind === "desk" ? "下载配置文件，存到手机的“文件”里。" : "下载配置文件，传到手机上，存进“文件”。",
    <>
      打开 EasyTier，点“<b className="font-medium text-fg-1">导入配置</b>”，选这个文件，再点“连接”，允许添加 VPN。
    </>,
  ];
  return (
    <DialogContent title={<span className="wrap-anywhere">“{made.phone.name}”的配置好了</span>} description="在 iPhone 上照这三步做。">
      <ol className="space-y-2.5 text-[13px] leading-relaxed text-fg-2">
        {steps.map((text, i) => (
          <li key={i} className="flex gap-3">
            <span className="tnum mt-px grid size-5 shrink-0 place-items-center rounded-full bg-surface-3 text-[11px] font-semibold text-fg-1">{i + 1}</span>
            <span>{text}</span>
          </li>
        ))}
      </ol>
      <p className="well mt-4 rounded-[12px] px-3.5 py-3 text-xs leading-relaxed text-fg-2">
        这个文件等于一把钥匙：别发给别人，导入后删掉。关掉这个窗口就不能再下载了，丢了就重新生成一份。
      </p>
      <div className="mt-5 flex flex-wrap justify-end gap-2">
        <DialogClose asChild>
          <Button variant="ghost">{saved ? "完成" : "关闭"}</Button>
        </DialogClose>
        <Button
          variant="primary"
          // Not on "close": a second Enter would throw the file away.
          autoFocus
          onClick={() => {
            saveBlob(new Blob([made.config], { type: "application/octet-stream" }), made.file_name);
            setSaved(true);
          }}
        >
          <Download />
          {saved ? "再下载一次" : "下载配置文件"}
        </Button>
      </div>
    </DialogContent>
  );
}
