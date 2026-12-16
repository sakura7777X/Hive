import { useQuery, useQueryClient } from "@tanstack/react-query";
import { Check, Download, KeyRound, LogOut, Monitor, Network } from "lucide-react";
import { useState } from "react";
import { toast } from "sonner";
import { useAction, useBackend, useSummary, useViewer } from "../api/hooks";
import type { LocalSettings, OpenPorts, RoadAdmission } from "../api/types";
import { EclipseToggle } from "../components/eclipse-toggle";
import { PhonesCard } from "../components/phones-card";
import { Row } from "../components/settings-row";
import { PageHeader } from "../components/shell";
import { StatusDot } from "../components/status";
import { Button, Card, CardHeader, Dialog, DialogClose, DialogContent, Input, Label, Switch } from "../components/ui/primitives";
import { cn, parsePorts, parseRanges, portsText } from "../lib/utils";

/** At most this many extra road ports per device (hive-proto `ROAD_OPEN_PORTS_MAX`). */
const ROAD_OPEN_PORTS_MAX = 16;
/** What tailremote needs on the computer it controls: its page, and the picture on whatever UDP
 * port Windows or macOS hands out. */
const TAILREMOTE = { tcp: "7444", udp: "49152-65535" };

/** Extra ports this computer opens on the road (D-24). Only this computer can change them. */
function RoadPortsRow({ s, save }: { s: LocalSettings; save: (next: LocalSettings) => Promise<LocalSettings | null> }) {
  const open = s.road_open ?? { tcp: [], udp: [] };
  const { data: summary } = useSummary();
  const [editing, setEditing] = useState(false);
  const [tcp, setTcp] = useState("");
  const [udp, setUdp] = useState("");
  const [ownTcp, setOwnTcp] = useState("");
  const [ownUdp, setOwnUdp] = useState("");
  const [error, setError] = useState<string | null>(null);
  const [busy, setBusy] = useState(false);
  const start = (v: boolean) => {
    setEditing(v);
    if (v) {
      setTcp(open.tcp.join(", "));
      setUdp(open.udp.join(", "));
      setOwnTcp(open.own_tcp?.join(", ") ?? "");
      setOwnUdp(open.own_udp?.join(", ") ?? "");
      setError(null);
    }
  };
  const submit = async () => {
    const t = parsePorts(tcp);
    const u = parsePorts(udp);
    if ("error" in t) return setError(`TCP：${t.error}`);
    if ("error" in u) return setError(`UDP：${u.error}`);
    const ot = parseRanges(ownTcp);
    const ou = parseRanges(ownUdp);
    if ("error" in ot) return setError(`自己的设备 TCP：${ot.error}`);
    if ("error" in ou) return setError(`自己的设备 UDP：${ou.error}`);
    const own = ot.ranges.length + ou.ranges.length;
    if (t.ports.length + u.ports.length + own > ROAD_OPEN_PORTS_MAX) return setError(`合计最多 ${ROAD_OPEN_PORTS_MAX} 项，一段算一项`);
    const next: OpenPorts = { tcp: t.ports, udp: u.ports, own_tcp: ot.ranges, own_udp: ou.ranges };
    setBusy(true);
    const saved = await save({ ...s, road_open: next });
    setBusy(false);
    // Agents before 0.1.8 drop what they do not know without a word.
    if (saved && own && !saved.road_open?.own_tcp?.length && !saved.road_open?.own_udp?.length) return setError("这台电脑的管家版本太旧，还不支持“只给自己的设备”。更新后再试。");
    if (saved) {
      setEditing(false);
      toast.success("已保存", { description: "这台电脑的道路会断开几秒，然后按新设置连回去" });
    }
  };
  return (
    <Row
      title="道路上额外开放的端口"
      hint={
        <>
          默认只开放 Hive 自己的端口。想经道路用远程桌面之类的程序连这台电脑时，在这里加上它的端口。只有这台电脑自己能改。
          <span className="mt-1 block text-fg-2">现在：{portsText(open)}</span>
        </>
      }
    >
      <Dialog open={editing} onOpenChange={start}>
        <Button size="sm" onClick={() => start(true)}>
          修改
        </Button>
        <DialogContent title="道路上额外开放的端口" description="只加你确实要用的。保存后这台电脑的道路会断开几秒。">
          <form
            className="space-y-4"
            onSubmit={(e) => {
              e.preventDefault();
              void submit();
            }}
          >
            <fieldset className="space-y-3">
              <legend className="text-[13px] font-medium text-fg-1">给网里所有设备</legend>
              <div className="grid gap-3 sm:grid-cols-2">
                <div className="space-y-1.5">
                  <Label htmlFor="road-tcp">TCP 端口</Label>
                  <Input id="road-tcp" value={tcp} onChange={(e) => setTcp(e.target.value)} placeholder="例如 3389" autoComplete="off" />
                </div>
                <div className="space-y-1.5">
                  <Label htmlFor="road-udp">UDP 端口</Label>
                  <Input id="road-udp" value={udp} onChange={(e) => setUdp(e.target.value)} placeholder="一般留空" autoComplete="off" />
                </div>
              </div>
            </fieldset>
            <fieldset className="space-y-3 border-t border-line pt-4">
              <legend className="contents text-[13px] font-medium text-fg-1">只给我自己的电脑和手机</legend>
              <p className="!mt-1 text-xs leading-relaxed text-fg-3">
                agent 的电脑连不上这些端口，可以填一整段。
                {summary?.road?.admission === "shared" ? <span className="text-warn-ink">现在用的是共享密码，分不出哪台是你自己的，所以填了也不开；换成过路卡后才生效。</span> : null}
              </p>
              <div className="grid gap-3 sm:grid-cols-2">
                <div className="space-y-1.5">
                  <Label htmlFor="own-tcp">TCP 端口</Label>
                  <Input id="own-tcp" value={ownTcp} onChange={(e) => setOwnTcp(e.target.value)} placeholder={`例如 ${TAILREMOTE.tcp}`} autoComplete="off" />
                </div>
                <div className="space-y-1.5">
                  <Label htmlFor="own-udp">UDP 端口</Label>
                  <Input id="own-udp" value={ownUdp} onChange={(e) => setOwnUdp(e.target.value)} placeholder={`例如 ${TAILREMOTE.udp}`} autoComplete="off" />
                </div>
              </div>
              <Button
                type="button"
                size="sm"
                onClick={() => {
                  const add = (text: string, range: string) => {
                    const have = parseRanges(text);
                    return "ranges" in have && have.ranges.includes(range) ? text : [text.trim(), range].filter(Boolean).join(", ");
                  };
                  setOwnTcp(add(ownTcp, TAILREMOTE.tcp));
                  setOwnUdp(add(ownUdp, TAILREMOTE.udp));
                }}
              >
                填入 tailremote 要用的端口
              </Button>
            </fieldset>
            <p className="text-xs text-fg-3">多个端口用逗号或空格隔开；全部留空 = 只开放 Hive 自己的端口。</p>
            {error ? <p className="text-xs text-bad-ink" role="alert">{error}</p> : null}
            <div className="flex justify-end gap-2 pt-1">
              <DialogClose asChild>
                <Button type="button" variant="ghost">取消</Button>
              </DialogClose>
              <Button type="submit" variant="primary" disabled={busy}>
                保存
              </Button>
            </div>
          </form>
        </DialogContent>
      </Dialog>
    </Row>
  );
}

const ADMISSION: Record<RoadAdmission, { name: string; text: string }> = {
  credential: {
    name: "过路卡",
    text: "每台设备一张自己的过路卡。吊销一台只作废它那一张，别的设备不受影响。只能借用开了安全模式的公益节点（目前很少），多数时候靠你的服务器中转。",
  },
  shared: {
    name: "共享密码",
    text: "所有设备用同一个网络密码，几乎所有公益节点都能借用。代价：吊销任何一台设备都会马上给全网换锁，在线设备断开约 3 秒；密码每 30 天自动换一次。",
  },
};

/** How devices join the road, and rekeying (D-24). X and A only; the change is a signed letter. */
function RoadCard() {
  const backend = useBackend();
  const { data: summary } = useSummary();
  const [confirm, setConfirm] = useState<null | "switch" | "rekey">(null);
  const road = summary?.road;
  const rekey = useAction((admission: RoadAdmission | undefined) => backend.rekey(admission), {
    invalidate: [["summary"], ["devices"]],
  });
  if (!road) return null;
  const current = road.admission;
  const other: RoadAdmission = current === "credential" ? "shared" : "credential";
  const busy = rekey.isPending || !!road.rekey;
  const run = (admission?: RoadAdmission) =>
    rekey.mutate(admission, {
      onSuccess: (answer) => {
        setConfirm(null);
        if (answer?.held_id != null) {
          toast.warning("这次换锁被拦下了", { description: "一小时内最多换锁 3 次（防止误操作或被人滥用），请过一会儿再试。" });
        } else {
          toast.success(admission ? `正在切换为${ADMISSION[admission].name}` : "正在换锁", { description: "看板顶部会显示进度" });
        }
      },
    });
  return (
    <Card>
      <CardHeader title="入网方式" hint="决定设备凭什么进你的私有网络。切换和换锁都会给全网换一把新锁。" action={<Network className="size-4 text-fg-4" />} />
      <div className="grid gap-2 px-5 pb-4 sm:grid-cols-2">
        {(["credential", "shared"] as const).map((a) => (
          <div key={a} className={cn("rounded-[12px] p-3.5", a === current ? "well" : "border border-line")}>
            <p className="flex items-center gap-1.5 text-[13px] font-medium text-fg-1">
              {ADMISSION[a].name}
              {a === "credential" ? <span className="text-xs font-normal text-fg-3">默认</span> : null}
              {a === current ? (
                <span className="ml-auto inline-flex items-center gap-1 text-xs font-normal text-ok-ink">
                  <Check className="size-3.5" />正在使用
                </span>
              ) : null}
            </p>
            <p className="mt-1.5 text-xs leading-relaxed text-fg-2">{ADMISSION[a].text}</p>
          </div>
        ))}
      </div>
      {road.rekey ? (
        <Row title="正在换锁" hint={road.rekey.state === "waiting_for_vps" ? "新锁已经定好，等你的服务器先换上；在这之前其他设备照常用旧锁。" : "在线设备会断开几秒；离线的设备回来时会自动领新配置。"}>
          <span className="tnum text-xs text-fg-2">
            {road.rekey.state === "waiting_for_vps" ? "等服务器" : `${road.rekey.moved.toLocaleString("zh-CN")}/${road.rekey.total.toLocaleString("zh-CN")}`}
          </span>
        </Row>
      ) : null}
      <div className="flex flex-wrap justify-end gap-2 border-t border-line px-5 py-4">
        <Button size="sm" variant="ghost" disabled={busy} onClick={() => setConfirm("rekey")}>
          <KeyRound />立即换锁
        </Button>
        <Button size="sm" disabled={busy} onClick={() => setConfirm("switch")}>
          切换为{ADMISSION[other].name}
        </Button>
      </div>
      <Dialog open={confirm !== null} onOpenChange={(v) => (v ? null : setConfirm(null))}>
        {confirm === "switch" ? (
          <DialogContent title={`切换为${ADMISSION[other].name}？`} description="会马上给全网换一把新锁：在线设备断开几秒后自动连回，正在传的文件和正在跑的命令会被打断；离线的设备回来时凭工牌自动领新配置。">
            <div className="space-y-2 text-[13px] leading-relaxed text-fg-2">
              <p>{ADMISSION[other].text}</p>
              {other === "shared" ? (
                <p className="text-fg-3">
                  还要知道：被吊销的设备记得旧密码，可能一直守在旧网络里；错过换锁、开机时又连不上前台的设备可能先碰到它。设备开机会先找前台 10 秒，道路上也只开放 Hive 自己的端口，把这个风险压到最小。
                </p>
              ) : (
                <p className="text-fg-3">切回过路卡时，要等你的服务器先换上新锁、再给每台设备发新卡，所以会比平时多等一会儿。</p>
              )}
            </div>
            <div className="mt-5 flex justify-end gap-2">
              <DialogClose asChild>
                <Button variant="ghost">取消</Button>
              </DialogClose>
              <Button variant="primary" disabled={rekey.isPending} onClick={() => run(other)}>
                切换
              </Button>
            </div>
          </DialogContent>
        ) : confirm === "rekey" ? (
          <DialogContent title="立即换锁？" description="给全网换一个新的网络名和密码。怀疑密码或过路卡泄露时用。在线设备断开几秒后自动连回；离线的设备回来时凭工牌自动领新配置。">
            <div className="mt-1 flex justify-end gap-2">
              <DialogClose asChild>
                <Button variant="ghost">取消</Button>
              </DialogClose>
              <Button variant="primary" disabled={rekey.isPending} onClick={() => run(undefined)}>
                换锁
              </Button>
            </div>
          </DialogContent>
        ) : null}
      </Dialog>
    </Card>
  );
}

function LocalSettingsCard() {
  const backend = useBackend();
  const qc = useQueryClient();
  const local = backend.local!;
  const { data: me } = useViewer();
  const { data: s } = useQuery({ queryKey: ["local-settings"], queryFn: () => local.settings() });
  const { data: status } = useQuery({ queryKey: ["local-status"], queryFn: () => local.status(), refetchInterval: 10_000 });
  const save = async (next: LocalSettings) => {
    try {
      const saved = await local.setSettings(next);
      qc.setQueryData(["local-settings"], saved);
      return saved;
    } catch (e) {
      toast.error("没有保存", { description: e instanceof Error ? e.message : String(e) });
      return null;
    }
  };
  if (!s) return null;
  return (
    <>
      <Card>
        <CardHeader title="这台电脑" />
        {me?.role === "X" ? (
          <Row title="允许 agent 直接使用我的公共文件夹" hint="打开时，agent 可以往公共文件夹放文件、取文件，只能删自己放的。关掉后要先经过你同意。">
            <Switch checked={s.public_shelf_open} onCheckedChange={(v) => void save({ ...s, public_shelf_open: v })} />
          </Row>
        ) : null}
        <Row title="有人放文件时提醒我">
          <Switch checked={s.notify_file_arrived} onCheckedChange={(v) => void save({ ...s, notify_file_arrived: v })} />
        </Row>
        <RoadPortsRow s={s} save={save} />
        <Row title="连接状态" hint={status ? `版本 ${status.agent_version}` : "…"}>
          {status ? (
            <span className="inline-flex items-center gap-2 text-xs text-fg-2">
              <StatusDot light={status.desk_connected ? "green" : "yellow"} />
              {status.desk_connected ? "已连上前台" : "暂时连不上前台，组网照常工作"}
            </span>
          ) : null}
        </Row>
      </Card>
      {status?.update ? (
        <Card>
          <CardHeader title={`新版本 ${status.update.version}`} hint={status.update.notes} />
          <div className="flex justify-end gap-2 px-5 pb-4">
            <Button variant="primary" onClick={() => void local.applyUpdate().then(() => toast.success("正在更新，完成后会自动重启"))}>
              <Download />现在更新
            </Button>
          </div>
        </Card>
      ) : null}
    </>
  );
}

export function SettingsPage({ onLogout }: { onLogout?: () => void }) {
  const backend = useBackend();
  const { data: me } = useViewer();
  return (
    <>
      <PageHeader title="设置" />
      <div className="grid max-w-3xl gap-4">
        <Card>
          <CardHeader title="外观" />
          <Row title="白天和黑夜" hint="点一下，或者拖过去：月亮盖过太阳，界面就换成深色；再来一次换回浅色。">
            <EclipseToggle className="w-[148px]" />
          </Row>
        </Card>
        {backend.local ? <LocalSettingsCard /> : null}
        {me?.can_sign && me.features.includes("security") ? (
          <>
            <PhonesCard />
            <RoadCard />
          </>
        ) : null}
        {me?.features.includes("security") ? (
          <Card>
            <CardHeader title="安全" hint="房产证（根钥匙）平时完全不用，只在任命或撤换主 agent、找回被吊销的设备时用。" action={<KeyRound className="size-4 text-fg-4" />} />
            <div className="space-y-2 px-5 pb-5 text-[13px] leading-relaxed text-fg-2">
              <p>房产证的 24 个单词只抄在纸上、存在密码管理器里。任何人、任何 agent 向你要，都不要给。</p>
              <p className="text-fg-3">
                需要用的时候，在你自己的电脑上打开终端运行 <code className="rounded-[5px] bg-surface-3 px-1.5 py-0.5 font-mono text-xs">hive root …</code>，单词只在那一刻输入、用完就忘。
              </p>
            </div>
          </Card>
        ) : null}
        <Card>
          <CardHeader title="关于" />
          <Row title="Hive" hint={me ? `当前设备：${me.name}` : undefined}>
            <span className="inline-flex items-center gap-1.5 text-xs text-fg-2">
              <Monitor className="size-3.5" />
              {backend.kind === "desk" ? "网页入口" : "桌面应用"}
            </span>
          </Row>
          {onLogout ? (
            <Row title="退出登录" hint="下次登录需要 PIN">
              <Button variant="danger" size="sm" onClick={onLogout}>
                <LogOut />退出
              </Button>
            </Row>
          ) : null}
        </Card>
      </div>
    </>
  );
}
