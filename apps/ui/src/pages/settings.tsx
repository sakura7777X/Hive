import { useQuery, useQueryClient } from "@tanstack/react-query";
import { Download, KeyRound, LogOut, Monitor, Moon, Sun } from "lucide-react";
import type { ReactNode } from "react";
import { toast } from "sonner";
import { useBackend, useViewer } from "../api/hooks";
import type { LocalSettings } from "../api/types";
import { PageHeader } from "../components/shell";
import { Button, Card, CardHeader, Segmented, Switch } from "../components/ui/primitives";
import { useTheme } from "../lib/theme";

function Row({ title, hint, children }: { title: ReactNode; hint?: ReactNode; children: ReactNode }) {
  return (
    <div className="flex items-center justify-between gap-6 border-t border-line px-5 py-4 first:border-0">
      <div className="min-w-0">
        <p className="text-[13px] font-medium text-fg-1">{title}</p>
        {hint ? <p className="mt-0.5 text-xs leading-relaxed text-fg-3">{hint}</p> : null}
      </div>
      <div className="shrink-0">{children}</div>
    </div>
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
      qc.setQueryData(["local-settings"], await local.setSettings(next));
    } catch (e) {
      toast.error("没有保存", { description: e instanceof Error ? e.message : String(e) });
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
        <Row title="连接状态" hint={status ? `${status.desk_connected ? "已连上前台" : "暂时连不上前台（组网照常工作）"} · 版本 ${status.agent_version}` : "…"}>
          <span />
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
  const { theme, setTheme } = useTheme();
  const { data: me } = useViewer();
  return (
    <>
      <PageHeader title="设置" />
      <div className="grid max-w-3xl gap-4">
        <Card>
          <CardHeader title="外观" />
          <Row title="主题" hint="深色更适合长时间盯着看板">
            <Segmented
              value={theme}
              onChange={setTheme}
              items={[
                { value: "dark", label: "深色", icon: <Moon /> },
                { value: "light", label: "浅色", icon: <Sun /> },
              ]}
            />
          </Row>
        </Card>
        {backend.local ? <LocalSettingsCard /> : null}
        {me?.features.includes("security") ? (
          <Card>
            <CardHeader title="安全" hint="房产证（根钥匙）平时完全不用，只在任命或撤换主 agent、找回被吊销的设备时用。" action={<KeyRound className="size-4 text-fg-4" />} />
            <div className="space-y-2 px-5 pb-5 text-[13px] leading-relaxed text-fg-2">
              <p>房产证的 24 个单词只抄在纸上、存在密码管理器里。任何人、任何 agent 向你要，都不要给。</p>
              <p className="text-fg-3">
                需要用的时候，在你自己的电脑上打开终端运行 <code className="rounded bg-surface-3 px-1.5 py-0.5 font-mono text-xs">hive root …</code>，单词只在那一刻输入、用完就忘。
              </p>
            </div>
          </Card>
        ) : null}
        <Card>
          <CardHeader title="关于" />
          <Row title="Hive" hint={me ? `当前设备：${me.name}` : undefined}>
            <span className="inline-flex items-center gap-1.5 text-xs text-fg-3">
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
