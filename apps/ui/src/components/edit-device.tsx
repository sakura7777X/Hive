/** The owner's side of a device card: picture, name, note and where it stands on the map. */
import { ImageUp, MapPin, Trash2 } from "lucide-react";
import { type ReactNode, useRef, useState } from "react";
import type { MetaPatch } from "../api/backend";
import { useAction, useBackend } from "../api/hooks";
import type { DeviceView, GeoHint } from "../api/types";
import { squareAvatar } from "../lib/picture";
import { findPlaces, placeName, toHint } from "../lib/places";
import { cn } from "../lib/utils";
import { DeviceAvatar } from "./status";
import { Button, Dialog, DialogClose, DialogContent, Input, Label, Segmented } from "./ui/primitives";

export function EditDevice({ device, open, onOpenChange }: { device: DeviceView; open: boolean; onOpenChange: (open: boolean) => void }) {
  return (
    <Dialog open={open} onOpenChange={onOpenChange}>
      {/* Mounted per opening, so that it always starts from what is saved. */}
      {open ? <Form device={device} onDone={() => onOpenChange(false)} /> : null}
    </Dialog>
  );
}

function Form({ device, onDone }: { device: DeviceView; onDone: () => void }) {
  const backend = useBackend();
  const saved = device.meta;
  const [name, setName] = useState(saved.name);
  const [note, setNote] = useState(saved.note);
  const [avatar, setAvatar] = useState(saved.avatar ?? "");
  const [error, setError] = useState<string | null>(null);
  const [own, setOwn] = useState<GeoHint | null>(saved.location && !saved.location.auto ? saved.location : null);
  const [byIp, setByIp] = useState(!own);
  const file = useRef<HTMLInputElement>(null);
  const save = useAction((patch: MetaPatch) => backend.setMeta(device.device_id, patch), {
    success: "已保存",
    invalidate: [["devices"], ["device", device.device_id]],
  });

  const pick = async (f: File | undefined) => {
    if (!f) return;
    setError(null);
    try {
      setAvatar(await squareAvatar(f));
    } catch (e) {
      setError(e instanceof Error ? e.message : String(e));
    }
  };
  const submit = () => {
    const patch: MetaPatch = {};
    if (name.trim() !== saved.name) patch.name = name.trim();
    if (note.trim() !== saved.note) patch.note = note.trim();
    if (avatar !== (saved.avatar ?? "")) patch.avatar = avatar;
    const ownBefore = !!saved.location && !saved.location.auto;
    if (byIp && ownBefore) patch.location = { label: "", lat_milli: 0, lon_milli: 0, auto: true };
    if (!byIp && own && JSON.stringify(own) !== JSON.stringify(saved.location)) patch.location = own;
    if (Object.keys(patch).length === 0) return onDone();
    save.mutate(patch, { onSuccess: onDone });
  };

  return (
    <DialogContent title="修改资料" description="只影响显示，不影响权限和连接。">
      <form
        className="space-y-5"
        onSubmit={(e) => {
          e.preventDefault();
          submit();
        }}
      >
        <div className="flex items-center gap-4">
          <button type="button" onClick={() => file.current?.click()} className="pressable rounded-[16px]" aria-label="换头像">
            <DeviceAvatar device={{ ...device, meta: { ...saved, name: name || saved.name, avatar: avatar || null } }} size={64} className="rounded-[16px] text-xl" />
          </button>
          <div className="min-w-0 flex-1">
            <div className="flex flex-wrap gap-2">
              <Button type="button" size="sm" onClick={() => file.current?.click()}>
                <ImageUp />
                {avatar ? "换一张" : "选图片"}
              </Button>
              {avatar ? (
                <Button type="button" size="sm" variant="ghost" onClick={() => setAvatar("")}>
                  <Trash2 />
                  用回文字
                </Button>
              ) : null}
            </div>
            <p className={cn("mt-2 text-xs leading-relaxed", error ? "text-bad-ink" : "text-fg-3")}>{error ?? "取图片正中间的方块，自动缩小。"}</p>
          </div>
          <input
            ref={file}
            type="file"
            accept="image/*"
            className="hidden"
            onChange={(e) => {
              void pick(e.target.files?.[0]);
              e.target.value = "";
            }}
          />
        </div>
        <Field label="名称">
          <Input value={name} onChange={(e) => setName(e.target.value)} maxLength={64} required />
        </Field>
        <Field label="备注">
          <Input value={note} onChange={(e) => setNote(e.target.value)} maxLength={200} placeholder="例如：东京，写代码用" />
        </Field>
        <div>
          <div className="mb-2 flex items-center justify-between gap-3">
            <span className="text-[13px] font-medium text-fg-1">地图上的位置</span>
            <Segmented
              label="位置怎么定"
              value={byIp ? "ip" : "own"}
              onChange={(v) => setByIp(v === "ip")}
              items={[
                { value: "ip", label: "按 IP" },
                { value: "own", label: "自己选" },
              ]}
            />
          </div>
          {byIp ? (
            <p className="text-xs leading-relaxed text-fg-3">
              {saved.location?.auto ? `现在查到的是 ${placeName(saved.location)}。` : "设备下次连上服务器时自动查。"}走代理的设备，查到的是代理出口的位置。
            </p>
          ) : (
            <PlacePicker value={own} onChange={setOwn} />
          )}
        </div>
        <div className="flex justify-end gap-2 pt-1">
          <DialogClose asChild>
            <Button type="button" variant="ghost">
              取消
            </Button>
          </DialogClose>
          <Button type="submit" variant="primary" disabled={save.isPending || !name.trim() || (!byIp && !own)}>
            保存
          </Button>
        </div>
      </form>
    </DialogContent>
  );
}

function Field({ label, children }: { label: string; children: ReactNode }) {
  return (
    <Label className="block">
      <span className="mb-2 block text-[13px] font-medium text-fg-1">{label}</span>
      {children}
    </Label>
  );
}

function PlacePicker({ value, onChange }: { value: GeoHint | null; onChange: (v: GeoHint) => void }) {
  const [query, setQuery] = useState("");
  const found = findPlaces(query);
  return (
    <div>
      <Input value={query} onChange={(e) => setQuery(e.target.value)} placeholder={value ? `现在是 ${value.label}，输入城市名更换` : "输入城市或国家，例如 东京"} aria-label="城市" />
      {found.length ? (
        <ul className="mt-2 flex flex-wrap gap-1.5">
          {found.map((p) => {
            const hint = toHint(p);
            const on = value?.label === hint.label;
            return (
              <li key={hint.label}>
                <button type="button" aria-pressed={on} onClick={() => onChange(hint)} className={cn("pressable inline-flex h-8 items-center gap-1.5 rounded-[9px] px-2.5 text-[13px]", on ? "metal" : "raised text-fg-1")}>
                  <MapPin className="size-3.5" />
                  {hint.label}
                </button>
              </li>
            );
          })}
        </ul>
      ) : query.trim() ? (
        <p className="mt-2 text-xs text-fg-3">没有这个城市，试试附近的大城市。</p>
      ) : null}
    </div>
  );
}
