/**
 * Web entry login (plan §15, decision D-22): first time on a browser = 64-character key +
 * a new PIN; later = this browser's key + PIN. The page never says which part was wrong.
 */
import { KeyRound, Loader2, LockKeyhole, ShieldAlert } from "lucide-react";
import { useEffect, useState } from "react";
import { ApiError } from "../api/backend";
import type { DeskBackend } from "../api/desk";
import { Button, Input, Label, Textarea } from "../components/ui/primitives";

function Frame({ children }: { children: React.ReactNode }) {
  return (
    <div className="sky-center grid min-h-dvh place-items-center px-5 py-10">
      <div className="w-full max-w-[400px] animate-fade-up">{children}</div>
    </div>
  );
}

function PinInput({
  value,
  onChange,
  autoFocus,
  label,
  hint,
}: {
  value: string;
  onChange: (v: string) => void;
  autoFocus?: boolean;
  label: string;
  hint?: string;
}) {
  return (
    <div>
      <Label>{label}</Label>
      <Input
        type="password"
        inputMode="numeric"
        autoComplete="off"
        autoFocus={autoFocus}
        value={value}
        maxLength={12}
        onChange={(e) => onChange(halfWidth(e.target.value).replace(/\D/g, ""))}
        className="tnum h-11 text-center text-lg tracking-[0.3em] min-[360px]:tracking-[0.5em]"
        placeholder="••••••"
      />
      {hint ? <p className="mt-1.5 text-xs text-fg-3">{hint}</p> : null}
    </div>
  );
}

/** Full-width digits (a Chinese input method in full-width mode) → 0–9. */
function halfWidth(s: string): string {
  return s.replace(/[\uFF10-\uFF19]/g, (c) => String.fromCharCode(c.charCodeAt(0) - 0xfee0));
}

/**
 * The 64 hex characters out of whatever was pasted. `hive web invite` prints JSON, so people
 * copy `"login_key": "…"` — and the "e" in the label is hex too. Prefer a run of exactly 64;
 * otherwise (typing, or a key split by spaces or dashes) keep every hex character.
 */
function loginKey(raw: string): string {
  const run = (s: string) => /(?:^|[^0-9a-f])([0-9a-f]{64})(?![0-9a-f])/i.exec(s)?.[1];
  const s = halfWidth(raw);
  return (run(s) ?? run(s.replace(/[\s-]+/g, "")) ?? s.replace(/[^0-9a-f]/gi, "")).toLowerCase();
}

function errorText(e: unknown): string {
  if (e instanceof ApiError) {
    if (e.code === "banned" || e.status === 403) return "这台设备或网络已被暂时锁定，请联系管理员解除。";
    if (e.status === 429) return "尝试太频繁，请稍后再试。";
    return "信息不正确，请检查后重试。";
  }
  return "连接不上，请检查网络。";
}

export function LoginPage({ backend, onDone }: { backend: DeskBackend; onDone: () => void }) {
  const [mode, setMode] = useState<"loading" | "blocked" | "first" | "pin">("loading");
  const [key, setKey] = useState("");
  const [fixedPin, setFixedPin] = useState("");
  const [needFixedPin, setNeedFixedPin] = useState(false);
  const [entryReady, setEntryReady] = useState(false);
  const [pin, setPin] = useState("");
  const [pin2, setPin2] = useState("");
  const [busy, setBusy] = useState(false);
  const [error, setError] = useState<string | null>(null);

  useEffect(() => {
    // Storage refused (some private windows): say so before the one-time key is spent.
    void backend.hasRegisteredKey().then(
      (has) => setMode(has ? "pin" : "first"),
      () => setMode("blocked"),
    );
  }, [backend]);

  useEffect(() => {
    if (mode !== "first") return;
    let cancelled = false;
    setEntryReady(false);
    void backend.entry().then(
      (info) => {
        if (cancelled) return;
        setNeedFixedPin(info.fixed_pin);
        setEntryReady(true);
      },
      (err) => {
        if (cancelled) return;
        setNeedFixedPin(false);
        if (!(err instanceof ApiError && err.status === 404)) {
          setError(errorText(err));
        }
        setEntryReady(true);
      },
    );
    return () => {
      cancelled = true;
    };
  }, [backend, mode]);

  const cleanKey = loginKey(key);

  const submit = async (e: React.FormEvent) => {
    e.preventDefault();
    setError(null);
    if (mode === "first") {
      if (cleanKey.length !== 64) return setError("密钥应为 64 个字符。");
      if (needFixedPin && fixedPin.length < 4) return setError("固定 PIN 至少 4 位数字。");
      if (pin.length < 4) return setError("PIN 至少 4 位数字。");
      if (pin !== pin2) return setError("两次输入的 PIN 不一致。");
    } else if (pin.length < 4) {
      return setError("请输入 PIN。");
    }
    setBusy(true);
    try {
      if (mode === "first") await backend.firstLogin(cleanKey, pin, needFixedPin ? fixedPin : undefined);
      else await backend.login(pin);
      onDone();
    } catch (err) {
      setError(errorText(err));
      setFixedPin("");
      setPin("");
      setPin2("");
    } finally {
      setBusy(false);
    }
  };

  if (mode === "loading" || (mode === "first" && !entryReady)) {
    return (
      <Frame>
        <Loader2 className="mx-auto size-5 animate-spin-fast text-fg-3" />
      </Frame>
    );
  }

  if (mode === "blocked") {
    return (
      <Frame>
        <div className="satin rounded-[22px] p-7 shadow-pop">
          <span className="grid size-11 place-items-center rounded-[13px] bg-warn/15 text-warn-ink">
            <ShieldAlert className="size-5" />
          </span>
          <h1 className="mt-4 text-[19px] leading-snug font-semibold tracking-[-0.01em] text-balance">这个浏览器窗口存不了登录钥匙</h1>
          <p className="mt-2 text-[13px] leading-relaxed text-fg-2">
            登录要在浏览器里存一把导不出来的钥匙，这个窗口不允许（常见于无痕或隐私模式，或者关掉了网站数据）。请换一个普通窗口再打开这个网址。
          </p>
          <p className="mt-2 text-[13px] leading-relaxed text-fg-3">64 位密钥还没有用掉，换了窗口照样能用。</p>
        </div>
      </Frame>
    );
  }

  return (
    <Frame>
      <form onSubmit={submit} className="satin rounded-[22px] p-7 shadow-pop">
        <div className="mb-6 flex items-center gap-3.5">
          <span className="raised grid size-11 shrink-0 place-items-center rounded-[13px] text-accent-text">{mode === "first" ? <KeyRound className="size-5" /> : <LockKeyhole className="size-5" />}</span>
          <div>
            <h1 className="text-[19px] leading-snug font-semibold tracking-[-0.01em]">{mode === "first" ? "首次登录这台浏览器" : "欢迎回来"}</h1>
            <p className="mt-0.5 text-xs text-fg-2">{mode === "first" ? "输入管理员给你的 64 位密钥，并设置 PIN" : "输入 PIN 解锁"}</p>
          </div>
        </div>
        <div className="space-y-4">
          {mode === "first" ? (
            <div>
              <Label htmlFor="key">64 位密钥</Label>
              <Textarea
                id="key"
                autoFocus
                spellCheck={false}
                autoComplete="off"
                value={key}
                onChange={(e) => setKey(e.target.value)}
                rows={3}
                className="resize-none font-mono text-[13px] tracking-wide break-all placeholder:font-sans placeholder:tracking-normal"
                placeholder="粘贴密钥"
              />
              <p className="tnum mt-1.5 text-right text-xs text-fg-3">{cleanKey.length} / 64</p>
            </div>
          ) : null}
          {mode === "first" && needFixedPin ? (
            <PinInput
              label="固定 PIN"
              value={fixedPin}
              onChange={setFixedPin}
              hint="你在服务器上设的那个，所有新浏览器都要填。"
            />
          ) : null}
          <PinInput label={mode === "first" ? "设置 PIN（4–12 位数字）" : "PIN"} value={pin} onChange={setPin} autoFocus={mode === "pin"} />
          {mode === "first" ? <PinInput label="再输一次 PIN" value={pin2} onChange={setPin2} /> : null}
          {error ? <p className="rounded-[10px] bg-bad/10 px-3 py-2 text-[13px] text-bad-ink">{error}</p> : null}
          <Button type="submit" variant="primary" size="lg" className="w-full" disabled={busy}>
            {busy ? <Loader2 className="animate-spin-fast" /> : null}
            {mode === "first" ? "登记这台浏览器" : "解锁"}
          </Button>
        </div>
        <p className="mt-5 text-center text-xs leading-relaxed text-balance text-fg-3">
          {mode === "first" ? "密钥只能用一次。登记后，这台浏览器会保存一把导不出来的钥匙，以后只需 PIN。" : "连续输错会被暂时锁定。"}
        </p>
        {mode === "pin" ? (
          <button
            type="button"
            className="mt-3 w-full rounded-[6px] py-1 text-center text-xs text-fg-2 hover:text-fg-1"
            onClick={() => {
              setError(null);
              setFixedPin("");
              setPin("");
              setPin2("");
              setMode("first");
            }}
          >
            用新的 64 位密钥重新登记
          </button>
        ) : null}
      </form>
    </Frame>
  );
}
