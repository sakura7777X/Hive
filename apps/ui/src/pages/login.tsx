/**
 * Web entry login (plan §15, decision D-22): first time on a browser = 64-character key +
 * a new PIN; later = this browser's key + PIN. The page never says which part was wrong.
 */
import { KeyRound, Loader2, LockKeyhole, ShieldAlert } from "lucide-react";
import { useEffect, useRef, useState } from "react";
import { ApiError } from "../api/backend";
import type { DeskBackend } from "../api/desk";
import { Button, Input, Label } from "../components/ui/primitives";
import { cn } from "../lib/utils";

function Frame({ children }: { children: React.ReactNode }) {
  return (
    <div className="dot-grid relative grid min-h-dvh place-items-center overflow-hidden bg-surface-0 px-5 py-10">
      <div className="pointer-events-none absolute -top-40 left-1/2 h-[480px] w-[720px] -translate-x-1/2 rounded-full bg-[radial-gradient(closest-side,var(--accent-soft),transparent)]" />
      <div className="relative w-full max-w-[400px] animate-fade-up">{children}</div>
    </div>
  );
}

function PinInput({ value, onChange, autoFocus, label }: { value: string; onChange: (v: string) => void; autoFocus?: boolean; label: string }) {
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
  const [pin, setPin] = useState("");
  const [pin2, setPin2] = useState("");
  const [busy, setBusy] = useState(false);
  const [error, setError] = useState<string | null>(null);
  const keyRef = useRef<HTMLTextAreaElement>(null);

  useEffect(() => {
    // Storage refused (some private windows): say so before the one-time key is spent.
    void backend.hasRegisteredKey().then(
      (has) => setMode(has ? "pin" : "first"),
      () => setMode("blocked"),
    );
  }, [backend]);

  const cleanKey = loginKey(key);

  const submit = async (e: React.FormEvent) => {
    e.preventDefault();
    setError(null);
    if (mode === "first") {
      if (cleanKey.length !== 64) return setError("密钥应为 64 个字符。");
      if (pin.length < 4) return setError("PIN 至少 4 位数字。");
      if (pin !== pin2) return setError("两次输入的 PIN 不一致。");
    } else if (pin.length < 4) {
      return setError("请输入 PIN。");
    }
    setBusy(true);
    try {
      if (mode === "first") await backend.firstLogin(cleanKey, pin);
      else await backend.login(pin);
      onDone();
    } catch (err) {
      setError(errorText(err));
      setPin("");
      setPin2("");
    } finally {
      setBusy(false);
    }
  };

  if (mode === "loading") {
    return (
      <Frame>
        <Loader2 className="mx-auto size-5 animate-spin-fast text-fg-3" />
      </Frame>
    );
  }

  if (mode === "blocked") {
    return (
      <Frame>
        <div className="rounded-[18px] bg-surface-2/90 p-7 shadow-pop backdrop-blur-xl hairline">
          <span className="grid size-10 place-items-center rounded-[12px] bg-warn/15 text-warn">
            <ShieldAlert className="size-5" />
          </span>
          <h1 className="mt-4 text-[17px] font-semibold text-balance">这个浏览器窗口存不了登录钥匙</h1>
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
      <form onSubmit={submit} className="rounded-[18px] bg-surface-2/90 p-7 shadow-pop backdrop-blur-xl hairline">
        <div className="mb-6 flex items-center gap-3">
          <span className="grid size-10 place-items-center rounded-[12px] bg-accent-soft text-accent-text">{mode === "first" ? <KeyRound className="size-5" /> : <LockKeyhole className="size-5" />}</span>
          <div>
            <h1 className="text-[17px] font-semibold">{mode === "first" ? "首次登录这台浏览器" : "欢迎回来"}</h1>
            <p className="text-xs text-fg-3">{mode === "first" ? "输入管理员给你的 64 位密钥，并设置 PIN" : "输入 PIN 解锁"}</p>
          </div>
        </div>
        <div className="space-y-4">
          {mode === "first" ? (
            <div>
              <Label htmlFor="key">64 位密钥</Label>
              <textarea
                id="key"
                ref={keyRef}
                autoFocus
                spellCheck={false}
                autoComplete="off"
                value={key}
                onChange={(e) => setKey(e.target.value)}
                rows={3}
                className={cn(
                  "w-full resize-none rounded-[10px] bg-surface-1 px-3 py-2.5 font-mono text-[13px] leading-relaxed tracking-wide text-fg-1 hairline",
                  "focus:border-accent/60 focus:shadow-[0_0_0_3px_var(--accent-soft)] focus:outline-none",
                )}
                placeholder="粘贴密钥"
              />
              <p className="tnum mt-1 text-right text-[11px] text-fg-4">{cleanKey.length} / 64</p>
            </div>
          ) : null}
          <PinInput label={mode === "first" ? "设置 PIN（4–12 位数字）" : "PIN"} value={pin} onChange={setPin} autoFocus={mode === "pin"} />
          {mode === "first" ? <PinInput label="再输一次 PIN" value={pin2} onChange={setPin2} /> : null}
          {error ? <p className="rounded-[10px] bg-bad/10 px-3 py-2 text-[13px] text-bad">{error}</p> : null}
          <Button type="submit" variant="primary" size="lg" className="w-full" disabled={busy}>
            {busy ? <Loader2 className="animate-spin-fast" /> : null}
            {mode === "first" ? "登记这台浏览器" : "解锁"}
          </Button>
        </div>
        <p className="mt-5 text-center text-[11px] leading-relaxed text-fg-4">
          {mode === "first" ? "密钥只能用一次。登记后，这台浏览器会保存一把导不出来的钥匙，以后只需 PIN。" : "连续输错会被暂时锁定。"}
        </p>
        {mode === "pin" ? (
          <button type="button" className="mt-3 w-full text-center text-[11px] text-fg-3 hover:text-fg-1" onClick={() => setMode("first")}>
            用新的 64 位密钥重新登记
          </button>
        ) : null}
      </form>
    </Frame>
  );
}
