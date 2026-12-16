import { type ClassValue, clsx } from "clsx";
import { twMerge } from "tailwind-merge";
import type { OpenPorts } from "../api/types";

export function cn(...inputs: ClassValue[]) {
  return twMerge(clsx(inputs));
}

const UNITS = ["B", "KB", "MB", "GB", "TB"];

/** 1536 → "1.5 KB" */
export function formatBytes(n: number | null | undefined, digits = 1): string {
  if (n == null || !Number.isFinite(n)) return "—";
  let v = n;
  let i = 0;
  while (v >= 1024 && i < UNITS.length - 1) {
    v /= 1024;
    i++;
  }
  return `${v >= 100 || i === 0 ? Math.round(v) : v.toFixed(digits)} ${UNITS[i]}`;
}

/** bytes/second → "12.4 MB/s" */
export function formatRate(bps: number | null | undefined): string {
  if (bps == null) return "—";
  return `${formatBytes(bps)}/s`;
}

export function pct(used: number, total: number): number {
  if (!total) return 0;
  return Math.max(0, Math.min(100, (used / total) * 100));
}

/** 93784 s → "1 天 2 小时" */
export function formatUptime(secs: number | null | undefined): string {
  if (secs == null) return "—";
  const d = Math.floor(secs / 86400);
  const h = Math.floor((secs % 86400) / 3600);
  const m = Math.floor((secs % 3600) / 60);
  if (d > 0) return `${d} 天 ${h} 小时`;
  if (h > 0) return `${h} 小时 ${m} 分`;
  return `${m} 分钟`;
}

/** The same for narrow places, largest unit only: "1 天", "5 小时" */
export function formatUptimeShort(secs: number | null | undefined): string {
  if (secs == null) return "—";
  if (secs >= 86400) return `${Math.floor(secs / 86400).toLocaleString("zh-CN")} 天`;
  if (secs >= 3600) return `${Math.floor(secs / 3600)} 小时`;
  return `${Math.floor(secs / 60)} 分钟`;
}

/** unix seconds → "3 分钟前" */
export function timeAgo(at: number | null | undefined, now = Date.now() / 1000): string {
  if (!at) return "从未";
  const s = Math.max(0, Math.round(now - at));
  if (s < 10) return "刚刚";
  if (s < 60) return `${s} 秒前`;
  if (s < 3600) return `${Math.floor(s / 60)} 分钟前`;
  if (s < 86400) return `${Math.floor(s / 3600)} 小时前`;
  return `${Math.floor(s / 86400)} 天前`;
}

/** remaining seconds → "1:59:03" / "12:04" */
export function countdown(secs: number): string {
  const s = Math.max(0, Math.floor(secs));
  const h = Math.floor(s / 3600);
  const m = Math.floor((s % 3600) / 60);
  const r = s % 60;
  const mm = String(m).padStart(2, "0");
  const ss = String(r).padStart(2, "0");
  return h > 0 ? `${h}:${mm}:${ss}` : `${m}:${ss}`;
}

/** A length of time in words: "30 分钟", "2 小时", "1 小时 30 分钟", "3 天". */
export function humanDuration(secs: number): string {
  const s = Math.max(0, Math.round(secs));
  if (s < 3600) return `${Math.max(1, Math.round(s / 60))} 分钟`;
  if (s < 86400) {
    const h = Math.floor(s / 3600);
    const m = Math.round((s % 3600) / 60);
    return m ? `${h} 小时 ${m} 分钟` : `${h} 小时`;
  }
  const d = Math.floor(s / 86400);
  const h = Math.round((s % 86400) / 3600);
  return h ? `${d} 天 ${h} 小时` : `${d} 天`;
}

/**
 * Short timestamp for activity rows: "12/15 02:05" in the current year,
 * "2025/12/15 02:05" for other years, and "—" for missing/zero timestamps.
 */
export function formatClock(at: number, nowMs = Date.now()): string {
  if (!Number.isFinite(at) || at <= 0) return "—";
  const d = new Date(at * 1000);
  if (Number.isNaN(d.getTime())) return "—";
  const sameYear = d.getFullYear() === new Date(nowMs).getFullYear();
  return d.toLocaleString("zh-CN", {
    ...(sameYear ? {} : { year: "numeric" }),
    month: "2-digit",
    day: "2-digit",
    hour: "2-digit",
    minute: "2-digit",
    hour12: false,
  });
}

/** Full timestamp with year and seconds for tooltips (e.g. "2026/12/15 02:05:09"). */
export function formatFullClock(at: number): string {
  if (!Number.isFinite(at) || at <= 0) return "未知时间";
  const d = new Date(at * 1000);
  if (Number.isNaN(d.getTime())) return "未知时间";
  return d.toLocaleString("zh-CN", {
    year: "numeric",
    month: "2-digit",
    day: "2-digit",
    hour: "2-digit",
    minute: "2-digit",
    second: "2-digit",
    hour12: false,
  });
}

/** "2h" / "30m" / "1d" → seconds */
export function parseDuration(s: string): number | null {
  const m = /^(\d+)\s*([smhd])$/i.exec(s.trim());
  if (!m) return null;
  const n = Number(m[1]);
  return n * { s: 1, m: 60, h: 3600, d: 86400 }[m[2].toLowerCase() as "s" | "m" | "h" | "d"];
}

export function initials(name: string): string {
  // Whole characters (an emoji is one even when JavaScript sees two or more units), and
  // only letters: "🦊 狐狸的实验机" → "狐", "Konstantin's Build Server" → "KB".
  const seg = new Intl.Segmenter(undefined, { granularity: "grapheme" });
  const letters = (word: string) => [...seg.segment(word)].map((g) => g.segment).filter((g) => /\p{L}/u.test(g));
  const words = name.trim().split(/[\s\-_.]+/).map(letters).filter((w) => w.length > 0);
  if (words.length === 0) return "?";
  // Chinese, Japanese, Korean: one character says enough.
  if (/[\p{Script=Han}\p{Script=Hiragana}\p{Script=Katakana}\p{Script=Hangul}]/u.test(words[0][0])) return words[0][0];
  return (words[0][0] + (words[1]?.[0] ?? "")).toUpperCase();
}

/** Deterministic hue for avatars without images. */
export function hueOf(id: string): number {
  let h = 0;
  for (const ch of id) h = (h * 31 + ch.charCodeAt(0)) % 360;
  return h;
}

/** Extra ports a device opened on the road (D-24); by default only Hive's own port is open. */
export function portsText(p?: OpenPorts | null): string {
  const list = (tcp: unknown[] = [], udp: unknown[] = []) => [tcp.length ? `TCP ${tcp.join("、")}` : "", udp.length ? `UDP ${udp.join("、")}` : ""].filter(Boolean).join(" · ");
  const all = list(p?.tcp, p?.udp);
  const own = list(p?.own_tcp, p?.own_udp);
  return [all, own && `只给自己的设备：${own}`].filter(Boolean).join("；") || "只开放 Hive";
}

const words = (text: string) => text.split(/[\s,，、;；]+/).filter(Boolean);
const short = (s: string) => (s.length > 12 ? `${s.slice(0, 12)}…` : s);
const isPort = (s: string) => /^\d+$/.test(s) && Number(s) >= 1 && Number(s) <= 65535;

/** "3389, 5900 8080" → sorted unique ports, or an error in plain words. */
export function parsePorts(text: string): { ports: number[] } | { error: string } {
  const bad = words(text).find((p) => !isPort(p));
  if (bad) return { error: `“${short(bad)}”不是 1 到 65535 之间的端口号` };
  return { ports: [...new Set(words(text).map(Number))].sort((a, b) => a - b) };
}

/** "7444, 49152-65535" → ports and ranges as the agent takes them, or an error in plain words. */
export function parseRanges(text: string): { ranges: string[] } | { error: string } {
  const out = new Set<string>();
  // "49152 - 65535" and the other dashes people type are ranges too.
  for (const part of words(text.replace(/\s*[-–—~～]\s*/g, "-"))) {
    const ends = part.split("-");
    if (ends.length > 2 || !ends.every(isPort) || Number(ends[0]) > Number(ends[ends.length - 1])) {
      return { error: `“${short(part)}”看不懂，要写成 7444 或 49152-65535` };
    }
    out.add([...new Set(ends.map(Number))].join("-"));
  }
  return { ranges: [...out] };
}

/** Hand a file to the browser's own download. */
export function saveBlob(blob: Blob, name: string) {
  const url = URL.createObjectURL(blob);
  const a = document.createElement("a");
  a.href = url;
  a.download = name;
  a.click();
  setTimeout(() => URL.revokeObjectURL(url), 10_000);
}
