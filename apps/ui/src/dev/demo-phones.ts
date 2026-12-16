/** Demo phones (`?demo`): what the desk would answer, with a config that opens nothing. */
import { ApiError } from "../api/backend";
import type { PhoneConfig, PhoneList, PhoneView } from "../api/types";
import type { DemoData } from "./demo";

const now = () => Math.floor(Date.now() / 1000);
const DAY = 86_400;

function phone(id: string, name: string, ip: number, days: number, more: Partial<PhoneView> = {}): PhoneView {
  return { id, name, ipv4: `10.88.0.${ip}`, added_at: now() - (180 - days) * DAY, expires_at: now() + days * DAY, state: "ready", online: false, ...more };
}

function seed(data: DemoData): PhoneView[] {
  if (data === "empty") return [];
  if (data === "worst")
    return [
      phone("phone-0001", "Aleksandra Wiśniewska-Kowalczyk", 201, 179, { online: true }),
      phone("phone-0002", "公司发的那台 iPhone 17 Pro Max 备用机（别借出去）", 202, 3, { online: true }),
      phone("phone-0003", "旧手机", 203, 90, { state: "reimport" }),
      phone("phone-0004", "J", 204, -2, { state: "expired" }),
    ];
  return [phone("phone-1a2b", "我的 iPhone", 21, 176, { online: true })];
}

export class DemoPhones {
  private list: PhoneView[];
  constructor(data: DemoData, private available: () => boolean) {
    this.list = seed(data);
  }

  all = (): PhoneList => ({ available: this.available(), phones: this.list });

  private file(p: PhoneView): PhoneConfig {
    const config = `hostname = "${p.id}"\nipv4 = "${p.ipv4}/24"\n\n[secure_mode]\nenabled = true\nlocal_private_key = "demo"\n`;
    return { phone: p, file_name: `hive-${p.id}.toml`, config };
  }

  add(name: string): PhoneConfig {
    if (this.list.length >= 10) throw new ApiError(409, "conflict", "手机数量到上限了，先移除不用的");
    const n = this.list.length + 30;
    const p = phone(`phone-00${n}`, name, n, 180);
    this.list = [...this.list, p];
    return this.file(p);
  }

  renew(id: string): PhoneConfig {
    const old = this.list.find((p) => p.id === id);
    if (!old) throw new ApiError(404, "not_found", "这台手机已经被移除了");
    const p: PhoneView = { ...old, state: "ready", online: false, expires_at: now() + 180 * DAY };
    this.list = this.list.map((x) => (x.id === id ? p : x));
    return this.file(p);
  }

  remove(id: string) {
    this.list = this.list.filter((p) => p.id !== id);
  }
}
