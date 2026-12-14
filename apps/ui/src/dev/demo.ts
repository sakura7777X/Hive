/**
 * Demo back end with realistic fake data — for designing and testing the UI without a
 * front desk (`?demo` in development builds only; never shipped as a login bypass).
 */
import type { Backend, Decision, GrantInput, LocalApi, MetaPatch, RekeyAnswer } from "../api/backend";
import { demoEnrollLocal } from "./demo-entry";
import type {
  ActivityPage,
  AuditEvent,
  Capability,
  DeviceDetail,
  DeviceView,
  FileListing,
  FolderRef,
  GrantList,
  GrantView,
  HeldItem,
  InboxItem,
  LocalSettings,
  LocalStatus,
  MetricsPoint,
  ProcessInfo,
  PutResult,
  RequestKind,
  RoadAdmission,
  RoadOverview,
  Summary,
  UiEvent,
  Viewer,
} from "../api/types";

const now = () => Math.floor(Date.now() / 1000);
const GB = 1024 ** 3;

type Seed = [id: string, name: string, note: string, role: DeviceView["role"], kind: DeviceView["kind"], platform: DeviceView["platform"], place: [string, number, number], light: DeviceView["light"], path: DeviceView["path"]];

const SEEDS: Seed[] = [
  ["x-laptop-1a2b", "我的电脑", "MacBook Pro · 家里", "X", "computer", "macos", ["上海", 31.23, 121.47], "green", { kind: "direct" }],
  ["a1-chief-7f3a", "总管 A1", "东京 · 总负责", "A", "server", "linux", ["东京", 35.68, 139.69], "green", { kind: "direct" }],
  ["b-research-02", "研究员", "法兰克福 · 查资料", "B", "server", "linux", ["法兰克福", 50.11, 8.68], "green", { kind: "member", via: "a1-chief-7f3a" }],
  ["b-writer-03", "写手", "弗吉尼亚 · 写稿", "B", "server", "linux", ["弗吉尼亚", 38.9, -77.04], "yellow", { kind: "public_relay", node: "community-node-1" }],
  ["b-coder-04", "程序员", "新加坡 · 写代码", "B", "server", "linux", ["新加坡", 1.35, 103.82], "green", { kind: "direct" }],
  ["c-worker-07", "外包机 7", "Windows 云电脑", "C", "computer", "windows", ["孟买", 19.07, 72.88], "green", { kind: "direct" }],
  ["d-depot-01", "公共仓库", "阿姆斯特丹 · 大硬盘", "D", "storage", "linux", ["阿姆斯特丹", 52.37, 4.9], "green", { kind: "direct" }],
  ["s-vps-01", "前台 VPS", "香港 · 前台和兜底中继", "S", "server", "linux", ["香港", 22.32, 114.17], "green", { kind: "direct" }],
  ["b-sleepy-05", "夜猫子", "圣保罗 · 按需在线", "B", "server", "linux", ["圣保罗", -23.55, -46.63], "red", null],
];

function rand(seed: number) {
  let s = seed;
  return () => {
    s = (s * 1103515245 + 12345) % 2 ** 31;
    return s / 2 ** 31;
  };
}

function caps(viewer: DeviceView["role"], target: DeviceView["role"]): Capability[] {
  if (viewer !== "X") return ["view"];
  switch (target) {
    case "X":
      return ["view", "files.public", "grants.manage", "update"];
    case "A":
    case "B":
      return ["view", "files.public"];
    case "D":
      return ["view", "files.depot"];
    default:
      return ["view"];
  }
}

function makeDevices(): DeviceView[] {
  const t = now();
  return SEEDS.map(([id, name, note, role, kind, platform, place, light, path], i) => {
    const r = rand(i + 7);
    const memTotal = [16, 32, 8, 8, 64, 16, 4, 2, 8][i] * GB;
    const diskTotal = [512, 200, 100, 100, 400, 128, 8000, 40, 100][i] * GB;
    const offline = light === "red";
    return {
      device_id: id,
      role,
      kind,
      meta: { name, note, avatar: null, location: { label: place[0], lat_milli: Math.round(place[1] * 1000), lon_milli: Math.round(place[2] * 1000) } },
      status: "active",
      light,
      light_reason: light === "yellow" ? "只能走中继" : light === "red" ? "超过 3 分钟没有心跳" : null,
      platform,
      hostname: id,
      agent_version: "0.1.0",
      update_available: null,
      last_seen: offline ? t - 3600 * 5 : t - 12,
      online_since: t - 86400 * (2 + i),
      metrics: {
        cpu_pct: offline ? 0 : 6 + r() * (i === 4 ? 85 : 40),
        mem_used: memTotal * (0.25 + r() * 0.5),
        mem_total: memTotal,
        disk_used: diskTotal * (i === 6 ? 0.93 : 0.2 + r() * 0.5),
        disk_total: diskTotal,
        net_rx_bps: offline ? 0 : r() * 4_000_000,
        net_tx_bps: offline ? 0 : r() * 900_000,
        uptime_secs: 86400 * (2 + i) + 3600 * i,
        load1: r() * 2,
      },
      busy: { transfers: 0, execs: i === 2 ? 1 : 0, shells: 0 },
      path,
      ipv4: `10.88.0.${i + 1}`,
      manager: role === "C" ? "b-coder-04" : null,
      badge_valid_until: t + 86400 * 150,
      viewer_capabilities: caps("X", role),
      // Pass-card admission: A, the VPS and a C on its line hold a secret, the rest a card.
      road_join: { card_expires: role === "A" || role === "S" || role === "C" ? null : t + 86400 * (24 - 2 * i), current: !offline },
      open_ports: id === "x-laptop-1a2b" ? { tcp: [3389], udp: [] } : { tcp: [], udp: [] },
    } satisfies DeviceView;
  }).map((d) => (d.device_id === "d-depot-01" ? { ...d, light: "yellow", light_reason: "磁盘超过 90%" } : d));
}

/** Which sample data the demo shows (`?demo=worst|empty|one` in development). */
export type DemoData = "demo" | "worst" | "empty" | "one";

const LONG_ID = "b-research-singapore-standby-node-002-a7"; // the 40-character maximum

/**
 * The realistic worst case for every value a device card, the device header and the file
 * list render (break-ui): the longest names people actually type, a name starting with an
 * emoji, a one-letter name, no name at all, a long system status, a long relay name, an
 * unknown memory size, numbers at their extremes, a broken avatar, a device never seen.
 */
function makeWorstDevices(): DeviceView[] {
  const base = makeDevices();
  const t = now();
  const at = (i: number, patch: Partial<DeviceView>, meta: Partial<DeviceView["meta"]> = {}): DeviceView => ({
    ...base[i],
    ...patch,
    meta: { ...base[i].meta, ...meta },
  });
  return [
    at(0, { hostname: "ip-172-31-45-12.ap-southeast-1.compute.internal" }, {
      name: "研究部门第二小组的海外数据抓取与清洗专用云电脑（新加坡二号机，按需在线）",
      note: "",
    }),
    at(1, {}, { name: "🦊 狐狸的实验机", note: "👩🏽‍💻 Priya 的测试环境，周末自动关机，别在上面放重要文件" }),
    at(
      2,
      {
        light: "yellow",
        light_reason: "只能走中继，磁盘超过 90%，版本落后（0.1.0 → 0.3.2）",
        path: { kind: "public_relay", node: "WIN-JN6PUF54PQR_server" },
      },
      { name: "Konstantin's Build Server (Frankfurt, staging) — do not reboot" },
    ),
    at(3, { hostname: null, path: { kind: "member", via: LONG_ID } }, { name: "J", note: "" }),
    at(
      4,
      { device_id: LONG_ID, light: "red", light_reason: "超过 3 分钟没有心跳", last_seen: null, metrics: null, path: null },
      { name: "", note: "", avatar: "data:image/png;base64,AAAA" },
    ),
    at(5, {
      // Every extra port a device may open (16), TCP and UDP.
      open_ports: { tcp: [22, 80, 443, 3000, 3389, 5432, 5900, 6379, 8000, 8080, 8443, 9000], udp: [53, 3389, 51820, 65535] },
      metrics: {
        ...base[5].metrics!,
        cpu_pct: 100,
        mem_used: 0,
        mem_total: 0,
        disk_used: 1999 * GB,
        disk_total: 2000 * GB,
        net_rx_bps: 1_200_000_000,
        net_tx_bps: 987_654_321,
        uptime_secs: 86400 * 1234 + 3600 * 23,
      },
      online_since: t - 86400 * 1234,
    }),
    ...base.slice(6),
  ].map((d) => ({ ...d, road_join: d.road_join ? { card_expires: null, current: d.light !== "red" } : null }));
}

/** The road as the dashboard sees it: pass cards, a quiet network; the worst case is a switch
 * back to pass cards that waits for the VPS while 1,284 devices are still on the old lock. */
function makeRoad(data: DemoData): RoadOverview {
  if (data !== "worst") return { admission: "credential", generation: data === "empty" ? 0 : 3, rekey: null };
  return {
    admission: "credential",
    generation: 128,
    rekey: { generation: 128, state: "waiting_for_vps", reason: "admission_change", admission: "credential", started_at: now() - 75, moved: 0, total: 1284 },
  };
}

function makeData(data: DemoData): DeviceView[] {
  switch (data) {
    case "worst":
      return makeWorstDevices();
    case "empty":
      return [];
    case "one":
      return makeDevices().slice(0, 1);
    default:
      return makeDevices();
  }
}

function worstFiles(): FileListing["entries"] {
  return [
    { path: "研究资料/2026 年第四季度/海外市场/竞品分析与用户访谈原始记录（已脱敏）", is_dir: true, size: 0, modified: now() - 3600, sha256: null, owner: { kind: "local" }, mine: false, expires_at: null },
    { path: "Q3 Board Deck — FINAL (revised) v12 [approved by legal].pdf", is_dir: false, size: 18_874_368, modified: now() - 300, sha256: null, owner: { kind: "device", id: LONG_ID }, mine: false, expires_at: null },
    { path: "IMG_20250914_183022_HDR_portrait_edited_edited.HEIC", is_dir: false, size: 4_300_000, modified: now() - 7200, sha256: null, owner: { kind: "device", id: "x-laptop-1a2b" }, mine: true, expires_at: now() + 3600 },
    { path: "🦊 狐狸的笔记.md", is_dir: false, size: 0, modified: now() - 86400 * 400, sha256: null, owner: { kind: "device", id: "x-laptop-1a2b" }, mine: true, expires_at: null },
    { path: "backup-2026-12-01.tar.zst", is_dir: false, size: 1_300_000_000_000, modified: now() - 5, sha256: null, owner: { kind: "local" }, mine: false, expires_at: null },
    { path: "a", is_dir: false, size: 1, modified: now(), sha256: null, owner: { kind: "device", id: "b-coder-04" }, mine: false, expires_at: null },
  ];
}

function history(seed: number): MetricsPoint[] {
  const r = rand(seed);
  const t = now();
  let cpu = 20;
  let mem = 45;
  return Array.from({ length: 288 }, (_, i) => {
    cpu = Math.max(2, Math.min(98, cpu + (r() - 0.5) * 12));
    mem = Math.max(10, Math.min(95, mem + (r() - 0.5) * 3));
    const wave = Math.sin(i / 30) * 0.5 + 0.5;
    return { at: t - (287 - i) * 300, cpu_pct: cpu, mem_pct: mem, disk_pct: 40, rx_bps: wave * 3_000_000 * r(), tx_bps: wave * 600_000 * r() };
  });
}

const ACTIVITY: Omit<AuditEvent, "seq" | "prev_hash" | "hash">[] = [
  { at: now() - 40, kind: "exec", actor: "a1-chief-7f3a", target: "b-research-02", summary: 'exec "df -h" → 0', detail: {} },
  { at: now() - 300, kind: "file_put", actor: "b-writer-03", target: "d-depot-01", summary: "put drafts/weekly-report.md (48 KB)", detail: {} },
  { at: now() - 900, kind: "grant_create", actor: "x-laptop-1a2b", target: "a1-chief-7f3a", summary: "granted files.read to a1-chief-7f3a for 1 h", detail: {} },
  { at: now() - 1800, kind: "request_submit", actor: "b-coder-04", target: "b-research-02", summary: "request from b-coder-04", detail: {} },
  { at: now() - 7200, kind: "denied", actor: "b-writer-03", target: "a1-chief-7f3a", summary: "refused exec.run (exec): needs a grant", detail: {} },
  { at: now() - 86400, kind: "badge_issue", actor: "a1-chief-7f3a", target: "c-worker-07", summary: "client 外包机 7 joined", detail: {} },
];

function makeHolds(data: DemoData): HeldItem[] {
  const t = now();
  if (data === "empty") return [];
  if (data === "one") {
    return [
      { id: 1, kind: "revocation", requested_by: "a1-chief-7f3a", target: "c-worker-07", reason: "项目已结束，收回外包机权限", admission: null, held_at: t - 420 },
    ];
  }
  if (data !== "worst") {
    return [
      { id: 1, kind: "revocation", requested_by: "a1-chief-7f3a", target: "c-worker-07", reason: "项目已结束，收回外包机权限", admission: null, held_at: t - 420 },
      { id: 2, kind: "rekey", requested_by: "a1-chief-7f3a", target: null, reason: null, admission: "shared", held_at: t - 95 },
    ];
  }
  return [
    {
      id: 101,
      kind: "revocation",
      requested_by: "x-laptop-1a2b",
      target: "b-research-02",
      reason:
        "外包项目第二阶段（2026-Q4 海外数据采集与清洗）已提前终止，核查发现 https://staging-build-artifacts.northwind-industries-holdings.example.com/logs/2026-12-14/audit-9f8e7d6c5b4a3210 存在异常外联记录，需立即吊销工牌并复查历史传输文件。",
      admission: null,
      held_at: t - 180,
    },
    { id: 102, kind: "revocation", requested_by: "a1-chief-7f3a", target: LONG_ID, reason: "", admission: null, held_at: t - 480 },
    { id: 103, kind: "rekey", requested_by: "a1-chief-7f3a", target: null, reason: null, admission: "shared", held_at: t - 600 },
    { id: 104, kind: "rekey", requested_by: "x-laptop-1a2b", target: null, reason: null, admission: "credential", held_at: null },
    { id: 105, kind: "revocation", requested_by: null, target: "c-unknown-retired-node-00987654321", reason: "长期离线且联系不上负责人", admission: null, held_at: t - 1900 },
    { id: 106, kind: "rekey", requested_by: "a1-chief-7f3a", target: null, reason: null, admission: null, held_at: t - 2100 },
    ...Array.from({ length: 6 }, (_, i): HeldItem => ({
      id: 107 + i,
      kind: i % 2 === 0 ? "revocation" : "rekey",
      requested_by: "a1-chief-7f3a",
      target: i % 2 === 0 ? `c-worker-batch-${i + 1}` : null,
      reason: i % 2 === 0 ? `批量清理第 ${i + 1} 台临时机器` : null,
      admission: i % 2 === 1 ? (i === 1 ? "shared" : "credential") : null,
      held_at: t - (2400 + i * 120),
    })),
  ];
}

export class DemoBackend implements Backend {
  readonly kind = "agent" as const;
  private devs: DeviceView[];

  private road: RoadOverview;
  private heldItems: HeldItem[];

  /** `enrolling`: this computer has not joined yet (the desktop enroll screen). */
  constructor(private data: DemoData = "demo", opts: { enrolling?: boolean } = {}) {
    this.devs = makeData(data);
    this.road = makeRoad(data);
    this.heldItems = makeHolds(data);
    if (data === "worst") this.settingsValue = { ...this.settingsValue, road_open: { tcp: [3389, 5900], udp: [3389] } };
    if (opts.enrolling) this.local = demoEnrollLocal(this.local, data);
  }
  private inboxItems: InboxItem[] = [
    {
      id: "rq1",
      request: { v: 1, id: "rq1", from: "b-coder-04", to: "b-research-02", kind: { kind: "access", scopes: ["exec"], ttl_secs: 7200 }, reason: "部署新版爬虫服务", issued_at: now() - 600, expires_at: now() + 86000 },
      signed: null,
      state: "pending",
      from_name: "程序员",
      to_name: "研究员",
      cc_owner: true,
      received_at: now() - 600,
    },
    {
      id: "rq2",
      request: { v: 1, id: "rq2", from: "a1-chief-7f3a", to: "x-laptop-1a2b", kind: { kind: "access", scopes: ["files.read"], ttl_secs: 3600 }, reason: "整理你下载文件夹里的论文", issued_at: now() - 120, expires_at: now() + 86000 },
      signed: null,
      state: "pending",
      from_name: "总管 A1",
      to_name: "我的电脑",
      cc_owner: false,
      received_at: now() - 120,
    },
  ];
  private grantList: GrantView[] = [];

  readonly local: LocalApi = {
    status: async (): Promise<LocalStatus> => ({
      enrolled: true,
      device_id: "x-laptop-1a2b",
      server: "https://hive.example.com",
      desk_connected: true,
      road: { mode: "tun", et_version: "2.6.4", networks: [], open_ports: this.settingsValue.road_open },
      manager_name: null,
      agent_version: "0.1.0",
      pending_since: null,
      update: null,
    }),
    enroll: async () => this.local.status(),
    settings: async (): Promise<LocalSettings> => this.settingsValue,
    setSettings: async (s) => (this.settingsValue = s),
    applyUpdate: async () => {},
    road: async () => {},
  };
  private settingsValue: LocalSettings = { public_shelf_open: true, update_window: [3, 5], notify_file_arrived: true, road_open: { tcp: [], udp: [] } };

  private delay<T>(v: T, ms = 160): Promise<T> {
    return new Promise((r) => setTimeout(() => r(structuredClone(v)), ms));
  }

  me = () => this.delay<Viewer>({ device_id: "x-laptop-1a2b", role: "X", name: "我的电脑", via: "agent", can_sign: true, features: ["dashboard", "map", "files", "inbox", "activity", "grants", "settings", "security"] });
  summary = () =>
    this.delay<Summary>({
      online: this.devs.filter((d) => d.light !== "red" && d.light !== "gray").length,
      total: this.devs.length,
      fallback: { enabled: false, mode: "auto", since: null, reason: null },
      road: this.road,
      pending_inbox: this.inboxItems.filter((i) => i.state === "pending").length,
      alerts: [{ id: 1, at: now() - 3600, level: "warning", title: "夜猫子 离线", body: "超过 3 分钟没有心跳", device: "b-sleepy-05", kind: "device_red" }],
      server_time: now(),
    });
  devices = () => this.delay(this.devs);
  device = (id: string) => {
    const d = this.devs.find((x) => x.device_id === id)!;
    const events = ACTIVITY.filter((a) => a.actor === id || a.target === id).map((a, i) => ({ ...a, seq: i + 1, prev_hash: "", hash: `h${i}` }));
    return this.delay<DeviceDetail>({ device: d, history: history(id.length), recent_activity: events });
  };
  metrics = (id: string) => this.delay(history(id.length));
  inbox = () => this.delay(this.inboxItems);
  holds = () => this.delay(this.heldItems);
  releaseHold = async (id: number, _release: boolean) => {
    this.heldItems = this.heldItems.filter((h) => h.id !== id);
  };
  activity = () => this.delay<ActivityPage>({ events: ACTIVITY.map((a, i) => ({ ...a, seq: 100 - i, prev_hash: "", hash: `h${i}` })), next_before: null });

  /** A rekey that the devices follow within a few seconds. */
  rekey = async (admission?: RoadAdmission): Promise<RekeyAnswer> => {
    const generation = this.road.generation + 1;
    const next = admission ?? this.road.admission;
    const total = this.devs.filter((d) => d.role !== "C").length;
    this.road = {
      admission: next,
      generation,
      rekey: { generation, state: "moving", reason: next !== this.road.admission ? "admission_change" : "manual", admission: next, started_at: now(), moved: 0, total },
    };
    const t = now();
    this.devs = this.devs.map((d) => ({
      ...d,
      road_join: { card_expires: next === "shared" || d.role === "A" || d.role === "S" || d.role === "C" ? null : t + 86400 * 30, current: d.light !== "red" },
    }));
    const step = (moved: number) =>
      setTimeout(() => {
        if (this.road.generation !== generation) return;
        this.road = { ...this.road, rekey: moved < total ? { ...this.road.rekey!, moved } : null };
        if (moved < total) step(moved + 1);
      }, 900);
    step(1);
    return null;
  };

  setMeta = async (device: string, patch: MetaPatch) => {
    this.devs = this.devs.map((d) => (d.device_id === device ? { ...d, meta: { ...d.meta, ...patch } } : d));
  };
  ps = () =>
    this.delay<ProcessInfo[]>(
      ["easytier-core", "hive-agent", "python3", "node", "postgres", "nginx", "sshd", "chrome", "cargo", "rust-analyzer"].map((name, i) => ({
        pid: 1000 + i * 37,
        name,
        cpu_pct: Math.max(0, 30 / (i + 1) + Math.random() * 3),
        mem_bytes: (400 - i * 30) * 1024 * 1024,
        user: i % 3 === 0 ? "root" : "hive",
        cmd: `/usr/bin/${name}`,
      })),
      120,
    );
  listFiles = (device: string, folder: FolderRef) =>
    this.delay<FileListing>({
      device,
      quota: folder.kind === "depot" ? { used: 3.2 * GB, limit: 50 * GB } : { used: 0.4 * GB, limit: 10 * GB },
      entries: this.data === "worst" ? worstFiles() : this.data === "empty" ? [] : [
        { path: "reports", is_dir: true, size: 0, modified: now() - 3600, sha256: null, owner: { kind: "local" }, mine: false, expires_at: null },
        { path: "weekly-report.md", is_dir: false, size: 48_211, modified: now() - 300, sha256: null, owner: { kind: "device", id: "b-writer-03" }, mine: false, expires_at: folder.kind === "depot" ? now() + 86400 * 29 : null },
        { path: "dataset-2026-12.parquet", is_dir: false, size: 812_000_000, modified: now() - 7200, sha256: null, owner: { kind: "device", id: "x-laptop-1a2b" }, mine: true, expires_at: folder.kind === "depot" ? now() + 86400 * 12 : null },
        { path: "截图 2026-12-13.png", is_dir: false, size: 1_204_000, modified: now() - 86400, sha256: null, owner: { kind: "device", id: "x-laptop-1a2b" }, mine: true, expires_at: null },
      ],
    });
  download = async () => new Blob(["demo"]);
  upload = async (_d: string, _f: FolderRef, path: string, file: File) => this.delay<PutResult>({ path, size: file.size, sha256: "" }, 600);
  deleteFile = async () => {};
  decide = async (item: InboxItem, d: Decision) => {
    this.inboxItems = this.inboxItems.map((i) => (i.id === item.id ? { ...i, state: d.approve ? "approved" : "denied" } : i));
  };
  request = async (_to: string, _kind: RequestKind, _reason: string) => {};
  grants = (device: string) => this.delay<GrantList>({ device, grants: this.grantList });
  createGrant = async (device: string, g: GrantInput) => {
    this.grantList.push({
      grant: { v: 1, id: `g${this.grantList.length + 1}`, grantor: device, grantee: g.grantee, scopes: g.scopes, issued_at: now(), expires_at: g.ttlSecs == null ? null : now() + g.ttlSecs, origin: { kind: "toggle" } },
      revoked: false,
    });
  };
  revokeGrant = async (_device: string, id: string) => {
    this.grantList = this.grantList.map((g) => (id === "all" || g.grant.id === id ? { ...g, revoked: true } : g));
  };
  subscribe(onEvent: (e: UiEvent) => void): () => void {
    // Make the dashboard feel alive: wiggle metrics every few seconds.
    const t = setInterval(() => {
      const i = Math.floor(Math.random() * this.devs.length);
      const d = this.devs[i];
      if (!d.metrics || d.light === "red") return;
      const m = { ...d.metrics, cpu_pct: Math.max(1, Math.min(99, d.metrics.cpu_pct + (Math.random() - 0.5) * 18)), net_rx_bps: Math.random() * 5_000_000, net_tx_bps: Math.random() * 800_000 };
      this.devs[i] = { ...d, metrics: m };
      onEvent({ t: "device", device: this.devs[i] });
    }, 2500);
    return () => clearInterval(t);
  }
}
