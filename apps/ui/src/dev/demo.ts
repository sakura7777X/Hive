/**
 * Demo back end with realistic fake data — for designing and testing the UI without a
 * front desk (`?demo` in development builds only; never shipped as a login bypass).
 */
import { ApiError, type Backend, type Decision, type GrantInput, type LocalApi, type MetaPatch, type RekeyAnswer } from "../api/backend";
import { demoFallback, demoNetwork } from "./demo-network";
import { COMPACT_VIEWER, demoCompactLocal, demoEnrollLocal } from "./demo-entry";
import { DemoPhones } from "./demo-phones";
import type {
  ActivityPage,
  AuditEvent,
  AuditKind,
  Capability,
  DeviceDetail,
  DeviceView,
  FallbackMode,
  FallbackState,
  FileListing,
  FolderRef,
  GrantList,
  GrantView,
  HeldItem,
  InboxItem,
  LocalSettings,
  LocalStatus,
  MetricsPoint,
  NetworkView,
  ProcessInfo,
  PutResult,
  RelayConfig,
  RelayNode,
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
  ["b-sandbox-06", "沙盒助手", "云端沙盒 · 写网页", "B", "server", "linux", ["俄勒冈", 45.52, -122.68], "green", null],
  ["b-sleepy-05", "夜猫子", "圣保罗 · 按需在线", "B", "server", "linux", ["圣保罗", -23.55, -46.63], "red", null],
];

/** An agent sandbox: it never joins the road, everything goes through the front desk. */
const DESK_ONLY = "b-sandbox-06";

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
    const memTotal = [16, 32, 8, 8, 64, 16, 4, 2, 4, 8][i] * GB;
    const diskTotal = [512, 200, 100, 100, 400, 128, 8000, 40, 20, 100][i] * GB;
    const offline = light === "red";
    return {
      device_id: id,
      role,
      kind,
      meta: { name, note, avatar: null, location: { label: place[0], lat_milli: Math.round(place[1] * 1000), lon_milli: Math.round(place[2] * 1000), auto: true } },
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
      ipv4: id === DESK_ONLY ? null : `10.88.0.${i + 1}`,
      desk_only: id === DESK_ONLY || undefined,
      manager: role === "C" ? "b-coder-04" : null,
      badge_valid_until: t + 86400 * 150,
      viewer_capabilities: caps("X", role),
      // Pass-card admission: A, the VPS and a C on its line hold a secret, the rest a card.
      road_join: { card_expires: role === "A" || role === "S" || role === "C" ? null : t + 86400 * (24 - 2 * i), current: !offline },
      open_ports: id === "x-laptop-1a2b" ? { tcp: [3389], udp: [] } : { tcp: [], udp: [] },
    } satisfies DeviceView;
  }).map((d) => (d.device_id === "d-depot-01" ? { ...d, light: "yellow", light_reason: "磁盘超过 90%" } : d));
}

/**
 * Which sample data the demo shows (`?demo=…` in development): the usual day, the worst case
 * with 50 devices, no devices, one device, every pair connected directly, and a day on which
 * the public relays are gone and the standby relay works.
 */
export type DemoData = "demo" | "worst" | "empty" | "one" | "direct" | "fallback";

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
      open_ports: { tcp: [22, 80, 443, 3000, 3389, 5432, 5900, 6379, 8000, 8080, 8443, 9000], udp: [53, 3389, 51820, 65535], own_tcp: ["7444"], own_udp: ["49152-65535"] },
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
    // Extra devices in worst mode to stress-test long device dropdowns, non-Latin scripts, RTL and many entries.
    at(2, { device_id: "b-vn-han-01", ipv4: "10.88.0.10" }, { name: "Đặng Thị Ngọc Hân — 河内编译节点", note: "越南语叠加变音符测试节点" }),
    at(2, { device_id: "b-ar-noor-02", ipv4: "10.88.0.11" }, { name: "نور الهدى عبد الرحمن", note: "RTL 名称测试节点" }),
    at(4, { device_id: "b-priya-mac-03", ipv4: "10.88.0.12" }, { name: "👩🏽‍💻 Priya 的主力构建机（法兰克福备用）", note: "ZWJ emoji 与中英混排" }),
    at(5, { device_id: "c-idle-unused-01", ipv4: "10.88.0.13", light: "gray", status: "disconnected" }, { name: "已暂停的闲置归档机（无活动记录）", note: "" }),
    ...Array.from({ length: 36 }, (_, i) =>
      at(
        (i % 4) + 1,
        {
          device_id: `b-fleet-region-${String(i + 1).padStart(2, "0")}`,
          hostname: `fleet-node-${String(i + 1).padStart(2, "0")}.internal`,
          ipv4: `10.88.1.${i + 1}`,
        },
        {
          name:
            i % 3 === 0
              ? `海外数据镜像集群・亚太区第 ${i + 1} 号计算节点 (ap-southeast-${(i % 3) + 1})`
              : i % 3 === 1
                ? `Aleksandra Wiśniewska-Kowalczyk's Workstation #${i + 1}`
                : `定时巡检节点 ${i + 1}`,
          note: "批量扩展设备",
        },
      ),
    ),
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
    case "direct":
      return makeDevices()
        .filter((d) => !d.desk_only)
        .map((d) => (d.light === "red" ? d : { ...d, light: "green", light_reason: null, path: { kind: "direct" } }));
    case "fallback":
      return makeDevices().map((d) =>
        d.path?.kind === "public_relay" ? { ...d, light: "yellow", light_reason: "正在走兜底中继", path: { kind: "fallback" } } : d,
      );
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

const RETIRED_LONG_ID = "c-retired-archive-worker-ap-east-099-z8x"; // 40-char id absent from the device list

/**
 * Realistic worst-case activity log (1,084 entries, newest first):
 * - Spreads distinct failures across the first 10 rows: long mixed CJK/English names, emoji,
 *   unknown/retired 40-char device ids, null actor ("系统"), target === actor, one-letter name,
 *   Vietnamese diacritics & RTL names, unbreakable CLI/URL/Windows path, multi-line command,
 *   empty summary, HTML/Markdown characters, unknown future `kind`s, future clock skew,
 *   last-year same-day timestamp, and a zero (1970) timestamp.
 * - Intentionally contains zero `file_*` events so the "文件" filter triggers the filtered empty state.
 */
function makeActivity(data: DemoData): AuditEvent[] {
  if (data === "empty") return [];
  if (data === "one") {
    return [{ ...ACTIVITY[2], seq: 1, prev_hash: "", hash: "h00000001" }];
  }
  if (data !== "worst") {
    return ACTIVITY.map((a, i) => ({ ...a, seq: 100 - i, prev_hash: "", hash: `h${i}` }));
  }

  const t = now();
  const top: Omit<AuditEvent, "seq" | "prev_hash" | "hash">[] = [
    {
      at: t - 8,
      kind: "exec",
      actor: "x-laptop-1a2b",
      target: "b-research-02",
      summary:
        'exec "curl -fsSL https://artifacts.northwind-industries-holdings.example.com/releases/2026-12-14/hive-agent-0.3.2-x86_64-unknown-linux-musl.tar.zst?sha256=9f8e7d6c5b4a3210fedcba9876543210&token=redacted --output /var/lib/hive/cache/agent.tar.zst" → 0',
      detail: {},
    },
    {
      at: t + 240, // 4 minutes ahead (device clock skew)
      kind: "denied",
      actor: "a1-chief-7f3a",
      target: "c-worker-07",
      summary:
        'refused files.get: C:\\Users\\Administrator\\Documents\\2026-Q4-Overseas-Research\\Board_Decks\\Q3 Board Deck — FINAL (revised) v12 [approved by legal]\\export_20261214_183022_HDR_final_final.pdf (needs a grant)',
      detail: {},
    },
    {
      at: t - 3600 * 18,
      kind: "shell",
      actor: RETIRED_LONG_ID,
      target: LONG_ID,
      summary:
        "set -euo pipefail\ncd /srv/hive/pipelines/overseas-crawler-v4\nrsync -avz --delete ./output/2026-12-14/ depot@10.88.0.7:/mnt/depot/archive/\nsystemctl reload hive-agent.service",
      detail: {},
    },
    {
      at: t - 86400 * 365, // same date last year
      kind: "cert_rotate_auto" as AuditKind,
      actor: null,
      target: "x-laptop-1a2b",
      summary:
        "已为设备自动轮换双向认证证书（新序列号 9f8e7d6c-5b4a-4c3d-8e2f-1a0b9c8d7e6f，旧证书将在 72 小时后失效，期间双证书并行有效）",
      detail: {},
    },
    {
      at: t - 86400 * 2,
      kind: "meta_set",
      actor: "b-writer-03",
      target: "b-writer-03", // target === actor
      summary: 'meta.set note="<script>alert(1)</script> &amp; **bold** 巡检节点"',
      detail: {},
    },
    {
      at: t - 86400 * 5,
      kind: "grant_create",
      actor: "b-vn-han-01",
      target: "b-ar-noor-02",
      summary: "",
      detail: {},
    },
    {
      at: t - 86400 * 12,
      kind: "login_failed",
      actor: null,
      target: null,
      summary:
        "POST https://hive-desk.northwind-industries-holdings.example.com/_p/9f8e7d6c5b4a3210/ui/v1/auth/login?via=browser&attempt=5&reason=bad_pin → 401",
      detail: {},
    },
    {
      at: 0, // zero timestamp (1970-01-01)
      kind: "road_mesh_topology_rebalance_notification" as AuditKind,
      actor: "s-vps-01",
      target: "d-depot-01",
      summary: "road_rebalance: switched 1,284 peers from fallback-relay-hk-01.example.test:11020 to direct UDP",
      detail: {},
    },
    {
      at: t - 86400 * 40,
      kind: "rekey",
      actor: "a1-chief-7f3a",
      target: null,
      summary:
        "rekey:generation=128,admission=credential,sha256=e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855,moved=1284/1284",
      detail: {},
    },
    {
      at: t - 86400 * 400, // over a year ago
      kind: "revoke",
      actor: "x-laptop-1a2b",
      target: RETIRED_LONG_ID,
      summary:
        "吊销原因：外包项目第二阶段（2026-Q4 海外数据采集与清洗）已提前终止，核查发现异常外联记录，需立即吊销工牌并复查历史传输文件。",
      detail: {},
    },
  ];

  // Remaining 1,074 historical entries (total 1,084) — intentionally excluding file_* kinds.
  const bulkKinds: AuditKind[] = [
    "exec",
    "shell",
    "grant_create",
    "grant_revoke",
    "request_submit",
    "request_decide",
    "enroll",
    "badge_issue",
    "restore",
    "rekey",
    "disconnect",
    "reconnect",
    "update",
    "rollback",
    "fallback",
    "login",
    "ban",
    "unban",
    "meta_set",
    "road_ports",
  ];
  const actors: (string | null)[] = [
    "x-laptop-1a2b",
    "a1-chief-7f3a",
    "b-research-02",
    "b-writer-03",
    LONG_ID,
    "c-worker-07",
    "b-priya-mac-03",
    null,
  ];
  const targets: (string | null)[] = [
    "b-research-02",
    "c-worker-07",
    "d-depot-01",
    "s-vps-01",
    "b-vn-han-01",
    "b-ar-noor-02",
    "b-fleet-region-01",
    null,
  ];
  const bulkCount = 1074;
  const total = top.length + bulkCount;
  const out: AuditEvent[] = top.map((a, i) => ({
    ...a,
    seq: total - i,
    prev_hash: "",
    hash: `w${String(total - i).padStart(7, "0")}`,
  }));
  for (let i = 0; i < bulkCount; i++) {
    const seq = bulkCount - i;
    const kind = bulkKinds[i % bulkKinds.length];
    const actor = actors[i % actors.length];
    const target = targets[(i * 3 + 1) % targets.length];
    out.push({
      seq,
      at: t - 86400 * 2 - i * 4200,
      kind,
      actor,
      target,
      summary:
        kind === "exec"
          ? `exec "systemctl status hive-agent --no-pager" → 0 (#${seq})`
          : kind === "road_ports"
            ? "road ports: tcp 3389,5900 udp 3389"
            : `${kind} event #${seq} (${actor ?? "system"} → ${target ?? "desk"})`,
      detail: {},
      prev_hash: "",
      hash: `w${String(seq).padStart(7, "0")}`,
    });
  }
  return out;
}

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

  private fallback: FallbackState;
  private retryAt: number | null;
  private road: RoadOverview;
  private heldItems: HeldItem[];
  private activityEvents: AuditEvent[];
  private phoneBook: DemoPhones;

  /** `enrolling`: this computer has not joined yet (the desktop enroll screen). `compact`: the
   * three-page app of a computer on a private line. */
  constructor(private data: DemoData = "demo", private opts: { enrolling?: boolean; compact?: boolean } = {}) {
    this.devs = makeData(data);
    [this.fallback, this.retryAt] = demoFallback(data);
    this.road = makeRoad(data);
    this.heldItems = makeHolds(data);
    this.activityEvents = makeActivity(data);
    this.phoneBook = new DemoPhones(data, () => this.road.admission === "credential");
    if (data === "worst") this.settingsValue = { ...this.settingsValue, road_open: { tcp: [3389, 5900], udp: [3389], own_tcp: ["7444"], own_udp: ["49152-65535"] } };
    if (opts.enrolling) this.local = demoEnrollLocal(this.local, data);
    if (opts.compact) this.local = demoCompactLocal(this.local, data);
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

  me = () => this.delay<Viewer>(this.opts.compact ? COMPACT_VIEWER : { device_id: "x-laptop-1a2b", role: "X", name: "我的电脑", via: "agent", can_sign: true, features: ["dashboard", "map", "files", "inbox", "activity", "grants", "settings", "security"] });
  summary = () =>
    this.delay<Summary>({
      online: this.devs.filter((d) => d.light !== "red" && d.light !== "gray").length,
      total: this.devs.length,
      fallback: this.fallback,
      road: this.road,
      pending_inbox: this.inboxItems.filter((i) => i.state === "pending").length,
      alerts: [{ id: 1, at: now() - 3600, level: "warning", title: "夜猫子 离线", body: "超过 3 分钟没有心跳", device: "b-sleepy-05", kind: "device_red" }],
      server_time: now(),
    });
  network = () => {
    const view = demoNetwork(this.data, this.devs, this.fallback, this.retryAt);
    if (this.relays) {
      const known = new Map(view.nodes.map((n) => [n.uri, n]));
      const idle = { connected: 0, expected: 0, seen: [] };
      const listed = this.relays.map((r): RelayNode => {
        const old = known.get(r.uri) ?? { kind: "public", name: r.uri.replace(/^\w+:\/\//, ""), ...idle };
        return { ...old, ...(r.enabled && r.secure ? {} : idle), ...r };
      });
      view.nodes = [...listed, ...view.nodes.filter((n) => n.kind !== "public")];
    }
    return this.delay<NetworkView>(view);
  };
  private relays: RelayConfig[] | null = null;
  setRelays = async (nodes: RelayConfig[]) => {
    this.relays = nodes;
  };
  phones = () => this.delay(this.phoneBook.all());
  addPhone = (name: string) => this.delay(this.phoneBook.add(name), 600);
  renewPhone = (id: string) => this.delay(this.phoneBook.renew(id), 600);
  removePhone = async (id: string) => this.phoneBook.remove(id);
  devices = () => this.delay(this.devs);
  device = (id: string) => {
    const d = this.devs.find((x) => x.device_id === id);
    if (!d) return Promise.reject(new ApiError(404, "not_found", "名册里没有这台设备"));
    const events = this.activityEvents.filter((a) => a.actor === id || a.target === id).slice(0, 20);
    return this.delay<DeviceDetail>({ device: d, history: history(id.length), recent_activity: events });
  };
  metrics = (id: string) => this.delay(history(id.length));
  inbox = () => this.delay(this.inboxItems);
  holds = () => this.delay(this.heldItems);
  releaseHold = async (id: number, _release: boolean) => {
    this.heldItems = this.heldItems.filter((h) => h.id !== id);
  };
  activity = (q: { device?: string; kind?: string; before?: number; limit?: number } = {}) => {
    const limit = Math.max(1, Math.min(200, q.limit ?? 50));
    let list = this.activityEvents;
    if (q.before != null) list = list.filter((e) => e.seq < q.before!);
    if (q.device) list = list.filter((e) => e.actor === q.device || e.target === q.device);
    if (q.kind) list = list.filter((e) => e.kind === q.kind);
    const hasMore = list.length > limit;
    const events = list.slice(0, limit);
    const next_before = hasMore ? events[events.length - 1].seq : null;
    return this.delay<ActivityPage>({ events, next_before });
  };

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

  /** "auto" while it is on tries to switch off; in the fallback demo somebody drops out again. */
  setFallback = async (mode: FallbackMode) => {
    const before = this.fallback;
    const t = now();
    this.retryAt = null;
    if (mode !== "auto") {
      this.fallback = { enabled: mode === "force_on", mode, since: t, reason: "Manual" };
      return;
    }
    this.fallback = { enabled: false, mode, since: t, reason: before.enabled && before.mode === "auto" ? "Probe" : null };
    if (this.data !== "fallback" && this.data !== "worst") return;
    setTimeout(() => {
      if (this.fallback.enabled || this.fallback.mode !== "auto") return;
      [this.fallback, this.retryAt] = demoFallback(this.data);
      this.fallback.since = now();
      this.retryAt = now() + 1200;
    }, 6000);
  };

  setMeta = async (device: string, patch: MetaPatch) => {
    const { prefer_desk, ...meta } = patch;
    this.devs = this.devs.map((d) => (d.device_id === device ? { ...d, prefer_desk: prefer_desk ?? d.prefer_desk, meta: { ...d.meta, ...meta } } : d));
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
