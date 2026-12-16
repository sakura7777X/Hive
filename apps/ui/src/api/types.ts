/**
 * TypeScript mirror of the JSON produced by `crates/hive-proto` (serde). Keep in sync with
 * `hive_proto::{device, ui, files, grant, exec, heartbeat, net, audit, ws}`.
 */

export type DeviceId = string;
export type UnixTime = number;
/** Back end only — never displayed (不显差异化). */
export type Role = "X" | "A" | "B" | "C" | "D" | "S";
export type Platform = "linux" | "windows" | "macos" | "ios" | "web" | "other";

export type Capability =
  | "view"
  | "files.public"
  | "files.depot"
  | "files.depot.admin"
  | "files.client"
  | "files.inbox"
  | "files.read"
  | "files.write"
  | "exec"
  | "shell"
  | "grants.manage"
  | "request"
  | "update"
  | "network";

export type Light = "green" | "yellow" | "red" | "gray";
export type DeviceStatus = "pending" | "active" | "disconnected" | "revoked";
export type DeviceKind = "computer" | "server" | "phone" | "browser" | "storage";

export type PathKind =
  | { kind: "direct" }
  | { kind: "member"; via: DeviceId | null }
  /** `uri`: the address on the relay list, when it is one of the device's own connections. */
  | { kind: "public_relay"; node: string; uri?: string | null }
  | { kind: "fallback" }
  | { kind: "unreachable" };

export interface Metrics {
  cpu_pct: number;
  mem_used: number;
  mem_total: number;
  disk_used: number;
  disk_total: number;
  net_rx_bps: number;
  net_tx_bps: number;
  uptime_secs: number;
  load1?: number | null;
}

export interface Busy {
  transfers: number;
  execs: number;
  shells: number;
  user_idle_secs?: number | null;
}

export interface GeoHint {
  label: string;
  lat_milli: number;
  lon_milli: number;
  /** Looked up by the desk from the public IP. When sent: forget the owner's choice. */
  auto?: boolean;
}

export interface DeviceMeta {
  name: string;
  note: string;
  avatar?: string | null;
  location?: GeoHint | null;
}

export interface DeviceView {
  device_id: DeviceId;
  role: Role;
  kind: DeviceKind;
  meta: DeviceMeta;
  status: DeviceStatus;
  light: Light;
  light_reason?: string | null;
  platform: Platform;
  hostname: string | null;
  agent_version: string | null;
  update_available: string | null;
  last_seen: UnixTime | null;
  online_since: UnixTime | null;
  metrics: Metrics | null;
  busy: Busy | null;
  path: PathKind | null;
  ipv4: string | null;
  manager: DeviceId | null;
  badge_valid_until: UnixTime | null;
  viewer_capabilities: Capability[];
  /** How it joins the road (D-24); absent before its first assignment. */
  road_join?: RoadJoin | null;
  /** Extra ports it opened on the road itself (its own local settings, D-24). */
  open_ports?: OpenPorts;
  /** It never joins the road; everything to and from it goes through the front desk. */
  desk_only?: boolean;
  /** The owner sends everything to and from it through the front desk, road or not. */
  prefer_desk?: boolean;
}

/** D-24: how main-network devices join the road. */
export type RoadAdmission = "credential" | "shared";

export interface OpenPorts {
  tcp: number[];
  udp: number[];
  /** Ports or ranges ("49152-65535") only the owner's own devices may reach (D-27). */
  own_tcp?: string[];
  own_udp?: string[];
}

/** D-27: a phone joins with the official EasyTier app and a pass card of its own. */
export interface PhoneView {
  id: string;
  name: string;
  ipv4: string;
  added_at: UnixTime;
  expires_at: UnixTime;
  state: "ready" | "reimport" | "expired";
  online: boolean;
}

export interface PhoneList {
  /** False with the shared password: phones only join with a pass card. */
  available: boolean;
  phones: PhoneView[];
}

/** `config` holds the pass card: whoever has the file can join. */
export interface PhoneConfig {
  phone: PhoneView;
  file_name: string;
  config: string;
}

export interface RoadJoin {
  /** Joins with its own pass card valid until then; null = holds the network secret. */
  card_expires: UnixTime | null;
  /** Runs the current generation of its network. */
  current: boolean;
}

export type RekeyReason = "manual" | "admission_change" | "revocation" | "scheduled" | "badge_expired";
export type RekeyState = "waiting_for_vps" | "moving";

export interface RekeyProgress {
  generation: number;
  state: RekeyState;
  reason: RekeyReason;
  admission: RoadAdmission;
  started_at: UnixTime;
  moved: number;
  total: number;
}

export interface RoadOverview {
  admission: RoadAdmission;
  generation: number;
  rekey?: RekeyProgress | null;
}

export interface MetricsPoint {
  at: UnixTime;
  cpu_pct: number;
  mem_pct: number;
  disk_pct: number;
  rx_bps: number;
  tx_bps: number;
}

export type NotifyLevel = "info" | "warning" | "critical";

export interface Notification {
  id: number;
  at: UnixTime;
  level: NotifyLevel;
  title: string;
  body: string;
  device?: DeviceId | null;
  kind: string;
}

export type FallbackMode = "auto" | "force_on" | "force_off";

export interface FallbackState {
  enabled: boolean;
  mode: FallbackMode;
  since: UnixTime | null;
  reason: string | null;
}

/** `GET /ui/v1/network`: how the devices reach each other now (from their latest heartbeats). */
export interface NetworkView {
  fallback: FallbackState;
  /** When the standby relay next tries to switch itself off; null while off or set by hand. */
  fallback_retry_at: UnixTime | null;
  nodes: RelayNode[];
  links: NetworkLink[];
}

export interface RelayNode {
  /**
   * `public`: a public relay; `introducer`: our own server, which only helps devices find each
   * other and carries no data; `standby`: the standby relay on our own server.
   */
  kind: "public" | "introducer" | "standby";
  /** For example "225284.xyz:11010". */
  name: string;
  uri: string;
  /** Switched on in the owner's list; always true for the server's own two nodes. */
  enabled: boolean;
  /** Takes devices that join with pass cards. Others are of use with the shared password only. */
  secure: boolean;
  /** The owner's remark. */
  note: string;
  /** Online devices connected to it now. */
  connected: number;
  /** Online devices that should be. */
  expected: number;
  seen: { device: DeviceId; up: boolean; latency_ms: number | null }[];
}

/** One public relay on the owner's list (`POST /road/relays` replaces the whole list). */
export interface RelayConfig {
  uri: string;
  secure: boolean;
  enabled: boolean;
  note: string;
}

export interface NetworkLink {
  a: DeviceId;
  b: DeviceId;
  /** null: the desk passes things on, because one of the two never joins the road (`desk_only`) or the owner wants it so (`prefer_desk`). */
  path: PathKind | null;
  latency_ms: number | null;
  loss_pct: number | null;
}

export interface Summary {
  online: number;
  total: number;
  fallback: FallbackState;
  /** Admission, generation and a rekey in progress (D-24). Absent from older desks. */
  road?: RoadOverview;
  pending_inbox: number;
  alerts: Notification[];
  server_time: UnixTime;
}

export type AuditKind =
  | "exec"
  | "shell"
  | "file_put"
  | "file_get"
  | "file_delete"
  | "grant_create"
  | "grant_revoke"
  | "request_submit"
  | "request_decide"
  | "enroll"
  | "badge_issue"
  | "revoke"
  | "restore"
  | "rekey"
  | "disconnect"
  | "reconnect"
  | "update"
  | "rollback"
  | "fallback"
  | "login"
  | "login_failed"
  | "ban"
  | "unban"
  | "meta_set"
  | "denied"
  | "road_ports";

export interface AuditEvent {
  seq: number;
  at: UnixTime;
  kind: AuditKind;
  actor: DeviceId | null;
  target: DeviceId | null;
  summary: string;
  detail: unknown;
  prev_hash: string;
  hash: string;
}

export interface ActivityPage {
  events: AuditEvent[];
  next_before: number | null;
}

export interface DeviceDetail {
  device: DeviceView;
  history: MetricsPoint[];
  recent_activity: AuditEvent[];
}

export type RequestKind =
  | { kind: "access"; scopes: Capability[]; ttl_secs: number }
  | { kind: "application"; text: string };

export interface AccessRequest {
  v: number;
  id: string;
  from: DeviceId;
  to: DeviceId;
  kind: RequestKind;
  reason: string;
  issued_at: UnixTime;
  expires_at: UnixTime;
}

export type InboxState = "pending" | "approved" | "denied" | "expired";

export interface InboxItem {
  id: string;
  request: AccessRequest;
  signed: unknown;
  state: InboxState;
  from_name: string;
  to_name: string;
  cc_owner: boolean;
  received_at: UnixTime;
}

export type HeldKind = "revocation" | "rekey";

export interface HeldItem {
  id: number;
  kind: HeldKind;
  requested_by: DeviceId | null;
  target: DeviceId | null;
  reason?: string | null;
  admission?: RoadAdmission | null;
  held_at?: UnixTime | null;
}

export type FileOwner = { kind: "local" } | { kind: "device"; id: DeviceId };

export interface FileEntry {
  path: string;
  is_dir: boolean;
  size: number;
  modified: UnixTime;
  sha256: string | null;
  owner: FileOwner;
  mine: boolean;
  expires_at: UnixTime | null;
}

export interface Quota {
  used: number;
  limit: number;
}

export interface FileListing {
  device: DeviceId;
  entries: FileEntry[];
  quota: Quota | null;
}

export interface PutResult {
  path: string;
  size: number;
  sha256: string;
  partial?: boolean;
}

export type FolderRef = { kind: "public" } | { kind: "depot" } | { kind: "inbox" } | { kind: "client"; c: DeviceId };

export type GrantOrigin = { kind: "toggle" } | { kind: "approval"; request_id: string; approver: DeviceId };

export interface Grant {
  v: number;
  id: string;
  grantor: DeviceId;
  grantee: DeviceId;
  scopes: Capability[];
  issued_at: UnixTime;
  expires_at: UnixTime | null;
  origin: GrantOrigin;
  reason?: string | null;
}

export interface GrantView {
  grant: Grant;
  revoked: boolean;
}

export interface GrantList {
  device: DeviceId;
  grants: GrantView[];
}

export interface ProcessInfo {
  pid: number;
  name: string;
  cpu_pct: number;
  mem_bytes: number;
  user?: string | null;
  cmd?: string | null;
}

export type Feature =
  | "dashboard"
  | "map"
  | "files"
  | "inbox"
  | "activity"
  | "grants"
  | "settings"
  | "security"
  | "connection"
  | "requests";

export interface Viewer {
  device_id: DeviceId;
  role: Role;
  name: string;
  via: "agent" | "browser";
  can_sign: boolean;
  features: Feature[];
}

export type RoadMode = "tun" | "no_tun" | "stopped";

export interface NetStatus {
  id: string;
  running: boolean;
  ipv4: string | null;
  peers: { device: DeviceId | null; ipv4: string | null; path: PathKind; latency_ms: number | null }[];
  nodes: { uri: string; up: boolean; latency_ms: number | null }[];
  relays?: string[];
  generation?: number | null;
}

export interface RoadStatus {
  mode: RoadMode;
  et_version: string | null;
  networks: NetStatus[];
  open_ports?: OpenPorts;
}

export interface LocalStatus {
  enrolled: boolean;
  device_id: DeviceId | null;
  server: string | null;
  desk_connected: boolean;
  road: RoadStatus | null;
  manager_name: string | null;
  agent_version: string;
  pending_since: UnixTime | null;
  update: { version: string; notes: string; downloaded: boolean } | null;
  /** The last enrollment ended without a badge; older agents omit it. */
  enroll_failed?: EnrollFailed | null;
}

export interface EnrollFailed {
  reason: "rejected" | "expired";
  at: UnixTime;
}

export interface LocalSettings {
  public_shelf_open: boolean;
  update_window: [number, number] | null;
  notify_file_arrived: boolean;
  /** Extra road ports (D-24). Only this device can set them; changing restarts its road briefly. */
  road_open?: OpenPorts;
}

export interface WebEntry {
  fixed_pin: boolean;
}

export interface SessionInfo {
  device_id: DeviceId;
  expires_at: UnixTime;
  chain: unknown[] | null;
}

export type UiEvent =
  | { t: "device"; device: DeviceView }
  | { t: "device_removed"; device_id: DeviceId }
  | { t: "summary"; summary: Summary }
  | { t: "notification"; notification: Notification }
  | { t: "inbox"; item: InboxItem }
  | { t: "activity"; event: AuditEvent };

export interface ExecResult {
  exit_code: number | null;
  timed_out: boolean;
  cancelled: boolean;
  duration_ms: number;
  stdout: string;
  stderr: string;
  truncated: boolean;
}
