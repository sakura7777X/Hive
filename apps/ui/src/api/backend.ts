/**
 * One interface, two back ends (docs/api/ui-api.md):
 * - `AgentBackend`: the desktop app talks to its local agent (bearer token); the agent signs.
 * - `DeskBackend`: the web entry talks to the front desk (session cookie); the browser signs.
 * Pages only use this interface, so the same UI runs in both shells.
 */
import type {
  ActivityPage,
  Capability,
  DeviceDetail,
  DeviceView,
  FallbackMode,
  FileListing,
  FolderRef,
  GeoHint,
  GrantList,
  HeldItem,
  InboxItem,
  LocalSettings,
  LocalStatus,
  MetricsPoint,
  NetworkView,
  PhoneConfig,
  PhoneList,
  ProcessInfo,
  PutResult,
  RelayConfig,
  RequestKind,
  RoadAdmission,
  Summary,
  UiEvent,
  Viewer,
} from "./types";

export class ApiError extends Error {
  constructor(
    public status: number,
    public code: string,
    message: string,
  ) {
    super(message);
  }
}

export type RekeyAnswer = { held_id?: number } | null;

export interface MetaPatch {
  name?: string;
  note?: string;
  /** A data URL; "" takes the picture away. */
  avatar?: string;
  /** `auto: true` goes by the IP again. */
  location?: GeoHint;
  prefer_desk?: boolean;
}

export interface Decision {
  approve: boolean;
  scopes?: Capability[];
  ttlSecs?: number;
  note?: string;
}

export interface GrantInput {
  grantee: string;
  scopes: Capability[];
  /** null = until revoked */
  ttlSecs: number | null;
  reason?: string;
}

/** Desktop-only operations on the local agent. */
export interface LocalApi {
  status(): Promise<LocalStatus>;
  enroll(code: string): Promise<LocalStatus>;
  settings(): Promise<LocalSettings>;
  setSettings(s: LocalSettings): Promise<LocalSettings>;
  applyUpdate(): Promise<void>;
  road(what: "stop" | "start"): Promise<void>;
}

export interface Backend {
  readonly kind: "agent" | "desk";
  me(): Promise<Viewer>;
  summary(): Promise<Summary>;
  network(): Promise<NetworkView>;
  devices(): Promise<DeviceView[]>;
  device(id: string): Promise<DeviceDetail>;
  metrics(id: string, range: "24h" | "30d"): Promise<MetricsPoint[]>;
  inbox(): Promise<InboxItem[]>;
  holds(): Promise<HeldItem[]>;
  releaseHold(id: number, release: boolean): Promise<void>;
  activity(q: { device?: string; kind?: string; before?: number; limit?: number }): Promise<ActivityPage>;

  setMeta(device: string, patch: MetaPatch): Promise<void>;
  ps(device: string, limit?: number): Promise<ProcessInfo[]>;
  listFiles(device: string, folder: FolderRef, path?: string): Promise<FileListing>;
  download(device: string, folder: FolderRef, path: string): Promise<Blob>;
  upload(device: string, folder: FolderRef, path: string, file: File): Promise<PutResult>;
  deleteFile(device: string, folder: FolderRef, path: string): Promise<void>;
  decide(item: InboxItem, d: Decision): Promise<void>;
  /** Submit a request to another device (the C app: an application to its manager). */
  request(to: string, kind: RequestKind, reason: string): Promise<void>;
  grants(device: string): Promise<GrantList>;
  createGrant(device: string, g: GrantInput): Promise<void>;
  revokeGrant(device: string, id: string | "all"): Promise<void>;
  /** Rekey the road now, optionally switching the admission (D-24; X or A). `held_id`: the
   * hourly limit held it for the owner. */
  rekey(admission?: RoadAdmission): Promise<RekeyAnswer>;
  /** The standby relay: automatic, or held on or off by hand (X or A). "auto" while it is on
   * also means "try to switch off now". */
  setFallback(mode: FallbackMode): Promise<void>;
  /** Replace the list of public relays (X or A). The roads reconnect within seconds. */
  setRelays(nodes: RelayConfig[]): Promise<void>;
  /** Phones on the road (X or A, like the three changes below). */
  phones(): Promise<PhoneList>;
  addPhone(name: string): Promise<PhoneConfig>;
  /** A new file; the old one stops working at once. */
  renewPhone(id: string): Promise<PhoneConfig>;
  removePhone(id: string): Promise<void>;
  /** Live events; returns an unsubscribe function. */
  subscribe(onEvent: (e: UiEvent) => void): () => void;
  local?: LocalApi;
}

export function folderQuery(f: FolderRef): string {
  return f.kind === "client" ? `folder=client&c=${encodeURIComponent(f.c)}` : `folder=${f.kind}`;
}

export async function readError(r: Response): Promise<ApiError> {
  let code = "error";
  let message = r.statusText || `HTTP ${r.status}`;
  try {
    const j = (await r.json()) as { code?: string; message?: string };
    code = j.code ?? code;
    message = j.message ?? message;
  } catch {
    /* not json */
  }
  return new ApiError(r.status, code, message);
}
