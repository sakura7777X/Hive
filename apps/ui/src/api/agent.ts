/** Desktop back end: the local agent on 127.0.0.1 (bearer token; the agent signs letters). */
import { type Backend, type Decision, type GrantInput, type LocalApi, type MetaPatch, type RekeyAnswer, folderQuery, readError } from "./backend";
import type {
  ActivityPage,
  DeviceDetail,
  DeviceView,
  FallbackMode,
  FileListing,
  FolderRef,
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

export class AgentBackend implements Backend {
  readonly kind = "agent" as const;
  readonly local: LocalApi;

  constructor(
    private base: string,
    private token: string,
  ) {
    this.local = {
      status: () => this.get<LocalStatus>("/local"),
      enroll: (code) => this.send<LocalStatus>("POST", "/local/enroll", { code }),
      settings: () => this.get<LocalSettings>("/local/settings"),
      setSettings: (s) => this.send<LocalSettings>("PUT", "/local/settings", s),
      applyUpdate: () => this.send<void>("POST", "/local/update/apply"),
      road: (what) => this.send<void>("POST", `/local/road/${what}`),
    };
  }

  private url(path: string) {
    return `${this.base}/ui/v1${path}`;
  }

  private async get<T>(path: string): Promise<T> {
    const r = await fetch(this.url(path), { headers: { authorization: `Bearer ${this.token}` } });
    if (!r.ok) throw await readError(r);
    return (await r.json()) as T;
  }

  private async send<T>(method: string, path: string, body?: unknown): Promise<T> {
    const r = await fetch(this.url(path), {
      method,
      headers: { authorization: `Bearer ${this.token}`, "content-type": "application/json" },
      body: body === undefined ? undefined : JSON.stringify(body),
    });
    if (!r.ok) throw await readError(r);
    const text = await r.text();
    return (text ? JSON.parse(text) : undefined) as T;
  }

  me = () => this.get<Viewer>("/me");
  summary = () => this.get<Summary>("/summary");
  network = () => this.get<NetworkView>("/network");
  devices = () => this.get<DeviceView[]>("/devices");
  device = (id: string) => this.get<DeviceDetail>(`/devices/${encodeURIComponent(id)}`);
  metrics = (id: string, range: "24h" | "30d") => this.get<MetricsPoint[]>(`/devices/${encodeURIComponent(id)}/metrics?range=${range}`);
  inbox = () => this.get<InboxItem[]>("/inbox");
  holds = () => this.get<HeldItem[]>("/holds");
  releaseHold = async (id: number, release: boolean) => {
    await this.send<unknown>("POST", `/holds/${id}`, { release });
  };
  activity = (q: { device?: string; kind?: string; before?: number; limit?: number }) => {
    const p = new URLSearchParams();
    for (const [k, v] of Object.entries(q)) if (v !== undefined && v !== "") p.set(k, String(v));
    return this.get<ActivityPage>(`/activity?${p}`);
  };

  setMeta = (device: string, patch: MetaPatch) => this.send<void>("POST", `/devices/${encodeURIComponent(device)}/meta`, { device, ...patch });
  rekey = (admission?: RoadAdmission) => this.send<RekeyAnswer>("POST", "/road/rekey", admission ? { admission } : {});
  setFallback = (mode: FallbackMode) => this.send<void>("POST", "/road/fallback", { mode });
  setRelays = (nodes: RelayConfig[]) => this.send<void>("POST", "/road/relays", { nodes });
  phones = () => this.get<PhoneList>("/phones");
  addPhone = (name: string) => this.send<PhoneConfig>("POST", "/phones", { name });
  renewPhone = (id: string) => this.send<PhoneConfig>("POST", `/phones/${encodeURIComponent(id)}/renew`);
  removePhone = (id: string) => this.send<void>("DELETE", `/phones/${encodeURIComponent(id)}`);
  ps = (device: string, limit = 60) => this.send<ProcessInfo[]>("POST", `/devices/${encodeURIComponent(device)}/ps`, { limit });
  listFiles = (device: string, folder: FolderRef, path = "") =>
    this.get<FileListing>(`/devices/${encodeURIComponent(device)}/files?${folderQuery(folder)}&path=${encodeURIComponent(path)}`);

  async download(device: string, folder: FolderRef, path: string): Promise<Blob> {
    const r = await fetch(this.url(`/devices/${encodeURIComponent(device)}/files/content?${folderQuery(folder)}&path=${encodeURIComponent(path)}`), {
      headers: { authorization: `Bearer ${this.token}` },
    });
    if (!r.ok) throw await readError(r);
    return r.blob();
  }

  async upload(device: string, folder: FolderRef, path: string, file: File): Promise<PutResult> {
    const r = await fetch(this.url(`/devices/${encodeURIComponent(device)}/files/content?${folderQuery(folder)}&path=${encodeURIComponent(path)}`), {
      method: "PUT",
      headers: { authorization: `Bearer ${this.token}`, "content-type": "application/octet-stream" },
      body: file,
    });
    if (!r.ok) throw await readError(r);
    return (await r.json()) as PutResult;
  }

  deleteFile = (device: string, folder: FolderRef, path: string) =>
    this.send<void>("DELETE", `/devices/${encodeURIComponent(device)}/files/content?${folderQuery(folder)}&path=${encodeURIComponent(path)}`);

  decide = (item: InboxItem, d: Decision) =>
    this.send<void>("POST", `/inbox/${encodeURIComponent(item.id)}/decide`, {
      approve: d.approve,
      scopes: d.scopes ?? (item.request.kind.kind === "access" ? item.request.kind.scopes : []),
      ttl_secs: d.ttlSecs ?? (item.request.kind.kind === "access" ? item.request.kind.ttl_secs : 3600),
      note: d.note ?? "",
      target: item.request.to,
      requester: item.request.from,
    });

  request = (to: string, kind: RequestKind, reason: string) => this.send<void>("POST", "/requests", { to, kind, reason });

  grants = (_device: string) => this.get<GrantList>("/grants");
  createGrant = (_device: string, g: GrantInput) =>
    this.send<void>("POST", "/grants", { grantee: g.grantee, scopes: g.scopes, ttl_secs: g.ttlSecs, reason: g.reason ?? null });
  revokeGrant = (_device: string, id: string) => this.send<void>("DELETE", `/grants/${encodeURIComponent(id)}`);

  subscribe(onEvent: (e: UiEvent) => void): () => void {
    const es = new EventSource(`${this.url("/events")}?token=${encodeURIComponent(this.token)}`);
    es.onmessage = (m) => {
      try {
        onEvent(JSON.parse(m.data) as UiEvent);
      } catch {
        /* ignore */
      }
    };
    return () => es.close();
  }
}
