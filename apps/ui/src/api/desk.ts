/**
 * Web back end: the front desk, under the hidden entry path. Reads use the session
 * cookie; every write is a letter signed in this browser with its non-extractable key, so
 * the desk only relays it (it cannot forge or change it).
 */
import { type Backend, type Decision, type GrantInput, type MetaPatch, type RekeyAnswer, ApiError, readError } from "./backend";
import {
  type BrowserKey,
  browserFingerprint,
  decodeSigned,
  generateBrowserKey,
  loadBrowserKey,
  nonce,
  saveBrowserKey,
  sha256Hex,
  signJson,
  signRaw,
  utf8,
  webInviteId,
  webLoginToken,
  webProof,
} from "../lib/crypto";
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
  MetricsPoint,
  NetworkView,
  PhoneConfig,
  PhoneList,
  ProcessInfo,
  PutResult,
  RelayConfig,
  RequestKind,
  RoadAdmission,
  SessionInfo,
  Summary,
  UiEvent,
  Viewer,
  WebEntry,
} from "./types";

/** The desk relays at most this much per upload (hive-proto `RELAY_FILE_MAX`). */
const WEB_UPLOAD_MAX = 50 * 1024 * 1024;

interface ReplyBody {
  ok: boolean;
  error?: { code: string; message: string } | null;
  result: unknown;
}

function folderParam(f: FolderRef): unknown {
  return f.kind === "client" ? { kind: "client", c: f.c } : { kind: f.kind };
}

function browserInfo() {
  return {
    user_agent: navigator.userAgent,
    platform: (navigator as { userAgentData?: { platform?: string } }).userAgentData?.platform ?? navigator.platform ?? "",
    language: navigator.language,
    screen: `${screen.width}x${screen.height}`,
    timezone: Intl.DateTimeFormat().resolvedOptions().timeZone,
    fingerprint: "",
  };
}

export class DeskBackend implements Backend {
  readonly kind = "desk" as const;
  private key: BrowserKey | null = null;
  private session: SessionInfo | null = null;

  /** `base` = the hidden entry prefix, e.g. `/_p/<token>` (relative to the page). */
  constructor(private base: string) {}

  private url(path: string) {
    return `${this.base}/ui/v1${path}`;
  }

  private async get<T>(path: string): Promise<T> {
    const r = await fetch(this.url(path), { credentials: "same-origin" });
    if (!r.ok) throw await readError(r);
    return (await r.json()) as T;
  }

  private async post<T>(path: string, body: unknown): Promise<T> {
    const r = await fetch(this.url(path), {
      method: "POST",
      credentials: "same-origin",
      headers: { "content-type": "application/json" },
      body: JSON.stringify(body),
    });
    if (!r.ok) throw await readError(r);
    const text = await r.text();
    return (text ? JSON.parse(text) : undefined) as T;
  }

  // ------------------------------------------------------------ login

  async currentSession(): Promise<SessionInfo | null> {
    try {
      this.session = await this.get<SessionInfo>("/auth/session");
      this.key = await loadBrowserKey();
      return this.session;
    } catch (e) {
      if (e instanceof ApiError && e.status === 401) return null;
      throw e;
    }
  }

  async hasRegisteredKey(): Promise<boolean> {
    return (await loadBrowserKey()) !== null;
  }

  async entry(): Promise<WebEntry> {
    return this.get<WebEntry>("/auth/entry");
  }

  /** First login on this browser: 64-character key + a new PIN (plus fixed PIN if required). */
  async firstLogin(key64: string, pin: string, fixedPin?: string): Promise<SessionInfo> {
    const key = await generateBrowserKey();
    const inviteId = await webInviteId(key64);
    const info = { ...browserInfo(), fingerprint: await browserFingerprint() };
    const body: Record<string, unknown> = {
      login_token: await webLoginToken(key64),
      pin,
      pubkey: key.pubkey,
      proof: await webProof(key64, inviteId, key.pubkey),
      browser: info,
    };
    if (fixedPin !== undefined) body.fixed_pin = fixedPin;
    const session = await this.post<SessionInfo>("/auth/enroll", body);
    await saveBrowserKey(key);
    this.key = key;
    this.session = session;
    return session;
  }

  /** Later logins: this browser's key + PIN. */
  async login(pin: string): Promise<SessionInfo> {
    const key = await loadBrowserKey();
    if (!key) throw new ApiError(400, "no_key", "这台浏览器还没有登记");
    const ch = await this.post<{ nonce: string; expires_at: number }>("/auth/challenge", { pubkey: key.pubkey });
    const msg = new Uint8Array([...utf8("hive/web-login/v1"), 0, ...utf8(ch.nonce)]);
    const sig = await signRaw(key.keyPair, msg);
    const info = { ...browserInfo(), fingerprint: await browserFingerprint() };
    const session = await this.post<SessionInfo>("/auth/login", { pubkey: key.pubkey, nonce: ch.nonce, sig, pin, browser: info });
    this.key = key;
    this.session = session;
    return session;
  }

  async logout(): Promise<void> {
    await this.post<void>("/auth/logout", {});
    this.session = null;
  }

  // ------------------------------------------------------------ letters

  private async letter(to: string, action: string, params: unknown, opts: { ttl?: number; bodySha256?: string } = {}) {
    if (!this.session?.chain || !this.key) throw new ApiError(403, "not_ready", "这台浏览器还在等待批准，暂时只能查看");
    const now = Math.floor(Date.now() / 1000);
    const envelope: Record<string, unknown> = {
      v: 1,
      id: nonce(),
      from: this.session.device_id,
      to,
      action,
      params,
      issued_at: now,
      expires_at: now + (opts.ttl ?? 60),
    };
    if (opts.bodySha256) envelope.body_sha256 = opts.bodySha256;
    const signed = await signJson(this.key, "hive/envelope/v1", envelope);
    return { envelope: signed, chain: this.session.chain };
  }

  /** Send a letter; return the reply's result (device replies are `Signed<Reply>`, desk replies plain). */
  private async call<T>(to: string, action: string, params: unknown, ttl = 60): Promise<T> {
    const letter = await this.letter(to, action, params, { ttl });
    const res = await this.post<{ payload?: string } & Partial<ReplyBody>>("/letters", { letter, wait_ms: 20000 });
    const body: ReplyBody = res.payload ? decodeSigned<ReplyBody>(res as never) : (res as ReplyBody);
    if (!body.ok) throw new ApiError(422, body.error?.code ?? "error", body.error?.message ?? "操作失败");
    return body.result as T;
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
    await this.call("server", "held.release", { held_id: id, release });
  };
  activity = (q: { device?: string; kind?: string; before?: number; limit?: number }) => {
    const p = new URLSearchParams();
    for (const [k, v] of Object.entries(q)) if (v !== undefined && v !== "") p.set(k, String(v));
    return this.get<ActivityPage>(`/activity?${p}`);
  };

  setMeta = async (device: string, patch: MetaPatch) => {
    await this.call("server", "meta.set", { device, ...patch });
  };
  rekey = (admission?: RoadAdmission) => this.call<RekeyAnswer>("server", "road.rekey", admission ? { admission } : {});
  setFallback = async (mode: FallbackMode) => {
    await this.call("server", "relay.fallback", { mode });
  };
  setRelays = async (nodes: RelayConfig[]) => {
    await this.call("server", "relay.nodes", { nodes });
  };
  phones = () => this.get<PhoneList>("/phones");
  addPhone = (name: string) => this.call<PhoneConfig>("server", "phone.add", { name });
  renewPhone = (id: string) => this.call<PhoneConfig>("server", "phone.renew", { phone: id });
  removePhone = async (id: string) => {
    await this.call("server", "phone.remove", { phone: id });
  };
  ps = (device: string, limit = 60) => this.call<ProcessInfo[]>(device, "ps.list", { limit });
  listFiles = (device: string, folder: FolderRef, path = "") => this.call<FileListing>(device, "files.list", { folder: folderParam(folder), path });

  async download(device: string, folder: FolderRef, path: string): Promise<Blob> {
    const letter = await this.letter(device, "files.get", { folder: folderParam(folder), path, offset: 0 }, { ttl: 300 });
    const r = await fetch(this.url("/download"), {
      method: "POST",
      credentials: "same-origin",
      headers: { "content-type": "application/json" },
      body: JSON.stringify({ letter, wait_ms: 30000 }),
    });
    if (!r.ok) throw await readError(r);
    return r.blob();
  }

  /** Multipart, as the desk expects (ui-api.md): part `letter` = `LetterSubmit`, part `file` = the bytes. */
  async upload(device: string, folder: FolderRef, path: string, file: File): Promise<PutResult> {
    if (file.size > WEB_UPLOAD_MAX) throw new ApiError(413, "too_large", "网页端一次最多传 50 MB，大文件请用电脑上的 App");
    const bytes = new Uint8Array(await file.arrayBuffer());
    const sha = await sha256Hex(bytes);
    const letter = await this.letter(
      device,
      "files.put",
      { folder: folderParam(folder), path, size: bytes.length, sha256: sha, offset: 0 },
      { ttl: 600, bodySha256: sha },
    );
    const form = new FormData();
    form.append("letter", new Blob([JSON.stringify({ letter, wait_ms: 30000 })], { type: "application/json" }));
    form.append("file", new Blob([bytes], { type: "application/octet-stream" }), "file");
    const r = await fetch(this.url("/upload"), { method: "POST", credentials: "same-origin", body: form });
    if (!r.ok) throw await readError(r);
    const res = (await r.json()) as { payload?: string } & Partial<ReplyBody>;
    const body: ReplyBody = res.payload ? decodeSigned<ReplyBody>(res as never) : (res as ReplyBody);
    if (!body.ok) throw new ApiError(422, body.error?.code ?? "error", body.error?.message ?? "上传失败");
    return body.result as PutResult;
  }

  deleteFile = async (device: string, folder: FolderRef, path: string) => {
    await this.call(device, "files.delete", { folder: folderParam(folder), path });
  };

  async decide(item: InboxItem, d: Decision): Promise<void> {
    if (!this.key || !this.session) throw new ApiError(403, "not_ready", "请先登录");
    const now = Math.floor(Date.now() / 1000);
    const req = item.request;
    const decision = d.approve
      ? { kind: "approve", scopes: d.scopes ?? (req.kind.kind === "access" ? req.kind.scopes : []), ttl_secs: d.ttlSecs ?? (req.kind.kind === "access" ? req.kind.ttl_secs : 3600) }
      : { kind: "deny", note: d.note ?? "" };
    const approval = await signJson(this.key, "hive/approval/v1", {
      v: 1,
      id: nonce(),
      request_id: req.id,
      target: req.to,
      requester: req.from,
      approver: this.session.device_id,
      decision,
      issued_at: now,
      expires_at: now + 600,
    });
    await this.call(req.to, "request.decide", approval, 600);
  }

  request = async (to: string, kind: RequestKind, reason: string) => {
    if (!this.key || !this.session) throw new ApiError(403, "not_ready", "请先登录");
    const now = Math.floor(Date.now() / 1000);
    const signed = await signJson(this.key, "hive/request/v1", { v: 1, id: nonce(), from: this.session.device_id, to, kind, reason, issued_at: now, expires_at: now + 86400 });
    await this.call(to, "request.submit", signed, 900);
  };

  grants = (device: string) => this.call<GrantList>(device, "grants.list", {});
  createGrant = async (device: string, g: GrantInput) => {
    await this.call(device, "grants.create", { grantee: g.grantee, scopes: g.scopes, ttl_secs: g.ttlSecs, reason: g.reason ?? null });
  };
  revokeGrant = async (device: string, id: string) => {
    await this.call(device, "grants.revoke", { grant_id: id === "all" ? null : id });
  };

  subscribe(onEvent: (e: UiEvent) => void): () => void {
    const es = new EventSource(this.url("/events"), { withCredentials: true });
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
