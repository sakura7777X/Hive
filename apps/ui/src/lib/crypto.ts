/**
 * Browser-side signing for the web entry (decision D-22).
 *
 * The browser holds a non-extractable ECDSA P-256 key (WebCrypto) stored in IndexedDB.
 * Letters are `Signed<T>`: the exact JSON bytes are signed with a domain prefix
 * (`DOMAIN ‖ 0x00 ‖ payload`), matching `hive_proto::signed`.
 */

const te = new TextEncoder();

export function utf8(s: string): Uint8Array {
  return te.encode(s);
}

export function concat(...parts: Uint8Array[]): Uint8Array {
  const out = new Uint8Array(parts.reduce((n, p) => n + p.length, 0));
  let o = 0;
  for (const p of parts) {
    out.set(p, o);
    o += p.length;
  }
  return out;
}

export function b64url(bytes: Uint8Array | ArrayBuffer): string {
  const b = bytes instanceof Uint8Array ? bytes : new Uint8Array(bytes);
  let s = "";
  for (const x of b) s += String.fromCharCode(x);
  return btoa(s).replace(/\+/g, "-").replace(/\//g, "_").replace(/=+$/, "");
}

export function fromB64url(s: string): Uint8Array {
  const pad = s.length % 4 === 0 ? "" : "=".repeat(4 - (s.length % 4));
  const bin = atob(s.replace(/-/g, "+").replace(/_/g, "/") + pad);
  const out = new Uint8Array(bin.length);
  for (let i = 0; i < bin.length; i++) out[i] = bin.charCodeAt(i);
  return out;
}

export function b64std(bytes: Uint8Array): string {
  let s = "";
  for (let i = 0; i < bytes.length; i += 0x8000) s += String.fromCharCode(...bytes.subarray(i, i + 0x8000));
  return btoa(s);
}

export function hex(bytes: ArrayBuffer | Uint8Array): string {
  const b = bytes instanceof Uint8Array ? bytes : new Uint8Array(bytes);
  return Array.from(b, (x) => x.toString(16).padStart(2, "0")).join("");
}

export async function sha256(data: Uint8Array): Promise<Uint8Array> {
  return new Uint8Array(await crypto.subtle.digest("SHA-256", data as BufferSource));
}

export async function sha256Hex(data: Uint8Array): Promise<string> {
  return hex(await sha256(data));
}

export function randomBytes(n: number): Uint8Array {
  const b = new Uint8Array(n);
  crypto.getRandomValues(b);
  return b;
}

/** 16 random bytes, base64url (a protocol `Nonce`). */
export function nonce(): string {
  return b64url(randomBytes(16));
}

export async function hmacB64url(key: Uint8Array, msg: Uint8Array): Promise<string> {
  const k = await crypto.subtle.importKey("raw", key as BufferSource, { name: "HMAC", hash: "SHA-256" }, false, ["sign"]);
  return b64url(await crypto.subtle.sign("HMAC", k, msg as BufferSource));
}

// ---------------------------------------------------------------- web key derivations

/** hex(SHA-256("hive/web-login/v1" ‖ 0 ‖ key64)) — what the browser sends; the desk never sees key64. */
export async function webLoginToken(key64: string): Promise<string> {
  return sha256Hex(concat(utf8("hive/web-login/v1"), new Uint8Array([0]), utf8(key64.trim())));
}

/** The invite id derived from the key (matches `hive_crypto::proofs::web_invite_id`). */
export async function webInviteId(key64: string): Promise<string> {
  const d = await sha256(concat(utf8("hive/web-invite-id/v1"), new Uint8Array([0]), utf8(key64.trim())));
  return b64url(d.subarray(0, 16));
}

/** HMAC proof for the issuing A (matches `hive_proto::invite::web_proof_message`). */
export async function webProof(key64: string, inviteId: string, pubkey: string): Promise<string> {
  const msg = concat(utf8("hive/web-enroll/v1"), new Uint8Array([0]), utf8(`${inviteId}|${pubkey}`));
  return hmacB64url(utf8(key64.trim()), msg);
}

// ---------------------------------------------------------------- browser key

export interface BrowserKey {
  keyPair: CryptoKeyPair;
  /** `p256:<b64url SEC1 uncompressed>` */
  pubkey: string;
}

export async function generateBrowserKey(): Promise<BrowserKey> {
  const keyPair = (await crypto.subtle.generateKey({ name: "ECDSA", namedCurve: "P-256" }, false, [
    "sign",
    "verify",
  ])) as CryptoKeyPair;
  return { keyPair, pubkey: await publicKeyString(keyPair.publicKey) };
}

export async function publicKeyString(pub: CryptoKey): Promise<string> {
  const raw = new Uint8Array(await crypto.subtle.exportKey("raw", pub));
  return `p256:${b64url(raw)}`;
}

/** ECDSA P-256 / SHA-256; WebCrypto returns r‖s (P1363), which the Rust side expects. */
export async function signRaw(key: CryptoKeyPair, msg: Uint8Array): Promise<string> {
  const sig = await crypto.subtle.sign({ name: "ECDSA", hash: "SHA-256" }, key.privateKey, msg as BufferSource);
  return b64url(sig);
}

export interface SignedJson {
  payload: string;
  signer: string;
  sig: string;
}

/** Produce a `Signed<T>` for `domain` (e.g. "hive/envelope/v1"). */
export async function signJson(key: BrowserKey, domain: string, value: unknown): Promise<SignedJson> {
  const payload = utf8(JSON.stringify(value));
  const input = concat(utf8(domain), new Uint8Array([0]), payload);
  return { payload: b64url(payload), signer: key.pubkey, sig: await signRaw(key.keyPair, input) };
}

export function decodeSigned<T>(s: SignedJson): T {
  return JSON.parse(new TextDecoder().decode(fromB64url(s.payload))) as T;
}

// ---------------------------------------------------------------- IndexedDB (key storage)

const DB = "hive";
const STORE = "keys";

function openDb(): Promise<IDBDatabase> {
  return new Promise((resolve, reject) => {
    const req = indexedDB.open(DB, 1);
    req.onupgradeneeded = () => req.result.createObjectStore(STORE);
    req.onsuccess = () => resolve(req.result);
    req.onerror = () => reject(req.error);
  });
}

export async function saveBrowserKey(k: BrowserKey): Promise<void> {
  const db = await openDb();
  await new Promise<void>((resolve, reject) => {
    const tx = db.transaction(STORE, "readwrite");
    tx.objectStore(STORE).put({ keyPair: k.keyPair, pubkey: k.pubkey }, "browser");
    tx.oncomplete = () => resolve();
    tx.onerror = () => reject(tx.error);
  });
}

export async function loadBrowserKey(): Promise<BrowserKey | null> {
  try {
    const db = await openDb();
    return await new Promise((resolve, reject) => {
      const req = db.transaction(STORE, "readonly").objectStore(STORE).get("browser");
      req.onsuccess = () => resolve((req.result as BrowserKey | undefined) ?? null);
      req.onerror = () => reject(req.error);
    });
  } catch {
    return null;
  }
}

/** A coarse, auxiliary browser fingerprint (never used as identity). */
export async function browserFingerprint(): Promise<string> {
  const parts = [
    navigator.userAgent,
    navigator.language,
    `${screen.width}x${screen.height}x${screen.colorDepth}`,
    Intl.DateTimeFormat().resolvedOptions().timeZone,
    String(navigator.hardwareConcurrency ?? ""),
  ];
  return (await sha256Hex(utf8(parts.join("|")))).slice(0, 32);
}
