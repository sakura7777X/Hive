/**
 * Development only: the two screens before the app — web login and desktop enroll — driven by
 * the same `?demo=` switch as the app (`?demo=worst&screen=login|enroll`). The web entry
 * builds these only when `import.meta.env.DEV`; they are never a way around the real login.
 *
 * - login:  demo = first time on this browser; worst = the desk has locked this browser;
 *           one = a registered browser (PIN only); empty = the browser cannot store the key.
 * - enroll: demo = the code is accepted, then approved after a few seconds; worst = the last
 *           request ran out and the desk cannot be reached; empty = the last request was
 *           turned down and the code was already used; one = waiting for 3 days.
 */
import { ApiError, type LocalApi } from "../api/backend";
import { DeskBackend } from "../api/desk";
import type { EnrollFailed, LocalStatus, SessionInfo } from "../api/types";
import type { DemoData } from "./demo";

const sleep = (ms: number) => new Promise((r) => setTimeout(r, ms));
const now = () => Math.floor(Date.now() / 1000);
const never = <T>() => new Promise<T>(() => {});

// Word for word what the agent answers (hive-agent enroll.rs; reqwest's text when the desk
// cannot be reached). Its local API reports these as 502 "unavailable".
const ENROLL_FAILS: Partial<Record<DemoData, string>> = {
  worst: "error sending request for url (https://hive-front-desk.northwind-industries-holdings.example.com/api/v1/enroll)",
  empty: "front desk refused the enrollment: 409 Conflict",
};

// How the previous request ended (the agent keeps it until the next code).
const LAST_FAILED: Partial<Record<DemoData, EnrollFailed["reason"]>> = { worst: "expired", empty: "rejected" };

/** The local agent of a computer that has not joined yet. */
export function demoEnrollLocal(base: LocalApi, data: DemoData): LocalApi {
  let pendingSince: number | null = data === "one" ? now() - (3 * 86400 + 5 * 3600) : null;
  let enrolled = false;
  const reason = LAST_FAILED[data];
  let failed: EnrollFailed | null = reason ? { reason, at: now() - 2 * 86400 } : null;
  const status = async (): Promise<LocalStatus> => ({
    ...(await base.status()),
    enrolled,
    device_id: enrolled ? "x-laptop-1a2b" : null,
    server: enrolled || pendingSince ? "https://hive.example.com" : null,
    desk_connected: enrolled,
    road: null,
    pending_since: enrolled ? null : pendingSince,
    enroll_failed: failed,
  });
  return {
    ...base,
    status,
    enroll: async (code) => {
      await sleep(600);
      // The agent only trims the ends, then looks at the prefix.
      if (!/^HIVE(C|BADGE)?1-/.test(code.trim())) throw new ApiError(502, "unavailable", "this is not a Hive invite code");
      const fail = ENROLL_FAILS[data];
      if (fail) throw new ApiError(502, "unavailable", fail);
      pendingSince = now();
      failed = null;
      setTimeout(() => (enrolled = true), 6000);
      return status();
    },
  };
}

/** The web entry's login, without a desk. Signing in leaves for the demo app. */
export class DemoDeskBackend extends DeskBackend {
  constructor(
    private data: DemoData,
    private signedIn: () => void,
  ) {
    super("/demo");
  }

  override async currentSession(): Promise<SessionInfo | null> {
    return null;
  }

  override async hasRegisteredKey(): Promise<boolean> {
    await sleep(300);
    // What IndexedDB throws when the browser keeps no site data (some private windows).
    if (this.data === "empty") throw new DOMException("The operation is insecure.", "SecurityError");
    return this.data === "one";
  }

  override async firstLogin(): Promise<SessionInfo> {
    await sleep(700);
    if (this.data === "worst") throw new ApiError(403, "banned", "banned");
    this.signedIn();
    return never();
  }

  override async login(): Promise<SessionInfo> {
    await sleep(500);
    this.signedIn();
    return never();
  }
}
