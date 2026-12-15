import { afterEach, expect, it, vi } from "vitest";
import { AgentBackend } from "./agent";

afterEach(() => vi.unstubAllGlobals());

it("asks the local agent to set the standby relay", async () => {
  const fetch = vi.fn(async (_url: string, _init: RequestInit) => new Response(null, { status: 204 }));
  vi.stubGlobal("fetch", fetch);
  await new AgentBackend("http://127.0.0.1:7480", "t").setFallback("force_off");
  const [url, init] = fetch.mock.calls[0];
  expect(url).toBe("http://127.0.0.1:7480/ui/v1/road/fallback");
  expect(init.method).toBe("POST");
  expect(JSON.parse(String(init.body))).toEqual({ mode: "force_off" });
});
