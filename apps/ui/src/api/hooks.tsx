import { QueryClient, QueryClientProvider, useMutation, useQuery, useQueryClient } from "@tanstack/react-query";
import { type ReactNode, createContext, useContext, useEffect, useMemo } from "react";
import { toast } from "sonner";
import type { Backend } from "./backend";
import type { DeviceView, Summary, UiEvent } from "./types";

const BackendContext = createContext<Backend | null>(null);

export function useBackend(): Backend {
  const b = useContext(BackendContext);
  if (!b) throw new Error("useBackend outside <BackendProvider>");
  return b;
}

export function BackendProvider({ backend, children }: { backend: Backend; children: ReactNode }) {
  const client = useMemo(
    () =>
      new QueryClient({
        defaultOptions: {
          queries: { staleTime: 5_000, refetchOnWindowFocus: true, retry: 1 },
        },
      }),
    [],
  );
  return (
    <BackendContext.Provider value={backend}>
      <QueryClientProvider client={client}>
        <LiveEvents />
        {children}
      </QueryClientProvider>
    </BackendContext.Provider>
  );
}

/** Push events into the query cache so cards update without polling storms. */
function LiveEvents() {
  const backend = useBackend();
  const qc = useQueryClient();
  useEffect(() => {
    return backend.subscribe((e: UiEvent) => {
      switch (e.t) {
        case "device":
          qc.setQueryData<DeviceView[]>(["devices"], (old) => {
            if (!old) return old;
            const i = old.findIndex((d) => d.device_id === e.device.device_id);
            if (i === -1) return [...old, e.device];
            const next = old.slice();
            next[i] = e.device;
            return next;
          });
          break;
        case "device_removed":
          qc.setQueryData<DeviceView[]>(["devices"], (old) => old?.filter((d) => d.device_id !== e.device_id));
          break;
        case "summary":
          // The standby relay switched: the network page shows more about it than the summary.
          if (qc.getQueryData<Summary>(["summary"])?.fallback.enabled !== e.summary.fallback.enabled) {
            void qc.invalidateQueries({ queryKey: ["network"] });
          }
          qc.setQueryData<Summary>(["summary"], e.summary);
          break;
        case "notification":
          if (e.notification.level !== "info") {
            toast(e.notification.title, { description: e.notification.body });
          }
          if (e.notification.kind === "held") {
            void qc.invalidateQueries({ queryKey: ["holds"] });
          }
          break;
        case "inbox":
          void qc.invalidateQueries({ queryKey: ["inbox"] });
          void qc.invalidateQueries({ queryKey: ["summary"] });
          break;
        case "activity":
          void qc.invalidateQueries({ queryKey: ["activity"] });
          break;
      }
    });
  }, [backend, qc]);
  return null;
}

export function useViewer() {
  const b = useBackend();
  return useQuery({ queryKey: ["me"], queryFn: () => b.me(), staleTime: 60_000 });
}

export function useSummary() {
  const b = useBackend();
  // While the road is being rekeyed, follow the progress closely.
  return useQuery({ queryKey: ["summary"], queryFn: () => b.summary(), refetchInterval: (q) => (q.state.data?.road?.rekey ? 3_000 : 15_000) });
}

/** Who reaches whom, and the relays. Devices report every 30 s: asking much more often tells nothing new. */
export function useNetwork(enabled = true) {
  const b = useBackend();
  return useQuery({ queryKey: ["network"], queryFn: () => b.network(), enabled, refetchInterval: enabled ? 15_000 : false });
}

/** Phones report nothing themselves; fails on a desk that does not know them yet. */
export function usePhones() {
  const b = useBackend();
  return useQuery({ queryKey: ["phones"], queryFn: () => b.phones(), refetchInterval: (q) => (q.state.data ? 15_000 : false) });
}

export function useDevices() {
  const b = useBackend();
  return useQuery({ queryKey: ["devices"], queryFn: () => b.devices(), refetchInterval: 15_000 });
}

export function useDevice(id: string) {
  const b = useBackend();
  return useQuery({ queryKey: ["device", id], queryFn: () => b.device(id), refetchInterval: 30_000 });
}

export function useInbox() {
  const b = useBackend();
  return useQuery({ queryKey: ["inbox"], queryFn: () => b.inbox(), refetchInterval: 30_000 });
}

export function useHolds(enabled: boolean) {
  const b = useBackend();
  return useQuery({ queryKey: ["holds"], queryFn: () => b.holds(), enabled, refetchInterval: enabled ? 30_000 : false });
}

/** Device id → its name (the id itself when unknown), for lists that carry only ids. */
export function useDeviceName(): (id: string) => string {
  const { data } = useDevices();
  return useMemo(() => {
    const m = new Map((data ?? []).map((d) => [d.device_id, d.meta.name || d.device_id]));
    return (id: string) => m.get(id) ?? id;
  }, [data]);
}

/** What the owner calls the server that passes things on (the front desk and standby relay). */
export function useServerName(): string {
  const { data: devices } = useDevices();
  return devices?.find((d) => d.role === "S" && d.status !== "revoked")?.meta.name.trim() || "服务器";
}

export function useProcesses(id: string, enabled: boolean) {
  const b = useBackend();
  // The task manager refreshes every 2 s while open (plan §12.2).
  return useQuery({ queryKey: ["ps", id], queryFn: () => b.ps(id), enabled, refetchInterval: enabled ? 2_000 : false });
}

/** Mutation with toast feedback in plain Chinese. */
export function useAction<TArgs, TResult>(fn: (args: TArgs) => Promise<TResult>, opts: { success?: string; invalidate?: unknown[][] } = {}) {
  const qc = useQueryClient();
  return useMutation({
    mutationFn: fn,
    onSuccess: () => {
      if (opts.success) toast.success(opts.success);
      for (const k of opts.invalidate ?? []) void qc.invalidateQueries({ queryKey: k });
    },
    onError: (e: unknown) => {
      toast.error("没有成功", { description: e instanceof Error ? e.message : String(e) });
    },
  });
}
