/**
 * The Hive app. Same code in every shell; the back end decides where data comes from:
 * - `<HiveApp backend={new AgentBackend(...)} />` in the desktop app,
 * - `<HiveApp backend={new DeskBackend(...)} />` behind the web entry.
 */
import { Loader2, RefreshCw, ServerOff } from "lucide-react";
import { type CSSProperties, lazy, Suspense, useEffect, useState } from "react";
import { Toaster } from "sonner";
// Sonner also injects these rules as a <style> tag at runtime, which the web entry's strict
// CSP (style-src 'self') blocks; bundling them keeps toasts styled there (found on the real desk).
import "sonner/dist/styles.css";
import { Route, Router, Switch } from "wouter";
import { useHashLocation } from "wouter/use-hash-location";
import type { Backend } from "./api/backend";
import { DeskBackend } from "./api/desk";
import { BackendProvider, useViewer } from "./api/hooks";
import { AppShell } from "./components/shell";
import { Button, TooltipProvider } from "./components/ui/primitives";
import { ThemeProvider, useTheme } from "./lib/theme";
import { CompactFilesPage, ConnectionPage, RequestsPage } from "./pages/compact";
import { DashboardPage } from "./pages/dashboard";
import { EnrollPage } from "./pages/enroll";
import { LoginPage } from "./pages/login";

// Pages past the first screen load when opened (smaller first download on a phone).
const ActivityPage = lazy(() => import("./pages/activity").then((m) => ({ default: m.ActivityPage })));
const DevicePage = lazy(() => import("./pages/device").then((m) => ({ default: m.DevicePage })));
const NetworkPage = lazy(() => import("./pages/network").then((m) => ({ default: m.NetworkPage })));
const FilesPage = lazy(() => import("./pages/files").then((m) => ({ default: m.FilesPage })));
const InboxPage = lazy(() => import("./pages/inbox").then((m) => ({ default: m.InboxPage })));
const SettingsPage = lazy(() => import("./pages/settings").then((m) => ({ default: m.SettingsPage })));

function Routes({ onLogout }: { onLogout?: () => void }) {
  const { data: me, isLoading } = useViewer();
  if (isLoading || !me) {
    return (
      <div className="grid min-h-dvh place-items-center">
        <Loader2 className="size-5 animate-spin-fast text-fg-3" />
      </div>
    );
  }
  const compact = me.features.includes("connection");
  return (
    <AppShell>
      <Suspense
        fallback={
          <div className="grid min-h-[40vh] place-items-center">
            <Loader2 className="size-5 animate-spin-fast text-fg-3" />
          </div>
        }
      >
      <Switch>
        {compact ? <Route path="/" component={ConnectionPage} /> : <Route path="/" component={DashboardPage} />}
        <Route path="/connection" component={ConnectionPage} />
        <Route path="/devices/:id">{(p) => <DevicePage key={p.id} id={decodeURIComponent(p.id)} />}</Route>
        {compact ? null : <Route path="/network" component={NetworkPage} />}
        <Route path="/files" component={compact ? CompactFilesPage : FilesPage} />
        <Route path="/inbox" component={InboxPage} />
        <Route path="/requests" component={RequestsPage} />
        <Route path="/activity" component={ActivityPage} />
        <Route path="/settings">{() => <SettingsPage onLogout={onLogout} />}</Route>
        <Route>{compact ? <ConnectionPage /> : <DashboardPage />}</Route>
      </Switch>
      </Suspense>
    </AppShell>
  );
}

function ThemedToaster() {
  const { theme } = useTheme();
  return (
    <Toaster
      theme={theme}
      position="bottom-right"
      mobileOffset={{ bottom: 76 }}
      toastOptions={{ className: "!rounded-[14px] !font-sans !shadow-pop" }}
      style={{ "--normal-bg": "var(--surface-2)", "--normal-border": "var(--line)", "--normal-text": "var(--fg-1)" } as CSSProperties}
    />
  );
}

/** Desk (web) gate: login first. */
function DeskGate({ backend }: { backend: DeskBackend }) {
  const [state, setState] = useState<"checking" | "login" | "in">("checking");
  useEffect(() => {
    void backend
      .currentSession()
      .then((s) => setState(s ? "in" : "login"))
      .catch(() => setState("login"));
  }, [backend]);
  if (state === "checking") {
    return (
      <div className="sky grid min-h-dvh place-items-center">
        <Loader2 className="size-5 animate-spin-fast text-fg-3" />
      </div>
    );
  }
  if (state === "login") return <LoginPage backend={backend} onDone={() => setState("in")} />;
  return (
    <BackendProvider backend={backend}>
      <Routes onLogout={() => void backend.logout().then(() => setState("login"))} />
    </BackendProvider>
  );
}

/** Agent (desktop) gate: the local agent must answer, then enroll first. */
function AgentGate({ backend }: { backend: Backend }) {
  const [ready, setReady] = useState<boolean | "down" | null>(null);
  const check = () => {
    setReady(null);
    void backend.local!.status().then((s) => setReady(s.enrolled)).catch(() => setReady("down"));
  };
  useEffect(check, [backend]);
  return (
    <BackendProvider backend={backend}>
      {ready === null ? (
        <div className="sky grid min-h-dvh place-items-center">
          <Loader2 className="size-5 animate-spin-fast text-fg-3" />
        </div>
      ) : ready === "down" ? (
        <AgentDown onRetry={check} />
      ) : ready ? (
        <Routes />
      ) : (
        <EnrollPage local={backend.local!} onReady={() => setReady(true)} />
      )}
    </BackendProvider>
  );
}

/** The local agent did not answer (service stopped, starting up, or not installed). */
function AgentDown({ onRetry }: { onRetry: () => void }) {
  return (
    <div className="sky grid min-h-dvh place-items-center px-6">
      <div className="satin w-full max-w-sm animate-fade-up rounded-[20px] p-7">
        <span className="raised grid size-11 place-items-center rounded-[13px] text-fg-2">
          <ServerOff className="size-5" />
        </span>
        <h1 className="mt-4 text-[17px] font-semibold text-fg-1">本机的 Hive 服务没有回应</h1>
        <p className="mt-2 text-[13px] leading-relaxed text-fg-2">
          它可能还在启动，或者被停掉了。等几秒再试；一直不行的话，在“服务”里把 Hive 重新启动。
        </p>
        <Button variant="primary" className="mt-5 w-full" onClick={onRetry}>
          <RefreshCw />重试
        </Button>
      </div>
    </div>
  );
}

export function HiveApp({ backend }: { backend: Backend }) {
  return (
    <ThemeProvider>
      <TooltipProvider delayDuration={400} skipDelayDuration={300}>
        <Router hook={useHashLocation}>
          {backend instanceof DeskBackend ? <DeskGate backend={backend} /> : backend.local ? <AgentGate backend={backend} /> : (
            <BackendProvider backend={backend}>
              <Routes />
            </BackendProvider>
          )}
        </Router>
        <ThemedToaster />
      </TooltipProvider>
    </ThemeProvider>
  );
}
