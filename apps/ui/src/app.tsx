/**
 * The Hive app. Same code in every shell; the back end decides where data comes from:
 * - `<HiveApp backend={new AgentBackend(...)} />` in the desktop app,
 * - `<HiveApp backend={new DeskBackend(...)} />` behind the web entry.
 */
import { Loader2 } from "lucide-react";
import { useEffect, useState } from "react";
import { Toaster } from "sonner";
import { Route, Router, Switch } from "wouter";
import { useHashLocation } from "wouter/use-hash-location";
import type { Backend } from "./api/backend";
import { DeskBackend } from "./api/desk";
import { BackendProvider, useViewer } from "./api/hooks";
import { AppShell } from "./components/shell";
import { TooltipProvider } from "./components/ui/primitives";
import { ThemeProvider, useTheme } from "./lib/theme";
import { ActivityPage } from "./pages/activity";
import { CompactFilesPage, ConnectionPage, RequestsPage } from "./pages/compact";
import { DashboardPage } from "./pages/dashboard";
import { DevicePage } from "./pages/device";
import { EnrollPage } from "./pages/enroll";
import { FilesPage } from "./pages/files";
import { InboxPage } from "./pages/inbox";
import { LoginPage } from "./pages/login";
import { SettingsPage } from "./pages/settings";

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
      <Switch>
        {compact ? <Route path="/" component={ConnectionPage} /> : <Route path="/" component={DashboardPage} />}
        <Route path="/connection" component={ConnectionPage} />
        <Route path="/devices/:id">{(p) => <DevicePage id={decodeURIComponent(p.id)} />}</Route>
        <Route path="/files" component={compact ? CompactFilesPage : FilesPage} />
        <Route path="/inbox" component={InboxPage} />
        <Route path="/requests" component={RequestsPage} />
        <Route path="/activity" component={ActivityPage} />
        <Route path="/settings">{() => <SettingsPage onLogout={onLogout} />}</Route>
        <Route>{compact ? <ConnectionPage /> : <DashboardPage />}</Route>
      </Switch>
    </AppShell>
  );
}

function ThemedToaster() {
  const { theme } = useTheme();
  return <Toaster theme={theme} position="bottom-right" toastOptions={{ className: "!rounded-[12px] !font-sans" }} />;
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
      <div className="grid min-h-dvh place-items-center bg-surface-0">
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

/** Agent (desktop) gate: enroll first. */
function AgentGate({ backend }: { backend: Backend }) {
  const [ready, setReady] = useState<boolean | null>(null);
  useEffect(() => {
    void backend.local!.status().then((s) => setReady(s.enrolled)).catch(() => setReady(false));
  }, [backend]);
  return (
    <BackendProvider backend={backend}>
      {ready === null ? (
        <div className="grid min-h-dvh place-items-center bg-surface-0">
          <Loader2 className="size-5 animate-spin-fast text-fg-3" />
        </div>
      ) : ready ? (
        <Routes />
      ) : (
        <EnrollPage local={backend.local!} onReady={() => setReady(true)} />
      )}
    </BackendProvider>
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
