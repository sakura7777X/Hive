import "@hive/ui/styles.css";
import { DemoBackend, type DemoData, DemoDeskBackend, DeskBackend, HiveApp } from "@hive/ui";
import { StrictMode } from "react";
import { createRoot } from "react-dom/client";
import { DevDataSwitch } from "./dev-data-switch";

// The desk serves this page at /_p/<token>/; its API lives under the same prefix.
const base = location.pathname.replace(/\/(index\.html)?$/, "");
// Development only: `?demo` shows sample data, `?demo=worst|empty|one` the stress cases and
// `?demo=direct|fallback` two other days on the network;
// `&screen=login|enroll|compact` the web login, the desktop first run or the compact app instead.
const demoParam = import.meta.env.DEV ? new URLSearchParams(location.search).get("demo") : null;
const demo: DemoData | null =
  demoParam === null ? null : (["worst", "empty", "one", "direct", "fallback"] as const).find((d) => d === demoParam) ?? "demo";
const screen = import.meta.env.DEV && demo ? new URLSearchParams(location.search).get("screen") : null;
const backend = !demo
  ? new DeskBackend(base)
  : screen === "login"
    ? new DemoDeskBackend(demo, () => location.assign(`?demo=${demo}`))
    : new DemoBackend(demo, { enrolling: screen === "enroll", compact: screen === "compact" });

createRoot(document.getElementById("root")!).render(
  <StrictMode>
    <HiveApp backend={backend} />
    {demo ? <DevDataSwitch current={demo} screen={screen} /> : null}
  </StrictMode>,
);
