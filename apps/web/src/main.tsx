import "@hive/ui/styles.css";
import { DemoBackend, type DemoData, DeskBackend, HiveApp } from "@hive/ui";
import { StrictMode } from "react";
import { createRoot } from "react-dom/client";
import { DevDataSwitch } from "./dev-data-switch";

// The desk serves this page at /_p/<token>/; its API lives under the same prefix.
const base = location.pathname.replace(/\/(index\.html)?$/, "");
// Development only: `?demo` shows sample data, `?demo=worst|empty|one` the stress cases.
const demoParam = import.meta.env.DEV ? new URLSearchParams(location.search).get("demo") : null;
const demo: DemoData | null =
  demoParam === null ? null : (["worst", "empty", "one"] as const).find((d) => d === demoParam) ?? "demo";
const backend = demo ? new DemoBackend(demo) : new DeskBackend(base);

createRoot(document.getElementById("root")!).render(
  <StrictMode>
    <HiveApp backend={backend} />
    {demo ? <DevDataSwitch current={demo} /> : null}
  </StrictMode>,
);
