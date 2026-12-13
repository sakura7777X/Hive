import "@hive/ui/styles.css";
import { DemoBackend, DeskBackend, HiveApp } from "@hive/ui";
import { StrictMode } from "react";
import { createRoot } from "react-dom/client";

// The desk serves this page at /_p/<token>/; its API lives under the same prefix.
const base = location.pathname.replace(/\/(index\.html)?$/, "");
const demo = import.meta.env.DEV && new URLSearchParams(location.search).has("demo");
const backend = demo ? new DemoBackend() : new DeskBackend(base);

createRoot(document.getElementById("root")!).render(
  <StrictMode>
    <HiveApp backend={backend} />
  </StrictMode>,
);
