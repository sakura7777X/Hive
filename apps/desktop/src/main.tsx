import "@hive/ui/styles.css";
import { AgentBackend, HiveApp } from "@hive/ui";
import { invoke } from "@tauri-apps/api/core";
import { StrictMode } from "react";
import { createRoot } from "react-dom/client";
import { AgentMissing } from "./agent-missing";

/** Where this computer's agent listens and the token it shares with the logged-in user. */
type LocalApi = { base: string; token: string };

const root = createRoot(document.getElementById("root")!);

async function start() {
  let api: LocalApi;
  try {
    api = await invoke<LocalApi>("local_api");
  } catch (e) {
    root.render(<AgentMissing reason={String(e)} onRetry={() => void start()} />);
    return;
  }
  root.render(
    <StrictMode>
      <HiveApp backend={new AgentBackend(api.base, api.token)} />
    </StrictMode>,
  );
}

void start();
