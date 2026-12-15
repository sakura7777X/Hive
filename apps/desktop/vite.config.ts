import tailwindcss from "@tailwindcss/vite";
import react from "@vitejs/plugin-react";
import { defineConfig } from "vite";
import { strictCsp } from "../ui/vite/strict-csp";

// The desktop shell (Tauri 2) loads this bundle; in development Tauri opens the dev server on
// the fixed port it expects (the agent's CORS allowlist knows it too).
export default defineConfig({
  base: "./",
  plugins: [strictCsp(), react(), tailwindcss()],
  clearScreen: false,
  build: {
    outDir: "dist",
    assetsInlineLimit: 0,
    sourcemap: false,
    target: "es2022",
  },
  server: {
    port: 1420,
    strictPort: true,
  },
});
