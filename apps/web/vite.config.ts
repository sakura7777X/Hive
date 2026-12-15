import tailwindcss from "@tailwindcss/vite";
import react from "@vitejs/plugin-react";
import { defineConfig } from "vite";
import { strictCsp } from "../ui/vite/strict-csp";

// The web entry is served by the front desk under its hidden path (`/_p/<token>/`),
// so every asset URL is relative. No third-party scripts or fonts: everything is bundled.
export default defineConfig({
  base: "./",
  plugins: [strictCsp(), react(), tailwindcss()],
  build: {
    outDir: "dist",
    assetsInlineLimit: 0,
    sourcemap: false,
    target: "es2022",
  },
  server: {
    port: 5173,
    // Point at a running desk while developing: VITE_DESK=http://127.0.0.1:8080
    proxy: process.env.VITE_DESK ? { "/_p": { target: process.env.VITE_DESK, changeOrigin: true } } : undefined,
  },
});
