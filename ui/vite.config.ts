import { defineConfig } from "vite";
import react from "@vitejs/plugin-react";

// No external assets, fonts or CDNs: the Control Center must work offline
// and must not leak anything to third parties.
export default defineConfig({
  plugins: [react()],
  build: { outDir: "dist", sourcemap: false, assetsInlineLimit: 0 },
  server: { proxy: { "/api": "http://127.0.0.1:8737" } },
});
