import { defineConfig } from "vite";
import react from "@vitejs/plugin-react";
import { cpSync, existsSync, mkdirSync } from "node:fs";
import { resolve } from "node:path";

function copyExtensionAssets() {
  return {
    name: "copy-extension-assets",
    closeBundle() {
      const srcDir = resolve(__dirname, "../extension-src");
      const outDir = resolve(__dirname, "../extension");
      if (!existsSync(outDir)) mkdirSync(outDir, { recursive: true });
      cpSync(resolve(srcDir, "manifest.json"), resolve(outDir, "manifest.json"));
      cpSync(resolve(srcDir, "service-worker.js"), resolve(outDir, "service-worker.js"));
      cpSync(resolve(srcDir, "icons"), resolve(outDir, "icons"), { recursive: true });
    },
  };
}

export default defineConfig({
  base: "./",
  plugins: [react(), copyExtensionAssets()],
  build: {
    outDir: resolve(__dirname, "../extension"),
    emptyOutDir: true,
    target: "esnext",
  },
});
