import { fileURLToPath } from "node:url"
import tailwindcss from "@tailwindcss/vite"
import react from "@vitejs/plugin-react"
import { defineConfig } from "vite"

export default defineConfig(({ mode }) => ({
  // Vitest 3 uses a separate Vite version and can transform TSX without the app plugins.
  plugins: mode === "test" ? [] : [react(), tailwindcss()],
  cacheDir: "../../.scratch/vite-dashboard",
  build: { emptyOutDir: false },
  test: {
    environment: "jsdom",
    include: ["src/**/*.test.tsx"],
    cache: false,
  },
  resolve: {
    alias: {
      "@": fileURLToPath(new URL("./src", import.meta.url)),
    },
  },
}))
