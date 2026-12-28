import react from "@vitejs/plugin-react";
import { defineConfig } from "vitest/config";

export default defineConfig({
  plugins: [react()],
  clearScreen: false,
  server: { host: "localhost", port: 1420, strictPort: true },
  build: {
    modulePreload: { polyfill: false },
    rollupOptions: { input: ["index.html", "call.html"] },
  },
  test: {
    environment: "node",
    include: ["src/**/*.test.{ts,tsx}", "tests/**/*.test.ts"],
  },
});
