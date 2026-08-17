import { defineConfig } from "vite";
import react from "@vitejs/plugin-react";

// Dev'de /api istekleri backend'e proxy'lenir (CORS derdi olmadan).
export default defineConfig({
  plugins: [react()],
  server: {
    proxy: {
      "/api": { target: "http://localhost:8000", changeOrigin: true },
    },
  },
});
