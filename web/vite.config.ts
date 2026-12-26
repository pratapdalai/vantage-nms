import { defineConfig } from 'vite'
import react from '@vitejs/plugin-react'

// The bundle is embedded into the Go binary from web/dist, so the build output
// location is fixed. During development `npm run dev` proxies the API to the Go
// server so the UI and API share an origin and the session cookie works unchanged.
export default defineConfig({
  plugins: [react()],
  build: {
    outDir: 'dist',
    emptyOutDir: true,
    sourcemap: false,
    chunkSizeWarningLimit: 900,
  },
  server: {
    port: 5173,
    proxy: {
      '/api': {
        target: 'http://localhost:8080',
        changeOrigin: true,
      },
    },
  },
})
