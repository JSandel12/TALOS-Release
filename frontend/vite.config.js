import { defineConfig } from 'vite'
import react from '@vitejs/plugin-react'
import tailwindcss from '@tailwindcss/vite'

const PROXY_TARGET = process.env.VITE_PROXY_URL || 'http://127.0.0.1:8080'

export default defineConfig({
  server: {
    host: '127.0.0.1',
    port: 5173,
    proxy: {
      '/api': { target: PROXY_TARGET, changeOrigin: true },
      '/healthz': { target: PROXY_TARGET, changeOrigin: true },
      '/metrics': { target: PROXY_TARGET, changeOrigin: true },
      '/v1': { target: PROXY_TARGET, changeOrigin: true },
      '/ws': { target: PROXY_TARGET, ws: true, changeOrigin: true },
    },
  },
  plugins: [
    react(),
    tailwindcss(),
  ],
})
