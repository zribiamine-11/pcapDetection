import process from 'node:process'
import { defineConfig, loadEnv } from 'vite'
import react from '@vitejs/plugin-react'

// The built dashboard is served by the IDS itself (ids/api.py), so API calls are same-origin.
// For `npm run dev` on Windows, /api is proxied to the IDS (override with IDS_URL=http://host:port).
export default defineConfig(({ mode }) => {
  const env = loadEnv(mode, process.cwd(), '')
  return {
    plugins: [react()],
    server: {
      proxy: { '/api': env.IDS_URL || 'http://192.168.138.20:8000' },
    },
  }
})
