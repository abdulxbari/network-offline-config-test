import react from '@vitejs/plugin-react'
import tailwindcss from '@tailwindcss/vite'
import { defineConfig } from 'vite'

export default defineConfig({
  plugins: [react(), tailwindcss()],
  server: {
    // The API (backend/) runs on 8021 in development; same-origin in production.
    proxy: { '/api': 'http://127.0.0.1:8021' },
  },
})
