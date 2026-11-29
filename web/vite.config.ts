import { defineConfig } from 'vite'
import react from '@vitejs/plugin-react'

// `npm run dev` proxies the API to a running Server. Point it elsewhere with
// MICROCLAW_DEV_SERVER=http://127.0.0.1:<port>.
const devServer = process.env.MICROCLAW_DEV_SERVER || 'http://127.0.0.1:10961'

export default defineConfig({
  plugins: [react()],
  server: {
    proxy: {
      '/api': { target: devServer, changeOrigin: false },
      '/icon.png': { target: devServer },
    },
  },
  build: {
    outDir: 'dist',
    emptyOutDir: true,
    rollupOptions: {
      output: {
        // The bundle is embedded in the binary. React gets its own stable
        // chunk; the Markdown renderer is a dynamic import (chat/message.tsx)
        // and so lands in an async chunk fetched with the first reply.
        // Rolldown (vite 8) requires the function form, not an object map.
        manualChunks(id) {
          if (/[\\/]node_modules[\\/](react|react-dom|scheduler)[\\/]/.test(id)) return 'react'
        },
      },
    },
  },
})
