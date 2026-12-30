import { defineConfig } from 'vite'
import react from '@vitejs/plugin-react'

export default defineConfig({
  plugins: [react()],
  server: {
    host: '127.0.0.1',
    port: 5173,
    // Send API calls to the Python server, so the browser sees one address.
    proxy: { '/api': 'http://127.0.0.1:8765' },
  },
})
