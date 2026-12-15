import { defineConfig } from 'vite'
import react from '@vitejs/plugin-react'
import pkg from './package.json' with { type: 'json' }

// https://vite.dev/config/
export default defineConfig({
  plugins: [react()],
  server: {
    port: 5174,
    strictPort: true,
  },
  // One source for the console version: package.json. The labels read
  // __APP_VERSION__ instead of carrying their own copy of the number.
  define: {
    __APP_VERSION__: JSON.stringify(pkg.version),
  },
})
