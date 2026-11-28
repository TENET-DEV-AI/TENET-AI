import { defineConfig } from 'vite'
import { resolve } from 'node:path'

// The landing page is a static editorial site: plain HTML, one stylesheet and
// one small behaviour module. No framework runtime is needed to ship it.
//
// Three documents, three reasons: the page itself, the privacy notice that the
// console links to, and a 404 that static hosts (GitHub Pages, Vercel) serve
// automatically when it sits at the build root.
export default defineConfig({
  server: {
    port: 5173,
    strictPort: true,
  },
  build: {
    outDir: 'dist',
    rollupOptions: {
      input: {
        main: resolve(__dirname, 'index.html'),
        privacy: resolve(__dirname, 'privacy.html'),
        notFound: resolve(__dirname, '404.html'),
      },
    },
  },
})
