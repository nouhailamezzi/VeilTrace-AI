import react from '@vitejs/plugin-react'
import tailwindcss from '@tailwindcss/vite'
import { defineConfig } from 'vite'
import { offlineBuild } from './scripts/offline-build.mjs'

// https://vite.dev/config/
export default defineConfig({
  plugins: [tailwindcss(), react(), offlineBuild()],
  resolve: {
    dedupe: [
      'firebase',
      '@firebase/app',
      '@firebase/app-check',
      'firebase/ai',
      '@firebase/ai',
    ],
  },
})
