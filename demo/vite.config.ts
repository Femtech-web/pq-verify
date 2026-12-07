import { defineConfig } from 'vite';
import react from '@vitejs/plugin-react';

export default defineConfig({
  plugins: [react()],
  // The recorded Sepolia evidence is read from ../evidence so the page shows the
  // exact committed files rather than a copy.
  server: { fs: { allow: ['..'] } },
  build: { target: 'es2022', sourcemap: false },
});
