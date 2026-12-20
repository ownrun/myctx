import { defineConfig } from 'vite';
import { svelte } from '@sveltejs/vite-plugin-svelte';

export default defineConfig({
  base: '/',
  plugins: [svelte()],
  build: {
    outDir: 'dist',
    assetsDir: 'assets',
    cssCodeSplit: false,
    emptyOutDir: true,
    rollupOptions: {
      output: {
        entryFileNames: 'assets/app.js',
        chunkFileNames: 'assets/app.js',
        assetFileNames: (assetInfo) => {
          const isCss =
            assetInfo.names?.some((n) => n.endsWith('.css')) ||
            assetInfo.name?.endsWith('.css');
          return isCss ? 'assets/app.css' : 'assets/[name][extname]';
        },
      },
    },
  },
});
