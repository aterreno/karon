import fs from 'node:fs';
import path from 'node:path';
import { defineConfig } from 'vite';
import react from '@vitejs/plugin-react';
import tailwindcss from '@tailwindcss/vite';

function resolveKaronVersion(): string {
  const fromEnv = (process.env.VITE_KARON_VERSION || '').trim().replace(/^v/, '');
  if (fromEnv) return fromEnv;
  try {
    const fromRoot = fs.readFileSync(path.resolve(__dirname, '../VERSION'), 'utf8').trim().replace(/^v/, '');
    if (fromRoot) return fromRoot;
  } catch {
    // fallback to package.json when built outside full repo tree
  }
  try {
    const pkg = JSON.parse(fs.readFileSync(path.resolve(__dirname, 'package.json'), 'utf8'));
    if (pkg.version) return String(pkg.version).replace(/^v/, '');
  } catch {
    // ignore
  }
  return '0.0.0-dev';
}

export default defineConfig({
  base: process.env.VITE_BASE_PATH || '/',
  plugins: [react(), tailwindcss()],
  define: {
    __KARON_VERSION__: JSON.stringify(resolveKaronVersion()),
    __KARON_DEMO_URL__: JSON.stringify((process.env.VITE_DEMO_URL || '').trim().replace(/\/+$/, '')),
  },
  server: {
    port: 5173,
    proxy: {
      '/api': {
        target: 'http://localhost:8080',
        changeOrigin: true,
      },
    },
  },
});
