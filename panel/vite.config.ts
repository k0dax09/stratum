import { defineConfig } from 'vite';
import { svelte } from '@sveltejs/vite-plugin-svelte';
import { relay } from './relay.mjs';

const upstream = process.env.STRATUM_PANEL_API_PORT ?? '8092';
if (!/^\d{1,5}$/.test(upstream) || Number(upstream) < 1 || Number(upstream) > 65535) {
  throw new Error('STRATUM_PANEL_API_PORT must be a valid loopback port');
}
export default defineConfig({
  plugins: [svelte(), relay(`http://127.0.0.1:${Number(upstream)}`)],
  define: { __FIXTURE__: JSON.stringify(process.env.STRATUM_PANEL_FIXTURE === '1') },
  server: { host: '127.0.0.1', port: 4174, strictPort: true, cors: false },
  preview: { host: '127.0.0.1', port: 4175, strictPort: true, cors: false },
});
